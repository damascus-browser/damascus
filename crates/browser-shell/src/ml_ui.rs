//! System-1 ML Power Mode (`Eco` / `Balanced` / `Max`) and encrypted local Replay Store
//! wipe controls embedded inside the Privacy Shield chrome popover.

use crate::theme::ChromePalette;
use anyhow::Result;
use gpui::{AnyElement, App, MouseButton, MouseDownEvent, Window, div, prelude::*, px};
use ml_filter::{CascadeConfig, MlContentFilter, PowerMode};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Lazy-initialized shell UI controller for [`MlContentFilter`] power modes and replay-store wipe.
#[derive(Debug)]
pub struct MlUiState {
    pub power_mode: PowerMode,
    replay_db_path: PathBuf,
    replay_key_path: PathBuf,
    filter: Option<Arc<Mutex<MlContentFilter>>>,
    cached_replay_entry_count: usize,
    pub last_status: String,
    pub total_wiped_entries: usize,
}

impl MlUiState {
    /// Constructs lazy state with zero startup I/O (replay DB opens only when configured or wiped).
    #[must_use]
    pub fn new(profile_dir: PathBuf) -> Self {
        Self {
            power_mode: PowerMode::Balanced,
            replay_db_path: profile_dir.join("ml_replay.sqlite"),
            replay_key_path: profile_dir.join("ml_replay.key"),
            filter: None,
            cached_replay_entry_count: 0,
            last_status: "Balanced: fast CPU filtering with deep on-device checks when needed.".to_owned(),
            total_wiped_entries: 0,
        }
    }

    /// Lazily initializes the persistent AEAD-encrypted [`MlContentFilter`].
    pub fn ensure_filter(&mut self) -> Result<Arc<Mutex<MlContentFilter>>> {
        if let Some(ref existing) = self.filter {
            return Ok(Arc::clone(existing));
        }
        let cfg = CascadeConfig {
            power_mode: self.power_mode,
            ..CascadeConfig::default()
        };
        let created = match MlContentFilter::open_persistent(
            &self.replay_db_path,
            &self.replay_key_path,
            cfg.clone(),
        ) {
            Ok(f) => f,
            Err(_) => MlContentFilter::in_memory(cfg)?,
        };
        self.cached_replay_entry_count = created.stats().ok().map_or(0, |s| s.replay_entry_count);
        let arc = Arc::new(Mutex::new(created));
        self.filter = Some(Arc::clone(&arc));
        Ok(arc)
    }

    /// Refreshes the cached replay count from the filter (call off-render or in tests).
    pub fn refresh_cached_count(&mut self) {
        if let Some(ref lock) = self.filter {
            self.cached_replay_entry_count = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .stats()
                .ok()
                .map_or(0, |s| s.replay_entry_count);
        }
    }

    /// Applies the outcome of an asynchronous off-thread replay store wipe.
    pub fn record_wipe_result(&mut self, result: Result<usize>) -> String {
        match result {
            Ok(wiped) => {
                self.cached_replay_entry_count = 0;
                self.total_wiped_entries = self.total_wiped_entries.saturating_add(wiped);
                self.last_status = format!(
                    "Wiped encrypted ML Replay Store ({wiped} record(s) erased)."
                );
            }
            Err(err) => {
                self.last_status = format!("ML Replay Store wipe failed: {err}");
            }
        }
        self.last_status.clone()
    }

    /// Switches the active [`PowerMode`] (`Eco`, `Balanced`, or `Max`).
    pub fn set_power_mode(&mut self, mode: PowerMode) -> String {
        self.power_mode = mode;
        if let Some(ref lock) = self.filter {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.set_power_mode(mode);
        }
        self.last_status = match mode {
            PowerMode::Eco => "Eco: lowest battery use with fast CPU-only filtering.".to_owned(),
            PowerMode::Balanced => {
                "Balanced: fast CPU filtering with deep on-device checks when needed.".to_owned()
            }
            PowerMode::Max => "Max: deep on-device filter kept ready for lowest latency.".to_owned(),
        };
        self.last_status.clone()
    }

    /// Permanently wipes all encrypted replay records from the local AEAD SQLite replay buffer.
    #[allow(dead_code)]
    pub fn wipe_replay_store(&mut self) -> Result<usize> {
        let lock = self.ensure_filter()?;
        let wiped = {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let before = guard
                .stats()
                .ok()
                .map_or(0, |s| s.replay_entry_count);
            guard.wipe_replay_store()?;
            before
        };
        self.cached_replay_entry_count = 0;
        self.total_wiped_entries = self.total_wiped_entries.saturating_add(wiped);
        self.last_status = format!(
            "Wiped encrypted ML Replay Store ({wiped} record(s) erased)."
        );
        Ok(wiped)
    }

    /// Returns the cached count of encrypted replay records (O(1), zero locks/SQLite during render).
    #[must_use]
    pub fn replay_entry_count(&self) -> usize {
        self.cached_replay_entry_count
    }
}

/// Renders the System-1 ML Power Mode selector (`Eco` / `Balanced` / `Max`) and Replay Store
/// wipe button cleanly inside the Privacy Shield popover.
pub fn render_ml_controls_section<FMode, FWipe>(
    state: &MlUiState,
    p: ChromePalette,
    on_select_mode: FMode,
    on_wipe_replay: FWipe,
) -> AnyElement
where
    FMode: Fn(PowerMode, &mut Window, &mut App) + Clone + 'static,
    FWipe: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
{
    let mode_label = match state.power_mode {
        PowerMode::Eco => "Eco",
        PowerMode::Balanced => "Balanced",
        PowerMode::Max => "Max",
    };

    div()
        .id("ml-cascade-controls")
        .p(px(8.0))
        .rounded(px(8.0))
        .bg(p.overlay_bg)
        .border_1()
        .border_color(p.border)
        .flex()
        .flex_col()
        .gap(px(6.0))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .text_color(p.text_primary)
                        .child("On-Device Ad & Threat Filter"),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(p.text_muted)
                        .child(format!("{mode_label} • {} saved", state.replay_entry_count())),
                ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .children([
                    (PowerMode::Eco, "Eco"),
                    (PowerMode::Balanced, "Balanced"),
                    (PowerMode::Max, "Max"),
                ]
                .into_iter()
                .enumerate()
                .map(|(idx, (mode, label))| {
                    let is_sel = state.power_mode == mode;
                    let cb = on_select_mode.clone();
                    div()
                        .id(("ml-power-mode", idx))
                        .flex_1()
                        .h(px(28.0))
                        .rounded(px(6.0))
                        .bg(if is_sel { p.accent_soft } else { p.pill_bg })
                        .border_1()
                        .border_color(if is_sel { p.accent } else { p.control_border })
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_xs()
                        .text_color(if is_sel { p.accent } else { p.text_primary })
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                            cb(mode, window, cx);
                        })
                        .child(label)
                })),
        )
        .child(
            div()
                .id("ml-wipe-replay-btn")
                .h(px(28.0))
                .px(px(10.0))
                .rounded(px(6.0))
                .bg(p.pill_bg)
                .hover(|s| s.bg(p.pill_hover_bg))
                .border_1()
                .border_color(p.control_border)
                .flex()
                .items_center()
                .justify_center()
                .text_xs()
                .text_color(p.text_primary)
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, on_wipe_replay)
                .child("Erase Local Learning Data"),
        )
        .child(
            div()
                .text_xs()
                .text_color(p.text_muted)
                .child(state.last_status.clone()),
        )
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_filter::{FilterCategory, FilterObservation, FilterResourceKind};
    use tempfile::tempdir;

    #[test]
    fn power_mode_switching_and_encrypted_replay_wipe_persist_cleanly() {
        let dir = tempdir().expect("tempdir");
        let mut ml_ui = MlUiState::new(dir.path().to_path_buf());
        assert_eq!(ml_ui.power_mode, PowerMode::Balanced);

        // Initialize persistent filter and record one encrypted feedback entry
        let filter = ml_ui.ensure_filter().expect("ensure filter");
        let obs = FilterObservation {
            url: "https://tracker.example/beacon.js".to_owned(),
            top_level_url: Some("https://site.example/".to_owned()),
            resource_kind: FilterResourceKind::Script,
            category_hint: FilterCategory::AdTracker,
            ..Default::default()
        };
        filter
            .lock()
            .unwrap()
            .record_user_feedback(&obs, true)
            .expect("record feedback");
        ml_ui.refresh_cached_count();
        assert_eq!(ml_ui.replay_entry_count(), 1);

        // Switch Eco / Max / Balanced and verify propagation into MlContentFilter
        ml_ui.set_power_mode(PowerMode::Eco);
        assert_eq!(filter.lock().unwrap().power_mode(), PowerMode::Eco);
        ml_ui.set_power_mode(PowerMode::Max);
        assert_eq!(filter.lock().unwrap().power_mode(), PowerMode::Max);
        ml_ui.set_power_mode(PowerMode::Balanced);
        assert_eq!(filter.lock().unwrap().power_mode(), PowerMode::Balanced);

        // 1-click encrypted replay store wipe erases stored rows
        let wiped = ml_ui.wipe_replay_store().expect("wipe replay store");
        assert_eq!(wiped, 1);
        assert_eq!(ml_ui.replay_entry_count(), 0);
    }
}
