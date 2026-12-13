//! Live OS Light/Dark theme synchronization and `WebColorSchemePolicy` resolution.

use browser_core::{
    ContainerId, DomainPolicy, EngineKind, ResolvedTheme, ThemeMode, WebColorSchemePolicy,
};
use gpui::{Hsla, Rgba, WindowAppearance, rgb, rgba};
use privacy_broker::{PrivacyTier, TierPreset};
use url::Url;

/// Maps GPUI's OS [`WindowAppearance`] to [`ResolvedTheme`].
#[must_use]
pub const fn window_appearance_to_resolved(appearance: WindowAppearance) -> ResolvedTheme {
    match appearance {
        WindowAppearance::Light | WindowAppearance::VibrantLight => ResolvedTheme::Light,
        WindowAppearance::Dark | WindowAppearance::VibrantDark => ResolvedTheme::Dark,
    }
}

/// Manages browser chrome theme mode, live OS appearance tracking, and per-site web color scheme.
#[derive(Clone, Debug)]
pub struct ThemeManager {
    pub mode: ThemeMode,
    pub os_appearance: ResolvedTheme,
    pub domain_policy: DomainPolicy,
}

impl ThemeManager {
    #[must_use]
    pub fn new(initial_os_appearance: ResolvedTheme) -> Self {
        Self {
            mode: ThemeMode::System,
            os_appearance: initial_os_appearance,
            domain_policy: DomainPolicy::new(EngineKind::Servo, WebColorSchemePolicy::MirrorOs),
        }
    }

    /// Updates the observed OS appearance (called from `window.observe_window_appearance`).
    /// Returns `true` if the resolved chrome theme changed.
    pub fn set_os_appearance(&mut self, appearance: WindowAppearance) -> bool {
        let next_os = window_appearance_to_resolved(appearance);
        let prev_resolved = self.resolved_chrome();
        self.os_appearance = next_os;
        self.resolved_chrome() != prev_resolved
    }

    /// Sets explicit chrome [`ThemeMode`] (`System`, `Light`, or `Dark`).
    pub fn set_mode(&mut self, mode: ThemeMode) {
        self.mode = mode;
    }

    /// Toggles manually between Light and Dark relative to current resolved chrome appearance.
    pub fn toggle_manual(&mut self) -> ResolvedTheme {
        let next = match self.resolved_chrome() {
            ResolvedTheme::Dark => ThemeMode::Light,
            ResolvedTheme::Light => ThemeMode::Dark,
        };
        self.mode = next;
        self.resolved_chrome()
    }

    /// Returns the resolved browser chrome theme (`Light` or `Dark`).
    #[must_use]
    pub fn resolved_chrome(&self) -> ResolvedTheme {
        self.mode.resolve(self.os_appearance)
    }

    /// Resolves the `prefers-color-scheme` sent to a renderer tab, enforcing
    /// `WebColorSchemePolicy::StrictRfpLight` whenever `rfp_fingerprint_hardening` is active
    /// (i.e., on `PrivacyTier::Paranoid`).
    #[must_use]
    pub fn resolved_web_scheme(&self, privacy_tier: PrivacyTier, url: Option<&Url>) -> ResolvedTheme {
        let chrome = self.resolved_chrome();
        if TierPreset::for_tier(privacy_tier).rfp_fingerprint_hardening {
            return WebColorSchemePolicy::StrictRfpLight.resolve_web_scheme(chrome);
        }
        match url {
            Some(u) => self.domain_policy.resolve_web_scheme(u, chrome),
            None => WebColorSchemePolicy::MirrorOs.resolve_web_scheme(chrome),
        }
    }

    /// Returns the GPUI color palette for the active chrome theme.
    #[must_use]
    pub fn palette(&self) -> ChromePalette {
        ChromePalette::for_theme(self.resolved_chrome())
    }
}

/// High-contrast, legible GPUI color tokens for Light and Dark browser chrome.
#[derive(Clone, Copy, Debug)]
pub struct ChromePalette {
    pub theme: ResolvedTheme,
    pub titlebar_bg: Rgba,
    pub toolbar_bg: Rgba,
    pub overlay_bg: Rgba,
    pub surface_bg: Rgba,
    pub pill_bg: Rgba,
    pub pill_hover_bg: Rgba,
    pub tab_active_bg: Rgba,
    pub tab_inactive_bg: Rgba,
    pub border: Rgba,
    pub text_primary: Rgba,
    pub text_muted: Rgba,
    pub accent: Rgba,
    pub accent_soft: Rgba,
    pub success: Rgba,
    pub danger: Rgba,
    pub warning_bg: Rgba,
    pub warning_border: Rgba,
    pub selection_bg: Hsla,
}

impl ChromePalette {
    #[must_use]
    pub fn for_theme(theme: ResolvedTheme) -> Self {
        match theme {
            ResolvedTheme::Dark => Self {
                theme,
                titlebar_bg: rgba(0x13161ee8),
                toolbar_bg: rgb(0x1b1f29),
                overlay_bg: rgb(0x1f2533),
                surface_bg: rgb(0x14171e),
                pill_bg: rgb(0x252b38),
                pill_hover_bg: rgb(0x303849),
                tab_active_bg: rgb(0x262d3d),
                tab_inactive_bg: rgb(0x1a1e28),
                border: rgb(0x2f3646),
                text_primary: rgb(0xedf1f7),
                text_muted: rgb(0x9aa4b8),
                accent: rgb(0x38bdf8),
                accent_soft: rgba(0x38bdf828),
                success: rgb(0x34d399),
                danger: rgb(0xf87171),
                warning_bg: rgb(0x2c2214),
                warning_border: rgb(0xf59e0b),
                selection_bg: rgba(0x38bdf844).into(),
            },
            ResolvedTheme::Light => Self {
                theme,
                titlebar_bg: rgba(0xf1f4f9eb),
                toolbar_bg: rgb(0xffffff),
                overlay_bg: rgb(0xffffff),
                surface_bg: rgb(0xf7f8fa),
                pill_bg: rgb(0xe8edf5),
                pill_hover_bg: rgb(0xdbe3f0),
                tab_active_bg: rgb(0xffffff),
                tab_inactive_bg: rgb(0xe7ecf4),
                border: rgb(0xd0d7e4),
                text_primary: rgb(0x141924),
                text_muted: rgb(0x525d72),
                accent: rgb(0x0284c7),
                accent_soft: rgba(0x0284c722),
                success: rgb(0x059669),
                danger: rgb(0xdc2626),
                warning_bg: rgb(0xfffbeb),
                warning_border: rgb(0xd97706),
                selection_bg: rgba(0x0284c738).into(),
            },
        }
    }
}

/// Visual accent color + short badge label for non-default container tabs.
///
/// Colors:
/// - `Personal` -> Blue
/// - `Work` -> Amber
/// - `Shopping` -> Emerald
/// - `Ephemeral` -> Purple
#[must_use]
pub fn container_badge_style(container_id: &ContainerId, theme: ResolvedTheme) -> Option<(Rgba, String)> {
    let raw = container_id.as_str();
    if raw == "default" {
        return None;
    }
    if container_id.is_ephemeral() {
        let color = match theme {
            ResolvedTheme::Light => rgb(0x7b3fe4),
            ResolvedTheme::Dark => rgb(0xc084fc),
        };
        return Some((color, "Private".to_owned()));
    }
    match raw {
        "personal" => Some((
            match theme {
                ResolvedTheme::Light => rgb(0x0060df),
                ResolvedTheme::Dark => rgb(0x60a5fa),
            },
            "Personal".to_owned(),
        )),
        "work" => Some((
            match theme {
                ResolvedTheme::Light => rgb(0xd97706),
                ResolvedTheme::Dark => rgb(0xfbbf24),
            },
            "Work".to_owned(),
        )),
        "shopping" => Some((
            match theme {
                ResolvedTheme::Light => rgb(0x059669),
                ResolvedTheme::Dark => rgb(0x34d399),
            },
            "Shopping".to_owned(),
        )),
        other => Some((
            match theme {
                ResolvedTheme::Light => rgb(0x0e7490),
                ResolvedTheme::Dark => rgb(0x2dd4bf),
            },
            other.to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_mode_tracks_os_appearance_and_manual_toggle_overrides() {
        let mut tm = ThemeManager::new(ResolvedTheme::Dark);
        assert_eq!(tm.resolved_chrome(), ResolvedTheme::Dark);

        assert!(tm.set_os_appearance(WindowAppearance::Light));
        assert_eq!(tm.resolved_chrome(), ResolvedTheme::Light);

        assert!(tm.set_os_appearance(WindowAppearance::VibrantDark));
        assert_eq!(tm.resolved_chrome(), ResolvedTheme::Dark);

        // Manual toggle overrides System mode.
        assert_eq!(tm.toggle_manual(), ResolvedTheme::Light);
        assert_eq!(tm.mode, ThemeMode::Light);
        assert!(!tm.set_os_appearance(WindowAppearance::Dark));
        assert_eq!(tm.resolved_chrome(), ResolvedTheme::Light);
    }

    #[test]
    fn paranoid_tier_forces_strict_rfp_light_web_scheme() {
        let mut tm = ThemeManager::new(ResolvedTheme::Dark);
        let url = Url::parse("https://example.org/").unwrap();
        assert_eq!(
            tm.resolved_web_scheme(PrivacyTier::Strict, Some(&url)),
            ResolvedTheme::Dark
        );
        assert_eq!(
            tm.resolved_web_scheme(PrivacyTier::Paranoid, Some(&url)),
            ResolvedTheme::Light
        );

        tm.set_mode(ThemeMode::Dark);
        assert_eq!(
            tm.resolved_web_scheme(PrivacyTier::Paranoid, Some(&url)),
            ResolvedTheme::Light
        );
    }

    #[test]
    fn container_badge_colors_are_distinct_across_themes() {
        assert!(container_badge_style(&ContainerId::default_container(), ResolvedTheme::Dark).is_none());
        let p = container_badge_style(&ContainerId::personal(), ResolvedTheme::Light).unwrap();
        let w = container_badge_style(&ContainerId::work(), ResolvedTheme::Light).unwrap();
        let s = container_badge_style(&ContainerId::shopping(), ResolvedTheme::Light).unwrap();
        let e = container_badge_style(&ContainerId::ephemeral(), ResolvedTheme::Light).unwrap();
        assert_ne!(p.0, w.0);
        assert_ne!(w.0, s.0);
        assert_ne!(s.0, e.0);
        assert_eq!(e.1, "Private");
    }
}
