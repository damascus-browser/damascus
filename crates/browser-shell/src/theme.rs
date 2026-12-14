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

/// Detects OS reduced-motion preference (macOS `NSWorkspace` or `RUST_BROWSER_REDUCED_MOTION=1`).
#[must_use]
pub fn detect_os_reduced_motion() -> bool {
    if let Ok(val) = std::env::var("RUST_BROWSER_REDUCED_MOTION")
        && matches!(val.trim(), "1" | "true" | "yes")
    {
        return true;
    }
    #[cfg(target_os = "macos")]
    {
        use objc2_app_kit::NSWorkspace;
        let ws = NSWorkspace::sharedWorkspace();
        ws.accessibilityDisplayShouldReduceMotion()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Detects OS increased-contrast preference (macOS `NSWorkspace` or `RUST_BROWSER_HIGH_CONTRAST=1`).
#[must_use]
pub fn detect_os_high_contrast() -> bool {
    if let Ok(val) = std::env::var("RUST_BROWSER_HIGH_CONTRAST")
        && matches!(val.trim(), "1" | "true" | "yes")
    {
        return true;
    }
    #[cfg(target_os = "macos")]
    {
        use objc2_app_kit::NSWorkspace;
        let ws = NSWorkspace::sharedWorkspace();
        ws.accessibilityDisplayShouldIncreaseContrast()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Manages browser chrome theme mode, live OS appearance tracking, OS accessibility display
/// preferences (reduced motion / increased contrast), and per-site web color scheme.
#[derive(Clone, Debug)]
pub struct ThemeManager {
    pub mode: ThemeMode,
    pub os_appearance: ResolvedTheme,
    pub domain_policy: DomainPolicy,
    pub reduced_motion: bool,
    pub high_contrast: bool,
}

impl ThemeManager {
    #[must_use]
    pub fn new(initial_os_appearance: ResolvedTheme) -> Self {
        Self {
            mode: ThemeMode::System,
            os_appearance: initial_os_appearance,
            domain_policy: DomainPolicy::new(EngineKind::Servo, WebColorSchemePolicy::MirrorOs),
            reduced_motion: detect_os_reduced_motion(),
            high_contrast: detect_os_high_contrast(),
        }
    }

    /// Refreshes OS reduced-motion and increased-contrast flags (called on appearance updates).
    /// Returns `true` if either accessibility display flag changed.
    pub fn refresh_os_accessibility(&mut self) -> bool {
        let next_rm = detect_os_reduced_motion();
        let next_hc = detect_os_high_contrast();
        let changed = next_rm != self.reduced_motion || next_hc != self.high_contrast;
        self.reduced_motion = next_rm;
        self.high_contrast = next_hc;
        changed
    }

    /// Returns whether OS reduced-motion mode is active.
    #[must_use]
    pub const fn prefers_reduced_motion(&self) -> bool {
        self.reduced_motion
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

    /// Returns the GPUI color palette for the active chrome theme, honoring OS high-contrast mode.
    #[must_use]
    pub fn palette(&self) -> ChromePalette {
        ChromePalette::for_theme_with_contrast(self.resolved_chrome(), self.high_contrast)
    }
}

/// WCAG 2.1 AA-verified GPUI color tokens for Light and Dark browser chrome.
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
    /// Interactive UI control border (`>= 3.0:1` contrast per WCAG 2.1 SC 1.4.11).
    pub control_border: Rgba,
    pub text_primary: Rgba,
    pub text_muted: Rgba,
    pub accent: Rgba,
    pub accent_soft: Rgba,
    /// High-contrast foreground text on solid `accent` fills (`>= 7.0:1`).
    pub on_accent: Rgba,
    pub success: Rgba,
    pub danger: Rgba,
    /// Solid destructive CTA background (`>= 4.8:1` with `danger_solid_fg`).
    pub danger_solid_bg: Rgba,
    pub danger_solid_fg: Rgba,
    pub warning_bg: Rgba,
    pub warning_border: Rgba,
    pub selection_bg: Hsla,
}

impl ChromePalette {
    #[allow(dead_code)]
    #[must_use]
    pub fn for_theme(theme: ResolvedTheme) -> Self {
        Self::for_theme_with_contrast(theme, false)
    }

    #[must_use]
    pub fn for_theme_with_contrast(theme: ResolvedTheme, high_contrast: bool) -> Self {
        let mut p = match theme {
            ResolvedTheme::Dark => Self {
                theme,
                titlebar_bg: rgba(0x13161ef0),
                toolbar_bg: rgb(0x1b1f29),
                overlay_bg: rgb(0x1f2533),
                surface_bg: rgb(0x14171e),
                pill_bg: rgb(0x252b38),
                pill_hover_bg: rgb(0x303849),
                tab_active_bg: rgb(0x262d3d),
                tab_inactive_bg: rgb(0x181c26),
                border: rgb(0x2f3646),
                control_border: rgb(0x6b7a94),
                text_primary: rgb(0xedf1f7),
                text_muted: rgb(0x9aa4b8),
                accent: rgb(0x38bdf8),
                accent_soft: rgba(0x38bdf828),
                on_accent: rgb(0x0f172a),
                success: rgb(0x34d399),
                danger: rgb(0xf87171),
                danger_solid_bg: rgb(0xdc2626),
                danger_solid_fg: rgb(0xffffff),
                warning_bg: rgb(0x2c2214),
                warning_border: rgb(0xf59e0b),
                selection_bg: rgba(0x38bdf844).into(),
            },
            ResolvedTheme::Light => Self {
                theme,
                titlebar_bg: rgba(0xe2e8f2f0),
                toolbar_bg: rgb(0xffffff),
                overlay_bg: rgb(0xffffff),
                surface_bg: rgb(0xf3f5f9),
                pill_bg: rgb(0xe5eaf2),
                pill_hover_bg: rgb(0xd4deec),
                tab_active_bg: rgb(0xffffff),
                tab_inactive_bg: rgb(0xdbe2ee),
                border: rgb(0xbcc6d6),
                control_border: rgb(0x64748b),
                text_primary: rgb(0x111827),
                text_muted: rgb(0x374151),
                accent: rgb(0x035b8a),
                accent_soft: rgba(0x035b8a1f),
                on_accent: rgb(0xffffff),
                success: rgb(0x046346),
                danger: rgb(0xb91c1c),
                danger_solid_bg: rgb(0xb91c1c),
                danger_solid_fg: rgb(0xffffff),
                warning_bg: rgb(0xfffbeb),
                warning_border: rgb(0x92400e),
                selection_bg: rgba(0x035b8a38).into(),
            },
        };
        if high_contrast {
            match theme {
                ResolvedTheme::Dark => {
                    p.border = rgb(0x7c8ca8);
                    p.control_border = rgb(0x9cb0d0);
                    p.text_primary = rgb(0xffffff);
                    p.text_muted = rgb(0xcbd5e1);
                }
                ResolvedTheme::Light => {
                    p.border = rgb(0x526075);
                    p.control_border = rgb(0x334155);
                    p.text_primary = rgb(0x000000);
                    p.text_muted = rgb(0x334155);
                }
            }
        }
        p
    }

    /// Returns the themed native viewport pre-frame / fallback backing color (`DARK_BG` or `LIGHT_BG`).
    #[must_use]
    pub const fn viewport_surface_rgba(&self) -> browser_core::RgbaColor {
        match self.theme {
            ResolvedTheme::Dark => browser_core::RgbaColor::DARK_BG,
            ResolvedTheme::Light => browser_core::RgbaColor::LIGHT_BG,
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
                ResolvedTheme::Light => rgb(0x92400e),
                ResolvedTheme::Dark => rgb(0xfbbf24),
            },
            "Work".to_owned(),
        )),
        "shopping" => Some((
            match theme {
                ResolvedTheme::Light => rgb(0x046346),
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

    fn relative_luminance(c: Rgba) -> f64 {
        fn lin(ch: f32) -> f64 {
            let v = f64::from(ch);
            if v <= 0.03928 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * lin(c.r) + 0.7152 * lin(c.g) + 0.0722 * lin(c.b)
    }

    fn contrast_ratio(a: Rgba, b: Rgba) -> f64 {
        let la = relative_luminance(a);
        let lb = relative_luminance(b);
        let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
        (hi + 0.05) / (lo + 0.05)
    }

    #[test]
    fn wcag_aa_contrast_verified_for_light_and_dark_palettes() {
        for theme in [ResolvedTheme::Light, ResolvedTheme::Dark] {
            let p = ChromePalette::for_theme(theme);
            assert!(contrast_ratio(p.text_primary, p.toolbar_bg) >= 4.5);
            assert!(contrast_ratio(p.text_primary, p.pill_bg) >= 4.5);
            assert!(contrast_ratio(p.text_muted, p.toolbar_bg) >= 4.5);
            assert!(contrast_ratio(p.text_muted, p.pill_bg) >= 4.5);
            assert!(contrast_ratio(p.accent, p.toolbar_bg) >= 4.5);
            assert!(contrast_ratio(p.accent, p.pill_bg) >= 4.5);
            assert!(contrast_ratio(p.on_accent, p.accent) >= 4.5);
            assert!(contrast_ratio(p.success, p.toolbar_bg) >= 4.5);
            assert!(contrast_ratio(p.success, p.pill_bg) >= 4.5);
            assert!(contrast_ratio(p.danger, p.toolbar_bg) >= 4.5);
            assert!(contrast_ratio(p.danger, p.pill_bg) >= 4.5);
            assert!(contrast_ratio(p.danger_solid_fg, p.danger_solid_bg) >= 4.5);
            assert!(contrast_ratio(p.warning_border, p.warning_bg) >= 4.5);
            assert!(contrast_ratio(p.control_border, p.toolbar_bg) >= 3.0);
            assert!(contrast_ratio(p.control_border, p.pill_bg) >= 3.0);
        }
    }

    #[test]
    fn viewport_placeholder_surface_meets_wcag_aa_in_light_and_dark_themes() {
        for theme in [ResolvedTheme::Light, ResolvedTheme::Dark] {
            let p = ChromePalette::for_theme(theme);
            let native_bg = p.viewport_surface_rgba();
            let native_bg_rgba = Rgba {
                r: f32::from(native_bg.r) / 255.0,
                g: f32::from(native_bg.g) / 255.0,
                b: f32::from(native_bg.b) / 255.0,
                a: f32::from(native_bg.a) / 255.0,
            };

            // Viewport placeholder & fallback text must meet WCAG AA (>= 4.5:1) and AAA (>= 7:1)
            // against both the GPUI surface_bg and NativeView backing color.
            assert!(
                contrast_ratio(p.text_primary, p.surface_bg) >= 7.0,
                "{theme:?}: text_primary on surface_bg contrast too low"
            );
            assert!(
                contrast_ratio(p.text_muted, p.surface_bg) >= 4.5,
                "{theme:?}: text_muted on surface_bg contrast too low"
            );
            assert!(
                contrast_ratio(p.text_primary, native_bg_rgba) >= 7.0,
                "{theme:?}: text_primary on native viewport bg contrast too low"
            );
            assert!(
                contrast_ratio(p.text_primary, p.warning_bg) >= 7.0,
                "{theme:?}: text_primary on warning/crash banner bg contrast too low"
            );

            match theme {
                ResolvedTheme::Dark => {
                    assert!(
                        relative_luminance(p.surface_bg) < 0.05,
                        "Dark mode surface_bg must never be white/light"
                    );
                    assert!(
                        relative_luminance(native_bg_rgba) < 0.05,
                        "Dark mode native viewport backing must never be white/light"
                    );
                }
                ResolvedTheme::Light => {
                    assert!(
                        relative_luminance(p.surface_bg) > 0.85,
                        "Light mode surface_bg must be light"
                    );
                    assert!(
                        relative_luminance(native_bg_rgba) > 0.85,
                        "Light mode native viewport backing must be light"
                    );
                }
            }
        }
    }
}
