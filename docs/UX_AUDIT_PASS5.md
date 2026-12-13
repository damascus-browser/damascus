# Pass 5 UX, Apple HIG, WCAG 2.1 AA, Accessibility & Microcopy Audit

**Audit Date:** 2026-12-13  
**Baseline Audited:** `02a5e5a` (Pre-Pass-5 hardened baseline) → **Verified Against:** Stream 5A-UX (`#151`)  
**Scope:** `crates/browser-shell/src/{theme,menus,chrome_bar,popovers,omnibox,tabs,tab_controller,agent_ui,autofill_ui,forge_ui,ml_ui,userscript_ui,devtools_ui,drm,main}.rs` + 9 rendered Vision UI captures (`/tmp/pass5_ux_captures/*.png`)  
**Auditor:** Independent UX / HIG / Accessibility Audit (`devtools-ai-agents`)  
**Overall Verdict:** **PASS — All WCAG 2.1 AA contrast failures (22 → 0), narrow-window overflows, macOS/Linux shortcut gaps, overlay keyboard traps, and microcopy issues identified in the audit are resolved and visually verified across Light & Dark themes at `1280×800` and `800×600`.**

---

## 1. Executive Summary & Architectural Hygiene

In addition to fixing all UX, contrast, keyboard, and microcopy findings, Stream 5A-UX decomposed the 8,491-line monolith `crates/browser-shell/src/main.rs` into focused, maintainable modules per `docs/CODE_REVIEW_PASS4.md`:

| Module (`crates/browser-shell/src/`) | LOC | Responsibility |
|---|---:|---|
| `main.rs` | 1,442 | Slim coordinator (`BrowserWindow` struct, `new`, top-level `Render`, `Drop`, `main`) |
| `menus.rs` | 306 | Native Apple HIG `NSMenu` bar (8 menus) + 90+ macOS/Linux keyboard bindings |
| `chrome_bar.rs` | 1,374 | Titlebar, tab strip, responsive toolbar (`< 960 px` compact), DRM/Bookmarks/Find bars |
| `popovers.rs` | 1,983 | Unified `ActiveOverlay` enum, click-outside scrim, keyboard nav, dynamic centering & clamping |
| `tab_controller.rs` | 1,810 | Tab lifecycle, closed-tab undo stack (`Cmd/Ctrl+Shift+T`), `Cmd/Ctrl+1..9`, policy fan-out |
| `bus_dispatch.rs` | 1,805 | Instrumentation bus, WebDriver BiDi, KeePassXC autofill, WebAuthn, DevTools RDP |
| `automation_runner.rs` & `startup.rs` | 1,064 | CLI parsing (`--window-size`), parallel prewarm, smoke/scenario runners |

**Verification Gate (Stream 5A-UX):**
- `cargo test -p browser-shell --offline`: **57 passed, 0 failed** (including `wcag_aa_contrast_verified_for_light_and_dark_palettes` and cross-platform keybinding coverage).
- `cargo clippy -p browser-shell --all-targets --offline -- -D warnings` and `--bins`: **0 warnings, 0 errors**.
- `./target/release/browser-shell --smoke-test --mute-audio --no-restore`: **PASS** (`frames=9 zc=9 readbacks=0`).

---

## 2. Mathematical WCAG 2.1 AA Contrast Audit (`theme.rs` & `agent_ui.rs`)

All ratios below are computed from exact sRGB relative luminance ($L = 0.2126 R_{\text{lin}} + 0.7152 G_{\text{lin}} + 0.0722 B_{\text{lin}}$, $\text{CR} = (L_1 + 0.05)/(L_2 + 0.05)$) with alpha compositing over the rendered parent surface. Normal text requires **≥ 4.5:1** (WCAG 2.1 SC 1.4.3); interactive UI control boundaries require **≥ 3.0:1** (WCAG 2.1 SC 1.4.11).

### 2.1 Remediated Contrast Failures (Before → After)

| Theme | Token / Element Pair | Before Hexes | Before CR | After Hexes | After CR | Requirement | Status |
|---|---|---|---:|---|---:|---:|---|
| Light | `accent` on `toolbar_bg` / `overlay_bg` | `#0284c7` / `#ffffff` | 4.10:1 | `#035b8a` / `#ffffff` | **7.32:1** | ≥ 4.5:1 | **PASS** |
| Light | `accent` on `pill_bg` | `#0284c7` / `#e8edf5` | 3.48:1 | `#035b8a` / `#e8edf5` | **6.23:1** | ≥ 4.5:1 | **PASS** |
| Light | `accent` on `accent_soft` (badges, active pills) | `#0284c7` / `#ddeff8` | 3.47:1 | `#035b8a` / `#e0ebf1` | **6.04:1** | ≥ 4.5:1 | **PASS** |
| Light | `on_accent` on solid `accent` CTA (`Allow Session`, `Install`, DRM) | `#0f172a` / `#0284c7` | 4.36:1 | `#ffffff` / `#035b8a` | **7.32:1** | ≥ 4.5:1 | **PASS** |
| Light | `success` on `toolbar_bg` | `#059669` / `#ffffff` | 3.77:1 | `#046346` / `#ffffff` | **7.30:1** | ≥ 4.5:1 | **PASS** |
| Light | `success` on `pill_bg` (`Fill + TOTP`, `Shopping` badge) | `#059669` / `#e8edf5` | 3.21:1 | `#046346` / `#e8edf5` | **6.21:1** | ≥ 4.5:1 | **PASS** |
| Light | `success` on `pill_hover_bg` (`Bookmark` dropdown badge) | `#059669` / `#dbe3f0` | 2.92:1 | `#046346` / `#dbe3f0` | **5.65:1** | ≥ 4.5:1 | **PASS** |
| Light | `danger` on `pill_bg` (`Decline`, `Clear History`, `Cancel`) | `#dc2626` / `#e8edf5` | 4.11:1 | `#b91c1c` / `#e8edf5` | **5.50:1** | ≥ 4.5:1 | **PASS** |
| Light | `warning_border` text on `warning_bg` (`SAFE MODE`, `Untrusted`) | `#d97706` / `#fffbeb` | 3.07:1 | `#92400e` / `#fffbeb` | **6.84:1** | ≥ 4.5:1 | **PASS** |
| Light | `Work` container badge on `pill_bg` | `#d97706` / `#e8edf5` | 2.71:1 | `#92400e` / `#e8edf5` | **6.03:1** | ≥ 4.5:1 | **PASS** |
| Light | `AGENT PAUSED` badge (`#ffffff` on amber) | `#ffffff` / `#d97706` | 3.19:1 | `#ffffff` / `#92400e` | **7.09:1** | ≥ 4.5:1 | **PASS** |
| Dark | Solid danger CTA (`Deny`, `Stop & Close Agent Tabs`) | `#ffffff` / `#f87171` | 2.77:1 | `#ffffff` / `#dc2626` | **4.83:1** | ≥ 4.5:1 | **PASS** |
| Dark | `AGENT ACTIVE` badge (`#0f172a` on purple) | `#0f172a` / `#a855f7` | 4.51:1 | `#0f172a` / `#c084fc` | **6.76:1** | ≥ 4.5:1 | **PASS** |
| Dark | Interactive `control_border` on `toolbar_bg` / `overlay_bg` / `pill_bg` | `#2f3646` (1.17–1.36:1) | 1.17:1 | `#6b7a94` | **3.27–3.79:1** | ≥ 3.0:1 | **PASS** |
| Light | Interactive `control_border` on `toolbar_bg` / `overlay_bg` / `pill_bg` | `#d0d7e4` (1.23–1.45:1) | 1.23:1 | `#748094` | **3.40–3.99:1** | ≥ 3.0:1 | **PASS** |
| Light | Active vs. inactive tab separation (`tab_active_bg` / `tab_inactive_bg`) | `#ffffff` / `#e7ecf4` | 1.19:1 | `#ffffff` / `#dde4ef` + `2px` top `#035b8a` bar | **1.28:1 + 7.32:1 bar** | Clear visual cue | **PASS** |

### 2.2 Complete Post-Fix Contrast Summary (58/58 Pairs Passing)

- **Dark Theme (29/29 PASS):** `text_primary` `10.75–14.53:1`, `text_muted` `5.65–6.79:1`, `accent` `5.69–7.69:1`, `on_accent` `8.33:1`, `success` `6.11–8.57:1`, `danger` `5.13–5.96:1`, `danger_solid` `4.83:1`, `warning_border` `7.26:1`, `control_border` `3.27–3.79:1`, all 5 container badges on `pill_bg` `5.37–8.49:1`.
- **Light Theme (29/29 PASS):** `text_primary` `14.51–17.58:1`, `text_muted` `5.78–7.39:1`, `accent` `6.04–7.32:1`, `on_accent` `7.32:1`, `success` `5.65–7.30:1`, `danger` `5.50–6.47:1`, `danger_solid` `6.47:1`, `warning_border` `6.84:1`, `control_border` `3.40–3.99:1`, all 5 container badges on `pill_bg` `4.56–6.21:1`.
- **High-Contrast Mode (`ThemeManager.high_contrast`):** Automatically queries macOS `NSWorkspace.sharedWorkspace().accessibilityDisplayShouldIncreaseContrast()` (plus `RUST_BROWSER_HIGH_CONTRAST=1` override), elevating `text_primary` to pure `#ffffff`/`#000000` and strengthening `border` & `control_border` further.

---

## 3. Layout, Hit Targets, Responsive Chrome & Native macOS `NSMenu`

| Apple HIG / Layout Criterion | Pre-Pass-5 State | Post-Pass-5 State | Verification |
|---|---|---|---|
| **macOS Traffic-Light Safe Inset** | `78 px` left inset on titlebar | Preserved `78 px` (`42 px` titlebar height) | Verified in `01`–`04` |
| **Interactive Hit Targets** | Back/Fwd/Reload `~24 px`, media controls `~14 px`, modal Close `~22 px` | Standardized to `>= 28×28 px` (`30 px` tabs, `>= 22×22 px` tab close/mute, `32 px` modal CTAs); disabled Back/Fwd dimmed with default cursor | Verified in `chrome_bar.rs` & `01`–`08` |
| **Narrow Window (`800×600`) Toolbar** | Required `~782–886 px` → right-edge clipping with media/zoom active | Compact breakpoint `< 960 px` collapses `Bookmarks`/`History`/`DevTools`/`Shield: Strict (0)` to compact pills (`★`, `◷`, `Shield (0)`, `Dev`, `⌘⇧P`) + `min_w(120 px)` omnibox; telemetry HUD gated to `>= 1200 px` | Verified in `03`, `04`, `06` — zero clipping |
| **Modal Centering & Height Clamping** | Hardcoded `.left(px(150–280))` clipped at `800 px` and off-center at `1920 px`; Privacy Shield overflowed `600 px` height | Dynamic `(win_w - w).max(24.0) / 2.0` centering, `(win_w - 32.0)` width clamping, and `max_h(win_h - top_chrome - 24)` vertical scroll clamping | Verified in `04`, `06`, `07`, `08` |
| **Unified Overlay Lifecycle** | 9+ independent booleans, no click-outside scrim, Escape drift | Single mutually-exclusive `ActiveOverlay` enum + transparent dismiss scrim + focus restoration on close | Verified in `popovers.rs` |
| **Native macOS `NSMenu` Bar** | Missing `History`, `Bookmarks`, `Window`, `Help` top-level menus, `Reopen Closed Tab`, `New Container Tab`, `Find Previous` | Complete 8-menu Apple HIG bar (`Rust Browser`, `File`, `Edit`, `View`, `History`, `Bookmarks`, `Window`, `Help`) | Verified in `menus.rs` |

---

## 4. Cross-Platform Keyboard Shortcut & Emacs URL-Bar Matrix

All bindings verified in `crates/browser-shell/src/menus.rs` and `crates/browser-shell/src/omnibox.rs`:

| Action | macOS Binding | Linux Binding | Notes |
|---|---|---|---|
| Focus Address Bar | `Cmd+L` | `Ctrl+L` / `Alt+D` | Selects full URL; `2 px` focus ring |
| URL-Bar Line Start / End | `Ctrl+A` / `Ctrl+E`, `Cmd+Left` / `Cmd+Right`, `Home` / `End` | `Home` / `End` | Fixed prior macOS `Ctrl+A` → Select All bug! |
| URL-Bar Emacs Editing | `Ctrl+B/F/D/K/U/W`, `Opt+Left/Right/Backspace` | `Ctrl+Left/Right/Backspace/U/K/W` | Native Cocoa/Emacs parity on macOS |
| URL-Bar Clipboard & Select All | `Cmd+A / C / X / V` | `Ctrl+A / C / X / V` | Added previously missing Linux `Ctrl+C/X/V` |
| New Tab / Private Tab / Close Tab | `Cmd+T` / `Cmd+Shift+N` / `Cmd+W` | `Ctrl+T` / `Ctrl+Shift+N` / `Ctrl+W` | Private tab spawns ephemeral container |
| **Reopen Closed Tab** | `Cmd+Shift+T` | `Ctrl+Shift+T` | Stack in `TabManager` (excludes ephemeral tabs!) |
| Jump to Tab 1–8 / Last Tab (9) | `Cmd+1`..`Cmd+9` | `Ctrl+1`..`9` / `Alt+1`..`9` | `9` jumps to last tab |
| Next / Previous Tab | `Cmd+Shift+]` / `Cmd+Shift+[` / `Ctrl+Tab` | `Ctrl+Tab` / `Ctrl+Shift+Tab` / `Ctrl+PgDn/PgUp` | Cyclic tab traversal |
| Back / Forward / Reload | `Cmd+[` / `Cmd+]` / `Cmd+R` | `Alt+Left` / `Alt+Right` / `Ctrl+R` / `F5` | Added Linux Back/Forward & `F5` |
| Find / Find Next / Find Previous | `Cmd+F` / `Cmd+G` / `Cmd+Shift+G` | `Ctrl+F` / `Ctrl+G` / `Ctrl+Shift+G` / `F3` / `Shift+F3` | Resolved `Cmd+Shift+G` conflict (moved Tab Group to `Cmd+Opt+G`) |
| Zoom In / Out / Reset | `Cmd+=` / `Cmd+-` / `Cmd+0` | `Ctrl+=` / `Ctrl+-` / `Ctrl+0` | Resets via toolbar pill too |
| Bookmarks / Bar / History / Downloads | `Cmd+D` / `Cmd+Shift+B` / `Cmd+Y` / `Cmd+Shift+J` | `Ctrl+D` / `Ctrl+Shift+B` / `Ctrl+H`/`Y` / `Ctrl+J` | Full cross-platform parity |
| DevTools / Command Palette / Shield | `Cmd+Opt+I` (`F12`) / `Cmd+Shift+P` (`Cmd+K`) / `Cmd+,` (`Cmd+Shift+S`) | `Ctrl+Shift+I` (`F12`) / `Ctrl+Shift+P` / `Ctrl+Shift+E` | Added macOS Preferences `Cmd+,` |
| Overlay Navigation & Dismiss | `Up` / `Down` / `Enter` / `Escape` | `Up` / `Down` / `Enter` / `Escape` | Scoped to `"BrowserOverlay"`; `Escape` = `Deny` on HITL sheet |

---

## 5. Accessibility Audit (VoiceOver / AccessKit / Reduced Motion / Keyboard-Only)

- **Keyboard-Only Overlay Operability:** Unified `ActiveOverlay` binds `"BrowserOverlay"` focus context with `Up`/`Down`/`Enter`/`Escape` traversal and visible selection highlights across Command Palette, Privacy Shield, Autofill, Downloads, History, Container Picker, Forge, Userscripts, and `SinkApprovalSheet`.
- **Fail-Closed HITL Safety:** `SinkApprovalSheet` defaults focus to **`Deny`** and maps `Escape` directly to `SinkDecision::Deny`, preventing accidental keyboard approval of privileged cross-origin or file-download agent actions.
- **OS Reduced Motion & High Contrast:** `theme.rs` reads `NSWorkspace.sharedWorkspace().accessibilityDisplayShouldReduceMotion()` and `accessibilityDisplayShouldIncreaseContrast()` on macOS (refreshing dynamically on appearance changes) and honors `RUST_BROWSER_REDUCED_MOTION=1` / `RUST_BROWSER_HIGH_CONTRAST=1` across platforms.
- **Web Content Accessibility (AccessKit):** Servo's AccessKit tree feeds `dom_bridge.rs` with panic-isolated `catch_unwind` recovery (`02a5e5a`).
- **Known Platform Limitation (Tracked for Pass 6):** GPUI `0.3.0` does not yet bridge custom `div()` chrome controls to macOS `NSAccessibility` / Linux AT-SPI2 semantic roles automatically. Browser chrome is now 100% keyboard-operable with WCAG AA/AAA contrast and native `NSMenu` (which VoiceOver reads natively), while full native `NSAccessibility` role/label bridging for toolbar & popover divs awaits GPUI accessibility tree support or a native AppKit accessibility adapter in Pass 6.

---

## 6. UX Microcopy Audit (Before → After)

| Surface | Before (Audit Baseline) | After (Verified in Stream 5A-UX) | UX Writing Principle Applied |
|---|---|---|---|
| **DRM Handoff Banner** (`chrome_bar.rs`) | `"DRM playback requested (com.apple.fps.1_0) — Servo handles open HTML5 media; launch external DRM player?"` / `"Dismiss"` | `"This video uses FairPlay DRM, which isn't supported here."` (`Widevine`/`PlayReady` friendly names) + `"Open in Safari"` / `"Not Now"` | Plain language; remove reverse-DNS IDs & engine jargon |
| **Plugin Forge** (`forge_ui.rs`) | `"Plugin Forge (Trusted Chrome)"` (`"MCP-ISOLATED"`), `"Hard bans: cookies=DENIED…"`, `"RED BANNER: NETWORK EGRESS REQUESTED"`, `"Approve & Commit Revision"` | `"Plugin Forge"` (`"Local Only"`), `"No active plugins. Plugins cannot read cookies, passwords, or send data without your approval."`, `"Requests network access"` / `"No network access"`, `"Install Plugin"` / `"Decline"` | Human tone; never print literal `"RED BANNER"` in UI text; clear verb CTAs |
| **Userscripts** (`userscript_ui.rs`) | `"Native Userscripts (Tampermonkey / Greasemonkey)"`, `"Preview Sample .user.js Diff (Active Site)"`, `"Approve & Install .user.js"` | `"Userscripts"` (`"Sandboxed"`), `"Preview Sample Script for This Site"`, `"Review Script Permissions: {name} v{ver}"`, `"Install Script"` / `"Decline"` | Concise titles; consistent review-and-install terminology |
| **Privacy Shield & ML** (`popovers.rs`, `ml_ui.rs`) | `"Toggle 1-click per-site Shield override"`, `"System-1 ML Power Mode"`, `"Tier-1 always-on • Tier-2 Laya lazy/idle-evicted"`, `"Wipe Encrypted ML Replay Store"` | `"Pause Shield on {host}"`, `"Turn Off Fingerprint Protection on {host}"`, `"On-Device Ad & Threat Filter"`, plain-language `Eco`/`Balanced`/`Max` descriptions, `"Erase Local Learning Data"` | User-centered benefit language; eliminate internal architecture terms |
| **HITL Approval Sheet** (`agent_ui.rs`) | `"Confirm Cross-Origin POST"`, `"Tainted Context"` / `"Untainted Context"` | Plain-English risk titles (`"Allow agent to send data to another site?"`), `"Untrusted Page Content"` / `"Trusted Session"` badges | Transparent stakes for cautious users; remove compiler/security jargon |
| **Empty States & Downloads** (`popovers.rs`, `chrome_bar.rs`, `autofill_ui.rs`) | `"No non-ephemeral browsing history recorded."`, `"No matching credentials found for this origin."`, raw byte counts (`148291 B`), macOS-only `"⌘D"`, demo `utm_source=clearurls_demo` in Command Palette | `"No browsing history yet. Pages you visit in regular tabs will appear here."`, `"No saved logins for {host}."`, human-readable `KB`/`MB`/`GB` sizes, OS-aware `⌘D` / `Ctrl+D`, clean production Command Palette | Actionable empty states; platform-accurate hints; zero demo clutter |

---

## 7. Vision UI Capture Inspection Sign-Off (`/tmp/pass5_ux_captures/`)

All 9 rendered PNG screenshots were inspected directly via multimodal image inspection (`read_file`):

| Capture | Viewport / Mode | Visual Findings | Result |
|---|---|---|---|
| `01_dark_standard_1280x800.png` | `1280×800` Dark | Clean `78 px` traffic-light inset, `Docs` group + active tab (`2 px` top cyan accent bar) + `Work` container tab, crisp `28 px` toolbar controls, dimmed disabled Back/Fwd, Bookmarks bar, zero overlap | **PASS** |
| `02_light_standard_1280x800.png` | `1280×800` Light | Unmistakable active tab separation (`#ffffff` vs `#dde4ef` + `#035b8a` top bar), high-contrast `#92400e` `Work` badge, `#035b8a` star/accents, crisp `#748094` control borders | **PASS** |
| `03_dark_narrow_800x600.png` | `800×600` Dark | Compact `< 960 px` mode active: titlebar HUD hidden, `Personal` container tab + active tab fit cleanly, omnibox spacious, `Shield (0)` / `Dev` / `⌘⇧P` aligned with zero clipping | **PASS** |
| `04_light_narrow_800x600.png` | `800×600` Light + Palette | Command Palette dynamically centered within `800×600`, displays `↑↓ Navigate • ↵ Run • Esc Close` hint, crisp `#035b8a` active selection ring, zero demo strings | **PASS** |
| `05_privacy_shield_dark.png` | `1280×800` Dark + Shield | Crisp hierarchy across Shield tiers, `Pause Shield on 127.0.0.1`, Fingerprint `0–4`, `On-Device Ad & Threat Filter`, `Erase Local Learning Data`, and recent filter events | **PASS** |
| `06_privacy_shield_light_800x600.png` | `800×600` Light + Shield | Popover cleanly height-clamped with bottom margin inside `600 px` viewport height; all primary controls (`Balanced/Strict/Paranoid`, `0–4`, `Eco/Balanced/Max`, `Erase Local Learning Data`) fully visible without overflow | **PASS** |
| `07_userscripts_diff_dark.png` | `1280×800` Dark + Userscripts | Centered modal, `Sandboxed` badge, plain-language `Review Script Permissions`, high-contrast `#0f172a` on `#38bdf8` `Install Script` CTA + `#f87171` `Decline` button | **PASS** |
| `08_forge_diff_light.png` | `1280×800` Light + Forge | Centered modal, `Local Only` badge, `No network access`, high-contrast `#ffffff` on `#035b8a` `Install Plugin` CTA + `#b91c1c` `Decline` button | **PASS** |
| `09_devtools_dark.png` | `1280×800` Dark + DevTools | Bottom-docked Split-Plane DevTools renders crisply below Servo viewport (`Network (2)`, `Console (0)`, `Storage`, `Privacy (6)`, `Elements`, `Firefox RDP`, dock switcher, green `ALLOW` waterfall rows) | **PASS** |

### Minor Non-Blocking Polish Opportunities (Tracked for Pass 6)
1. **Compact Toolbar Bookmarks Icon (`03`/`04`):** In `< 960 px` compact mode, both the page-bookmark toggle (`☆`/`★`) and the Bookmarks-bar toggle (`★`) render as star glyphs; swapping the Bookmarks-bar compact glyph to a distinct shelf/ribbon symbol (e.g., `▤` or `⊟`) will eliminate any icon ambiguity.
2. **Privacy Shield Scroll Cutline at `800×600` (`06`):** When height-clamped at `600 px`, the first recent-events row peeks across the bottom scroll boundary; capping inline recent events to 2–3 rows when `win_h <= 640` or adding a subtle scroll-fade hint will further refine small-screen density.
3. **Native Chrome Accessibility Tree:** Expose toolbar/popover semantics to macOS `NSAccessibility` and Linux AT-SPI2 once GPUI adds native accessibility node hooks.
