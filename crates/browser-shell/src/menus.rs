//! Native macOS/Linux menu bar (`NSMenu` via GPUI) and cross-platform keyboard shortcuts.
//!
//! Enforces Apple HIG menu structure (`Rustinet Explorer`, `File`, `Edit`, `View`, `History`,
//! `Bookmarks`, `Window`, `Help`) alongside full macOS (`Cmd`) and Linux (`Ctrl`/`Alt`)
//! shortcut parity, tab jumping (`Cmd+1..9`), Undo Close Tab (`Cmd+Shift+T`), and overlay
//! keyboard navigation (`Up`/`Down`/`Enter`/`Escape`).

use crate::omnibox::{self, omnibox_key_bindings};
use gpui::{App, KeyBinding, Menu, MenuItem, SharedString, SystemMenuType, actions};

actions!(
    browser_shell,
    [
        ToggleCommandPalette,
        DismissOverlays,
        OverlayUp,
        OverlayDown,
        OverlayConfirm,
        NewTab,
        NewPrivateTab,
        ReopenClosedTab,
        CloseTab,
        NextTab,
        PrevTab,
        JumpTab1,
        JumpTab2,
        JumpTab3,
        JumpTab4,
        JumpTab5,
        JumpTab6,
        JumpTab7,
        JumpTab8,
        JumpTab9,
        ReloadTab,
        GoBack,
        GoForward,
        FocusOmnibox,
        ToggleTheme,
        ToggleMuteTab,
        NewTabGroup,
        TogglePrivacyShield,
        ToggleFindBar,
        FindNext,
        FindPrevious,
        ZoomIn,
        ZoomOut,
        ZoomReset,
        ToggleBookmark,
        ToggleBookmarksBar,
        ToggleHistoryPanel,
        ToggleDownloadsPopover,
        ToggleContainerPicker,
        ToggleDevTools,
        ToggleCopilotPanel,
        ToggleForgePanel,
        ToggleUserscriptsPanel,
        OpenHtmlFile,
        SaveSessionFile,
        LoadSessionFile,
        QuitApp,
    ]
);

/// Builds the complete cross-platform keyboard binding set (macOS `Cmd` + Linux `Ctrl`/`Alt` parity).
#[must_use]
pub(crate) fn shell_key_bindings() -> Vec<KeyBinding> {
    let mut bindings = vec![
        // Global overlay dismissal & keyboard navigation
        KeyBinding::new("escape", DismissOverlays, None),
        KeyBinding::new("up", OverlayUp, Some("BrowserOverlay")),
        KeyBinding::new("down", OverlayDown, Some("BrowserOverlay")),
        KeyBinding::new("enter", OverlayConfirm, Some("BrowserOverlay")),
        // Command Palette, Co-Pilot & Privacy Shield
        KeyBinding::new("cmd-shift-p", ToggleCommandPalette, None),
        KeyBinding::new("ctrl-shift-p", ToggleCommandPalette, None),
        KeyBinding::new("cmd-k", ToggleCommandPalette, None),
        KeyBinding::new("cmd-shift-a", ToggleCopilotPanel, None),
        KeyBinding::new("ctrl-shift-a", ToggleCopilotPanel, None),
        KeyBinding::new("cmd-shift-s", TogglePrivacyShield, None),
        KeyBinding::new("cmd-shift-e", TogglePrivacyShield, None),
        KeyBinding::new("ctrl-shift-e", TogglePrivacyShield, None),
        KeyBinding::new("cmd-,", TogglePrivacyShield, None),
        // Tabs: create, private, reopen closed, close, cycle, jump 1..9
        KeyBinding::new("cmd-t", NewTab, None),
        KeyBinding::new("ctrl-t", NewTab, None),
        KeyBinding::new("cmd-shift-n", NewPrivateTab, None),
        KeyBinding::new("ctrl-shift-n", NewPrivateTab, None),
        KeyBinding::new("cmd-shift-t", ReopenClosedTab, None),
        KeyBinding::new("ctrl-shift-t", ReopenClosedTab, None),
        KeyBinding::new("cmd-w", CloseTab, None),
        KeyBinding::new("ctrl-w", CloseTab, None),
        KeyBinding::new("cmd-shift-]", NextTab, None),
        KeyBinding::new("ctrl-tab", NextTab, None),
        KeyBinding::new("ctrl-pagedown", NextTab, None),
        KeyBinding::new("cmd-shift-[", PrevTab, None),
        KeyBinding::new("ctrl-shift-tab", PrevTab, None),
        KeyBinding::new("ctrl-pageup", PrevTab, None),
        KeyBinding::new("cmd-1", JumpTab1, None),
        KeyBinding::new("cmd-2", JumpTab2, None),
        KeyBinding::new("cmd-3", JumpTab3, None),
        KeyBinding::new("cmd-4", JumpTab4, None),
        KeyBinding::new("cmd-5", JumpTab5, None),
        KeyBinding::new("cmd-6", JumpTab6, None),
        KeyBinding::new("cmd-7", JumpTab7, None),
        KeyBinding::new("cmd-8", JumpTab8, None),
        KeyBinding::new("cmd-9", JumpTab9, None),
        KeyBinding::new("ctrl-1", JumpTab1, None),
        KeyBinding::new("ctrl-2", JumpTab2, None),
        KeyBinding::new("ctrl-3", JumpTab3, None),
        KeyBinding::new("ctrl-4", JumpTab4, None),
        KeyBinding::new("ctrl-5", JumpTab5, None),
        KeyBinding::new("ctrl-6", JumpTab6, None),
        KeyBinding::new("ctrl-7", JumpTab7, None),
        KeyBinding::new("ctrl-8", JumpTab8, None),
        KeyBinding::new("ctrl-9", JumpTab9, None),
        KeyBinding::new("alt-1", JumpTab1, None),
        KeyBinding::new("alt-2", JumpTab2, None),
        KeyBinding::new("alt-3", JumpTab3, None),
        KeyBinding::new("alt-4", JumpTab4, None),
        KeyBinding::new("alt-5", JumpTab5, None),
        KeyBinding::new("alt-6", JumpTab6, None),
        KeyBinding::new("alt-7", JumpTab7, None),
        KeyBinding::new("alt-8", JumpTab8, None),
        KeyBinding::new("alt-9", JumpTab9, None),
        // Navigation
        KeyBinding::new("cmd-r", ReloadTab, None),
        KeyBinding::new("ctrl-r", ReloadTab, None),
        KeyBinding::new("f5", ReloadTab, None),
        KeyBinding::new("cmd-[", GoBack, None),
        KeyBinding::new("alt-left", GoBack, None),
        KeyBinding::new("cmd-]", GoForward, None),
        KeyBinding::new("alt-right", GoForward, None),
        KeyBinding::new("cmd-l", FocusOmnibox, None),
        KeyBinding::new("ctrl-l", FocusOmnibox, None),
        KeyBinding::new("alt-d", FocusOmnibox, None),
        // Appearance, Media, Tab Groups
        KeyBinding::new("cmd-shift-d", ToggleTheme, None),
        KeyBinding::new("ctrl-shift-d", ToggleTheme, None),
        KeyBinding::new("cmd-m", ToggleMuteTab, None),
        KeyBinding::new("ctrl-m", ToggleMuteTab, None),
        KeyBinding::new("cmd-alt-g", NewTabGroup, None),
        KeyBinding::new("ctrl-alt-g", NewTabGroup, None),
        // Find & Zoom
        KeyBinding::new("cmd-f", ToggleFindBar, None),
        KeyBinding::new("ctrl-f", ToggleFindBar, None),
        KeyBinding::new("cmd-g", FindNext, None),
        KeyBinding::new("ctrl-g", FindNext, None),
        KeyBinding::new("f3", FindNext, None),
        KeyBinding::new("cmd-shift-g", FindPrevious, None),
        KeyBinding::new("ctrl-shift-g", FindPrevious, None),
        KeyBinding::new("shift-f3", FindPrevious, None),
        KeyBinding::new("cmd-=", ZoomIn, None),
        KeyBinding::new("cmd-+", ZoomIn, None),
        KeyBinding::new("ctrl-=", ZoomIn, None),
        KeyBinding::new("ctrl-+", ZoomIn, None),
        KeyBinding::new("cmd--", ZoomOut, None),
        KeyBinding::new("ctrl--", ZoomOut, None),
        KeyBinding::new("cmd-0", ZoomReset, None),
        KeyBinding::new("ctrl-0", ZoomReset, None),
        // Bookmarks, History, Downloads, DevTools, Files, Quit
        KeyBinding::new("cmd-d", ToggleBookmark, None),
        KeyBinding::new("ctrl-d", ToggleBookmark, None),
        KeyBinding::new("cmd-shift-b", ToggleBookmarksBar, None),
        KeyBinding::new("ctrl-shift-b", ToggleBookmarksBar, None),
        KeyBinding::new("cmd-y", ToggleHistoryPanel, None),
        KeyBinding::new("ctrl-h", ToggleHistoryPanel, None),
        KeyBinding::new("ctrl-y", ToggleHistoryPanel, None),
        KeyBinding::new("cmd-shift-j", ToggleDownloadsPopover, None),
        KeyBinding::new("ctrl-j", ToggleDownloadsPopover, None),
        KeyBinding::new("ctrl-shift-j", ToggleDownloadsPopover, None),
        KeyBinding::new("cmd-alt-i", ToggleDevTools, None),
        KeyBinding::new("ctrl-shift-i", ToggleDevTools, None),
        KeyBinding::new("f12", ToggleDevTools, None),
        KeyBinding::new("cmd-o", OpenHtmlFile, None),
        KeyBinding::new("ctrl-o", OpenHtmlFile, None),
        KeyBinding::new("cmd-s", SaveSessionFile, None),
        KeyBinding::new("ctrl-s", SaveSessionFile, None),
        KeyBinding::new("cmd-q", QuitApp, None),
        KeyBinding::new("ctrl-q", QuitApp, None),
    ];
    bindings.extend(omnibox_key_bindings());
    bindings
}

/// Registers all shell and omnibox key bindings with GPUI.
pub(crate) fn register_key_bindings(cx: &mut App) {
    cx.bind_keys(shell_key_bindings());
}

/// Installs the native macOS `NSMenu` bar following Apple Human Interface Guidelines:
/// `Rustinet Explorer`, `File`, `Edit`, `View`, `History`, `Bookmarks`, `Window`, `Help`.
pub(crate) fn install_native_menus(cx: &mut App) {
    cx.set_menus(vec![
        Menu {
            name: SharedString::from("Rustinet Explorer"),
            items: vec![
                MenuItem::action("Privacy Shield…", TogglePrivacyShield),
                MenuItem::separator(),
                MenuItem::os_submenu("Services", SystemMenuType::Services),
                MenuItem::separator(),
                MenuItem::action("Quit Rustinet Explorer", QuitApp),
            ],
            disabled: false,
        },
        Menu {
            name: SharedString::from("File"),
            items: vec![
                MenuItem::action("New Tab", NewTab),
                MenuItem::action("New Private Tab", NewPrivateTab),
                MenuItem::action("New Container Tab…", ToggleContainerPicker),
                MenuItem::action("Reopen Closed Tab", ReopenClosedTab),
                MenuItem::separator(),
                MenuItem::action("Open File…", OpenHtmlFile),
                MenuItem::action("Close Tab", CloseTab),
                MenuItem::separator(),
                MenuItem::action("Save Session…", SaveSessionFile),
                MenuItem::action("Restore Session…", LoadSessionFile),
            ],
            disabled: false,
        },
        Menu {
            name: SharedString::from("Edit"),
            items: vec![
                MenuItem::action("Cut", omnibox::OmniboxCut),
                MenuItem::action("Copy", omnibox::OmniboxCopy),
                MenuItem::action("Paste", omnibox::OmniboxPaste),
                MenuItem::action("Select All", omnibox::OmniboxSelectAll),
                MenuItem::separator(),
                MenuItem::action("Find in Page…", ToggleFindBar),
                MenuItem::action("Find Next", FindNext),
                MenuItem::action("Find Previous", FindPrevious),
            ],
            disabled: false,
        },
        Menu {
            name: SharedString::from("View"),
            items: vec![
                MenuItem::action("Reload Page", ReloadTab),
                MenuItem::separator(),
                MenuItem::action("Actual Size", ZoomReset),
                MenuItem::action("Zoom In", ZoomIn),
                MenuItem::action("Zoom Out", ZoomOut),
                MenuItem::separator(),
                MenuItem::action("Focus Address Bar", FocusOmnibox),
                MenuItem::action("Toggle Appearance (Light / Dark)", ToggleTheme),
                MenuItem::action("Toggle Developer Tools", ToggleDevTools),
                MenuItem::action("Browser Co-Pilot…", ToggleCopilotPanel),
                MenuItem::separator(),
                MenuItem::action("Userscripts…", ToggleUserscriptsPanel),
                MenuItem::action("Plugin Forge…", ToggleForgePanel),
                MenuItem::action("Downloads", ToggleDownloadsPopover),
            ],
            disabled: false,
        },
        Menu {
            name: SharedString::from("History"),
            items: vec![
                MenuItem::action("Back", GoBack),
                MenuItem::action("Forward", GoForward),
                MenuItem::separator(),
                MenuItem::action("Show History", ToggleHistoryPanel),
                MenuItem::action("Reopen Last Closed Tab", ReopenClosedTab),
            ],
            disabled: false,
        },
        Menu {
            name: SharedString::from("Bookmarks"),
            items: vec![
                MenuItem::action("Bookmark This Tab", ToggleBookmark),
                MenuItem::action("Show Bookmarks Bar", ToggleBookmarksBar),
            ],
            disabled: false,
        },
        Menu {
            name: SharedString::from("Window"),
            items: vec![
                MenuItem::action("Next Tab", NextTab),
                MenuItem::action("Previous Tab", PrevTab),
                MenuItem::separator(),
                MenuItem::action("New Tab Group", NewTabGroup),
                MenuItem::action("Mute / Unmute Active Tab", ToggleMuteTab),
            ],
            disabled: false,
        },
        Menu {
            name: SharedString::from("Help"),
            items: vec![
                MenuItem::action("Command Palette…", ToggleCommandPalette),
                MenuItem::action("Privacy Shield Overview", TogglePrivacyShield),
            ],
            disabled: false,
        },
    ]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_bindings_cover_macos_and_linux_shortcuts() {
        let bindings = shell_key_bindings();
        // Verify rich cross-platform coverage (tabs, undo-close, jump 1..9, nav, find, zoom, omnibox).
        assert!(
            bindings.len() >= 90,
            "expected comprehensive macOS + Linux bindings, got {}",
            bindings.len()
        );
    }
}
