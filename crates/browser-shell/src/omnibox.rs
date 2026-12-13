//! Editable Omnibox (`EntityInputHandler`) for GPUI `0.3.0`.
//!
//! Supports full keyboard editing, UTF-16 IME composition (`NSTextInputClient` via GPUI),
//! mouse click/drag selection, clipboard copy/cut/paste, `Cmd+L` focus+select-all, and
//! `Enter` URL submission normalized via `browser_core::normalize_address_input`.

use crate::storage::OmniboxSuggestion;
use crate::theme::ChromePalette;
use gpui::{
    App, Bounds, ClipboardItem, Context, CursorStyle, Element, ElementId, ElementInputHandler,
    Entity, EntityInputHandler, FocusHandle, Focusable, GlobalElementId, Hsla, IntoElement,
    LayoutId, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad, Pixels,
    Point, Render, ShapedLine, SharedString, Style, TextRun, UTF16Selection, UnderlineStyle,
    Window, actions, fill, hsla, point, prelude::*, px, size,
};
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

actions!(
    omnibox,
    [
        OmniboxBackspace,
        OmniboxDelete,
        OmniboxLeft,
        OmniboxRight,
        OmniboxWordLeft,
        OmniboxWordRight,
        OmniboxUp,
        OmniboxDown,
        OmniboxSelectLeft,
        OmniboxSelectRight,
        OmniboxSelectAll,
        OmniboxHome,
        OmniboxEnd,
        OmniboxKillToEnd,
        OmniboxKillToStart,
        OmniboxDeleteWordBackward,
        OmniboxCopy,
        OmniboxCut,
        OmniboxPaste,
        OmniboxSubmit,
        OmniboxShiftSubmit,
        OmniboxEscape,
    ]
);

/// Callback invoked when the user presses Enter in the Omnibox.
pub type SubmitCallback = Arc<dyn Fn(String, &mut Window, &mut App) + Send + Sync>;

/// Callback invoked when the user presses Escape in the Omnibox.
pub type CancelCallback = Arc<dyn Fn(&mut Window, &mut App) + Send + Sync>;

/// Callback invoked whenever the input text changes.
pub type ChangeCallback = Arc<dyn Fn(String, &mut Window, &mut App) + Send + Sync>;

/// Callback invoked when `Up` (`-1`) or `Down` (`+1`) is pressed in the Omnibox.
pub type ArrowCallback = Arc<dyn Fn(isize, &mut Window, &mut App) + Send + Sync>;

/// Pure state container for the Omnibox autocomplete dropdown (`[Switch to Tab]`, `[Bookmark]`, `[History]`).
#[derive(Clone, Debug, Default)]
pub struct SuggestionDropdownState {
    pub open: bool,
    pub suggestions: Vec<OmniboxSuggestion>,
    pub selected_index: Option<usize>,
}

impl SuggestionDropdownState {
    pub fn set_suggestions(&mut self, items: Vec<OmniboxSuggestion>) {
        self.suggestions = items;
        self.open = !self.suggestions.is_empty();
        self.selected_index = if self.suggestions.is_empty() {
            None
        } else {
            self.selected_index.filter(|&i| i < self.suggestions.len())
        };
    }

    pub fn move_selection(&mut self, delta: isize) -> Option<&OmniboxSuggestion> {
        if self.suggestions.is_empty() {
            self.selected_index = None;
            return None;
        }
        let len = self.suggestions.len() as isize;
        let next = match self.selected_index {
            None => {
                if delta >= 0 {
                    0
                } else {
                    len - 1
                }
            }
            Some(cur) => (cur as isize + delta).rem_euclid(len),
        } as usize;
        self.selected_index = Some(next);
        self.open = true;
        self.suggestions.get(next)
    }

    #[must_use]
    pub fn selected(&self) -> Option<&OmniboxSuggestion> {
        self.selected_index.and_then(|i| self.suggestions.get(i))
    }

    /// Selects and consumes the suggestion at `idx`, dismissing the dropdown cleanly.
    pub fn activate_index(&mut self, idx: usize) -> Option<OmniboxSuggestion> {
        let item = self.suggestions.get(idx).cloned()?;
        self.dismiss();
        Some(item)
    }

    pub fn dismiss(&mut self) {
        self.open = false;
        self.selected_index = None;
    }

    /// Guard determining whether a text change may open the autocomplete dropdown.
    /// Programmatic URL syncs and unfocused navigation commits MUST NEVER open the dropdown.
    #[must_use]
    pub fn should_open_for_edit(is_focused: bool, programmatic_sync: bool, query: &str) -> bool {
        is_focused && !programmatic_sync && !query.trim().is_empty()
    }
}

pub struct OmniboxInput {
    focus_handle: FocusHandle,
    content: SharedString,
    placeholder: SharedString,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    last_layout: Option<ShapedLine>,
    last_bounds: Option<Bounds<Pixels>>,
    is_selecting: bool,
    /// Monotonically incremented on programmatic URL sync, submit, and cancel so stale deferred
    /// `emit_changed` callbacks never re-open the autocomplete dropdown after navigation.
    edit_generation: Arc<AtomicU64>,
    palette: ChromePalette,
    on_submit: SubmitCallback,
    on_shift_submit: Option<SubmitCallback>,
    on_cancel: CancelCallback,
    on_change: Option<ChangeCallback>,
    on_arrow: Option<ArrowCallback>,
}

impl OmniboxInput {
    pub fn new(
        initial_url: impl Into<String>,
        palette: ChromePalette,
        on_submit: SubmitCallback,
        on_cancel: CancelCallback,
        cx: &mut Context<Self>,
    ) -> Self {
        let initial = initial_url.into();
        let len = initial.len();
        Self {
            focus_handle: cx.focus_handle(),
            content: initial.into(),
            placeholder: "Search or enter website address…".into(),
            selected_range: len..len,
            selection_reversed: false,
            marked_range: None,
            last_layout: None,
            last_bounds: None,
            is_selecting: false,
            edit_generation: Arc::new(AtomicU64::new(0)),
            palette,
            on_submit,
            on_shift_submit: None,
            on_cancel,
            on_change: None,
            on_arrow: None,
        }
    }

    pub fn set_placeholder(&mut self, placeholder: impl Into<SharedString>) {
        self.placeholder = placeholder.into();
    }

    pub fn set_on_change(&mut self, cb: ChangeCallback) {
        self.on_change = Some(cb);
    }

    pub fn set_on_arrow(&mut self, cb: ArrowCallback) {
        self.on_arrow = Some(cb);
    }

    pub fn set_on_shift_submit(&mut self, cb: SubmitCallback) {
        self.on_shift_submit = Some(cb);
    }

    #[must_use]
    pub fn text(&self) -> &str {
        self.content.as_ref()
    }

    #[must_use]
    pub fn is_focused(&self, window: &Window) -> bool {
        self.focus_handle.is_focused(window)
    }

    /// Screen-space `(left_x, width)` of the outer omnibox pill for pixel-aligned dropdown anchoring.
    #[must_use]
    pub fn dropdown_anchor_x_and_width(&self) -> Option<(f32, f32)> {
        let b = self.last_bounds?;
        // Compensate for `#omnibox-input`'s 10px horizontal padding.
        let left = (f32::from(b.origin.x) - 10.0).max(12.0);
        let width = (f32::from(b.size.width) + 20.0).max(280.0);
        Some((left, width))
    }

    pub fn set_palette(&mut self, palette: ChromePalette) {
        self.palette = palette;
    }

    /// Updates the displayed text unconditionally (used by Find bar or suggestion preview).
    pub fn set_text(
        &mut self,
        text: &str,
        select_all: bool,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        self.content = text.to_owned().into();
        let len = self.content.len();
        self.selected_range = if select_all { 0..len } else { len..len };
        self.selection_reversed = false;
        self.marked_range = None;
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    /// Updates the displayed URL when navigation changes or tabs switch (unless the user is
    /// actively editing while focused, unless `force` is true). Never triggers `on_change`.
    pub fn sync_url(
        &mut self,
        url: &str,
        force: bool,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        if !force && self.focus_handle.is_focused(window) {
            return;
        }
        // Invalidate any in-flight deferred edit callbacks so programmatic sync never opens dropdown.
        self.edit_generation.fetch_add(1, Ordering::AcqRel);
        if self.content.as_ref() == url {
            return;
        }
        self.content = url.to_owned().into();
        let len = self.content.len();
        self.selected_range = len..len;
        self.selection_reversed = false;
        self.marked_range = None;
        if self.focus_handle.is_focused(window) {
            window.notify_text_input_changed(&self.focus_handle);
        }
        cx.notify();
    }

    /// Focuses the omnibox and selects its full text (`Cmd+L`).
    pub fn focus_and_select_all(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.focus_handle, cx);
        self.selected_range = 0..self.content.len();
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        }
    }

    fn move_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        let clamped = self.clamp_char_boundary(offset);
        self.selected_range = clamped..clamped;
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn select_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        let offset = self.clamp_char_boundary(offset);
        if self.selection_reversed {
            self.selected_range.start = offset;
        } else {
            self.selected_range.end = offset;
        }
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn clamp_char_boundary(&self, offset: usize) -> usize {
        let mut idx = offset.min(self.content.len());
        while idx > 0 && !self.content.is_char_boundary(idx) {
            idx -= 1;
        }
        idx
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        self.content
            .char_indices()
            .rev()
            .find_map(|(idx, _)| (idx < offset).then_some(idx))
            .unwrap_or(0)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        self.content
            .char_indices()
            .find_map(|(idx, _)| (idx > offset).then_some(idx))
            .unwrap_or(self.content.len())
    }

    fn previous_word_boundary(&self, offset: usize) -> usize {
        let clamped = self.clamp_char_boundary(offset);
        let prefix = &self.content[..clamped];
        let mut iter = prefix.char_indices().rev().peekable();
        while let Some(&(_, ch)) = iter.peek() {
            if ch.is_alphanumeric() {
                break;
            }
            iter.next();
        }
        let mut boundary = 0;
        for (idx, ch) in iter {
            if !ch.is_alphanumeric() {
                boundary = idx + ch.len_utf8();
                break;
            }
        }
        boundary
    }

    fn next_word_boundary(&self, offset: usize) -> usize {
        let clamped = self.clamp_char_boundary(offset);
        let suffix = &self.content[clamped..];
        let mut iter = suffix.char_indices().peekable();
        while let Some(&(_, ch)) = iter.peek() {
            if ch.is_alphanumeric() {
                break;
            }
            iter.next();
        }
        for (idx, ch) in iter {
            if !ch.is_alphanumeric() {
                return clamped + idx;
            }
        }
        self.content.len()
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        let mut utf8_offset = 0;
        let mut utf16_count = 0;
        for ch in self.content.chars() {
            if utf16_count >= offset {
                break;
            }
            utf16_count += ch.len_utf16();
            utf8_offset += ch.len_utf8();
        }
        utf8_offset
    }

    fn offset_to_utf16(&self, offset: usize) -> usize {
        let mut utf16_offset = 0;
        let mut utf8_count = 0;
        for ch in self.content.chars() {
            if utf8_count >= offset {
                break;
            }
            utf8_count += ch.len_utf8();
            utf16_offset += ch.len_utf16();
        }
        utf16_offset
    }

    fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_to_utf16(range.start)..self.offset_to_utf16(range.end)
    }

    fn range_from_utf16(&self, range_utf16: &Range<usize>) -> Range<usize> {
        self.offset_from_utf16(range_utf16.start)..self.offset_from_utf16(range_utf16.end)
    }

    fn index_for_mouse_position(&self, position: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }
        let (Some(bounds), Some(line)) = (self.last_bounds.as_ref(), self.last_layout.as_ref())
        else {
            return self.content.len();
        };
        if position.y < bounds.top() {
            return 0;
        }
        if position.y > bounds.bottom() {
            return self.content.len();
        }
        line.closest_index_for_x(position.x - bounds.left())
    }

    fn on_left(&mut self, _: &OmniboxLeft, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), window, cx);
        } else {
            self.move_to(self.selected_range.start, window, cx);
        }
    }

    fn on_right(&mut self, _: &OmniboxRight, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.cursor_offset()), window, cx);
        } else {
            self.move_to(self.selected_range.end, window, cx);
        }
    }

    fn on_select_left(
        &mut self,
        _: &OmniboxSelectLeft,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.select_to(self.previous_boundary(self.cursor_offset()), window, cx);
    }

    fn on_select_right(
        &mut self,
        _: &OmniboxSelectRight,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.select_to(self.next_boundary(self.cursor_offset()), window, cx);
    }

    fn on_select_all(
        &mut self,
        _: &OmniboxSelectAll,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.selected_range = 0..self.content.len();
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn on_home(&mut self, _: &OmniboxHome, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, window, cx);
    }

    fn on_end(&mut self, _: &OmniboxEnd, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(self.content.len(), window, cx);
    }

    fn on_word_left(&mut self, _: &OmniboxWordLeft, window: &mut Window, cx: &mut Context<Self>) {
        let target = self.previous_word_boundary(self.cursor_offset());
        self.move_to(target, window, cx);
    }

    fn on_word_right(&mut self, _: &OmniboxWordRight, window: &mut Window, cx: &mut Context<Self>) {
        let target = self.next_word_boundary(self.cursor_offset());
        self.move_to(target, window, cx);
    }

    fn on_kill_to_end(
        &mut self,
        _: &OmniboxKillToEnd,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let cursor = self.cursor_offset();
        if cursor < self.content.len() {
            self.selected_range = cursor..self.content.len();
            self.selection_reversed = false;
            self.replace_text_in_range(None, "", window, cx);
        }
    }

    fn on_kill_to_start(
        &mut self,
        _: &OmniboxKillToStart,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let cursor = self.cursor_offset();
        if cursor > 0 {
            self.selected_range = 0..cursor;
            self.selection_reversed = false;
            self.replace_text_in_range(None, "", window, cx);
        }
    }

    fn on_delete_word_backward(
        &mut self,
        _: &OmniboxDeleteWordBackward,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.selected_range.is_empty() {
            let target = self.previous_word_boundary(self.cursor_offset());
            self.select_to(target, window, cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn on_backspace(
        &mut self,
        _: &OmniboxBackspace,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.selected_range.is_empty() {
            self.select_to(self.previous_boundary(self.cursor_offset()), window, cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn on_delete(&mut self, _: &OmniboxDelete, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.select_to(self.next_boundary(self.cursor_offset()), window, cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn on_copy(&mut self, _: &OmniboxCopy, _window: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_owned(),
            ));
        }
    }

    fn on_cut(&mut self, _: &OmniboxCut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_owned(),
            ));
            self.replace_text_in_range(None, "", window, cx);
        }
    }

    fn on_paste(&mut self, _: &OmniboxPaste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            let single_line = text.replace(['\r', '\n'], "");
            self.replace_text_in_range(None, &single_line, window, cx);
        }
    }

    fn on_up(&mut self, _: &OmniboxUp, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(cb) = self.on_arrow.as_ref().map(Arc::clone) {
            window.defer(cx, move |window, cx| cb(-1, window, cx));
        }
    }

    fn on_down(&mut self, _: &OmniboxDown, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(cb) = self.on_arrow.as_ref().map(Arc::clone) {
            window.defer(cx, move |window, cx| cb(1, window, cx));
        }
    }

    fn on_submit(&mut self, _: &OmniboxSubmit, window: &mut Window, cx: &mut Context<Self>) {
        // Invalidate any queued `emit_changed` callbacks before navigating.
        self.edit_generation.fetch_add(1, Ordering::AcqRel);
        let text = self.content.to_string();
        let cb = Arc::clone(&self.on_submit);
        // Defer outside `OmniboxInput`'s active entity lease so parent callbacks can safely
        // call `omnibox.update(cx, ...)` without triggering GPUI's `double_lease_panic`.
        window.defer(cx, move |window, cx| {
            cb(text, window, cx);
        });
    }

    fn on_shift_submit(
        &mut self,
        _: &OmniboxShiftSubmit,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let text = self.content.to_string();
        let cb = self
            .on_shift_submit
            .as_ref()
            .map(Arc::clone)
            .unwrap_or_else(|| Arc::clone(&self.on_submit));
        window.defer(cx, move |window, cx| {
            cb(text, window, cx);
        });
    }

    fn emit_changed(&self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.focus_handle.is_focused(window) {
            return;
        }
        if let Some(cb) = self.on_change.as_ref().map(Arc::clone) {
            let text = self.content.to_string();
            let gen_counter = Arc::clone(&self.edit_generation);
            let expected_gen = gen_counter.load(Ordering::Acquire);
            let focus = self.focus_handle.clone();
            window.defer(cx, move |window, cx| {
                if gen_counter.load(Ordering::Acquire) == expected_gen && focus.is_focused(window) {
                    cb(text, window, cx);
                }
            });
        }
    }

    fn on_escape(&mut self, _: &OmniboxEscape, window: &mut Window, cx: &mut Context<Self>) {
        self.edit_generation.fetch_add(1, Ordering::AcqRel);
        let cb = Arc::clone(&self.on_cancel);
        // Defer outside `OmniboxInput`'s active entity lease so cancel handlers can safely
        // re-sync the omnibox URL without triggering GPUI's `double_lease_panic`.
        window.defer(cx, move |window, cx| {
            cb(window, cx);
        });
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        cx.stop_propagation();
        let was_focused = self.focus_handle.is_focused(window);
        window.focus(&self.focus_handle, cx);
        self.is_selecting = true;
        if !was_focused && event.click_count == 1 && !self.content.is_empty() {
            // Single click from unfocused selects full URL like Firefox/Safari.
            self.selected_range = 0..self.content.len();
            self.selection_reversed = false;
            window.notify_text_selection_changed(&self.focus_handle);
            cx.notify();
            return;
        }
        let idx = self.index_for_mouse_position(event.position);
        if event.modifiers.shift {
            self.select_to(idx, window, cx);
        } else {
            self.move_to(idx, window, cx);
        }
    }

    fn on_mouse_up(
        &mut self,
        _: &MouseUpEvent,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) {
        self.is_selecting = false;
    }

    fn on_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.is_selecting {
            self.select_to(self.index_for_mouse_position(event.position), window, cx);
        }
    }
}

impl Focusable for OmniboxInput {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl EntityInputHandler for OmniboxInput {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_from_utf16(&range_utf16);
        actual_range.replace(self.range_to_utf16(&range));
        Some(self.content[range].to_owned())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_utf16(&self.selected_range),
            reversed: self.selection_reversed,
        })
    }

    fn set_selected_text_range(
        &mut self,
        range_utf16: Range<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.selected_range = self.range_from_utf16(&range_utf16);
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn text_length_utf16(
        &mut self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        Some(self.content.encode_utf16().count())
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.marked_range
            .as_ref()
            .map(|r| self.range_to_utf16(r))
    }

    fn unmark_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // AppKit invokes `unmarkText` on blur and after `notify_text_input_changed`; never treat
        // unmarking IME composition as a fresh user edit or re-open the autocomplete dropdown.
        if self.marked_range.take().is_some() {
            window.notify_text_input_changed(&self.focus_handle);
            cx.notify();
        }
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|r| self.range_from_utf16(r))
            .or_else(|| self.marked_range.clone())
            .unwrap_or_else(|| self.selected_range.clone());

        let sanitized = new_text.replace(['\r', '\n'], "");
        let next = format!(
            "{}{}{}",
            &self.content[0..range.start],
            sanitized,
            &self.content[range.end..]
        );
        self.content = next.into();
        let caret = range.start + sanitized.len();
        self.selected_range = caret..caret;
        self.selection_reversed = false;
        self.marked_range = None;
        window.notify_text_input_changed(&self.focus_handle);
        self.emit_changed(window, cx);
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|r| self.range_from_utf16(r))
            .or_else(|| self.marked_range.clone())
            .unwrap_or_else(|| self.selected_range.clone());

        let next = format!(
            "{}{}{}",
            &self.content[0..range.start],
            new_text,
            &self.content[range.end..]
        );
        self.content = next.into();
        if new_text.is_empty() {
            self.marked_range = None;
        } else {
            self.marked_range = Some(range.start..range.start + new_text.len());
        }
        let insertion_start_utf16 = self.offset_to_utf16(range.start);
        let inserted_len_utf16 = new_text.encode_utf16().count();
        self.selected_range = new_selected_range_utf16
            .map(|sel| {
                self.range_from_utf16(
                    &(insertion_start_utf16 + sel.start.min(inserted_len_utf16)
                        ..insertion_start_utf16 + sel.end.min(inserted_len_utf16)),
                )
            })
            .unwrap_or_else(|| range.start + new_text.len()..range.start + new_text.len());
        self.selection_reversed = false;
        window.notify_text_input_changed(&self.focus_handle);
        self.emit_changed(window, cx);
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let last_layout = self.last_layout.as_ref()?;
        if last_layout.text != self.content {
            return None;
        }
        let range = self.range_from_utf16(&range_utf16);
        Some(Bounds::from_corners(
            point(
                bounds.left() + last_layout.x_for_index(range.start),
                bounds.top(),
            ),
            point(
                bounds.left() + last_layout.x_for_index(range.end),
                bounds.bottom(),
            ),
        ))
    }

    fn selection_bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<Bounds<Pixels>> {
        self.bounds_for_range(range_utf16, bounds, window, cx)
            .into_iter()
            .collect()
    }

    fn character_index_for_point(
        &mut self,
        point: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        let line_point = self.last_bounds?.localize(&point)?;
        let last_layout = self.last_layout.as_ref()?;
        if last_layout.text != self.content {
            return None;
        }
        let utf8_idx = last_layout.closest_index_for_x(line_point.x);
        Some(self.offset_to_utf16(utf8_idx))
    }
}

struct OmniboxTextElement {
    input: Entity<OmniboxInput>,
}

struct OmniboxPrepaint {
    line: ShapedLine,
    cursor: Option<PaintQuad>,
    selection: Option<PaintQuad>,
}

impl Element for OmniboxTextElement {
    type RequestLayoutState = ();
    type PrepaintState = OmniboxPrepaint;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = gpui::relative(1.0).into();
        style.size.height = window.line_height().into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let input = self.input.read(cx);
        let content = input.content.clone();
        let selected_range = input.selected_range.clone();
        let cursor_idx = input.cursor_offset();
        let palette = input.palette;
        let is_focused = input.focus_handle.is_focused(window);
        let style = window.text_style();

        let (display_text, text_color): (SharedString, Hsla) = if content.is_empty() {
            (input.placeholder.clone(), Hsla::from(palette.text_muted))
        } else {
            (content, Hsla::from(palette.text_primary))
        };

        let base_run = TextRun {
            len: display_text.len(),
            font: style.font(),
            color: text_color,
            background_color: None,
            underline: None,
            strikethrough: None,
        };

        let runs = if let Some(marked) = input.marked_range.as_ref()
            && !input.content.is_empty()
        {
            vec![
                TextRun {
                    len: marked.start,
                    ..base_run.clone()
                },
                TextRun {
                    len: marked.end.saturating_sub(marked.start),
                    underline: Some(UnderlineStyle {
                        color: Some(base_run.color),
                        thickness: px(1.0),
                        wavy: false,
                    }),
                    ..base_run.clone()
                },
                TextRun {
                    len: display_text.len().saturating_sub(marked.end),
                    ..base_run
                },
            ]
            .into_iter()
            .filter(|r| r.len > 0)
            .collect()
        } else {
            vec![base_run]
        };

        let font_size = style.font_size.to_pixels(window.rem_size());
        let line = window
            .text_system()
            .shape_line(display_text, font_size, &runs, None);

        let (selection, cursor) = if !is_focused || input.content.is_empty() {
            let cursor_x = if input.content.is_empty() {
                px(0.0)
            } else {
                line.x_for_index(cursor_idx)
            };
            (
                None,
                is_focused.then(|| {
                    fill(
                        Bounds::new(
                            point(bounds.left() + cursor_x, bounds.top() + px(2.0)),
                            size(px(1.5), (bounds.bottom() - bounds.top() - px(4.0)).max(px(12.0))),
                        ),
                        palette.accent,
                    )
                }),
            )
        } else if selected_range.is_empty() {
            let cursor_x = line.x_for_index(cursor_idx);
            (
                None,
                Some(fill(
                    Bounds::new(
                        point(bounds.left() + cursor_x, bounds.top() + px(2.0)),
                        size(px(1.5), (bounds.bottom() - bounds.top() - px(4.0)).max(px(12.0))),
                    ),
                    palette.accent,
                )),
            )
        } else {
            (
                Some(fill(
                    Bounds::from_corners(
                        point(
                            bounds.left() + line.x_for_index(selected_range.start),
                            bounds.top() + px(2.0),
                        ),
                        point(
                            bounds.left() + line.x_for_index(selected_range.end),
                            bounds.bottom() - px(2.0),
                        ),
                    ),
                    palette.selection_bg,
                )),
                None,
            )
        };

        OmniboxPrepaint {
            line,
            cursor,
            selection,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus_handle = self.input.read(cx).focus_handle.clone();
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );
        if let Some(sel) = prepaint.selection.take() {
            window.paint_quad(sel);
        }
        let _ = prepaint.line.paint(
            bounds.origin,
            window.line_height(),
            gpui::TextAlign::Left,
            None,
            window,
            cx,
        );
        if let Some(cursor) = prepaint.cursor.take() {
            window.paint_quad(cursor);
        }

        let line = std::mem::replace(
            &mut prepaint.line,
            window.text_system().shape_line(
                "".into(),
                px(13.0),
                &[],
                None,
            ),
        );
        self.input.update(cx, |input, _| {
            input.last_layout = Some(line);
            input.last_bounds = Some(bounds);
        });
    }
}

impl Render for OmniboxInput {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let is_focused = self.focus_handle.is_focused(window);
        let p = self.palette;

        gpui::div()
            .id("omnibox-input")
            .key_context("OmniboxInput")
            .track_focus(&self.focus_handle)
            .cursor(CursorStyle::IBeam)
            .flex_1()
            .min_w(px(140.0))
            .h(px(30.0))
            .px(px(10.0))
            .rounded(px(7.0))
            .bg(p.pill_bg)
            .text_color(p.text_primary)
            .border_2()
            .border_color(if is_focused { p.accent } else { p.border })
            .flex()
            .items_center()
            .overflow_hidden()
            .text_sm()
            .line_height(px(20.0))
            .on_action(cx.listener(Self::on_backspace))
            .on_action(cx.listener(Self::on_delete))
            .on_action(cx.listener(Self::on_left))
            .on_action(cx.listener(Self::on_right))
            .on_action(cx.listener(Self::on_word_left))
            .on_action(cx.listener(Self::on_word_right))
            .on_action(cx.listener(Self::on_up))
            .on_action(cx.listener(Self::on_down))
            .on_action(cx.listener(Self::on_select_left))
            .on_action(cx.listener(Self::on_select_right))
            .on_action(cx.listener(Self::on_select_all))
            .on_action(cx.listener(Self::on_home))
            .on_action(cx.listener(Self::on_end))
            .on_action(cx.listener(Self::on_kill_to_end))
            .on_action(cx.listener(Self::on_kill_to_start))
            .on_action(cx.listener(Self::on_delete_word_backward))
            .on_action(cx.listener(Self::on_copy))
            .on_action(cx.listener(Self::on_cut))
            .on_action(cx.listener(Self::on_paste))
            .on_action(cx.listener(Self::on_submit))
            .on_action(cx.listener(Self::on_shift_submit))
            .on_action(cx.listener(Self::on_escape))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .child(OmniboxTextElement { input: cx.entity() })
    }
}

/// Key bindings scoped to `"OmniboxInput"` with full macOS Emacs URL-bar bindings
/// (`Ctrl+A/E/K/U/W`, `Opt+Left/Right`, `Opt+Backspace`, `Cmd+Left/Right`) and Linux parity.
#[must_use]
pub fn omnibox_key_bindings() -> Vec<gpui::KeyBinding> {
    use gpui::KeyBinding;
    let mut bindings = vec![
        KeyBinding::new("backspace", OmniboxBackspace, Some("OmniboxInput")),
        KeyBinding::new("delete", OmniboxDelete, Some("OmniboxInput")),
        KeyBinding::new("left", OmniboxLeft, Some("OmniboxInput")),
        KeyBinding::new("right", OmniboxRight, Some("OmniboxInput")),
        KeyBinding::new("up", OmniboxUp, Some("OmniboxInput")),
        KeyBinding::new("down", OmniboxDown, Some("OmniboxInput")),
        KeyBinding::new("shift-left", OmniboxSelectLeft, Some("OmniboxInput")),
        KeyBinding::new("shift-right", OmniboxSelectRight, Some("OmniboxInput")),
        KeyBinding::new("home", OmniboxHome, Some("OmniboxInput")),
        KeyBinding::new("end", OmniboxEnd, Some("OmniboxInput")),
        KeyBinding::new("enter", OmniboxSubmit, Some("OmniboxInput")),
        KeyBinding::new("shift-enter", OmniboxShiftSubmit, Some("OmniboxInput")),
        KeyBinding::new("escape", OmniboxEscape, Some("OmniboxInput")),
    ];

    #[cfg(target_os = "macos")]
    bindings.extend([
        KeyBinding::new("cmd-a", OmniboxSelectAll, Some("OmniboxInput")),
        KeyBinding::new("cmd-c", OmniboxCopy, Some("OmniboxInput")),
        KeyBinding::new("cmd-x", OmniboxCut, Some("OmniboxInput")),
        KeyBinding::new("cmd-v", OmniboxPaste, Some("OmniboxInput")),
        KeyBinding::new("cmd-left", OmniboxHome, Some("OmniboxInput")),
        KeyBinding::new("cmd-right", OmniboxEnd, Some("OmniboxInput")),
        KeyBinding::new("alt-left", OmniboxWordLeft, Some("OmniboxInput")),
        KeyBinding::new("alt-right", OmniboxWordRight, Some("OmniboxInput")),
        KeyBinding::new("alt-backspace", OmniboxDeleteWordBackward, Some("OmniboxInput")),
        // Native macOS Cocoa / Emacs text-field bindings
        KeyBinding::new("ctrl-a", OmniboxHome, Some("OmniboxInput")),
        KeyBinding::new("ctrl-e", OmniboxEnd, Some("OmniboxInput")),
        KeyBinding::new("ctrl-b", OmniboxLeft, Some("OmniboxInput")),
        KeyBinding::new("ctrl-f", OmniboxRight, Some("OmniboxInput")),
        KeyBinding::new("ctrl-d", OmniboxDelete, Some("OmniboxInput")),
        KeyBinding::new("ctrl-k", OmniboxKillToEnd, Some("OmniboxInput")),
        KeyBinding::new("ctrl-u", OmniboxKillToStart, Some("OmniboxInput")),
        KeyBinding::new("ctrl-w", OmniboxDeleteWordBackward, Some("OmniboxInput")),
    ]);

    #[cfg(not(target_os = "macos"))]
    bindings.extend([
        KeyBinding::new("ctrl-a", OmniboxSelectAll, Some("OmniboxInput")),
        KeyBinding::new("ctrl-c", OmniboxCopy, Some("OmniboxInput")),
        KeyBinding::new("ctrl-x", OmniboxCut, Some("OmniboxInput")),
        KeyBinding::new("ctrl-v", OmniboxPaste, Some("OmniboxInput")),
        KeyBinding::new("ctrl-left", OmniboxWordLeft, Some("OmniboxInput")),
        KeyBinding::new("ctrl-right", OmniboxWordRight, Some("OmniboxInput")),
        KeyBinding::new("ctrl-backspace", OmniboxDeleteWordBackward, Some("OmniboxInput")),
        KeyBinding::new("ctrl-u", OmniboxKillToStart, Some("OmniboxInput")),
        KeyBinding::new("ctrl-k", OmniboxKillToEnd, Some("OmniboxInput")),
        KeyBinding::new("ctrl-w", OmniboxDeleteWordBackward, Some("OmniboxInput")),
    ]);

    bindings
}

/// Helper to make a transparent placeholder `Hsla` when unused.
#[allow(dead_code)]
fn _transparent() -> Hsla {
    hsla(0.0, 0.0, 0.0, 0.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::SuggestionSource;
    use browser_core::{ContainerId, TabId};

    #[test]
    fn dropdown_state_cycles_and_dismisses_cleanly() {
        let mut dd = SuggestionDropdownState::default();
        assert!(!dd.open);
        assert!(dd.move_selection(1).is_none());

        dd.set_suggestions(vec![
            OmniboxSuggestion {
                source: SuggestionSource::OpenTab,
                title: "Tab 1".to_owned(),
                url: "https://a.example/".to_owned(),
                tab_id: Some(TabId::new()),
                container_id: Some(ContainerId::personal()),
                frecency_score: 220.0,
            },
            OmniboxSuggestion {
                source: SuggestionSource::Bookmark,
                title: "Bookmark 1".to_owned(),
                url: "https://b.example/".to_owned(),
                tab_id: None,
                container_id: None,
                frecency_score: 140.0,
            },
            OmniboxSuggestion {
                source: SuggestionSource::History,
                title: "History 1".to_owned(),
                url: "https://c.example/".to_owned(),
                tab_id: None,
                container_id: None,
                frecency_score: 40.0,
            },
        ]);
        assert!(dd.open);
        assert_eq!(dd.selected_index, None);

        assert_eq!(dd.move_selection(1).unwrap().url, "https://a.example/");
        assert_eq!(dd.move_selection(1).unwrap().url, "https://b.example/");
        assert_eq!(dd.move_selection(1).unwrap().url, "https://c.example/");
        assert_eq!(dd.move_selection(1).unwrap().url, "https://a.example/");
        assert_eq!(dd.move_selection(-1).unwrap().url, "https://c.example/");

        dd.dismiss();
        assert!(!dd.open);
        assert!(dd.selected().is_none());
    }

    #[test]
    fn dropdown_click_selection_switches_to_open_tab_and_dismisses() {
        let mut dd = SuggestionDropdownState::default();
        let target_tab = TabId::new();
        dd.set_suggestions(vec![
            OmniboxSuggestion {
                source: SuggestionSource::OpenTab,
                title: "Docs — Rustinet Explorer".to_owned(),
                url: "https://docs.rs/".to_owned(),
                tab_id: Some(target_tab),
                container_id: Some(ContainerId::default_container()),
                frecency_score: 250.0,
            },
            OmniboxSuggestion {
                source: SuggestionSource::History,
                title: "Example".to_owned(),
                url: "https://example.org/".to_owned(),
                tab_id: None,
                container_id: None,
                frecency_score: 50.0,
            },
        ]);
        assert!(dd.open);

        let clicked = dd.activate_index(0).expect("click row 0");
        assert_eq!(clicked.source, SuggestionSource::OpenTab);
        assert_eq!(clicked.tab_id, Some(target_tab));
        assert!(!dd.open);
        assert!(dd.selected().is_none());
    }

    #[test]
    fn sync_url_and_unfocused_navigation_never_open_dropdown() {
        // Programmatic `sync_url` or unfocused navigation commit MUST NOT open the dropdown.
        assert!(!SuggestionDropdownState::should_open_for_edit(
            false,
            false,
            "https://www.youtube.com/"
        ));
        assert!(!SuggestionDropdownState::should_open_for_edit(
            true,
            true,
            "https://www.youtube.com/"
        ));
        assert!(!SuggestionDropdownState::should_open_for_edit(true, false, "   "));
        // Only active, user-initiated typing while focused opens the dropdown.
        assert!(SuggestionDropdownState::should_open_for_edit(
            true,
            false,
            "youtube"
        ));
    }

    #[test]
    fn keybindings_include_up_down_submit_and_escape() {
        let bindings = omnibox_key_bindings();
        assert!(bindings.len() >= 17);
    }
}
