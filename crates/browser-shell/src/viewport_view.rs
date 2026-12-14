//! Zero-copy viewport host for GPUI `0.3.0`.
//!
//! On macOS:
//! - Mounts a custom `NSView` subclass (`RustBrowserViewportView` via `objc2::define_class!`)
//!   inside [`gpui::NativeView`], accepting first responder and forwarding mouse, scroll,
//!   pinch, keyboard, and `NSTextInputClient` IME events directly to the active renderer tab.
//! - Keeps a root backing `CALayer` (`setLayer` + `setWantsLayer(true)`) untouched (never
//!   calling `setGeometryFlipped(true)` or mutating `transform` on the root layer) and swaps
//!   lossless `32BGRA` `IOSurface` frames onto a child `content_layer` with
//!   `CATransform3D::new_scale(1.0, -1.0, 1.0)` when `frame.meta.y_flipped` is true.

#[cfg(target_os = "macos")]
use browser_core::RgbaColor;
use browser_core::InputEvent;
#[cfg(target_os = "macos")]
use gpui::{Focusable, Hsla, Rgba};
use gpui::{Action, App, FocusHandle, Window};
use std::sync::{Arc, Mutex};

/// Navigation gesture detected by the viewport host (two-finger horizontal trackpad swipe).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ViewportGesture {
    SwipeBack,
    SwipeForward,
}

/// Callback invoked when the native viewport receives pointer, scroll, pinch, key, or IME input.
pub type ViewportInputCallback = Box<dyn Fn(InputEvent) + Send + Sync>;

/// Callback invoked when a trackpad horizontal navigation swipe is recognized.
pub type ViewportGestureCallback = Box<dyn Fn(ViewportGesture) + Send + Sync>;

/// Callback invoked when the user right-clicks inside the viewport to request a context menu.
pub type ViewportContextMenuCallback = Box<dyn Fn(f32, f32) + Send + Sync>;

/// Platform-neutral scroll gesture phase for trackpad two-finger swipe detection.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GesturePhase {
    Began,
    Changed,
    Ended,
    Cancelled,
}

/// Stateful horizontal two-finger swipe accumulator (`|accum_x| >= 90.0` and `|accum_x| > |accum_y| * 1.5`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Clone, Debug, Default)]
pub struct SwipeTracker {
    accum_x: f64,
    accum_y: f64,
    fired_in_gesture: bool,
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
impl SwipeTracker {
    pub const THRESHOLD_X: f64 = 90.0;
    pub const AXIS_RATIO: f64 = 1.5;

    pub fn handle_scroll(
        &mut self,
        phase: GesturePhase,
        is_momentum: bool,
        delta_x: f64,
        delta_y: f64,
    ) -> Option<ViewportGesture> {
        if is_momentum {
            return None;
        }
        match phase {
            GesturePhase::Began => {
                self.accum_x = delta_x;
                self.accum_y = delta_y;
                self.fired_in_gesture = false;
            }
            GesturePhase::Changed => {
                self.accum_x += delta_x;
                self.accum_y += delta_y;
            }
            GesturePhase::Ended | GesturePhase::Cancelled => {
                self.accum_x = 0.0;
                self.accum_y = 0.0;
                self.fired_in_gesture = false;
                return None;
            }
        }

        if !self.fired_in_gesture
            && self.accum_x.abs() >= Self::THRESHOLD_X
            && self.accum_x.abs() > self.accum_y.abs() * Self::AXIS_RATIO
        {
            self.fired_in_gesture = true;
            if self.accum_x > 0.0 {
                return Some(ViewportGesture::SwipeBack);
            }
            return Some(ViewportGesture::SwipeForward);
        }
        None
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use anyhow::{Result, anyhow};
    use browser_core::{Modifiers, MouseButton as CoreMouseButton};
    use browser_ipc::mach_surface::{ReceivedSurfaceFrame, SharedIosurface};
    use gpui::NativeView;
    use objc2::{
        DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send,
        rc::{Allocated, Retained},
        runtime::{AnyObject, NSObjectProtocol, Sel},
    };
    use objc2_app_kit::{
        NSEvent, NSEventModifierFlags, NSEventPhase, NSTextInputClient, NSView,
    };
    use objc2_foundation::{
        NSArray, NSAttributedString, NSAttributedStringKey, NSNotFound, NSPoint, NSRange,
        NSRangePointer, NSRect, NSSize, NSString, NSUInteger,
    };
    use objc2_quartz_core::{
        CALayer, CATransaction, CATransform3D, CATransform3DIdentity, kCAGravityResize,
    };
    use std::cell::{Cell, RefCell};
    use std::ffi::c_void;
    use std::ops::Range;
    use std::ptr::NonNull;

    #[derive(Default)]
    struct ImeClientState {
        marked_text: String,
        marked_range_utf16: Range<usize>,
        selected_range_utf16: Range<usize>,
        had_marked_in_keydown: bool,
        committed_ime_in_keydown: bool,
        marked_in_keydown: bool,
    }

    pub(super) struct ViewportViewIvars {
        content_layer: Retained<CALayer>,
        input_sink: Arc<Mutex<Option<ViewportInputCallback>>>,
        gesture_sink: Arc<Mutex<Option<ViewportGestureCallback>>>,
        context_menu_sink: Arc<Mutex<Option<ViewportContextMenuCallback>>>,
        swipe_tracker: RefCell<SwipeTracker>,
        ime: RefCell<ImeClientState>,
        overlay_passthrough: Cell<bool>,
    }

    define_class!(
        #[unsafe(super(NSView))]
        #[thread_kind = MainThreadOnly]
        #[ivars = ViewportViewIvars]
        pub(super) struct RustBrowserViewportView;

        unsafe impl NSObjectProtocol for RustBrowserViewportView {}

        impl RustBrowserViewportView {
            #[unsafe(method_id(initWithFrame:))]
            fn init_with_frame(this: Allocated<Self>, frame: NSRect) -> Retained<Self> {
                let content_layer = CALayer::layer();
                content_layer.setMasksToBounds(true);
                content_layer.setOpaque(true);
                // SAFETY: `kCAGravityResize` is a static QuartzCore `CALayerContentsGravity`.
                content_layer.setContentsGravity(unsafe { kCAGravityResize });

                let this = this.set_ivars(ViewportViewIvars {
                    content_layer: content_layer.clone(),
                    input_sink: Arc::new(Mutex::new(None)),
                    gesture_sink: Arc::new(Mutex::new(None)),
                    context_menu_sink: Arc::new(Mutex::new(None)),
                    swipe_tracker: RefCell::new(SwipeTracker::default()),
                    ime: RefCell::new(ImeClientState::default()),
                    overlay_passthrough: Cell::new(false),
                });
                let view: Retained<Self> = unsafe { msg_send![super(this), initWithFrame: frame] };

                let root_layer = CALayer::layer();
                root_layer.setMasksToBounds(true);
                root_layer.setOpaque(true);
                root_layer.addSublayer(&content_layer);

                // AppKit layer-hosting contract: `setLayer:` precedes `setWantsLayer(true)`.
                // Never call `setGeometryFlipped(true)` or mutate `transform` on `root_layer`.
                view.setLayer(Some(&root_layer));
                view.setWantsLayer(true);
                view
            }

            #[unsafe(method(acceptsFirstResponder))]
            fn accepts_first_responder(&self) -> bool {
                true
            }

            #[unsafe(method(isFlipped))]
            fn is_flipped(&self) -> bool {
                false
            }

            #[unsafe(method(setFrame:))]
            fn set_frame(&self, frame: NSRect) {
                unsafe {
                    let _: () = msg_send![super(self), setFrame: frame];
                }
                self.sync_content_layer_frame();
            }

            #[unsafe(method(setFrameSize:))]
            fn set_frame_size(&self, new_size: NSSize) {
                unsafe {
                    let _: () = msg_send![super(self), setFrameSize: new_size];
                }
                self.sync_content_layer_frame();
            }

            #[unsafe(method(setBoundsSize:))]
            fn set_bounds_size(&self, new_size: NSSize) {
                unsafe {
                    let _: () = msg_send![super(self), setBoundsSize: new_size];
                }
                self.sync_content_layer_frame();
            }

            #[unsafe(method(layout))]
            fn layout(&self) {
                unsafe {
                    let _: () = msg_send![super(self), layout];
                }
                self.sync_content_layer_frame();
            }

            #[unsafe(method(hitTest:))]
            fn hit_test(&self, point: NSPoint) -> *mut NSView {
                // When a GPUI overlay (Omnibox dropdown, Command Palette, Privacy Shield, etc.)
                // covers the viewport, yield AppKit hit-testing so clicks reach GPUI directly.
                if self.ivars().overlay_passthrough.get() {
                    return std::ptr::null_mut();
                }
                unsafe { msg_send![super(self), hitTest: point] }
            }

            #[unsafe(method(mouseDown:))]
            fn mouse_down(&self, event: &NSEvent) {
                self.claim_first_responder();
                self.emit_pointer_button(event, CoreMouseButton::Left, true);
            }

            #[unsafe(method(mouseUp:))]
            fn mouse_up(&self, event: &NSEvent) {
                self.emit_pointer_button(event, CoreMouseButton::Left, false);
            }

            #[unsafe(method(rightMouseDown:))]
            fn right_mouse_down(&self, event: &NSEvent) {
                self.claim_first_responder();
                self.emit_pointer_button(event, CoreMouseButton::Right, true);
                let (x, y) = self.event_point(event);
                self.emit_context_menu(x, y);
            }

            #[unsafe(method(rightMouseUp:))]
            fn right_mouse_up(&self, event: &NSEvent) {
                self.emit_pointer_button(event, CoreMouseButton::Right, false);
            }

            #[unsafe(method(otherMouseDown:))]
            fn other_mouse_down(&self, event: &NSEvent) {
                self.claim_first_responder();
                self.emit_pointer_button(event, CoreMouseButton::Middle, true);
            }

            #[unsafe(method(otherMouseUp:))]
            fn other_mouse_up(&self, event: &NSEvent) {
                self.emit_pointer_button(event, CoreMouseButton::Middle, false);
            }

            #[unsafe(method(mouseMoved:))]
            fn mouse_moved(&self, event: &NSEvent) {
                let (x, y) = self.event_point(event);
                self.emit_input(InputEvent::PointerMove { x, y });
            }

            #[unsafe(method(mouseDragged:))]
            fn mouse_dragged(&self, event: &NSEvent) {
                let (x, y) = self.event_point(event);
                self.emit_input(InputEvent::PointerMove { x, y });
            }

            #[unsafe(method(rightMouseDragged:))]
            fn right_mouse_dragged(&self, event: &NSEvent) {
                let (x, y) = self.event_point(event);
                self.emit_input(InputEvent::PointerMove { x, y });
            }

            #[unsafe(method(otherMouseDragged:))]
            fn other_mouse_dragged(&self, event: &NSEvent) {
                let (x, y) = self.event_point(event);
                self.emit_input(InputEvent::PointerMove { x, y });
            }

            #[unsafe(method(scrollWheel:))]
            fn scroll_wheel(&self, event: &NSEvent) {
                let phase = event.phase();
                let momentum = event.momentumPhase();
                let mapped_phase = if phase.contains(NSEventPhase::Began)
                    || phase.contains(NSEventPhase::MayBegin)
                {
                    Some(GesturePhase::Began)
                } else if phase.contains(NSEventPhase::Changed)
                    || phase.contains(NSEventPhase::Stationary)
                {
                    Some(GesturePhase::Changed)
                } else if phase.contains(NSEventPhase::Ended) {
                    Some(GesturePhase::Ended)
                } else if phase.contains(NSEventPhase::Cancelled) {
                    Some(GesturePhase::Cancelled)
                } else {
                    None
                };

                let raw_dx = event.scrollingDeltaX();
                let raw_dy = event.scrollingDeltaY();
                if let Some(gp) = mapped_phase
                    && let Some(gesture) = self.ivars().swipe_tracker.borrow_mut().handle_scroll(
                        gp,
                        !momentum.is_empty(),
                        raw_dx,
                        raw_dy,
                    )
                {
                    self.emit_gesture(gesture);
                    return;
                }

                let (x, y) = self.event_point(event);
                let (dx, dy) = if event.hasPreciseScrollingDeltas() {
                    (raw_dx as f32, raw_dy as f32)
                } else {
                    ((raw_dx * 20.0) as f32, (raw_dy * 20.0) as f32)
                };
                self.emit_input(InputEvent::Scroll {
                    delta_x: dx,
                    delta_y: dy,
                    x,
                    y,
                });
            }

            #[unsafe(method(swipeWithEvent:))]
            fn swipe_with_event(&self, event: &NSEvent) {
                let dx = event.deltaX();
                if dx > 0.0 {
                    self.emit_gesture(ViewportGesture::SwipeBack);
                } else if dx < 0.0 {
                    self.emit_gesture(ViewportGesture::SwipeForward);
                }
            }

            #[unsafe(method(magnifyWithEvent:))]
            fn magnify_with_event(&self, event: &NSEvent) {
                let (x, y) = self.event_point(event);
                let magnification = event.magnification() as f32;
                self.emit_input(InputEvent::Pinch {
                    magnification,
                    x,
                    y,
                });
            }

            #[unsafe(method(keyDown:))]
            fn key_down(&self, event: &NSEvent) {
                let modifiers = read_modifiers(event);
                let key = translate_nsevent_key(event, &modifiers);

                if modifiers.platform || modifiers.control {
                    self.emit_input(InputEvent::KeyDown { key, modifiers });
                    return;
                }

                {
                    let mut ime = self.ivars().ime.borrow_mut();
                    ime.had_marked_in_keydown = !ime.marked_text.is_empty();
                    ime.committed_ime_in_keydown = false;
                    ime.marked_in_keydown = false;
                }

                let events = NSArray::from_slice(&[event]);
                self.interpretKeyEvents(&events);

                let suppress_keydown = {
                    let ime = self.ivars().ime.borrow();
                    ime.committed_ime_in_keydown || ime.marked_in_keydown || !ime.marked_text.is_empty()
                };
                if !suppress_keydown {
                    self.emit_input(InputEvent::KeyDown { key, modifiers });
                }
            }

            #[unsafe(method(keyUp:))]
            fn key_up(&self, event: &NSEvent) {
                let modifiers = read_modifiers(event);
                let key = translate_nsevent_key(event, &modifiers);
                self.emit_input(InputEvent::KeyUp { key, modifiers });
            }
        }

        unsafe impl NSTextInputClient for RustBrowserViewportView {
            #[unsafe(method(insertText:replacementRange:))]
            unsafe fn insert_text(&self, string: &AnyObject, _replacement_range: NSRange) {
                let text = extract_text_from_id(string);
                let should_commit_ime = {
                    let mut ime = self.ivars().ime.borrow_mut();
                    let was_marked = ime.had_marked_in_keydown || !ime.marked_text.is_empty();
                    ime.marked_text.clear();
                    ime.marked_range_utf16 = 0..0;
                    ime.selected_range_utf16 = 0..0;
                    let is_ime = was_marked || text.chars().count() > 1 || !text.is_ascii();
                    if is_ime && !text.is_empty() {
                        ime.committed_ime_in_keydown = true;
                        true
                    } else {
                        false
                    }
                };
                if should_commit_ime {
                    self.emit_input(InputEvent::ImeCommit { text });
                }
            }

            #[unsafe(method(doCommandBySelector:))]
            unsafe fn do_command_by_selector(&self, _selector: Sel) {
                // Intentionally handled as normal `KeyDown` in `key_down` when not in IME composition.
            }

            #[unsafe(method(setMarkedText:selectedRange:replacementRange:))]
            unsafe fn set_marked_text(
                &self,
                string: &AnyObject,
                selected_range: NSRange,
                _replacement_range: NSRange,
            ) {
                let text = extract_text_from_id(string);
                let utf16_len = text.encode_utf16().count();
                let mut ime = self.ivars().ime.borrow_mut();
                ime.marked_text = text;
                ime.marked_range_utf16 = 0..utf16_len;
                let sel_start = selected_range.location.min(utf16_len);
                let sel_end = sel_start.saturating_add(selected_range.length).min(utf16_len);
                ime.selected_range_utf16 = sel_start..sel_end;
                ime.marked_in_keydown = true;
            }

            #[unsafe(method(unmarkText))]
            fn unmark_text(&self) {
                let mut ime = self.ivars().ime.borrow_mut();
                ime.marked_text.clear();
                ime.marked_range_utf16 = 0..0;
                ime.selected_range_utf16 = 0..0;
            }

            #[unsafe(method(selectedRange))]
            fn selected_range(&self) -> NSRange {
                let ime = self.ivars().ime.borrow();
                if ime.marked_text.is_empty() {
                    NSRange::new(0, 0)
                } else {
                    NSRange::new(
                        ime.selected_range_utf16.start,
                        ime.selected_range_utf16
                            .end
                            .saturating_sub(ime.selected_range_utf16.start),
                    )
                }
            }

            #[unsafe(method(markedRange))]
            fn marked_range(&self) -> NSRange {
                let ime = self.ivars().ime.borrow();
                if ime.marked_text.is_empty() {
                    NSRange::new(NSNotFound as NSUInteger, 0)
                } else {
                    NSRange::new(
                        ime.marked_range_utf16.start,
                        ime.marked_range_utf16
                            .end
                            .saturating_sub(ime.marked_range_utf16.start),
                    )
                }
            }

            #[unsafe(method(hasMarkedText))]
            fn has_marked_text(&self) -> bool {
                !self.ivars().ime.borrow().marked_text.is_empty()
            }

            #[unsafe(method_id(attributedSubstringForProposedRange:actualRange:))]
            unsafe fn attributed_substring_for_proposed_range(
                &self,
                _range: NSRange,
                actual_range: NSRangePointer,
            ) -> Option<Retained<NSAttributedString>> {
                if !actual_range.is_null() {
                    unsafe {
                        *actual_range = NSRange::new(NSNotFound as NSUInteger, 0);
                    }
                }
                None
            }

            #[unsafe(method_id(validAttributesForMarkedText))]
            fn valid_attributes_for_marked_text(&self) -> Retained<NSArray<NSAttributedStringKey>> {
                NSArray::new()
            }

            #[unsafe(method(firstRectForCharacterRange:actualRange:))]
            unsafe fn first_rect_for_character_range(
                &self,
                _range: NSRange,
                actual_range: NSRangePointer,
            ) -> NSRect {
                if !actual_range.is_null() {
                    unsafe {
                        *actual_range = NSRange::new(0, 0);
                    }
                }
                let rect = NSRect::new(NSPoint::new(24.0, self.bounds().size.height - 48.0), NSSize::new(1.0, 18.0));
                let win_rect = self.convertRect_toView(rect, None);
                if let Some(window) = self.window() {
                    window.convertRectToScreen(win_rect)
                } else {
                    win_rect
                }
            }

            #[unsafe(method(characterIndexForPoint:))]
            fn character_index_for_point(&self, _point: NSPoint) -> NSUInteger {
                0
            }
        }
    );

    impl RustBrowserViewportView {
        fn new(mtm: MainThreadMarker) -> Retained<Self> {
            unsafe { msg_send![Self::alloc(mtm), initWithFrame: NSRect::ZERO] }
        }

        fn sync_content_layer_frame(&self) {
            let bounds = self.bounds();
            CATransaction::begin();
            CATransaction::setDisableActions(true);
            self.ivars().content_layer.setFrame(bounds);
            CATransaction::commit();
        }

        fn claim_first_responder(&self) {
            if let Some(window) = self.window() {
                let _ = window.makeFirstResponder(Some(self));
            }
        }

        fn event_point(&self, event: &NSEvent) -> (f32, f32) {
            let win_pt = event.locationInWindow();
            let view_pt = self.convertPoint_fromView(win_pt, None);
            let bounds = self.bounds();
            let x = (view_pt.x as f32).max(0.0);
            let y = ((bounds.size.height - view_pt.y) as f32).max(0.0);
            (x, y)
        }

        fn emit_pointer_button(&self, event: &NSEvent, button: CoreMouseButton, down: bool) {
            let (x, y) = self.event_point(event);
            let modifiers = read_modifiers(event);
            if down {
                self.emit_input(InputEvent::PointerDown {
                    x,
                    y,
                    button,
                    modifiers,
                });
            } else {
                self.emit_input(InputEvent::PointerUp {
                    x,
                    y,
                    button,
                    modifiers,
                });
            }
        }

        fn emit_input(&self, event: InputEvent) {
            let guard = self
                .ivars()
                .input_sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cb) = guard.as_ref() {
                cb(event);
            }
        }

        fn emit_gesture(&self, gesture: ViewportGesture) {
            let guard = self
                .ivars()
                .gesture_sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cb) = guard.as_ref() {
                cb(gesture);
            }
        }

        fn emit_context_menu(&self, x: f32, y: f32) {
            let guard = self
                .ivars()
                .context_menu_sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cb) = guard.as_ref() {
                cb(x, y);
            }
        }
    }

    fn extract_text_from_id(obj: &AnyObject) -> String {
        if let Some(attr) = obj.downcast_ref::<NSAttributedString>() {
            return attr.string().to_string();
        }
        if let Some(ns_str) = obj.downcast_ref::<NSString>() {
            return ns_str.to_string();
        }
        String::new()
    }

    fn read_modifiers(event: &NSEvent) -> Modifiers {
        let flags = event.modifierFlags();
        Modifiers {
            shift: flags.contains(NSEventModifierFlags::Shift),
            control: flags.contains(NSEventModifierFlags::Control),
            alt: flags.contains(NSEventModifierFlags::Option),
            platform: flags.contains(NSEventModifierFlags::Command),
        }
    }

    fn translate_nsevent_key(event: &NSEvent, modifiers: &Modifiers) -> String {
        let key_code = event.keyCode();
        match key_code {
            36 | 76 => return "Enter".to_owned(),
            51 => return "Backspace".to_owned(),
            48 => return "Tab".to_owned(),
            53 => return "Escape".to_owned(),
            117 => return "Delete".to_owned(),
            115 => return "Home".to_owned(),
            119 => return "End".to_owned(),
            116 => return "PageUp".to_owned(),
            121 => return "PageDown".to_owned(),
            123 => return "ArrowLeft".to_owned(),
            124 => return "ArrowRight".to_owned(),
            125 => return "ArrowDown".to_owned(),
            126 => return "ArrowUp".to_owned(),
            _ => {}
        }

        let raw_chars = if modifiers.platform || modifiers.control {
            event.charactersIgnoringModifiers()
        } else {
            event.characters().or_else(|| event.charactersIgnoringModifiers())
        };
        if let Some(s) = raw_chars {
            let text = s.to_string();
            if let Some(ch) = text.chars().next() {
                return match ch as u32 {
                    0xF700 => "ArrowUp".to_owned(),
                    0xF701 => "ArrowDown".to_owned(),
                    0xF702 => "ArrowLeft".to_owned(),
                    0xF703 => "ArrowRight".to_owned(),
                    0xF728 => "Delete".to_owned(),
                    0xF729 => "Home".to_owned(),
                    0xF72B => "End".to_owned(),
                    0xF72C => "PageUp".to_owned(),
                    0xF72D => "PageDown".to_owned(),
                    0x000D | 0x000A => "Enter".to_owned(),
                    0x0008 | 0x007F => "Backspace".to_owned(),
                    0x0009 => "Tab".to_owned(),
                    0x001B => "Escape".to_owned(),
                    _ => text,
                };
            }
        }
        String::new()
    }

    /// Platform-hosted viewport surface embedded inside the GPUI browser window.
    pub struct ViewportSurfaceHost {
        native_view: NativeView,
        ns_view: Retained<RustBrowserViewportView>,
        content_layer: Retained<CALayer>,
        /// Keeps the currently presented `IOSurface` retained while Core Animation displays it.
        current_surface: RefCell<Option<SharedIosurface>>,
        last_bounds: Cell<Option<(f64, f64, f64, f64)>>,
        last_scale_factor: Cell<Option<f32>>,
        last_y_flipped: Cell<Option<bool>>,
        last_background: Cell<Option<RgbaColor>>,
    }

    impl ViewportSurfaceHost {
        /// Creates a custom layer-backed `NSView` subclass and attaches it to GPUI via [`gpui::NativeView`].
        pub fn new(window: &mut Window, cx: &mut App) -> Result<Self> {
            let mtm = MainThreadMarker::new().ok_or_else(|| {
                anyhow!("ViewportSurfaceHost must be created on the macOS main thread")
            })?;

            let ns_view = RustBrowserViewportView::new(mtm);
            let content_layer = ns_view.ivars().content_layer.clone();

            let raw_ptr = NonNull::new(Retained::as_ptr(&ns_view) as *mut c_void)
                .ok_or_else(|| anyhow!("RustBrowserViewportView pointer was null"))?;

            // SAFETY: `raw_ptr` points to a live, unattached `NSView` subclass on the macOS main thread.
            let native_view = unsafe { NativeView::new(raw_ptr, window, cx) }?;
            native_view.set_background(rgba_to_hsla(RgbaColor::DARK_BG), cx);

            Ok(Self {
                native_view,
                ns_view,
                content_layer,
                current_surface: RefCell::new(None),
                last_bounds: Cell::new(None),
                last_scale_factor: Cell::new(None),
                last_y_flipped: Cell::new(None),
                last_background: Cell::new(Some(RgbaColor::DARK_BG)),
            })
        }

        /// Yields AppKit hit-testing to GPUI whenever a chrome overlay covers the viewport.
        pub fn set_overlay_passthrough(&self, passthrough: bool) {
            self.ns_view.ivars().overlay_passthrough.set(passthrough);
        }

        /// Updates the `NativeView` backing color to match the active theme before first frame or on theme change.
        pub fn set_background(&self, bg: RgbaColor, cx: &mut App) {
            if self.last_background.get() != Some(bg) {
                self.last_background.set(Some(bg));
                self.native_view.set_background(rgba_to_hsla(bg), cx);
            }
        }

        /// Registers the callback that receives pointer, scroll, pinch, key, and IME events.
        pub fn set_input_sink(&self, callback: ViewportInputCallback) {
            let mut guard = self
                .ns_view
                .ivars()
                .input_sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(callback);
        }

        /// Registers the callback invoked on horizontal trackpad Back/Forward swipe gestures.
        pub fn set_gesture_sink(&self, callback: ViewportGestureCallback) {
            let mut guard = self
                .ns_view
                .ivars()
                .gesture_sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(callback);
        }

        /// Registers the callback invoked when the user right-clicks inside the viewport.
        pub fn set_context_menu_sink(&self, callback: ViewportContextMenuCallback) {
            let mut guard = self
                .ns_view
                .ivars()
                .context_menu_sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(callback);
        }

        /// Reserves a global GPUI action so its shortcut always triggers before the native viewport.
        pub fn reserve_action<A: Action>(&self) {
            self.native_view.reserve_action::<A>();
        }

        /// Returns a clone of the [`NativeView`] element handle for embedding in GPUI's render tree.
        #[must_use]
        pub fn native_view(&self) -> NativeView {
            self.native_view.clone()
        }

        /// Returns the GPUI [`FocusHandle`] associated with this native viewport.
        #[must_use]
        pub fn focus_handle(&self, cx: &App) -> FocusHandle {
            self.native_view.focus_handle(cx)
        }

        /// Presents a zero-copy `32BGRA` `IOSurface` frame onto the child `content_layer`
        /// inside a disabled-actions `CATransaction` without touching GPUI chrome or calling
        /// `NativeView::set_background` unless the background color actually changed.
        ///
        /// Returns `true` if `frame.meta.background` changed since the previous frame.
        pub fn present_surface_only(&self, frame: &ReceivedSurfaceFrame) -> bool {
            let bounds = self.ns_view.bounds();
            let scale = f64::from(frame.meta.scale_factor).max(1.0);
            let surf_w = f64::from(frame.meta.physical_width) / scale;
            let surf_h = f64::from(frame.meta.physical_height) / scale;
            let target_frame = if surf_w <= 0.0
                || surf_h <= 0.0
                || ((bounds.size.width - surf_w).abs() <= 2.0
                    && (bounds.size.height - surf_h).abs() <= 2.0)
            {
                bounds
            } else {
                // Keep 1:1 non-stretched aspect pinned to top edge of non-flipped NSView until bounds catch up.
                NSRect::new(
                    NSPoint::new(
                        bounds.origin.x,
                        bounds.origin.y + (bounds.size.height - surf_h),
                    ),
                    NSSize::new(surf_w, surf_h),
                )
            };

            let target_key = (
                target_frame.origin.x,
                target_frame.origin.y,
                target_frame.size.width,
                target_frame.size.height,
            );
            let current_layer_frame = self.content_layer.frame();
            let current_key = (
                current_layer_frame.origin.x,
                current_layer_frame.origin.y,
                current_layer_frame.size.width,
                current_layer_frame.size.height,
            );
            let frame_changed = self.last_bounds.get() != Some(target_key) || current_key != target_key;
            let scale_changed = self.last_scale_factor.get() != Some(frame.meta.scale_factor);
            let flip_changed = self.last_y_flipped.get() != Some(frame.meta.y_flipped);

            CATransaction::begin();
            CATransaction::setDisableActions(true);

            if frame_changed {
                self.content_layer.setFrame(target_frame);
                self.last_bounds.set(Some(target_key));
            }

            let contents_ptr = frame.surface.as_raw_ptr().cast::<AnyObject>();
            // SAFETY: `IOSurfaceRef` is a valid CoreFoundation/Objective-C object accepted by
            // `CALayer.setContents:` on macOS; `self.current_surface` keeps it retained.
            unsafe {
                let _: () = msg_send![&*self.content_layer, setContents: contents_ptr];
            }

            if scale_changed {
                self.content_layer
                    .setContentsScale(f64::from(frame.meta.scale_factor));
                self.last_scale_factor.set(Some(frame.meta.scale_factor));
            }
            if flip_changed {
                let transform = if frame.meta.y_flipped {
                    CATransform3D::new_scale(1.0, -1.0, 1.0)
                } else {
                    // SAFETY: `CATransform3DIdentity` is a static QuartzCore constant.
                    unsafe { CATransform3DIdentity }
                };
                self.content_layer.setTransform(transform);
                self.last_y_flipped.set(Some(frame.meta.y_flipped));
            }

            CATransaction::commit();

            // Retain the new surface before releasing the previous one so Core Animation never sees
            // a dangling backing store during the swap.
            *self.current_surface.borrow_mut() = Some(frame.surface.clone());

            self.last_background.get() != Some(frame.meta.background)
        }

        /// Presents a zero-copy `32BGRA` `IOSurface` frame onto the child `content_layer`
        /// inside a disabled-actions `CATransaction`, applying a Y-flip transform when
        /// `frame.meta.y_flipped` is true without forcing GPUI chrome invalidation unless
        /// the page background color actually changed.
        pub fn present_frame(&self, frame: &ReceivedSurfaceFrame, cx: &mut App) {
            let bg_changed = self.present_surface_only(frame);
            if bg_changed {
                self.last_background.set(Some(frame.meta.background));
                self.native_view
                    .set_background(rgba_to_hsla(frame.meta.background), cx);
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos::ViewportSurfaceHost;

/// Non-macOS placeholder host preserving structural API parity for Linux Wayland builds.
#[cfg(not(target_os = "macos"))]
pub struct ViewportSurfaceHost {
    focus_handle: FocusHandle,
    #[allow(dead_code)]
    input_sink: Arc<Mutex<Option<ViewportInputCallback>>>,
    #[allow(dead_code)]
    gesture_sink: Arc<Mutex<Option<ViewportGestureCallback>>>,
    #[allow(dead_code)]
    context_menu_sink: Arc<Mutex<Option<ViewportContextMenuCallback>>>,
}

#[cfg(not(target_os = "macos"))]
impl ViewportSurfaceHost {
    pub fn new(_window: &mut Window, cx: &mut App) -> anyhow::Result<Self> {
        Ok(Self {
            focus_handle: cx.focus_handle(),
            input_sink: Arc::new(Mutex::new(None)),
            gesture_sink: Arc::new(Mutex::new(None)),
            context_menu_sink: Arc::new(Mutex::new(None)),
        })
    }

    pub fn set_overlay_passthrough(&self, _passthrough: bool) {}

    pub fn set_background(&self, _bg: browser_core::RgbaColor, _cx: &mut App) {}

    pub fn set_input_sink(&self, callback: ViewportInputCallback) {
        let mut guard = self
            .input_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(callback);
    }

    pub fn set_gesture_sink(&self, callback: ViewportGestureCallback) {
        let mut guard = self
            .gesture_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(callback);
    }

    pub fn set_context_menu_sink(&self, callback: ViewportContextMenuCallback) {
        let mut guard = self
            .context_menu_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(callback);
    }

    #[allow(dead_code)]
    pub fn trigger_gesture(&self, gesture: ViewportGesture) {
        let guard = self
            .gesture_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cb) = guard.as_ref() {
            cb(gesture);
        }
    }

    pub fn reserve_action<A: Action>(&self) {}

    #[must_use]
    pub fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }

    #[allow(dead_code)]
    pub fn present_surface_only(&self, _meta: &browser_core::RenderedFrameMeta) -> bool {
        false
    }

    #[allow(dead_code)]
    pub fn present_frame(&self, _meta: &browser_core::RenderedFrameMeta, _cx: &mut App) {}
}

/// Converts a browser-core 8-bit [`RgbaColor`] to GPUI's [`Hsla`].
#[cfg(target_os = "macos")]
#[must_use]
pub fn rgba_to_hsla(c: RgbaColor) -> Hsla {
    Rgba {
        r: f32::from(c.r) / 255.0,
        g: f32::from(c.g) / 255.0,
        b: f32::from(c.b) / 255.0,
        a: f32::from(c.a) / 255.0,
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swipe_tracker_requires_threshold_horizontal_dominance_and_non_momentum() {
        let mut tracker = SwipeTracker::default();

        // Vertical scroll does not trigger swipe.
        assert_eq!(
            tracker.handle_scroll(GesturePhase::Began, false, 10.0, 120.0),
            None
        );
        assert_eq!(
            tracker.handle_scroll(GesturePhase::Changed, false, 15.0, 80.0),
            None
        );
        assert_eq!(
            tracker.handle_scroll(GesturePhase::Ended, false, 0.0, 0.0),
            None
        );

        // Momentum phase never triggers navigation swipe.
        assert_eq!(
            tracker.handle_scroll(GesturePhase::Changed, true, 160.0, 0.0),
            None
        );

        // Diagonal scroll (ratio < 1.5) does not trigger swipe.
        assert_eq!(
            tracker.handle_scroll(GesturePhase::Began, false, 50.0, 40.0),
            None
        );
        assert_eq!(
            tracker.handle_scroll(GesturePhase::Changed, false, 50.0, 40.0),
            None
        );
        assert_eq!(
            tracker.handle_scroll(GesturePhase::Ended, false, 0.0, 0.0),
            None
        );

        // Clean right two-finger swipe -> SwipeBack once per gesture.
        assert_eq!(
            tracker.handle_scroll(GesturePhase::Began, false, 40.0, 4.0),
            None
        );
        assert_eq!(
            tracker.handle_scroll(GesturePhase::Changed, false, 55.0, 5.0),
            Some(ViewportGesture::SwipeBack)
        );
        assert_eq!(
            tracker.handle_scroll(GesturePhase::Changed, false, 60.0, 0.0),
            None
        );
        assert_eq!(
            tracker.handle_scroll(GesturePhase::Ended, false, 0.0, 0.0),
            None
        );

        // Clean left two-finger swipe -> SwipeForward.
        assert_eq!(
            tracker.handle_scroll(GesturePhase::Began, false, -50.0, 2.0),
            None
        );
        assert_eq!(
            tracker.handle_scroll(GesturePhase::Changed, false, -45.0, 2.0),
            Some(ViewportGesture::SwipeForward)
        );
    }
}
