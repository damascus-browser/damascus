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

use browser_core::{InputEvent, RgbaColor};
use gpui::{Action, App, FocusHandle, Focusable, Hsla, Rgba, Window};
use std::sync::{Arc, Mutex};

/// Callback invoked when the native viewport receives pointer, scroll, pinch, key, or IME input.
pub type ViewportInputCallback = Box<dyn Fn(InputEvent) + Send + Sync>;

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
    use objc2_app_kit::{NSEvent, NSEventModifierFlags, NSTextInputClient, NSView};
    use objc2_foundation::{
        NSArray, NSAttributedString, NSAttributedStringKey, NSNotFound, NSPoint, NSRange,
        NSRangePointer, NSRect, NSSize, NSString, NSUInteger,
    };
    use objc2_quartz_core::{
        CALayer, CATransaction, CATransform3D, CATransform3DIdentity, kCAGravityResize,
    };
    use std::cell::RefCell;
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
        ime: RefCell<ImeClientState>,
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
                    ime: RefCell::new(ImeClientState::default()),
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

            #[unsafe(method(setFrameSize:))]
            fn set_frame_size(&self, new_size: NSSize) {
                unsafe {
                    let _: () = msg_send![super(self), setFrameSize: new_size];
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
                let (x, y) = self.event_point(event);
                let (dx, dy) = if event.hasPreciseScrollingDeltas() {
                    (event.scrollingDeltaX() as f32, event.scrollingDeltaY() as f32)
                } else {
                    (
                        (event.scrollingDeltaX() * 20.0) as f32,
                        (event.scrollingDeltaY() * 20.0) as f32,
                    )
                };
                self.emit_input(InputEvent::Scroll {
                    delta_x: dx,
                    delta_y: dy,
                    x,
                    y,
                });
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
            })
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
        /// inside a disabled-actions `CATransaction`, applying a Y-flip transform when
        /// `frame.meta.y_flipped` is true without touching the root backing layer.
        pub fn present_frame(&self, frame: &ReceivedSurfaceFrame, cx: &mut App) {
            CATransaction::begin();
            CATransaction::setDisableActions(true);

            self.content_layer.setFrame(self.ns_view.bounds());
            let contents_ptr = frame.surface.as_raw_ptr().cast::<AnyObject>();
            // SAFETY: `IOSurfaceRef` is a valid CoreFoundation/Objective-C object accepted by
            // `CALayer.setContents:` on macOS; `self.current_surface` keeps it retained.
            unsafe {
                let _: () = msg_send![&*self.content_layer, setContents: contents_ptr];
            }
            self.content_layer
                .setContentsScale(f64::from(frame.meta.scale_factor));
            let transform = if frame.meta.y_flipped {
                CATransform3D::new_scale(1.0, -1.0, 1.0)
            } else {
                // SAFETY: `CATransform3DIdentity` is a static QuartzCore constant.
                unsafe { CATransform3DIdentity }
            };
            self.content_layer.setTransform(transform);

            CATransaction::commit();

            // Retain the new surface before releasing the previous one so Core Animation never sees
            // a dangling backing store during the swap.
            *self.current_surface.borrow_mut() = Some(frame.surface.clone());
            self.native_view
                .set_background(rgba_to_hsla(frame.meta.background), cx);
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos::ViewportSurfaceHost;

/// Non-macOS placeholder host preserving structural API parity for Linux Wayland builds.
#[cfg(not(target_os = "macos"))]
pub struct ViewportSurfaceHost {
    focus_handle: FocusHandle,
    input_sink: Arc<Mutex<Option<ViewportInputCallback>>>,
}

#[cfg(not(target_os = "macos"))]
impl ViewportSurfaceHost {
    pub fn new(_window: &mut Window, cx: &mut App) -> anyhow::Result<Self> {
        Ok(Self {
            focus_handle: cx.focus_handle(),
            input_sink: Arc::new(Mutex::new(None)),
        })
    }

    pub fn set_input_sink(&self, callback: ViewportInputCallback) {
        let mut guard = self
            .input_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(callback);
    }

    pub fn reserve_action<A: Action>(&self) {}

    #[must_use]
    pub fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }

    pub fn present_frame(&self, _meta: &browser_core::RenderedFrameMeta, _cx: &mut App) {}
}

/// Converts a browser-core 8-bit [`RgbaColor`] to GPUI's [`Hsla`].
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
