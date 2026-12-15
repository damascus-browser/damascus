// SPDX-License-Identifier: AGPL-3.0-only
//! Pass 8C-2A standards: end-to-end tests for WebTransport, AudioWorklet, WebCodecs and
//! MediaRecorder against a live `servo-host` engine.
//!
//! Each feature keeps its own module under `tests/pass8c2_standards/`; they share the live-engine
//! harness in `tests/common`. Run one feature with a module filter, for example
//! `cargo test --test pass8c2_standards webtransport::`.

mod common;

#[path = "pass8c2_standards/audioworklet.rs"]
mod audioworklet;
#[path = "pass8c2_standards/binding_rooting.rs"]
mod binding_rooting;
#[path = "pass8c2_standards/fingerprint.rs"]
mod fingerprint;
#[path = "pass8c2_standards/gc_rooting.rs"]
mod gc_rooting;
#[path = "pass8c2_standards/mediarecorder.rs"]
mod mediarecorder;
#[path = "pass8c2_standards/scrolltimeline.rs"]
mod scrolltimeline;
#[path = "pass8c2_standards/navigation.rs"]
mod navigation;
#[path = "pass8c2_standards/viewtransitions.rs"]
mod viewtransitions;
#[path = "pass8c2_standards/webcodecs.rs"]
mod webcodecs;
#[path = "pass8c2_standards/webtransport.rs"]
mod webtransport;
#[path = "pass8c2_standards/window_open.rs"]
mod window_open;
