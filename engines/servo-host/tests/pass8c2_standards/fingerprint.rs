// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the fingerprint-protection script against a live engine. The script is the one
//! `privacy-broker` generates for a tab; here it is evaluated in the page before the probe.
//! Audio is rendered offline only, so nothing reaches an output device.

use crate::common;

use browser_core::FingerprintLevel;
use common::LiveServoHarness;
use privacy_broker::fingerprint::FingerprintDefense;

const PAGE: &str = "<!doctype html><html><body></body></html>";

const PROBE: &str = r##"(async () => {
    const ctx = new OfflineAudioContext(2, 2560, 44100);
    const source = new ConstantSourceNode(ctx, { offset: 0.25 });
    source.connect(ctx.destination);
    source.start();
    const rendered = await ctx.startRendering();

    // Read through copyFromChannel only, before anything calls getChannelData.
    const copied = new Float32Array(2560);
    rendered.copyFromChannel(copied, 0);
    const again = new Float32Array(2560);
    rendered.copyFromChannel(again, 0);
    const tail = new Float32Array(100);
    rendered.copyFromChannel(tail, 1, 2000);
    const live0 = rendered.getChannelData(0);
    const live1 = rendered.getChannelData(1);

    let changed = 0, maxDelta = 0, differsFromLive = 0, unstable = 0, tailMismatch = 0;
    for (let i = 0; i < copied.length; i++) {
      const delta = Math.abs(copied[i] - 0.25);
      if (delta > 0) changed++;
      maxDelta = Math.max(maxDelta, delta);
      if (copied[i] !== live0[i]) differsFromLive++;
      if (copied[i] !== again[i]) unstable++;
    }
    for (let i = 0; i < tail.length; i++) if (tail[i] !== live1[2000 + i]) tailMismatch++;

    let badChannel = "no error";
    try { rendered.copyFromChannel(new Float32Array(8), 2); } catch (e) { badChannel = e.name; }
    return { changed, maxDelta, differsFromLive, unstable, tailMismatch, badChannel };
})()"##;

fn run(with_protection: bool) -> serde_json::Value {
    let harness = LiveServoHarness::start(PAGE);
    if with_protection {
        let js = FingerprintDefense::build_fingerprint_js(
            FingerprintLevel::Level2BalancedFarbling,
            0x5eed_1234_abcd_0042,
        )
        .expect("level 2 has a script");
        harness.eval_js(1, &format!("{js}\n true"), false);
    }
    harness.eval_js(2, PROBE, true)
}

/// A page that reads rendered audio with `copyFromChannel` gets the same perturbed samples as
/// one that reads it with `getChannelData`: there is no clean copy to fingerprint.
#[test]
fn pass8c2_fingerprint_copy_from_channel_returns_the_farbled_samples() {
    let result = run(true);
    let changed = result["changed"].as_u64().expect("changed");
    assert!(changed > 0, "copyFromChannel returned clean samples: {result}");
    assert!(changed <= 128, "more samples than the farbling step touches: {result}");
    let max_delta = result["maxDelta"].as_f64().expect("maxDelta");
    assert!(max_delta > 0.0 && max_delta < 1e-5, "perturbation out of range: {result}");
    assert_eq!(result["differsFromLive"], 0, "copy and live array disagree: {result}");
    assert_eq!(result["unstable"], 0, "a second copy was perturbed again: {result}");
    assert_eq!(result["tailMismatch"], 0, "offset copy of channel 1 disagrees: {result}");
    assert_eq!(result["badChannel"], "IndexSizeError", "{result}");
}

/// Control: without the script the engine returns the rendered samples exactly.
#[test]
fn pass8c2_fingerprint_copy_from_channel_is_exact_without_protection() {
    let result = run(false);
    assert_eq!(result["changed"], 0, "{result}");
    assert_eq!(result["differsFromLive"], 0, "{result}");
    assert_eq!(result["badChannel"], "IndexSizeError", "{result}");
}
