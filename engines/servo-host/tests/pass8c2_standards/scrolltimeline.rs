// SPDX-License-Identifier: AGPL-3.0-only
//! Pass 8C-2B behavioral integration tests for CSS scroll-driven animations
//! (<https://drafts.csswg.org/scroll-animations-1/>): `animation-timeline: scroll() / view()`,
//! named `scroll-timeline` / `view-timeline`, `animation-range`, and the `ScrollTimeline` /
//! `ViewTimeline` interfaces.
//!
//! Every test moves a real scroll offset and reads the computed style that the engine's style
//! system produced, so they only pass when scroll progress genuinely drives the animation.

use crate::common;

use common::LiveServoHarness;

const PAGE: &str = r##"<!doctype html><html><head><style>
  html, body { margin: 0; }
  @keyframes fade { from { opacity: 0; } to { opacity: 1; } }
  @keyframes grow { from { width: 100px; } to { width: 300px; } }
  .scroller { position: relative; width: 200px; height: 100px; overflow-y: scroll; }
  .content { height: 500px; }
  .box { width: 40px; height: 40px; background: #38bdf8; }
</style></head><body></body></html>"##;

/// Helpers shared by the page scripts below.
const JS_HELPERS: &str = r##"
// Timelines are sampled once per rendering update, so wait for two animation frames.
const nextFrame = () => new Promise((resolve) => {
  requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
});
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const opacity = (element) => parseFloat(getComputedStyle(element).opacity);
const round = (value) => Math.round(value * 1000) / 1000;

// A scroll container 100px tall with 500px of content (a scroll range of 400px) holding a
// single box that takes `boxStyle`.
function makeScroller(boxStyle, scrollerStyle) {
  const scroller = document.createElement("div");
  scroller.className = "scroller";
  if (scrollerStyle) scroller.style.cssText += scrollerStyle;
  const content = document.createElement("div");
  content.className = "content";
  const box = document.createElement("div");
  box.className = "box";
  box.style.cssText = boxStyle || "";
  content.appendChild(box);
  scroller.appendChild(content);
  document.body.appendChild(scroller);
  return { scroller, content, box };
}

async function scrollTo(scroller, top) {
  scroller.scrollTop = top;
  await nextFrame();
}
"##;

fn script(body: &str) -> String {
    format!("(async () => {{ {JS_HELPERS}\n{body} }})()")
}

fn number(value: &serde_json::Value) -> f64 {
    value
        .as_f64()
        .unwrap_or_else(|| panic!("expected a number, got {value}"))
}

fn assert_close(actual: &serde_json::Value, expected: f64, what: &str) {
    let actual = number(actual);
    assert!(
        (actual - expected).abs() < 0.011,
        "{what}: expected {expected}, got {actual}"
    );
}

/// The exact script of the `css.scroll_driven_animations` probe in `scripts/compat_audit.py`.
#[test]
fn pass8c2_scrolltimeline_compat_audit_probe_passes() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        r##"(async () => {
        const pass = (detail) => ({ status: "pass", detail });
        const partial = (detail) => ({ status: "partial", detail });
        const fail = (detail) => ({ status: "fail", detail });
        const sup = !!(window.CSS && CSS.supports("animation-timeline", "scroll()"));
        if (!sup) return fail("unsupported");
        const st = document.createElement("style");
        st.textContent =
          "@keyframes auditScrollFade { from { opacity: 0; } to { opacity: 1; } }" +
          "#auditScrollTarget { width:40px;height:40px;background:#38bdf8;opacity:0;" +
          "animation: auditScrollFade 1s linear both; animation-timeline: scroll(nearest); }";
        const scroller = document.createElement("div");
        scroller.style.cssText = "position:relative;width:100px;height:100px;overflow-y:scroll;";
        const spacer = document.createElement("div");
        spacer.style.cssText = "height:400px;width:100%;";
        const target = document.createElement("div");
        target.id = "auditScrollTarget";
        spacer.appendChild(target);
        scroller.appendChild(spacer);
        document.head.appendChild(st);
        document.body.appendChild(scroller);
        try {
          const waitFrame = () => new Promise((resolve) => {
            let done = false;
            const fin = () => { if (!done) { done = true; resolve(); } };
            setTimeout(fin, 80);
            if (typeof requestAnimationFrame === "function") {
              requestAnimationFrame(() => requestAnimationFrame(fin));
            }
          });
          scroller.scrollTop = 0;
          await waitFrame();
          const opStart = parseFloat(getComputedStyle(target).opacity);
          scroller.scrollTop = scroller.scrollHeight - scroller.clientHeight;
          await waitFrame();
          const opEnd = parseFloat(getComputedStyle(target).opacity);
          if (!Number.isNaN(opStart) && !Number.isNaN(opEnd) && opEnd > opStart + 0.25) {
            return pass("scroll-driven opacity " + opStart.toFixed(2) + "->" + opEnd.toFixed(2));
          }
          return partial("CSS.supports ok but scrolling did not advance animation (" + opStart.toFixed(2) + "->" + opEnd.toFixed(2) + ")");
        } finally {
          scroller.remove();
          st.remove();
        }
        })()"##,
        true,
    );
    assert_eq!(result["status"], "pass", "probe result: {result}");
    assert_eq!(
        result["detail"], "scroll-driven opacity 0.00->1.00",
        "probe result: {result}"
    );
}

#[test]
fn pass8c2_scrolltimeline_anonymous_scroll_timeline_tracks_scroll_offset_in_both_directions() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
        const { scroller, box } = makeScroller(
          "animation: fade linear both; animation-timeline: scroll();");
        const samples = {};
        await nextFrame();
        samples.at0 = opacity(box);
        await scrollTo(scroller, 100);
        samples.at100 = opacity(box);
        await scrollTo(scroller, 300);
        samples.at300 = opacity(box);
        await scrollTo(scroller, 400);
        samples.at400 = opacity(box);
        // Scrolling backwards moves the animation backwards, which wall-clock time never does.
        await scrollTo(scroller, 200);
        samples.backTo200 = opacity(box);
        // Without scrolling, time passing changes nothing.
        await sleep(300);
        await nextFrame();
        samples.after300ms = opacity(box);
        await scrollTo(scroller, 0);
        samples.backTo0 = opacity(box);
        return samples;
        "##,
        ),
        true,
    );
    assert_close(&result["at0"], 0.0, "scrollTop 0");
    assert_close(&result["at100"], 0.25, "scrollTop 100 of 400");
    assert_close(&result["at300"], 0.75, "scrollTop 300 of 400");
    assert_close(&result["at400"], 1.0, "scrollTop 400 of 400");
    assert_close(&result["backTo200"], 0.5, "scrolled back to 200");
    assert_close(&result["after300ms"], 0.5, "300ms later without scrolling");
    assert_close(&result["backTo0"], 0.0, "scrolled back to 0");
}

#[test]
fn pass8c2_scrolltimeline_scroll_function_selects_scroller_and_axis() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
        // The box is inside an inner scroller that is inside an outer scroller, and the
        // document itself scrolls too.
        document.body.style.height = "3000px";
        const outer = document.createElement("div");
        outer.style.cssText = "width:300px;height:200px;overflow:scroll;";
        const outerContent = document.createElement("div");
        outerContent.style.cssText = "width:900px;height:600px;";
        const inner = document.createElement("div");
        inner.id = "inner";
        inner.style.cssText = "width:200px;height:100px;overflow:scroll;" +
          "animation: fade linear both; animation-timeline: scroll(self);";
        const innerContent = document.createElement("div");
        innerContent.style.cssText = "width:600px;height:500px;";
        const mk = (timeline) => {
          const box = document.createElement("div");
          box.className = "box";
          box.style.cssText = "animation: fade linear both; animation-timeline: " + timeline + ";";
          innerContent.appendChild(box);
          return box;
        };
        const nearest = mk("scroll(nearest)");
        const nearestInline = mk("scroll(inline)");
        const nearestX = mk("scroll(x nearest)");
        const root = mk("scroll(root)");
        const rootBlock = mk("scroll(root block)");
        inner.appendChild(innerContent);
        outerContent.appendChild(inner);
        outer.appendChild(outerContent);
        document.body.appendChild(outer);
        const read = () => ({
          nearest: opacity(nearest), nearestInline: opacity(nearestInline),
          nearestX: opacity(nearestX), root: opacity(root), rootBlock: opacity(rootBlock),
          self: opacity(inner),
        });
        const samples = {};
        await nextFrame();
        samples.initial = read();
        // inner: 400px vertical and 400px horizontal scroll range.
        inner.scrollTop = 100;
        inner.scrollLeft = 300;
        await nextFrame();
        samples.innerScrolled = read();
        // outer: scrolling it changes nothing, nobody uses it as a source.
        outer.scrollTop = 200;
        await nextFrame();
        samples.outerScrolled = read();
        // document: scroll half of the way.
        const range = document.documentElement.scrollHeight - window.innerHeight;
        window.scrollTo(0, range / 2);
        await nextFrame();
        samples.rootScrolled = read();
        samples.range = range;
        samples.scrollY = window.scrollY;
        return samples;
        "##,
        ),
        true,
    );
    for (key, value) in result["initial"].as_object().expect("initial").iter() {
        assert_close(value, 0.0, &format!("initial {key}"));
    }
    for step in ["innerScrolled", "outerScrolled"] {
        let sample = &result[step];
        assert_close(
            &sample["nearest"],
            0.25,
            &format!("{step}: scroll(nearest)"),
        );
        assert_close(
            &sample["nearestInline"],
            0.75,
            &format!("{step}: scroll(inline)"),
        );
        assert_close(
            &sample["nearestX"],
            0.75,
            &format!("{step}: scroll(x nearest)"),
        );
        assert_close(&sample["self"], 0.25, &format!("{step}: scroll(self)"));
        assert_close(&sample["root"], 0.0, &format!("{step}: scroll(root)"));
        assert_close(
            &sample["rootBlock"],
            0.0,
            &format!("{step}: scroll(root block)"),
        );
    }
    assert!(
        number(&result["range"]) > 1000.0,
        "document scrolls: {result}"
    );
    let sample = &result["rootScrolled"];
    assert_close(&sample["root"], 0.5, "document scrolled: scroll(root)");
    assert_close(
        &sample["rootBlock"],
        0.5,
        "document scrolled: scroll(root block)",
    );
    assert_close(
        &sample["nearest"],
        0.25,
        "document scrolled: scroll(nearest)",
    );
}

#[test]
fn pass8c2_scrolltimeline_named_scroll_timeline_and_inactive_timelines() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
        // A named timeline on an ancestor scroller, used by a descendant of a nested scroller
        // (so that scroll(nearest) would pick the wrong one).
        const { scroller, content } = makeScroller("", "scroll-timeline: --outer block;");
        const nested = document.createElement("div");
        nested.style.cssText = "height:50px;overflow:scroll;";
        const nestedContent = document.createElement("div");
        nestedContent.style.cssText = "height:250px;";
        const named = document.createElement("div");
        named.className = "box";
        named.style.cssText = "animation: fade linear both; animation-timeline: --outer;";
        const unknown = document.createElement("div");
        unknown.className = "box";
        unknown.style.cssText = "opacity: 0.4; animation: fade linear both; animation-timeline: --missing;";
        nestedContent.append(named, unknown);
        nested.appendChild(nestedContent);
        content.appendChild(nested);

        // A scroller without overflow: its timeline is inactive.
        const flat = makeScroller("opacity: 0.4; animation: fade linear both; animation-timeline: scroll();");
        flat.content.style.height = "50px";

        const samples = {};
        await scrollTo(scroller, 300);
        samples.named = opacity(named);
        samples.unknown = opacity(unknown);
        samples.flat = opacity(flat.box);
        nested.scrollTop = 100;
        await nextFrame();
        samples.namedAfterNestedScroll = opacity(named);

        // Layout changes are picked up without scrolling: once the flat scroller overflows,
        // its timeline becomes active at progress 0 (and a fill of `both` applies).
        flat.content.style.height = "500px";
        await nextFrame();
        samples.flatActive = opacity(flat.box);
        await scrollTo(flat.scroller, 200);
        samples.flatScrolled = opacity(flat.box);
        // Growing the content changes the scroll range and so the progress: 200 of 900.
        flat.content.style.height = "1000px";
        await nextFrame();
        samples.flatResized = opacity(flat.box);

        // Renaming the timeline detaches the animation; naming it back re-attaches it.
        scroller.style.scrollTimelineName = "--other";
        await nextFrame();
        samples.detached = getComputedStyle(named).opacity;
        scroller.style.scrollTimelineName = "--outer";
        await nextFrame();
        samples.reattached = opacity(named);
        // Switching the animation back to the document timeline makes it time-driven again.
        return samples;
        "##,
        ),
        true,
    );
    assert_close(
        &result["named"],
        0.75,
        "named scroll timeline at 300 of 400",
    );
    assert_close(&result["unknown"], 0.4, "unknown timeline name is inactive");
    assert_close(
        &result["flat"],
        0.4,
        "scroller without overflow is inactive",
    );
    assert_close(
        &result["namedAfterNestedScroll"],
        0.75,
        "nested scroller is not the source",
    );
    assert_close(&result["flatActive"], 0.0, "timeline became active");
    assert_close(&result["flatScrolled"], 0.5, "200 of 400");
    assert_close(&result["flatResized"], 200.0 / 900.0, "200 of 900");
    assert_eq!(result["detached"], "1", "renamed timeline: {result}");
    assert_close(&result["reattached"], 0.75, "re-attached");
}

#[test]
fn pass8c2_scrolltimeline_timing_properties_apply_to_scroll_progress() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
        const { scroller, content } = makeScroller("");
        const mk = (style) => {
          const box = document.createElement("div");
          box.className = "box";
          box.style.cssText = "opacity: 0.4; animation-name: fade; animation-timing-function: linear;" +
            "animation-timeline: scroll();" + style;
          content.appendChild(box);
          return box;
        };
        const boxes = {
          reverse: mk("animation-direction: reverse; animation-fill-mode: both;"),
          twice: mk("animation-iteration-count: 2; animation-fill-mode: both;"),
          alternate: mk("animation-iteration-count: 2; animation-direction: alternate; animation-fill-mode: both;"),
          range: mk("animation-range: 25% 75%; animation-fill-mode: both;"),
          rangeNoFill: mk("animation-range: 25% 75%;"),
          rangeLength: mk("animation-range: 100px 300px; animation-fill-mode: both;"),
          rangeCalc: mk("animation-range-start: calc(50% - 100px); animation-range-end: calc(100% - 100px); animation-fill-mode: both;"),
          paused: mk("animation-fill-mode: both;"),
          eased: mk("animation-timing-function: steps(2, jump-end); animation-fill-mode: both;"),
        };
        const read = () => Object.fromEntries(
          Object.entries(boxes).map(([name, box]) => [name, opacity(box)]));
        const samples = {};
        for (const top of [0, 60, 100, 200, 340, 400]) {
          await scrollTo(scroller, top);
          if (top === 100) boxes.paused.style.animationPlayState = "paused";
          samples["at" + top] = read();
        }
        return samples;
        "##,
        ),
        true,
    );
    let expect = |step: &str, name: &str, expected: f64| {
        assert_close(&result[step][name], expected, &format!("{name} at {step}"));
    };
    for (step, progress) in [
        ("at0", 0.0),
        ("at60", 0.15),
        ("at100", 0.25),
        ("at200", 0.5),
        ("at340", 0.85),
        ("at400", 1.0),
    ] {
        expect(step, "reverse", 1.0 - progress);
        let twice = if progress >= 1.0 {
            1.0
        } else {
            (progress * 2.0) % 1.0
        };
        expect(step, "twice", twice);
        let alternate = if progress <= 0.5 {
            progress * 2.0
        } else {
            2.0 - progress * 2.0
        };
        expect(step, "alternate", alternate);
        let ranged = ((progress - 0.25) / 0.5).clamp(0.0, 1.0);
        expect(step, "range", ranged);
        expect(step, "rangeLength", ranged);
        expect(step, "rangeCalc", ranged);
        // Without a fill mode the animation has no effect outside of its range. The end of
        // the range is exclusive unless it is also the end of the timeline.
        let no_fill = if (0.25..0.75).contains(&progress) {
            ranged
        } else {
            0.4
        };
        expect(step, "rangeNoFill", no_fill);
        let eased = if progress >= 1.0 {
            1.0
        } else if progress >= 0.5 {
            0.5
        } else {
            0.0
        };
        expect(step, "eased", eased);
    }
    // An animation paused at 25% holds its progress while the timeline moves on.
    expect("at60", "paused", 0.15);
    for step in ["at100", "at200", "at340", "at400"] {
        expect(step, "paused", 0.25);
    }
}

#[test]
fn pass8c2_scrolltimeline_view_timeline_follows_subject_visibility() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
        // A 100px scrollport. The 50px subject starts 300px below the top of the content.
        const scroller = document.createElement("div");
        scroller.className = "scroller";
        scroller.innerHTML =
          '<div style="height:300px"></div>' +
          '<div id="subject" style="height:50px;background:#38bdf8;"></div>' +
          '<div style="height:600px"></div>';
        document.body.appendChild(scroller);
        const subject = scroller.querySelector("#subject");
        const mk = (style, parent) => {
          const probe = document.createElement("div");
          probe.style.cssText = "width:10px;height:5px;opacity:0.4;animation: fade linear both;" + style;
          (parent || subject).appendChild(probe);
          return probe;
        };
        subject.style.viewTimeline = "--subject block";
        const probes = {
          // An anonymous view() timeline: the probe itself is the subject. Use the subject
          // element directly for that one.
          named: mk("animation-timeline: --subject;"),
          entry: mk("animation-timeline: --subject; animation-range: entry;"),
          exit: mk("animation-timeline: --subject; animation-range: exit;"),
          contain: mk("animation-timeline: --subject; animation-range: contain;"),
          coverPart: mk("animation-timeline: --subject; animation-range: cover 20% cover 80%;"),
          entryToExit: mk("animation-timeline: --subject; animation-range: entry 100% exit 0%;"),
        };
        subject.style.animation = "grow linear both";
        subject.style.animationTimeline = "view()";
        const width = () => parseFloat(getComputedStyle(subject).width);
        const read = () => Object.assign(
          { anonymousWidth: width() },
          Object.fromEntries(Object.entries(probes).map(([name, probe]) => [name, opacity(probe)])));
        const samples = {};
        // cover range: scroll offsets 200 (subject start edge at scrollport end) to 350
        // (subject end edge at scrollport start).
        for (const top of [0, 200, 225, 250, 275, 300, 350, 500]) {
          await scrollTo(scroller, top);
          samples["at" + top] = read();
        }
        return samples;
        "##,
        ),
        true,
    );
    let expect = |step: &str, name: &str, expected: f64| {
        assert_close(&result[step][name], expected, &format!("{name} at {step}"));
    };
    for (step, top) in [
        ("at0", 0.0),
        ("at200", 200.0),
        ("at225", 225.0),
        ("at250", 250.0),
        ("at275", 275.0),
        ("at300", 300.0),
        ("at350", 350.0),
        ("at500", 500.0),
    ] {
        let within = |start: f64, end: f64| ((top - start) / (end - start)).clamp(0.0, 1.0);
        // cover: 200 → 350.
        expect(step, "named", within(200.0, 350.0));
        assert_close(
            &result[step]["anonymousWidth"],
            100.0 + 200.0 * within(200.0, 350.0),
            &format!("view() width at {step}"),
        );
        // entry: 200 → 250 (the subject is fully inside once its end edge enters).
        expect(step, "entry", within(200.0, 250.0));
        // exit: 300 → 350.
        expect(step, "exit", within(300.0, 350.0));
        // contain: 250 → 300.
        expect(step, "contain", within(250.0, 300.0));
        // cover 20% → cover 80%: 230 → 320.
        expect(step, "coverPart", within(230.0, 320.0));
        expect(step, "entryToExit", within(250.0, 300.0));
    }
}

#[test]
fn pass8c2_scrolltimeline_view_timeline_inset_and_axis() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
        const scroller = document.createElement("div");
        scroller.style.cssText = "width:100px;height:100px;overflow:scroll;white-space:nowrap;";
        scroller.innerHTML =
          '<div style="width:1000px;height:300px"></div>' +
          '<div style="width:1000px;height:50px;">' +
          '<div style="display:inline-block;width:300px;height:50px"></div>' +
          '<div id="subject" style="display:inline-block;width:50px;height:50px;background:#38bdf8;"></div>' +
          '</div>' +
          '<div style="width:1000px;height:600px"></div>';
        document.body.appendChild(scroller);
        const subject = scroller.querySelector("#subject");
        const mk = (style) => {
          const probe = document.createElement("div");
          probe.style.cssText = "width:10px;height:5px;animation: fade linear both;" + style;
          subject.appendChild(probe);
          return probe;
        };
        const probes = {
          block: mk("animation-timeline: view(block);"),
          inline: mk("animation-timeline: view(inline);"),
          x: mk("animation-timeline: view(x);"),
          // Insets shrink the scrollport: by 20px at its start edge and by 10px at its end edge.
          inset: mk("animation-timeline: view(20px 10px);"),
          insetPercent: mk("animation-timeline: view(block 20% 10%);"),
          namedInset: mk("animation-timeline: --inset;"),
        };
        subject.style.viewTimelineName = "--inset";
        subject.style.viewTimelineInset = "20px 10px";
        // A probe is its own subject for view(); give every probe the subject's geometry by
        // making the anonymous ones measure the probe itself, which sits at the top of the
        // subject. Their block extent is 5px, so compute expectations from real geometry.
        const read = () => Object.fromEntries(
          Object.entries(probes).map(([name, probe]) => [name, opacity(probe)]));
        const geometry = (probe) => {
          const s = scroller.getBoundingClientRect();
          const r = probe.getBoundingClientRect();
          return {
            top: r.top - s.top + scroller.scrollTop, height: r.height,
            left: r.left - s.left + scroller.scrollLeft, width: r.width,
          };
        };
        const samples = { geometry: {} };
        await nextFrame();
        for (const [name, probe] of Object.entries(probes)) samples.geometry[name] = geometry(probe);
        samples.geometry.subject = geometry(subject);
        samples.viewport = { width: scroller.clientWidth, height: scroller.clientHeight };
        for (const [top, left] of [[0, 0], [240, 0], [280, 0], [0, 240], [280, 280], [600, 600]]) {
          scroller.scrollTop = top;
          scroller.scrollLeft = left;
          await nextFrame();
          samples["at" + top + "_" + left] = read();
        }
        return samples;
        "##,
        ),
        true,
    );
    let viewport_width = number(&result["viewport"]["width"]);
    let viewport_height = number(&result["viewport"]["height"]);
    let geometry = |name: &str, field: &str| number(&result["geometry"][name][field]);
    // cover range of a subject at `start` with `size` in a scrollport of `viewport` with the
    // given insets from the end and start edges.
    let cover =
        |offset: f64, start: f64, size: f64, viewport: f64, inset_start: f64, inset_end: f64| {
            let from = start - viewport + inset_end;
            let to = start + size - inset_start;
            ((offset - from) / (to - from)).clamp(0.0, 1.0)
        };
    for (step, top, left) in [
        ("at0_0", 0.0, 0.0),
        ("at240_0", 240.0, 0.0),
        ("at280_0", 280.0, 0.0),
        ("at0_240", 0.0, 240.0),
        ("at280_280", 280.0, 280.0),
        ("at600_600", 600.0, 600.0),
    ] {
        let sample = &result[step];
        assert_close(
            &sample["block"],
            cover(
                top,
                geometry("block", "top"),
                geometry("block", "height"),
                viewport_height,
                0.0,
                0.0,
            ),
            &format!("view(block) at {step}"),
        );
        for name in ["inline", "x"] {
            assert_close(
                &sample[name],
                cover(
                    left,
                    geometry(name, "left"),
                    geometry(name, "width"),
                    viewport_width,
                    0.0,
                    0.0,
                ),
                &format!("view({name}) at {step}"),
            );
        }
        // view(20px 10px): start inset 20px, end inset 10px.
        assert_close(
            &sample["inset"],
            cover(
                top,
                geometry("inset", "top"),
                geometry("inset", "height"),
                viewport_height,
                20.0,
                10.0,
            ),
            &format!("view(20px 10px) at {step}"),
        );
        assert_close(
            &sample["insetPercent"],
            cover(
                top,
                geometry("insetPercent", "top"),
                geometry("insetPercent", "height"),
                viewport_height,
                0.2 * viewport_height,
                0.1 * viewport_height,
            ),
            &format!("view(block 20% 10%) at {step}"),
        );
        assert_close(
            &sample["namedInset"],
            cover(
                top,
                geometry("subject", "top"),
                geometry("subject", "height"),
                viewport_height,
                20.0,
                10.0,
            ),
            &format!("view-timeline-inset at {step}"),
        );
    }
    // Sanity: the samples actually cover the interesting part of the range.
    let mid = number(&result["at280_280"]["block"]);
    assert!(mid > 0.05 && mid < 0.95, "mid-range sample: {result}");
    let mid = number(&result["at280_280"]["inline"]);
    assert!(
        mid > 0.05 && mid < 0.95,
        "mid-range inline sample: {result}"
    );
}

#[test]
fn pass8c2_scrolltimeline_css_supports_reports_only_what_works() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        r##"(() => {
        const supports = (property, value) => CSS.supports(property, value);
        return {
          yes: [
            ["animation-timeline", "scroll()"],
            ["animation-timeline", "scroll(root inline)"],
            ["animation-timeline", "view()"],
            ["animation-timeline", "view(x 10px 20%)"],
            ["animation-timeline", "--name"],
            ["animation-timeline", "none"],
            ["animation-timeline", "auto, scroll()"],
            ["scroll-timeline-name", "--name"],
            ["scroll-timeline-axis", "inline"],
            ["scroll-timeline", "--name x"],
            ["view-timeline-name", "--name"],
            ["view-timeline-axis", "y"],
            ["view-timeline-inset", "10px 20%"],
            ["view-timeline", "--name block"],
            ["animation-range-start", "entry 10%"],
            ["animation-range-end", "exit 90%"],
            ["animation-range", "cover 0% contain 100%"],
            ["animation-range", "100px 80%"],
            ["animation-duration", "auto"],
          ].filter(([property, value]) => !supports(property, value)),
          no: [
            // Not implemented: must not be claimed.
            ["timeline-scope", "--name"],
            ["animation-timeline", "scroll(sideways)"],
            ["animation-timeline", "view(nearest)"],
            ["animation-range", "bogus 10%"],
          ].filter(([property, value]) => supports(property, value)),
          timelineScopeInStyle: "timelineScope" in document.body.style,
          animationTimelineInStyle: "animationTimeline" in document.body.style,
          computed: (() => {
            document.body.style.animationTimeline = "scroll(root inline), view(10px)";
            const value = getComputedStyle(document.body).animationTimeline;
            document.body.style.animationTimeline = "";
            return value;
          })(),
        };
        })()"##,
        true,
    );
    assert_eq!(
        result["yes"],
        serde_json::json!([]),
        "values that work must be supported: {result}"
    );
    assert_eq!(
        result["no"],
        serde_json::json!([]),
        "unimplemented values must not be supported: {result}"
    );
    assert_eq!(result["timelineScopeInStyle"], false, "{result}");
    assert_eq!(result["animationTimelineInStyle"], true, "{result}");
    assert_eq!(
        result["computed"], "scroll(root inline), view(10px)",
        "{result}"
    );
}

#[test]
fn pass8c2_scrolltimeline_events_and_no_wall_clock_ticking() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
        const events = [];
        for (const type of ["animationstart", "animationend", "animationiteration", "animationcancel"]) {
          document.addEventListener(type, (event) => events.push(type + ":" + event.animationName));
        }
        const { scroller, box } = makeScroller(
          "animation: fade linear; animation-timeline: scroll(); animation-range: 25% 75%;");
        const samples = {};
        await nextFrame();
        samples.eventsBeforeRange = events.slice();
        await scrollTo(scroller, 200);
        await nextFrame();
        samples.eventsInRange = events.slice();
        await scrollTo(scroller, 400);
        await nextFrame();
        samples.eventsAfterRange = events.slice();

        // A page whose only animation is scroll-driven does not keep producing frames: count
        // the animation frames that script did not ask for by watching a ResizeObserver-free
        // signal, the number of times a scroll-driven style changes without scrolling.
        await scrollTo(scroller, 200);
        const before = opacity(box);
        await sleep(400);
        samples.unchangedWithoutScroll = opacity(box) === before;

        // Removing the animation stops it and restores the underlying style.
        box.style.animation = "none";
        await nextFrame();
        samples.afterRemoval = opacity(box);
        samples.eventsAfterRemoval = events.slice();
        return samples;
        "##,
        ),
        true,
    );
    assert_eq!(
        result["eventsBeforeRange"],
        serde_json::json!([]),
        "{result}"
    );
    assert_eq!(
        result["eventsInRange"],
        serde_json::json!(["animationstart:fade"]),
        "{result}"
    );
    assert_eq!(
        result["eventsAfterRange"],
        serde_json::json!(["animationstart:fade", "animationend:fade"]),
        "{result}"
    );
    assert_eq!(result["unchangedWithoutScroll"], true, "{result}");
    assert_close(&result["afterRemoval"], 1.0, "animation removed");
}

#[test]
fn pass8c2_scrolltimeline_time_based_animations_are_unaffected() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
        // An ordinary time-based animation next to a scroll-driven one, and one that switches
        // between the two kinds of timeline.
        const { scroller, content, box } = makeScroller(
          "animation: fade linear both; animation-timeline: scroll();");
        const timed = document.createElement("div");
        timed.className = "box";
        timed.style.cssText = "animation: fade 200ms linear both;";
        const switching = document.createElement("div");
        switching.className = "box";
        switching.style.cssText = "animation: fade 100000s linear both; animation-timeline: scroll();";
        content.append(timed, switching);
        const samples = {};
        await scrollTo(scroller, 100);
        samples.scrollDriven = opacity(box);
        samples.switchingOnScroll = opacity(switching);
        await sleep(400);
        await nextFrame();
        samples.timedFinished = opacity(timed);
        samples.scrollDrivenLater = opacity(box);
        // Back on the document timeline the 100000s animation has barely started.
        switching.style.animationTimeline = "auto";
        await nextFrame();
        samples.switchingOnTime = opacity(switching);
        await scrollTo(scroller, 300);
        samples.switchingOnTimeAfterScroll = opacity(switching);
        switching.style.animationTimeline = "scroll()";
        await nextFrame();
        samples.switchingBackOnScroll = opacity(switching);
        return samples;
        "##,
        ),
        true,
    );
    assert_close(&result["scrollDriven"], 0.25, "scroll-driven");
    assert_close(&result["switchingOnScroll"], 0.25, "switching, on scroll()");
    assert_close(
        &result["timedFinished"],
        1.0,
        "time-based animation finished",
    );
    assert_close(&result["scrollDrivenLater"], 0.25, "scroll-driven, later");
    assert_close(&result["switchingOnTime"], 0.0, "switching, on auto");
    assert_close(
        &result["switchingOnTimeAfterScroll"],
        0.0,
        "switching, on auto, after scrolling",
    );
    assert_close(
        &result["switchingBackOnScroll"],
        0.75,
        "switching, back on scroll()",
    );
}

#[test]
fn pass8c2_scrolltimeline_js_scroll_timeline_drives_element_animate() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
        const { scroller, box } = makeScroller("");
        const other = makeScroller("");
        const samples = {};
        samples.interfaces = [typeof ScrollTimeline, typeof ViewTimeline, typeof CSSUnitValue];

        const timeline = new ScrollTimeline({ source: scroller, axis: "block" });
        samples.source = timeline.source === scroller;
        samples.axis = timeline.axis;
        samples.isAnimationTimeline = timeline instanceof AnimationTimeline;
        const describe = (value) => value === null ? null :
          [value instanceof CSSUnitValue, value.unit, round(value.value), String(value)];
        await nextFrame();
        samples.currentTime0 = describe(timeline.currentTime);
        samples.duration = describe(timeline.duration);

        const animation = box.animate(
          [{ opacity: 0, width: "100px" }, { opacity: 1, width: "300px" }],
          { timeline, fill: "both" });
        samples.animationTimeline = animation.timeline === timeline;
        const read = () => ({
          opacity: opacity(box),
          width: parseFloat(getComputedStyle(box).width),
          timelineTime: describe(timeline.currentTime),
          animationTime: describe(animation.currentTime),
          playState: animation.playState,
        });
        await nextFrame();
        samples.at0 = read();
        await scrollTo(scroller, 100);
        samples.at100 = read();
        await scrollTo(scroller, 300);
        samples.at300 = read();
        await scrollTo(scroller, 400);
        samples.at400 = read();
        await scrollTo(scroller, 200);
        samples.backTo200 = read();
        await sleep(300);
        await nextFrame();
        samples.after300ms = read();

        // Pausing holds the progress; playing follows the timeline again.
        animation.pause();
        await scrollTo(scroller, 300);
        samples.paused = read();
        animation.play();
        await nextFrame();
        samples.resumed = read();

        // Changing the timeline of the animation switches its source.
        const otherTimeline = new ScrollTimeline({ source: other.scroller });
        animation.timeline = otherTimeline;
        await nextFrame();
        samples.otherAt0 = read();
        await scrollTo(other.scroller, 100);
        samples.otherAt100 = read();

        // Cancelling removes the effect.
        animation.cancel();
        await nextFrame();
        samples.cancelled = read();

        // Defaults: the source is the scrolling element of the document and the axis block.
        const defaults = new ScrollTimeline();
        samples.defaultSource = defaults.source === document.scrollingElement;
        samples.defaultAxis = defaults.axis;
        // A source that is not a scroll container gives an inactive timeline.
        const inactive = new ScrollTimeline({ source: box });
        await nextFrame();
        samples.inactive = describe(inactive.currentTime);
        const noSource = new ScrollTimeline({ source: null });
        samples.noSource = [noSource.source, describe(noSource.currentTime)];
        // The horizontal axis.
        other.content.style.width = "600px";
        const horizontal = new ScrollTimeline({ source: other.scroller, axis: "x" });
        other.scroller.scrollLeft = 100;
        await nextFrame();
        samples.horizontal = describe(horizontal.currentTime);
        samples.horizontalRange = other.scroller.scrollWidth - other.scroller.clientWidth;
        try { new ScrollTimeline({ axis: "diagonal" }); samples.badAxis = "no error"; }
        catch (error) { samples.badAxis = error.name; }
        return samples;
        "##,
        ),
        true,
    );
    assert_eq!(
        result["interfaces"],
        serde_json::json!(["function", "function", "function"]),
        "{result}"
    );
    assert_eq!(result["source"], true, "{result}");
    assert_eq!(result["axis"], "block", "{result}");
    assert_eq!(result["isAnimationTimeline"], true, "{result}");
    assert_eq!(result["animationTimeline"], true, "{result}");
    assert_eq!(
        result["currentTime0"],
        serde_json::json!([true, "percent", 0, "0%"]),
        "{result}"
    );
    assert_eq!(
        result["duration"],
        serde_json::json!([true, "percent", 100, "100%"]),
        "{result}"
    );
    let check = |step: &str, progress: f64, animation_progress: f64, play_state: &str| {
        let sample = &result[step];
        assert_close(
            &sample["opacity"],
            animation_progress,
            &format!("opacity {step}"),
        );
        assert_close(
            &sample["width"],
            100.0 + 200.0 * animation_progress,
            &format!("width {step}"),
        );
        assert_eq!(sample["timelineTime"][1], "percent", "{step}: {result}");
        assert_close(
            &sample["timelineTime"][2],
            progress * 100.0,
            &format!("timeline.currentTime {step}"),
        );
        assert_eq!(sample["animationTime"][1], "percent", "{step}: {result}");
        assert_close(
            &sample["animationTime"][2],
            animation_progress * 100.0,
            &format!("animation.currentTime {step}"),
        );
        assert_eq!(sample["playState"], play_state, "{step}: {result}");
    };
    check("at0", 0.0, 0.0, "running");
    check("at100", 0.25, 0.25, "running");
    check("at300", 0.75, 0.75, "running");
    check("at400", 1.0, 1.0, "finished");
    check("backTo200", 0.5, 0.5, "running");
    check("after300ms", 0.5, 0.5, "running");
    check("paused", 0.75, 0.5, "paused");
    check("resumed", 0.75, 0.75, "running");
    let other = &result["otherAt0"];
    assert_close(&other["opacity"], 0.0, "other timeline at 0");
    let other = &result["otherAt100"];
    assert_close(&other["opacity"], 0.25, "other timeline at 100");
    assert_close(&other["width"], 150.0, "other timeline at 100: width");
    assert_close(&result["cancelled"]["opacity"], 1.0, "cancelled");
    assert_close(&result["cancelled"]["width"], 40.0, "cancelled: width");
    assert_eq!(
        result["cancelled"]["animationTime"],
        serde_json::Value::Null
    );
    assert_eq!(result["cancelled"]["playState"], "idle", "{result}");
    assert_eq!(result["defaultSource"], true, "{result}");
    assert_eq!(result["defaultAxis"], "block", "{result}");
    assert_eq!(result["inactive"], serde_json::Value::Null, "{result}");
    assert_eq!(
        result["noSource"],
        serde_json::json!([null, null]),
        "{result}"
    );
    let range = number(&result["horizontalRange"]);
    assert!(range > 0.0, "{result}");
    assert_close(
        &result["horizontal"][2],
        100.0 / range * 100.0,
        "horizontal timeline",
    );
    assert_eq!(result["badAxis"], "TypeError", "{result}");
}

#[test]
fn pass8c2_scrolltimeline_js_view_timeline_and_effect_timing() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
        const scroller = document.createElement("div");
        scroller.className = "scroller";
        scroller.innerHTML =
          '<div style="height:300px"></div>' +
          '<div id="subject" style="height:50px;background:#38bdf8;"></div>' +
          '<div style="height:600px"></div>';
        document.body.appendChild(scroller);
        const subject = scroller.querySelector("#subject");
        const target = document.createElement("div");
        target.className = "box";
        const reversed = document.createElement("div");
        reversed.className = "box";
        const three = document.createElement("div");
        three.className = "box";
        document.body.append(target, reversed, three);
        const samples = {};
        const describe = (value) => value === null ? null :
          [value instanceof CSSUnitValue, value.unit, round(value.value)];

        const timeline = new ViewTimeline({ subject, axis: "block" });
        samples.isScrollTimeline = timeline instanceof ScrollTimeline;
        samples.subject = timeline.subject === subject;
        samples.source = timeline.source === scroller;
        samples.axis = timeline.axis;
        const inset = new ViewTimeline({ subject, inset: "20px 10px" });
        const insetValues = new ViewTimeline({ subject, inset: [CSS_px(20), CSS_px(10)] });
        function CSS_px(value) { return new CSSUnitValue(value, "px"); }

        // The effect is on another element than the subject.
        target.animate({ opacity: [0, 1] }, { timeline, fill: "both" });
        reversed.animate({ opacity: [0, 1] }, { timeline, fill: "both", direction: "reverse" });
        // Three keyframes with an implicit offset of 0.5 for the middle one.
        three.animate([{ opacity: 0 }, { opacity: 1 }, { opacity: 0.5 }], { timeline: inset, fill: "both" });
        const read = () => ({
          target: opacity(target), reversed: opacity(reversed), three: opacity(three),
          time: describe(timeline.currentTime),
          start: describe(timeline.startOffset), end: describe(timeline.endOffset),
          insetTime: describe(inset.currentTime), insetValuesTime: describe(insetValues.currentTime),
          insetStart: describe(inset.startOffset), insetEnd: describe(inset.endOffset),
        });
        for (const top of [0, 200, 250, 275, 320, 350, 500]) {
          await scrollTo(scroller, top);
          samples["at" + top] = read();
        }
        try { new ViewTimeline({ subject, inset: "10px 10px 10px" }); samples.badInset = "no error"; }
        catch (error) { samples.badInset = error.name; }
        const detached = new ViewTimeline({ subject: document.createElement("div") });
        await nextFrame();
        samples.detached = [detached.source, describe(detached.currentTime)];
        return samples;
        "##,
        ),
        true,
    );
    assert_eq!(result["isScrollTimeline"], true, "{result}");
    assert_eq!(result["subject"], true, "{result}");
    assert_eq!(result["source"], true, "{result}");
    assert_eq!(result["axis"], "block", "{result}");
    for (step, top) in [
        ("at0", 0.0),
        ("at200", 200.0),
        ("at250", 250.0),
        ("at275", 275.0),
        ("at320", 320.0),
        ("at350", 350.0),
        ("at500", 500.0),
    ] {
        let sample = &result[step];
        // The time of a view timeline is not clamped, the progress of the effect is.
        let raw: f64 = (top - 200.0) / 150.0;
        let progress = raw.clamp(0.0, 1.0);
        assert_close(&sample["target"], progress, &format!("target at {step}"));
        assert_close(
            &sample["reversed"],
            1.0 - progress,
            &format!("reversed at {step}"),
        );
        assert_eq!(sample["time"][1], "percent", "{step}: {result}");
        assert_close(
            &sample["time"][2],
            raw * 100.0,
            &format!("currentTime at {step}"),
        );
        assert_eq!(
            sample["start"],
            serde_json::json!([true, "px", 200]),
            "{step}: {result}"
        );
        assert_eq!(
            sample["end"],
            serde_json::json!([true, "px", 350]),
            "{step}: {result}"
        );
        // inset "20px 10px": the scrollport shrinks by 20px at its start edge and by 10px at
        // its end edge, so the cover range is 210 → 330.
        assert_eq!(
            sample["insetStart"],
            serde_json::json!([true, "px", 210]),
            "{step}: {result}"
        );
        assert_eq!(
            sample["insetEnd"],
            serde_json::json!([true, "px", 330]),
            "{step}: {result}"
        );
        let inset_raw: f64 = (top - 210.0) / 120.0;
        assert_close(
            &sample["insetTime"][2],
            inset_raw * 100.0,
            &format!("inset currentTime at {step}"),
        );
        assert_close(
            &sample["insetValuesTime"][2],
            inset_raw * 100.0,
            &format!("inset (values) currentTime at {step}"),
        );
        let inset_progress = inset_raw.clamp(0.0, 1.0);
        let three = if inset_progress <= 0.5 {
            inset_progress * 2.0
        } else {
            1.0 - (inset_progress - 0.5)
        };
        assert_close(
            &sample["three"],
            three,
            &format!("three keyframes at {step}"),
        );
    }
    assert_eq!(result["badInset"], "TypeError", "{result}");
    assert_eq!(
        result["detached"],
        serde_json::json!([null, null]),
        "{result}"
    );
}

#[test]
fn pass8c2_scrolltimeline_document_timeline_animations_keep_their_api() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
        // `currentTime` became `CSSNumberish?`: for the document timeline it is still a number.
        const box = document.createElement("div");
        box.className = "box";
        document.body.appendChild(box);
        const animation = box.animate([{ opacity: 0 }, { opacity: 1 }], 1000);
        const samples = {};
        samples.timelineTime = typeof document.timeline.currentTime;
        samples.timelineDuration = document.timeline.duration;
        samples.animationTimeline = animation.timeline === document.timeline;
        animation.currentTime = 250;
        samples.currentTime = animation.currentTime;
        animation.currentTime = new CSSUnitValue(2, "s");
        samples.currentTimeFromSeconds = animation.currentTime;
        try { animation.currentTime = new CSSUnitValue(50, "percent"); samples.percent = "no error"; }
        catch (error) { samples.percent = error.name; }
        const scrollAnimation = box.animate([{ opacity: 0 }, { opacity: 1 }],
          { timeline: new ScrollTimeline({ source: document.documentElement }) });
        try { scrollAnimation.currentTime = 250; samples.number = "no error"; }
        catch (error) { samples.number = error.name; }
        try { new CSSUnitValue(1, "furlong"); samples.badUnit = "no error"; }
        catch (error) { samples.badUnit = error.name; }
        const value = new CSSUnitValue(12.5, "percent");
        value.value = 20;
        samples.unitValue = [value.value, value.unit, String(value), String(new CSSUnitValue(3, "px")),
          String(new CSSUnitValue(4, "number")), value instanceof CSSNumericValue];
        return samples;
        "##,
        ),
        true,
    );
    assert_eq!(result["timelineTime"], "number", "{result}");
    assert_eq!(
        result["timelineDuration"],
        serde_json::Value::Null,
        "{result}"
    );
    assert_eq!(result["animationTimeline"], true, "{result}");
    assert_eq!(result["currentTime"], 250, "{result}");
    assert_eq!(result["currentTimeFromSeconds"], 2000, "{result}");
    assert_eq!(result["percent"], "TypeError", "{result}");
    assert_eq!(result["number"], "TypeError", "{result}");
    assert_eq!(result["badUnit"], "TypeError", "{result}");
    assert_eq!(
        result["unitValue"],
        serde_json::json!([20, "percent", "20%", "3px", "4", true]),
        "{result}"
    );
}

#[test]
fn pass8c2_scrolltimeline_interfaces_follow_the_preference_surface() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        r##"(() => ({
          // Implemented.
          scrollTimeline: typeof ScrollTimeline,
          viewTimeline: typeof ViewTimeline,
          // Not implemented: must stay absent so that pages can feature-detect.
          timelineScope: CSS.supports("timeline-scope", "--x"),
          rangeStartOption: (() => {
            const animation = document.body.animate([], { rangeStart: "entry 10%" });
            return "rangeStart" in animation;
          })(),
          getCurrentTime: typeof ScrollTimeline.prototype.getCurrentTime,
          cssMathSum: typeof CSSMathSum,
          cssPercent: typeof CSS.percent,
        }))()"##,
        true,
    );
    assert_eq!(result["scrollTimeline"], "function", "{result}");
    assert_eq!(result["viewTimeline"], "function", "{result}");
    assert_eq!(result["timelineScope"], false, "{result}");
    assert_eq!(result["rangeStartOption"], false, "{result}");
    assert_eq!(result["getCurrentTime"], "undefined", "{result}");
    assert_eq!(result["cssMathSum"], "undefined", "{result}");
    assert_eq!(result["cssPercent"], "undefined", "{result}");
}

/// Scrolling by user input, which the compositor applies without any script running, moves
/// the animation too.
#[test]
fn pass8c2_scrolltimeline_input_scrolling_advances_the_animation() {
    let harness = LiveServoHarness::start(PAGE);
    harness.eval_js(
        1,
        &script(
            r##"
        document.body.style.height = "3000px";
        const box = document.createElement("div");
        box.id = "box";
        box.className = "box";
        box.style.cssText = "position: fixed; top: 0; left: 0;" +
          "animation: fade linear both; animation-timeline: scroll(root);";
        document.body.appendChild(box);
        await nextFrame();
        window.read = () => ({
          scrollY: window.scrollY,
          range: document.documentElement.scrollHeight - window.innerHeight,
          opacity: opacity(box),
        });
        return true;
        "##,
        ),
        true,
    );
    let read = |request_id: u64| harness.eval_js(request_id, "window.read()", false);
    let initial = read(2);
    assert_close(&initial["scrollY"], 0.0, "initial scroll offset");
    assert_close(&initial["opacity"], 0.0, "initial opacity");

    // The sign convention of the delta is the embedder's, so try both directions.
    let mut request_id = 3;
    let mut scrolled = initial;
    'directions: for delta_y in [-240.0, 240.0] {
        harness.send_input(browser_core::InputEvent::Scroll {
            delta_x: 0.0,
            delta_y,
            x: 400.0,
            y: 300.0,
        });
        for _ in 0..40 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            scrolled = read(request_id);
            request_id += 1;
            if number(&scrolled["scrollY"]) > 0.0 {
                break 'directions;
            }
        }
    }
    let scroll_y = number(&scrolled["scrollY"]);
    assert!(scroll_y > 0.0, "input did not scroll the page: {scrolled}");

    // Let the rendering update that follows the scroll land, then compare. No script has
    // touched the scroll offset or the animation.
    std::thread::sleep(std::time::Duration::from_millis(300));
    let settled = read(request_id);
    let expected = number(&settled["scrollY"]) / number(&settled["range"]);
    assert!(expected > 0.01, "{settled}");
    assert_close(
        &settled["opacity"],
        expected,
        "opacity after input scrolling",
    );
}

#[test]
fn pass8c2_scrolltimeline_animation_lists_and_rendering_changes() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
        // Two animations on one element, the first on a scroll timeline and the second on the
        // document timeline (100000s long, so it stays at its start).
        const { scroller, content, box } = makeScroller(
          "animation: fade linear both, grow 100000s linear both; animation-timeline: scroll(), auto;");
        const width = (element) => parseFloat(getComputedStyle(element).width);
        const samples = {};
        await scrollTo(scroller, 200);
        samples.mixed = [opacity(box), width(box)];
        // Moving the second one to the scroll timeline as well updates it in place.
        box.style.animationTimeline = "scroll(), scroll()";
        await nextFrame();
        samples.bothOnScroll = [opacity(box), width(box)];
        await scrollTo(scroller, 300);
        samples.bothOnScrollAt300 = [opacity(box), width(box)];

        // An element that stops being rendered loses its animations and gets them back.
        box.style.display = "none";
        await nextFrame();
        box.style.display = "";
        await nextFrame();
        samples.shownAgain = [opacity(box), width(box)];

        // The same for an animation created by script.
        const scripted = document.createElement("div");
        scripted.className = "box";
        content.appendChild(scripted);
        const timeline = new ScrollTimeline({ source: scroller });
        const animation = scripted.animate({ opacity: [0, 1] }, { timeline, fill: "both" });
        await nextFrame();
        samples.scripted = opacity(scripted);
        scripted.style.display = "none";
        await nextFrame();
        scripted.style.display = "";
        await nextFrame();
        await nextFrame();
        samples.scriptedShownAgain = opacity(scripted);

        // An animation created by script whose target leaves the document stops, and plays
        // again on request once the target is back.
        scripted.remove();
        await scrollTo(scroller, 100);
        content.appendChild(scripted);
        await nextFrame();
        samples.scriptedReinserted = opacity(scripted);
        animation.play();
        await nextFrame();
        samples.scriptedPlayedAgain = opacity(scripted);

        // Removing the scroller of a running animation makes the timeline inactive.
        const outside = document.createElement("div");
        outside.className = "box";
        document.body.appendChild(outside);
        outside.animate({ opacity: [0, 1] }, { timeline, fill: "both" });
        await nextFrame();
        samples.outside = opacity(outside);
        scroller.remove();
        await nextFrame();
        samples.outsideAfterSourceRemoval = opacity(outside);
        samples.timeAfterSourceRemoval = timeline.currentTime;
        return samples;
        "##,
        ),
        true,
    );
    let pair = |name: &str, expected_opacity: f64, expected_width: f64| {
        assert_close(
            &result[name][0],
            expected_opacity,
            &format!("{name}: opacity"),
        );
        assert_close(&result[name][1], expected_width, &format!("{name}: width"));
    };
    pair("mixed", 0.5, 100.0);
    pair("bothOnScroll", 0.5, 200.0);
    pair("bothOnScrollAt300", 0.75, 250.0);
    pair("shownAgain", 0.75, 250.0);
    assert_close(&result["scripted"], 0.75, "scripted");
    assert_close(&result["scriptedShownAgain"], 0.75, "scripted, shown again");
    assert_close(&result["scriptedReinserted"], 1.0, "scripted, reinserted");
    assert_close(
        &result["scriptedPlayedAgain"],
        0.25,
        "scripted, played again",
    );
    assert_close(&result["outside"], 0.25, "outside of the scroller");
    assert_close(
        &result["outsideAfterSourceRemoval"],
        1.0,
        "source removed: inactive timeline",
    );
    assert_eq!(
        result["timeAfterSourceRemoval"],
        serde_json::Value::Null,
        "{result}"
    );
}
