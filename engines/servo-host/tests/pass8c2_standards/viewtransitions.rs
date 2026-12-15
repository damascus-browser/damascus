//! Pass 8C-2B behavioral integration tests for same-document CSS View Transitions
//! (`css.view_transitions`):
//! - the `::view-transition*` selectors and `view-transition-name`
//! - the lifecycle of `document.startViewTransition()`: when the update callback runs, the order
//!   in which the promises settle, skipping, rejections and failures to capture
//! - the pseudo-element tree: its geometry, the user agent and author styles on it, and its
//!   removal
//! - what is really on screen (macOS): the pixels of the presented frames during a slowed-down
//!   transition are a blend of the old and the new state, and only the new state afterwards
//! - the JS of the `css.view_transitions` probe in `scripts/compat_audit.py`

use crate::common;

use common::LiveServoHarness;

/// A red page with a blue box in it. The transitions of the tests turn the page green.
const PAGE: &str = r#"<!doctype html><html><head><style>
  html, body { margin: 0; }
  body { background: rgb(255, 0, 0); }
  #box { position: absolute; left: 100px; top: 50px; width: 200px; height: 100px; background: rgb(0, 0, 255); }
</style></head><body><div id="box"></div></body></html>"#;

/// JS helpers shared by the tests.
const HELPERS: &str = r#"
    const settled = (promise) => promise.then(
        () => "fulfilled",
        (e) => "rejected:" + (e && e.name ? e.name : String(e)));
    const nextFrame = () => new Promise((resolve) => requestAnimationFrame(() => resolve()));
    const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
    const addStyle = (css) => {
        const style = document.createElement("style");
        style.textContent = css;
        document.head.appendChild(style);
        return style;
    };
    const pseudoStyle = (pseudo) => getComputedStyle(document.documentElement, pseudo);
"#;

fn run(harness: &LiveServoHarness, request_id: u64, body: &str) -> serde_json::Value {
    let script = format!("(async () => {{ {HELPERS} {body} }})()");
    harness.eval_js(request_id, &script, true)
}

fn strings(value: &serde_json::Value) -> Vec<String> {
    value
        .as_array()
        .unwrap_or_else(|| panic!("expected an array, got {value}"))
        .iter()
        .map(|v| v.as_str().expect("string").to_owned())
        .collect()
}

#[test]
fn pass8c2_viewtransitions_pseudo_element_selectors_and_names_parse() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        const supported = (selector) => CSS.supports("selector(" + selector + ")");
        const style = addStyle(`
            ::view-transition { color: red }
            ::view-transition-group(*) { color: red }
            html::view-transition-old(card) { color: red }
            :root::view-transition-new(root):only-child { color: red }
            ::view-transition-group(none) { color: red }
            ::view-transition-old() { color: red }
        `);
        const parsedRules = Array.from(style.sheet.cssRules).map((rule) => rule.selectorText);
        style.remove();

        const box = document.getElementById("box");
        const names = {};
        names.rootDefault = getComputedStyle(document.documentElement).viewTransitionName;
        names.elementDefault = getComputedStyle(box).viewTransitionName;
        box.style.viewTransitionName = "card";
        names.custom = getComputedStyle(box).viewTransitionName;
        box.style.viewTransitionName = "none";
        names.none = getComputedStyle(box).viewTransitionName;
        box.style.viewTransitionName = "";

        return {
            supported: {
                root: supported("::view-transition"),
                group: supported("::view-transition-group(root)"),
                imagePair: supported("::view-transition-image-pair(root)"),
                old: supported("::view-transition-old(root)"),
                new: supported("::view-transition-new(root)"),
                universal: supported("::view-transition-group(*)"),
                custom: supported("html::view-transition-old(my-card)"),
            },
            unsupported: {
                missingArgument: supported("::view-transition-old"),
                emptyArgument: supported("::view-transition-old()"),
                noneName: supported("::view-transition-group(none)"),
                twoNames: supported("::view-transition-group(a b)"),
                stringName: supported("::view-transition-group('a')"),
                rootWithArgument: supported("::view-transition(root)"),
                unknown: supported("::view-transition-nope(root)"),
            },
            parsedRules,
            names,
            nameSupports: {
                ident: CSS.supports("view-transition-name", "card"),
                none: CSS.supports("view-transition-name", "none"),
                number: CSS.supports("view-transition-name", "12"),
                // `match-element` is CSS View Transitions Level 2, which is not implemented.
                matchElement: CSS.supports("view-transition-name", "match-element"),
            },
            inherits: (() => {
                document.body.style.viewTransitionName = "parent";
                const inherited = getComputedStyle(box).viewTransitionName;
                document.body.style.viewTransitionName = "";
                return inherited;
            })(),
        };
        "#,
    );

    for (name, value) in res["supported"].as_object().unwrap() {
        assert_eq!(value, true, "selector `{name}` must parse: {res}");
    }
    for (name, value) in res["unsupported"].as_object().unwrap() {
        assert_eq!(value, false, "selector `{name}` must not parse: {res}");
    }
    assert_eq!(
        strings(&res["parsedRules"]),
        [
            "::view-transition",
            "::view-transition-group(*)",
            "html::view-transition-old(card)",
            ":root::view-transition-new(root):only-child",
        ],
        "{res}"
    );
    assert_eq!(res["names"]["rootDefault"], "root", "{res}");
    assert_eq!(res["names"]["elementDefault"], "none", "{res}");
    assert_eq!(res["names"]["custom"], "card", "{res}");
    assert_eq!(res["names"]["none"], "none", "{res}");
    assert_eq!(res["nameSupports"]["ident"], true, "{res}");
    assert_eq!(res["nameSupports"]["none"], true, "{res}");
    assert_eq!(res["nameSupports"]["number"], false, "{res}");
    assert_eq!(res["nameSupports"]["matchElement"], false, "{res}");
    assert_eq!(
        res["inherits"], "none",
        "view-transition-name is not inherited: {res}"
    );
}

#[test]
fn pass8c2_viewtransitions_lifecycle_callback_timing_and_promise_order() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        const log = [];
        let framesBeforeCallback = 0;
        let counting = true;
        const countFrames = () => {
            if (!counting) return;
            framesBeforeCallback++;
            requestAnimationFrame(countFrames);
        };
        requestAnimationFrame(countFrames);

        let pseudoTreeInCallback = null;
        let backgroundInCallback = null;
        const transition = document.startViewTransition(async () => {
            counting = false;
            log.push("callback");
            backgroundInCallback = getComputedStyle(document.body).backgroundColor;
            pseudoTreeInCallback = pseudoStyle("::view-transition").position;
            document.body.style.background = "rgb(0, 255, 0)";
            await sleep(20);
            log.push("callback settled");
        });
        log.push("startViewTransition returned");
        const isViewTransition = transition instanceof ViewTransition;
        const sameObjects = transition.ready === transition.ready &&
            transition.finished === transition.finished &&
            transition.updateCallbackDone === transition.updateCallbackDone;
        Promise.resolve().then(() => log.push("microtask after start"));

        transition.updateCallbackDone.then(() => log.push("updateCallbackDone"));
        let pseudoTreeAtReady = null;
        transition.ready.then(() => {
            log.push("ready");
            pseudoTreeAtReady = {
                root: pseudoStyle("::view-transition").position,
                group: pseudoStyle("::view-transition-group(root)").position,
                imagePair: pseudoStyle("::view-transition-image-pair(root)").position,
                old: pseudoStyle("::view-transition-old(root)").position,
                new: pseudoStyle("::view-transition-new(root)").position,
                unknownName: pseudoStyle("::view-transition-group(nope)").position,
            };
        });
        const start = performance.now();
        await transition.finished;
        log.push("finished");
        const duration = performance.now() - start;
        await nextFrame();
        return {
            log,
            isViewTransition,
            sameObjects,
            framesBeforeCallback,
            backgroundInCallback,
            pseudoTreeInCallback,
            pseudoTreeAtReady,
            pseudoTreeAfterFinished: pseudoStyle("::view-transition").position,
            duration,
            undefinedResults: [
                await transition.updateCallbackDone,
                await transition.ready,
                await transition.finished,
            ].map((value) => value === undefined),
            skipAfterFinished: (() => { transition.skipTransition(); return "no error"; })(),
        };
        "#,
    );

    assert_eq!(
        strings(&res["log"]),
        [
            "startViewTransition returned",
            "microtask after start",
            "callback",
            "callback settled",
            "updateCallbackDone",
            "ready",
            "finished",
        ],
        "{res}"
    );
    assert_eq!(res["isViewTransition"], true, "{res}");
    assert_eq!(res["sameObjects"], true, "{res}");
    // The callback runs asynchronously, after the frame in which the old state is captured.
    assert!(res["framesBeforeCallback"].as_u64().unwrap() >= 1, "{res}");
    assert_eq!(res["backgroundInCallback"], "rgb(255, 0, 0)", "{res}");
    // There are no pseudo-elements before the new state is captured, nor after the transition.
    assert_eq!(res["pseudoTreeInCallback"], "", "{res}");
    assert_eq!(res["pseudoTreeAfterFinished"], "", "{res}");
    let tree = &res["pseudoTreeAtReady"];
    assert_eq!(tree["root"], "fixed", "{res}");
    assert_eq!(tree["group"], "absolute", "{res}");
    assert_eq!(tree["imagePair"], "absolute", "{res}");
    assert_eq!(tree["old"], "absolute", "{res}");
    assert_eq!(tree["new"], "absolute", "{res}");
    assert_eq!(tree["unknownName"], "", "{res}");
    // The default animations of the user agent stylesheet take a quarter of a second, which is
    // what `finished` waits for.
    let duration = res["duration"].as_f64().unwrap();
    assert!(duration >= 240.0, "finished after {duration} ms: {res}");
    assert_eq!(
        res["undefinedResults"],
        serde_json::json!([true, true, true]),
        "{res}"
    );
    assert_eq!(res["skipAfterFinished"], "no error", "{res}");
}

#[test]
fn pass8c2_viewtransitions_without_callback_and_with_sync_callback() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        const none = document.startViewTransition();
        const noneResults = [
            await settled(none.updateCallbackDone),
            await settled(none.ready),
            await settled(none.finished),
        ];

        let thisValue = "unset";
        let argumentCount = -1;
        const sync = document.startViewTransition(function () {
            thisValue = this === undefined ? "undefined" : typeof this;
            argumentCount = arguments.length;
            return 42;
        });
        const syncResults = [
            await settled(sync.updateCallbackDone),
            await settled(sync.ready),
            await settled(sync.finished),
        ];
        return { noneResults, syncResults, thisValue, argumentCount };
        "#,
    );
    let fulfilled = serde_json::json!(["fulfilled", "fulfilled", "fulfilled"]);
    assert_eq!(res["noneResults"], fulfilled, "{res}");
    assert_eq!(res["syncResults"], fulfilled, "{res}");
    assert_eq!(res["argumentCount"], 0, "{res}");
}

#[test]
fn pass8c2_viewtransitions_skip_transition_before_and_during_animation() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        addStyle("::view-transition-group(*) { animation-duration: 20s }");

        // Skipped before the old state is captured: the callback still runs.
        let earlyCallbackRan = false;
        const early = document.startViewTransition(() => { earlyCallbackRan = true; });
        early.skipTransition();
        early.skipTransition();
        const earlyResults = [
            await settled(early.updateCallbackDone),
            await settled(early.ready),
            await settled(early.finished),
        ];
        const pseudoTreeAfterEarlySkip = pseudoStyle("::view-transition").position;

        // Skipped while animating: the pseudo-elements go away at once, and `finished`
        // fulfills long before the 20 seconds of the animations.
        const late = document.startViewTransition(() => {
            document.body.style.background = "rgb(0, 255, 0)";
        });
        await late.ready;
        await nextFrame();
        const pseudoTreeBeforeLateSkip = pseudoStyle("::view-transition-new(root)").position;
        const start = performance.now();
        late.skipTransition();
        const pseudoTreeAfterLateSkip = pseudoStyle("::view-transition-new(root)").position;
        const lateResults = [
            await settled(late.updateCallbackDone),
            await settled(late.ready),
            await settled(late.finished),
        ];
        return {
            earlyCallbackRan,
            earlyResults,
            pseudoTreeAfterEarlySkip,
            pseudoTreeBeforeLateSkip,
            pseudoTreeAfterLateSkip,
            lateResults,
            lateSkipDuration: performance.now() - start,
            background: getComputedStyle(document.body).backgroundColor,
        };
        "#,
    );
    assert_eq!(res["earlyCallbackRan"], true, "{res}");
    assert_eq!(
        res["earlyResults"],
        serde_json::json!(["fulfilled", "rejected:AbortError", "fulfilled"]),
        "{res}"
    );
    assert_eq!(res["pseudoTreeAfterEarlySkip"], "", "{res}");
    assert_eq!(res["pseudoTreeBeforeLateSkip"], "absolute", "{res}");
    assert_eq!(res["pseudoTreeAfterLateSkip"], "", "{res}");
    assert_eq!(
        res["lateResults"],
        serde_json::json!(["fulfilled", "fulfilled", "fulfilled"]),
        "{res}"
    );
    assert!(res["lateSkipDuration"].as_f64().unwrap() < 5000.0, "{res}");
    assert_eq!(res["background"], "rgb(0, 255, 0)", "{res}");
}

#[test]
fn pass8c2_viewtransitions_rejected_and_throwing_callbacks_skip_the_transition() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        const unhandled = [];
        addEventListener("unhandledrejection", (event) => {
            unhandled.push(String(event.reason && event.reason.message));
            event.preventDefault();
        });
        const reasonOf = (promise) => promise.then(() => "fulfilled", (e) => e);

        const rejectionReason = new Error("rejected by the callback");
        const rejected = document.startViewTransition(() => Promise.reject(rejectionReason));
        const rejectedReasons = [
            await reasonOf(rejected.updateCallbackDone),
            await reasonOf(rejected.ready),
            await reasonOf(rejected.finished),
        ].map((reason) => reason === rejectionReason);

        const thrownReason = new TypeError("thrown by the callback");
        const thrown = document.startViewTransition(() => { throw thrownReason; });
        const thrownReasons = [
            await reasonOf(thrown.updateCallbackDone),
            await reasonOf(thrown.ready),
            await reasonOf(thrown.finished),
        ].map((reason) => reason === thrownReason);

        // The document renders again after a transition whose callback failed.
        const after = document.startViewTransition(() => {});
        const afterResults = [await settled(after.ready), await settled(after.finished)];
        await sleep(50);
        return {
            rejectedReasons,
            thrownReasons,
            afterResults,
            unhandled,
            pseudoTree: pseudoStyle("::view-transition").position,
        };
        "#,
    );
    assert_eq!(
        res["rejectedReasons"],
        serde_json::json!([true, true, true]),
        "{res}"
    );
    assert_eq!(
        res["thrownReasons"],
        serde_json::json!([true, true, true]),
        "{res}"
    );
    assert_eq!(
        res["afterResults"],
        serde_json::json!(["fulfilled", "fulfilled"]),
        "{res}"
    );
    assert_eq!(res["pseudoTree"], "", "{res}");
}

#[test]
fn pass8c2_viewtransitions_new_transition_aborts_the_active_one() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        addStyle("::view-transition-group(*) { animation-duration: 20s }");
        const log = [];

        // Two transitions in a row: the first one is skipped before it captures anything,
        // and both callbacks run, in order.
        const first = document.startViewTransition(() => { log.push("first callback"); });
        const second = document.startViewTransition(() => { log.push("second callback"); });
        const firstResults = [
            await settled(first.updateCallbackDone),
            await settled(first.ready),
            await settled(first.finished),
        ];
        await second.ready;
        log.push("second ready");

        // A transition that starts while another one is animating ends that one.
        const third = document.startViewTransition(() => { log.push("third callback"); });
        const secondResults = [await settled(second.ready), await settled(second.finished)];
        await third.ready;
        log.push("third ready");
        const groupDuringThird = pseudoStyle("::view-transition-group(root)").animationDuration;
        third.skipTransition();
        await third.finished;
        return { log, firstResults, secondResults, groupDuringThird };
        "#,
    );
    assert_eq!(
        strings(&res["log"]),
        [
            "first callback",
            "second callback",
            "second ready",
            "third callback",
            "third ready"
        ],
        "{res}"
    );
    assert_eq!(
        res["firstResults"],
        serde_json::json!(["fulfilled", "rejected:AbortError", "fulfilled"]),
        "{res}"
    );
    assert_eq!(
        res["secondResults"],
        serde_json::json!(["fulfilled", "fulfilled"]),
        "{res}"
    );
    assert_eq!(res["groupDuringThird"], "20s", "{res}");
}

#[test]
fn pass8c2_viewtransitions_duplicate_names_fail_the_capture() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        const box = document.getElementById("box");
        const other = document.createElement("div");
        other.style.cssText = "width: 10px; height: 10px; view-transition-name: twin";
        document.body.appendChild(other);

        // Two elements with one name in the old state.
        box.style.viewTransitionName = "twin";
        let oldCallbackRan = false;
        const oldDuplicate = document.startViewTransition(() => { oldCallbackRan = true; });
        const oldResults = [
            await settled(oldDuplicate.updateCallbackDone),
            await settled(oldDuplicate.ready),
            await settled(oldDuplicate.finished),
        ];

        // Two elements with one name in the new state only.
        box.style.viewTransitionName = "";
        const newDuplicate = document.startViewTransition(() => {
            box.style.viewTransitionName = "twin";
        });
        const newResults = [
            await settled(newDuplicate.updateCallbackDone),
            await settled(newDuplicate.ready),
            await settled(newDuplicate.finished),
        ];

        // An element that is not rendered does not count.
        other.style.display = "none";
        const hidden = document.startViewTransition(() => {});
        const hiddenResults = [await settled(hidden.ready)];
        const groups = {
            twin: pseudoStyle("::view-transition-group(twin)").position,
            root: pseudoStyle("::view-transition-group(root)").position,
        };
        hidden.skipTransition();
        return { oldCallbackRan, oldResults, newResults, hiddenResults, groups };
        "#,
    );
    assert_eq!(res["oldCallbackRan"], true, "{res}");
    assert_eq!(
        res["oldResults"],
        serde_json::json!(["fulfilled", "rejected:InvalidStateError", "fulfilled"]),
        "{res}"
    );
    assert_eq!(
        res["newResults"],
        serde_json::json!(["fulfilled", "rejected:InvalidStateError", "fulfilled"]),
        "{res}"
    );
    assert_eq!(
        res["hiddenResults"],
        serde_json::json!(["fulfilled"]),
        "{res}"
    );
    assert_eq!(res["groups"]["twin"], "absolute", "{res}");
    assert_eq!(res["groups"]["root"], "absolute", "{res}");
}

#[test]
fn pass8c2_viewtransitions_pseudo_tree_geometry_and_default_styles() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        addStyle(`
            ::view-transition-group(*) { animation-duration: 20s; animation-timing-function: linear }
            #box { view-transition-name: card }
        `);
        const box = document.getElementById("box");
        const entering = document.createElement("div");
        entering.style.cssText =
            "position: absolute; left: 10px; top: 400px; width: 30px; height: 40px; view-transition-name: entering";
        const transition = document.startViewTransition(() => {
            box.style.left = "500px";
            box.style.width = "100px";
            document.body.appendChild(entering);
        });
        await transition.ready;
        await nextFrame();
        await nextFrame();

        const read = (pseudo) => {
            const style = pseudoStyle(pseudo);
            return {
                position: style.position,
                width: style.width,
                height: style.height,
                transform: style.transform,
                animationName: style.animationName,
                animationDuration: style.animationDuration,
                animationFillMode: style.animationFillMode,
                animationTimingFunction: style.animationTimingFunction,
                isolation: style.isolation,
                opacity: style.opacity,
                mixBlendMode: style.mixBlendMode,
            };
        };
        const result = {
            root: read("::view-transition"),
            rootGroup: read("::view-transition-group(root)"),
            rootImagePair: read("::view-transition-image-pair(root)"),
            rootOld: read("::view-transition-old(root)"),
            rootNew: read("::view-transition-new(root)"),
            cardGroup: read("::view-transition-group(card)"),
            cardOld: read("::view-transition-old(card)"),
            cardNew: read("::view-transition-new(card)"),
            enteringGroup: read("::view-transition-group(entering)"),
            enteringOld: read("::view-transition-old(entering)"),
            enteringNew: read("::view-transition-new(entering)"),
            viewport: [innerWidth, innerHeight],
        };
        transition.skipTransition();
        await transition.finished;
        result.afterSkip = read("::view-transition-group(card)").position;
        return result;
        "#,
    );

    let matrix = |value: &serde_json::Value| -> Vec<f64> {
        let text = value.as_str().unwrap();
        let inner = text
            .trim_start_matches("matrix3d(")
            .trim_start_matches("matrix(")
            .trim_end_matches(')');
        inner
            .split(',')
            .map(|n| n.trim().parse().unwrap())
            .collect()
    };
    let px = |value: &serde_json::Value| -> f64 {
        value
            .as_str()
            .unwrap()
            .trim_end_matches("px")
            .parse()
            .unwrap()
    };

    // The root: as large as the snapshot containing block, and not moving.
    assert_eq!(res["root"]["position"], "fixed", "{res}");
    assert_eq!(res["root"]["width"], "800px", "{res}");
    assert_eq!(res["root"]["height"], "600px", "{res}");
    let root_group = &res["rootGroup"];
    assert_eq!(root_group["width"], "800px", "{res}");
    assert_eq!(root_group["height"], "600px", "{res}");
    assert_eq!(
        root_group["animationName"], "-ua-view-transition-group-anim-root",
        "{res}"
    );
    assert_eq!(root_group["animationDuration"], "20s", "{res}");
    assert_eq!(root_group["animationFillMode"], "both", "{res}");
    assert_eq!(res["rootImagePair"]["isolation"], "isolate", "{res}");
    // The images inherit the timing of their group.
    assert_eq!(res["rootOld"]["animationDuration"], "20s", "{res}");
    assert_eq!(res["rootOld"]["animationTimingFunction"], "linear", "{res}");
    assert_eq!(
        res["rootOld"]["animationName"],
        "-ua-view-transition-fade-out, -ua-mix-blend-mode-plus-lighter",
        "{res}"
    );
    assert_eq!(
        res["rootNew"]["animationName"],
        "-ua-view-transition-fade-in, -ua-mix-blend-mode-plus-lighter",
        "{res}"
    );
    // The images are replaced elements, as large as the snapshot containing block.
    assert_eq!(res["rootOld"]["width"], "800px", "{res}");
    assert_eq!(res["rootOld"]["height"], "600px", "{res}");
    assert_eq!(res["rootNew"]["width"], "800px", "{res}");
    assert_eq!(res["rootNew"]["height"], "600px", "{res}");
    // The cross-fade is under way.
    let old_opacity: f64 = res["rootOld"]["opacity"].as_str().unwrap().parse().unwrap();
    let new_opacity: f64 = res["rootNew"]["opacity"].as_str().unwrap().parse().unwrap();
    assert!(old_opacity < 1.0 && old_opacity > 0.9, "{res}");
    assert!(new_opacity > 0.0 && new_opacity < 0.1, "{res}");

    // The card: its group animates from the old border box (200x100 at 100,50) to the new one
    // (100x100 at 500,50), and is still close to the old one.
    let card_group = &res["cardGroup"];
    assert_eq!(
        card_group["animationName"], "-ua-view-transition-group-anim-card",
        "{res}"
    );
    let width = px(&card_group["width"]);
    assert!(width < 200.0 && width > 190.0, "width {width}: {res}");
    assert_eq!(card_group["height"], "100px", "{res}");
    let transform = matrix(&card_group["transform"]);
    let (tx, ty) = match transform.len() {
        6 => (transform[4], transform[5]),
        16 => (transform[12], transform[13]),
        _ => panic!("unexpected transform: {res}"),
    };
    assert!(tx > 100.0 && tx < 120.0, "x translation {tx}: {res}");
    assert!((ty - 50.0).abs() < 0.01, "y translation {ty}: {res}");
    // The old image is as wide as its group, and keeps the aspect ratio of what was captured
    // (200x100). The new image does the same with the aspect ratio of the new box (100x100).
    let old_width = px(&res["cardOld"]["width"]);
    let old_height = px(&res["cardOld"]["height"]);
    assert!(
        (old_width - width).abs() < 1.0,
        "old image width {old_width}: {res}"
    );
    assert!(
        (old_height - old_width / 2.0).abs() < 0.5,
        "old image height {old_height}: {res}"
    );
    let new_width = px(&res["cardNew"]["width"]);
    let new_height = px(&res["cardNew"]["height"]);
    assert!(
        (new_width - width).abs() < 1.0,
        "new image width {new_width}: {res}"
    );
    assert!(
        (new_height - new_width).abs() < 0.5,
        "new image height {new_height}: {res}"
    );
    assert_eq!(res["cardNew"]["position"], "absolute", "{res}");

    // An element that is only in the new state: a group at its place, with only a new image
    // that fades in.
    let entering_group = &res["enteringGroup"];
    assert_eq!(entering_group["width"], "30px", "{res}");
    assert_eq!(entering_group["height"], "40px", "{res}");
    assert_eq!(entering_group["animationName"], "none", "{res}");
    let transform = matrix(&entering_group["transform"]);
    let (tx, ty) = match transform.len() {
        6 => (transform[4], transform[5]),
        16 => (transform[12], transform[13]),
        _ => panic!("unexpected transform: {res}"),
    };
    assert_eq!((tx, ty), (10.0, 400.0), "{res}");
    assert_eq!(res["enteringOld"]["position"], "", "{res}");
    assert_eq!(
        res["enteringNew"]["animationName"], "-ua-view-transition-fade-in",
        "{res}"
    );
    assert_eq!(res["enteringNew"]["width"], "30px", "{res}");
    assert_eq!(res["enteringNew"]["height"], "40px", "{res}");

    assert_eq!(res["afterSkip"], "", "{res}");
}

#[test]
fn pass8c2_viewtransitions_author_styles_override_the_dynamic_styles() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        addStyle(`
            @keyframes slide { from { translate: 0 0 } to { translate: 100px 0 } }
            ::view-transition-old(root) { animation: 150ms linear both slide; }
            ::view-transition-new(root) { animation: none; opacity: 0.5; }
            ::view-transition-group(root) { animation-duration: 150ms; z-index: 7; }
            ::view-transition-image-pair(*) { isolation: auto; }
        `);
        const transition = document.startViewTransition(() => {});
        await transition.ready;
        const start = performance.now();
        await nextFrame();
        const styles = {
            oldAnimationName: pseudoStyle("::view-transition-old(root)").animationName,
            newAnimationName: pseudoStyle("::view-transition-new(root)").animationName,
            newOpacity: pseudoStyle("::view-transition-new(root)").opacity,
            groupZIndex: pseudoStyle("::view-transition-group(root)").zIndex,
            imagePairIsolation: pseudoStyle("::view-transition-image-pair(root)").isolation,
        };
        await transition.finished;
        return { styles, duration: performance.now() - start };
        "#,
    );
    let styles = &res["styles"];
    assert_eq!(styles["oldAnimationName"], "slide", "{res}");
    assert_eq!(styles["newAnimationName"], "none", "{res}");
    assert_eq!(styles["newOpacity"], "0.5", "{res}");
    assert_eq!(styles["groupZIndex"], "7", "{res}");
    assert_eq!(styles["imagePairIsolation"], "auto", "{res}");
    // The transition lasts as long as the author's animations: 150 ms, not 250 ms.
    let duration = res["duration"].as_f64().unwrap();
    assert!(
        (100.0..240.0).contains(&duration),
        "finished after {duration} ms: {res}"
    );
}

#[test]
fn pass8c2_viewtransitions_no_animations_finishes_in_the_next_frame() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        addStyle(`
            ::view-transition-group(*),
            ::view-transition-old(*),
            ::view-transition-new(*) { animation: none !important; }
        `);
        const transition = document.startViewTransition(() => {});
        await transition.ready;
        const start = performance.now();
        await transition.finished;
        return { duration: performance.now() - start };
        "#,
    );
    assert!(res["duration"].as_f64().unwrap() < 200.0, "{res}");
}

/// The exact JS of the `css.view_transitions` probe in `scripts/compat_audit.py`.
#[test]
fn pass8c2_viewtransitions_compat_audit_probe_passes() {
    let harness = LiveServoHarness::start(PAGE);
    let res = harness.eval_js(
        1,
        r#"(async () => {
        const pass = (detail) => ({ status: "pass", detail });
        const partial = (detail) => ({ status: "partial", detail });
        const fail = (detail) => ({ status: "fail", detail });
        const probe = async () => {
        if (typeof document.startViewTransition !== "function") return fail("missing");
        const hasPseudo = !!(window.CSS && CSS.supports("selector(::view-transition-old(root))"));
        const marker = document.createElement("div");
        marker.textContent = "before";
        document.body.appendChild(marker);
        try {
          let cbRan = false;
          const vt = document.startViewTransition(() => {
            cbRan = true;
            marker.textContent = "after";
          });
          const promisesOk = !!(
            vt &&
            vt.updateCallbackDone && typeof vt.updateCallbackDone.then === "function" &&
            vt.ready && typeof vt.ready.then === "function" &&
            vt.finished && typeof vt.finished.then === "function"
          );
          if (!promisesOk) return fail("ViewTransition missing lifecycle Promises");
          vt.ready.catch(() => {});
          vt.finished.catch(() => {});
          await Promise.race([
            vt.updateCallbackDone.catch(() => {}),
            new Promise((r) => setTimeout(r, 300)),
          ]);
          // Once the transition is ready its pseudo-element tree is there, with the old
          // image fading out. A transition that is skipped before that has no tree to show.
          const ready = await Promise.race([
            vt.ready.then(() => true, () => false),
            new Promise((r) => setTimeout(() => r(false), 1000)),
          ]);
          let hasTree = null;
          if (ready) {
            try {
              hasTree = /fade-out/.test(getComputedStyle(
                document.documentElement, "::view-transition-old(root)").animationName);
            } catch (_) { hasTree = false; }
          }
          try { if (typeof vt.skipTransition === "function") vt.skipTransition(); } catch (_) {}
          const mutated = cbRan && marker.textContent === "after";
          if (mutated && hasPseudo && hasTree === false)
            return partial("lifecycle ok but no ::view-transition-old(root) pseudo-element after ready");
          if (mutated && hasPseudo) return pass("startViewTransition lifecycle + ::view-transition-old(root) ok");
          if (mutated) return partial("JS lifecycle ok but ::view-transition-old(root) pseudo-element unsupported");
          return fail("startViewTransition callback did not execute");
        } finally { marker.remove(); }
        };
        return await probe();
        })()"#,
        true,
    );
    assert_eq!(res["status"], "pass", "{res}");
}

#[cfg(target_os = "macos")]
mod pixels {
    //! What a view transition really puts on screen: these tests read the pixels of the frames
    //! that `servo-host` presents to the shell.

    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::{Child, Command};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use browser_core::{ContainerId, EngineKind, ResolvedTheme, TabId, ViewportSize};
    use browser_ipc::mach_surface::MachSurfaceReceiver;
    use browser_ipc::{EngineControlServer, EngineToShell, ShellToEngine};

    use super::HELPERS;

    type Rgb = [u8; 3];

    /// The colors of the watched points in one presented frame.
    #[derive(Clone, Debug)]
    struct Frame {
        at: Instant,
        colors: Vec<Rgb>,
    }

    /// A live `servo-host` like `common::LiveServoHarness`, which also records the color of a
    /// few points (in CSS pixels, from the top left of the viewport) of every frame that the
    /// engine presents.
    struct PixelHarness {
        shell: browser_ipc::ShellControlChannel,
        tab_id: TabId,
        child: Child,
        stop: Arc<AtomicBool>,
        threads: Vec<thread::JoinHandle<()>>,
        frames: Arc<Mutex<Vec<Frame>>>,
    }

    impl PixelHarness {
        fn start(html: &'static str, points: &'static [(usize, usize)]) -> Self {
            let stop = Arc::new(AtomicBool::new(false));
            let mut threads = Vec::new();

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let url = format!(
                "http://127.0.0.1:{}/",
                listener.local_addr().unwrap().port()
            );
            let stop_flag = Arc::clone(&stop);
            threads.push(thread::spawn(move || {
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut sock, _)) => {
                            let _ = sock.set_nonblocking(false);
                            let mut buf = [0u8; 4096];
                            let _ = sock.read(&mut buf);
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                html.len(),
                                html
                            );
                            let _ = sock.write_all(resp.as_bytes());
                        },
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        },
                        Err(_) => break,
                    }
                }
            }));

            let control_server = EngineControlServer::bind().unwrap();
            let surface_receiver = MachSurfaceReceiver::bind().unwrap();
            let child = Command::new(env!("CARGO_BIN_EXE_servo-host"))
                .arg("--control-server")
                .arg(control_server.server_name())
                .arg("--ephemeral")
                .arg("--mute-audio")
                .arg("--surface-server")
                .arg(surface_receiver.service_name())
                .env("GST_PLUGIN_FEATURE_RANK", "osxaudiosink:NONE,fakesink:MAX")
                .env("GST_AUDIO_SINK", "fakesink")
                .env("RUST_BROWSER_MUTE_AUDIO", "1")
                .env("ORC_CODE", "backup")
                .spawn()
                .expect("spawn servo-host");

            let frames = Arc::new(Mutex::new(Vec::new()));
            let stop_flag = Arc::clone(&stop);
            let recorded = Arc::clone(&frames);
            threads.push(thread::spawn(move || {
                while !stop_flag.load(Ordering::Acquire) {
                    let Ok(Some(frame)) =
                        surface_receiver.recv_timeout(Some(Duration::from_millis(25)))
                    else {
                        continue;
                    };
                    let scale = f64::from(frame.meta.scale_factor);
                    let y_flipped = frame.meta.y_flipped;
                    let height = frame.surface.height();
                    let colors = frame.surface.with_locked_pixels(|pixels, stride| {
                        points
                            .iter()
                            .map(|&(x, y)| {
                                let x = (x as f64 * scale) as usize;
                                let mut y = (y as f64 * scale) as usize;
                                if y_flipped {
                                    y = height - 1 - y;
                                }
                                // The surfaces are BGRA.
                                let offset = y * stride + x * 4;
                                [pixels[offset + 2], pixels[offset + 1], pixels[offset]]
                            })
                            .collect::<Vec<Rgb>>()
                    });
                    if let Ok(colors) = colors {
                        recorded.lock().unwrap().push(Frame {
                            at: Instant::now(),
                            colors,
                        });
                    }
                }
            }));

            let shell = control_server.accept().expect("accept servo-host");
            match shell.rx.recv().unwrap() {
                EngineToShell::Ready {
                    engine: EngineKind::Servo,
                    ..
                } => {}
                other => panic!("expected Ready(Servo), got {other:?}"),
            }
            let tab_id = TabId::new();
            shell
                .tx
                .send(ShellToEngine::Init {
                    tab_id,
                    container_id: ContainerId::default(),
                    viewport: ViewportSize::new(800, 600, 1.0),
                    initial_url: url.clone(),
                    theme: ResolvedTheme::Light,
                })
                .unwrap();

            let deadline = Instant::now() + Duration::from_secs(20);
            let mut loaded = false;
            while Instant::now() < deadline {
                match shell.rx.try_recv() {
                    Ok(EngineToShell::NavigationChanged { tab_id: tid, nav })
                        if tid == tab_id && nav.url.starts_with(&url) && !nav.is_loading =>
                    {
                        loaded = true;
                        break;
                    }
                    Ok(_) => {}
                    Err(ipc_channel::TryRecvError::Empty) => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(e) => panic!("ipc error waiting for initial load: {e:?}"),
                }
            }
            assert!(loaded, "initial test page failed to load in time");

            Self {
                shell,
                tab_id,
                child,
                stop,
                threads,
                frames,
            }
        }

        fn run(&self, request_id: u64, body: &str) -> serde_json::Value {
            let script = format!("(async () => {{ {HELPERS} {body} }})()");
            self.shell
                .tx
                .send(ShellToEngine::EvalJs {
                    request_id,
                    tab_id: self.tab_id,
                    script,
                    await_promise: true,
                })
                .expect("send EvalJs");
            let deadline = Instant::now() + Duration::from_secs(30);
            while Instant::now() < deadline {
                match self.shell.rx.try_recv() {
                    Ok(EngineToShell::JsEvalResult {
                        request_id: rid,
                        tab_id: tid,
                        value_json,
                    }) if rid == request_id && tid == self.tab_id => {
                        let raw = value_json.unwrap_or_else(|err| panic!("EvalJs failed: {err}"));
                        return serde_json::from_str(&raw)
                            .unwrap_or_else(|e| panic!("invalid JSON `{raw}`: {e}"));
                    }
                    Ok(_) => {}
                    Err(ipc_channel::TryRecvError::Empty) => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => panic!("ipc error waiting for EvalJs: {e:?}"),
                }
            }
            panic!("EvalJs request {request_id} timed out");
        }

        /// The frames presented so far.
        fn frames(&self) -> Vec<Frame> {
            self.frames.lock().unwrap().clone()
        }

        /// The colors of the watched points in the last presented frame, once a frame was
        /// presented after now and nothing else was for a little while.
        fn settled_colors(&self) -> Vec<Rgb> {
            let deadline = Instant::now() + Duration::from_secs(10);
            let start = Instant::now();
            loop {
                thread::sleep(Duration::from_millis(150));
                let frames = self.frames.lock().unwrap();
                if let Some(last) = frames.last() {
                    let quiet = last.at.elapsed() >= Duration::from_millis(140);
                    if quiet && (last.at >= start || start.elapsed() >= Duration::from_secs(1)) {
                        return last.colors.clone();
                    }
                }
                assert!(
                    Instant::now() < deadline,
                    "the page never stopped presenting frames"
                );
            }
        }
    }

    impl Drop for PixelHarness {
        fn drop(&mut self) {
            let _ = self.shell.tx.send(ShellToEngine::Shutdown);
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.stop.store(true, Ordering::Release);
            for handle in self.threads.drain(..) {
                let _ = handle.join();
            }
        }
    }

    fn close(a: Rgb, b: Rgb, tolerance: i32) -> bool {
        a.iter()
            .zip(b.iter())
            .all(|(a, b)| (i32::from(*a) - i32::from(*b)).abs() <= tolerance)
    }

    const RED: Rgb = [255, 0, 0];
    const GREEN: Rgb = [0, 255, 0];
    const BLUE: Rgb = [0, 0, 255];

    /// A red page that a transition turns green, slowly.
    const CROSSFADE_PAGE: &str = r#"<!doctype html><html><head><style>
      html, body { margin: 0; }
      body { background: rgb(255, 0, 0); }
      ::view-transition-group(root) { animation-duration: 1.6s; animation-timing-function: linear; }
    </style></head><body></body></html>"#;

    #[test]
    fn pass8c2_viewtransitions_root_crossfade_blends_old_and_new_pixels() {
        // The middle of the viewport, and a point near one of its corners.
        let harness = PixelHarness::start(CROSSFADE_PAGE, &[(400, 300), (20, 580)]);
        assert_eq!(
            harness.settled_colors(),
            [RED, RED],
            "the page starts out red"
        );

        let before_transition = harness.frames().len();
        let res = harness.run(
            1,
            r#"
            const transition = document.startViewTransition(() => {
                document.body.style.background = "rgb(0, 255, 0)";
            });
            await transition.ready;
            const start = performance.now();
            await transition.finished;
            return { duration: performance.now() - start };
            "#,
        );
        assert!(res["duration"].as_f64().unwrap() >= 1500.0, "{res}");
        let transition_frames = harness.frames()[before_transition..].to_vec();
        assert_eq!(
            harness.settled_colors(),
            [GREEN, GREEN],
            "only the new state remains"
        );

        // During the transition the presented pixels are neither the old nor the new state, but
        // a blend of both that moves from the one to the other.
        let blends: Vec<Rgb> = transition_frames
            .iter()
            .map(|frame| frame.colors[0])
            .filter(|color| {
                (40..=215).contains(&color[0]) && (40..=215).contains(&color[1]) && color[2] < 40
            })
            .collect();
        assert!(
            blends.len() >= 5,
            "expected many frames with a blend of red and green, got {blends:?} in {:?}",
            transition_frames
                .iter()
                .map(|frame| frame.colors[0])
                .collect::<Vec<_>>()
        );
        // `mix-blend-mode: plus-lighter` on both images: the old image at opacity (1 - t) plus the
        // new one at opacity t. With plain source-over blending the sum would dip.
        for color in &blends {
            let sum = i32::from(color[0]) + i32::from(color[1]);
            assert!(
                (sum - 255).abs() <= 12,
                "red + green of {color:?} must be 255: {blends:?}"
            );
        }
        // The red of the old state only ever fades out, and the green of the new one fades in.
        let reds: Vec<u8> = transition_frames
            .iter()
            .map(|frame| frame.colors[0][0])
            .collect();
        let greens: Vec<u8> = transition_frames
            .iter()
            .map(|frame| frame.colors[0][1])
            .collect();
        assert!(
            reds.windows(2)
                .all(|pair| pair[1] <= pair[0].saturating_add(2)),
            "{reds:?}"
        );
        assert!(
            greens
                .windows(2)
                .all(|pair| pair[0] <= pair[1].saturating_add(2)),
            "{greens:?}"
        );
        // The whole snapshot containing block is covered, not only the middle of it.
        for frame in &transition_frames {
            assert!(
                close(frame.colors[0], frame.colors[1], 3),
                "both points blend alike: {:?}",
                frame.colors
            );
        }
        // No frame shows the new state before the cross-fade starts: the first frames after the
        // callback ran are still (almost) the old image.
        let first_changed = transition_frames
            .iter()
            .map(|frame| frame.colors[0])
            .find(|color| !close(*color, RED, 0))
            .expect("some frame differs from the old state");
        assert!(
            first_changed[0] > 200,
            "the first frame that differs from the old state is {first_changed:?}"
        );
    }

    /// A red page with a blue box that a transition moves to the right, slowly.
    const MOVE_PAGE: &str = r#"<!doctype html><html><head><style>
      html, body { margin: 0; }
      body { background: rgb(255, 0, 0); }
      #box {
        position: absolute; left: 100px; top: 100px; width: 100px; height: 100px;
        background: rgb(0, 0, 255); view-transition-name: box;
      }
      ::view-transition-group(*) { animation-duration: 1.6s; animation-timing-function: linear; }
    </style></head><body><div id="box"></div></body></html>"#;

    #[test]
    fn pass8c2_viewtransitions_named_group_moves_the_captured_element() {
        // The middle of the box before, half way, and after.
        let harness = PixelHarness::start(MOVE_PAGE, &[(150, 150), (350, 150), (550, 150)]);
        assert_eq!(harness.settled_colors(), [BLUE, RED, RED]);

        let before_transition = harness.frames().len();
        let res = harness.run(
            1,
            r#"
            const transition = document.startViewTransition(() => {
                document.getElementById("box").style.left = "500px";
            });
            await transition.finished;
            return { left: document.getElementById("box").getBoundingClientRect().left };
            "#,
        );
        assert_eq!(res["left"], 500.0, "{res}");
        let transition_frames = harness.frames()[before_transition..].to_vec();
        assert_eq!(harness.settled_colors(), [RED, RED, BLUE]);

        // The box is neither at its old nor at its new place half way through: its group carries
        // its image from the one to the other, across the point in between. The root is red in
        // both states, so the rest stays red throughout.
        let in_between: Vec<&Frame> = transition_frames
            .iter()
            .filter(|frame| close(frame.colors[1], BLUE, 6))
            .collect();
        assert!(
            in_between.len() >= 3,
            "the box passes the point half way: {:?}",
            transition_frames
                .iter()
                .map(|frame| frame.colors.clone())
                .collect::<Vec<_>>()
        );
        for frame in &in_between {
            assert!(
                close(frame.colors[0], RED, 6),
                "the box left its old place: {:?}",
                frame.colors
            );
            assert!(
                close(frame.colors[2], RED, 6),
                "the box is not there yet: {:?}",
                frame.colors
            );
        }
        // Blue leaves the first point before it reaches the last one.
        let left_at = transition_frames
            .iter()
            .position(|frame| close(frame.colors[0], RED, 6))
            .expect("the box leaves its old place");
        let arrived_at = transition_frames
            .iter()
            .position(|frame| close(frame.colors[2], BLUE, 6))
            .expect("the box arrives at its new place");
        assert!(
            left_at < arrived_at,
            "left at frame {left_at}, arrived at frame {arrived_at}"
        );
        // Never any color but those of the page: the images are not stretched or misplaced.
        for frame in &transition_frames {
            for color in &frame.colors {
                assert!(
                    close(*color, RED, 6) || close(*color, BLUE, 6),
                    "unexpected color {color:?} in {:?}",
                    frame.colors
                );
            }
        }
    }

    #[test]
    fn pass8c2_viewtransitions_old_snapshot_is_frozen_and_new_image_is_live() {
        let harness = PixelHarness::start(CROSSFADE_PAGE, &[(400, 300)]);
        assert_eq!(harness.settled_colors(), [RED]);

        // Hold the cross-fade half way: both images at half opacity.
        let res = harness.run(
            1,
            r#"
            addStyle(`
                ::view-transition-old(root), ::view-transition-new(root) {
                    animation-delay: -0.8s; animation-play-state: paused;
                }
            `);
            window.transition = document.startViewTransition(() => {
                document.body.style.background = "rgb(0, 255, 0)";
            });
            await window.transition.ready;
            await nextFrame();
            return {
                oldOpacity: pseudoStyle("::view-transition-old(root)").opacity,
                newOpacity: pseudoStyle("::view-transition-new(root)").opacity,
            };
            "#,
        );
        assert_eq!(res["oldOpacity"], "0.5", "{res}");
        assert_eq!(res["newOpacity"], "0.5", "{res}");
        let half_way = harness.settled_colors()[0];
        assert!(
            close(half_way, [128, 128, 0], 10),
            "half red, half green: {half_way:?}"
        );

        // A change of the page shows up in the new image, and the old image stays what it was.
        harness.run(
            2,
            r#"document.body.style.background = "rgb(0, 0, 255)"; return {};"#,
        );
        let changed = harness.settled_colors()[0];
        assert!(
            close(changed, [128, 0, 128], 10),
            "half red, half blue: {changed:?}"
        );

        // A paused animation keeps the transition going until it is skipped.
        let res = harness.run(
            3,
            r#"
            const stillThere = pseudoStyle("::view-transition-old(root)").animationPlayState;
            window.transition.skipTransition();
            await window.transition.finished;
            return { stillThere };
            "#,
        );
        assert_eq!(res["stillThere"], "paused", "{res}");
        assert_eq!(harness.settled_colors(), [BLUE]);
    }
}
