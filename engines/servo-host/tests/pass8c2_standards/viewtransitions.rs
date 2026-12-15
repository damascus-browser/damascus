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
    const addStyleTo = (parent, css) => {
        const style = document.createElement("style");
        style.textContent = css;
        parent.appendChild(style);
        return style;
    };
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

/// Each transition has its own dynamic styles: the geometry of the groups is the one of the
/// elements at the time, not the one of the first transition of the document.
#[test]
fn pass8c2_viewtransitions_later_transitions_have_their_own_dynamic_styles() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        document.body.insertAdjacentHTML("beforeend", '<div style="height: 2000px"></div>');
        const box = document.getElementById("box");
        box.style.viewTransitionName = "box";
        addStyle("::view-transition-group(box) { animation: none }");
        const translation = (transform) => transform.replace(/^matrix(3d)?\(|\)$/g, "")
            .split(", ").slice(-4, -2).map(Number);
        const out = {};
        const attempt = async (label, change) => {
            await nextFrame();
            // The old state, where the group starts when it animates.
            const transition = document.startViewTransition(change);
            await transition.ready;
            const group = pseudoStyle("::view-transition-group(box)");
            const rect = box.getBoundingClientRect();
            out[label] = {
                group: [...translation(group.transform), group.width, group.height],
                box: [rect.x, rect.y, rect.width + "px", rect.height + "px"],
            };
            transition.skipTransition();
            await transition.finished;
        };
        await attempt("first", () => {});
        await attempt("moved", () => {
            box.style.left = "300px";
            box.style.width = "150px";
        });
        window.scrollTo(0, 40);
        await attempt("scrolled", () => {});
        await attempt("movedDown", () => { box.style.top = "400px"; });
        window.scrollTo(0, 700);
        await attempt("outOfView", () => {});

        // What made the second transition use the styles of the first: a style element that
        // is removed from a shadow tree, and one that is added to it later.
        const host = document.createElement("div");
        document.body.appendChild(host);
        const root = host.attachShadow({ mode: "open" });
        const span = root.appendChild(document.createElement("span"));
        const spacing = () => getComputedStyle(span).letterSpacing;
        const first = document.createElement("style");
        first.textContent = "span { letter-spacing: 3px }";
        root.appendChild(first);
        await nextFrame();
        out.shadow = [spacing()];
        first.remove();
        await nextFrame();
        out.shadow.push(spacing());
        const second = root.appendChild(document.createElement("style"));
        second.textContent = "span { letter-spacing: 5px }";
        await nextFrame();
        out.shadow.push(spacing());
        second.textContent = "span { letter-spacing: 7px }";
        out.shadow.push(spacing());
        // And one whose media attribute changes.
        second.media = "not all";
        out.shadow.push(spacing());
        second.media = "all";
        out.shadow.push(spacing());
        second.removeAttribute("media");
        second.media = "print";
        await nextFrame();
        out.shadow.push(spacing());
        second.removeAttribute("media");
        await nextFrame();
        out.shadow.push(spacing());
        return out;
        "#,
    );
    assert_eq!(
        res["first"]["group"],
        serde_json::json!([100, 50, "200px", "100px"]),
        "{res}"
    );
    for (label, expected) in [
        ("moved", serde_json::json!([300, 50, "150px", "100px"])),
        ("scrolled", serde_json::json!([300, 10, "150px", "100px"])),
        ("movedDown", serde_json::json!([300, 360, "150px", "100px"])),
        (
            "outOfView",
            serde_json::json!([300, -300, "150px", "100px"]),
        ),
    ] {
        assert_eq!(res[label]["group"], expected, "{label}: {res}");
        assert_eq!(res[label]["box"], expected, "{label}: {res}");
    }
    assert_eq!(
        res["shadow"],
        serde_json::json!(["3px", "normal", "5px", "7px", "normal", "7px", "normal", "7px"]),
        "{res}"
    );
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
        const duration = performance.now() - start;

        // The animations start when the transition is ready, however long it took to get
        // there since the last frame.
        const slow = document.startViewTransition(() => {
            const until = performance.now() + 120;
            while (performance.now() < until) {}
        });
        await slow.ready;
        const slowStart = performance.now();
        await slow.finished;
        return { styles, duration, slowDuration: performance.now() - slowStart };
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
    let slow_duration = res["slowDuration"].as_f64().unwrap();
    assert!(
        (100.0..240.0).contains(&slow_duration),
        "finished after {slow_duration} ms: {res}"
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

/// A page for the tests with frames: every path gives this page, and it is one with named
/// elements at `/named`.
const FRAMES_PAGE: &str = r#"<!doctype html><html><head><style>
  html, body { margin: 0; }
  body { background: rgb(255, 0, 0); }
  .named { float: left; width: 20px; height: 20px; background: rgb(0, 0, 255); }
</style></head><body><script>
  if (location.pathname === "/named") {
    for (let i = 0; i < 40; i++) {
      const div = document.createElement("div");
      div.className = "named";
      div.style.viewTransitionName = "n" + i;
      document.body.appendChild(div);
    }
  }
</script></body></html>"#;

/// JS that adds an iframe with the page at the given path, and waits for it to load.
const ADD_FRAME: &str = r#"
    const addFrame = async (path) => {
        const frame = document.createElement("iframe");
        frame.style.cssText = "width: 600px; height: 400px; border: 0";
        frame.src = path;
        await new Promise((resolve) => { frame.onload = resolve; document.body.appendChild(frame); });
        await nextFrame();
        await nextFrame();
        return frame;
    };
"#;

#[test]
fn pass8c2_viewtransitions_transition_in_an_iframe() {
    let harness = LiveServoHarness::start(FRAMES_PAGE);
    let res = run(
        &harness,
        1,
        &format!(
            r#"{ADD_FRAME}
        const frame = await addFrame("/named");
        const win = frame.contentWindow;
        const doc = frame.contentDocument;
        const transition = doc.startViewTransition(() => {{
            doc.body.style.background = "rgb(0, 255, 0)";
        }});
        const ready = await settled(transition.ready);
        const inFrame = win.getComputedStyle(doc.documentElement, "::view-transition-group(n3)");
        const inParent = getComputedStyle(document.documentElement, "::view-transition");
        const groupWidth = inFrame.width;
        const parentTree = inParent.position;
        const finished = await settled(transition.finished);
        return {{
            named: doc.querySelectorAll(".named").length,
            ready, groupWidth, parentTree, finished,
            after: win.getComputedStyle(doc.documentElement, "::view-transition").position,
        }};
        "#
        ),
    );
    assert_eq!(res["named"], 40, "{res}");
    assert_eq!(res["ready"], "fulfilled", "{res}");
    assert_eq!(res["groupWidth"], "20px", "{res}");
    // The transition of the frame is not one of its parent.
    assert_eq!(res["parentTree"], "", "{res}");
    assert_eq!(res["finished"], "fulfilled", "{res}");
    assert_eq!(res["after"], "", "{res}");
}

/// The update callback of a transition in an iframe waits for a promise of the parent. The
/// iframe is removed, its named elements are removed and collected, and then the promise is
/// resolved. The transition must not go on to read a layout that no longer is one: this used
/// to read through the addresses of the collected nodes.
#[test]
fn pass8c2_viewtransitions_frame_removed_during_the_update_callback() {
    let harness = LiveServoHarness::start(FRAMES_PAGE);
    let res = run(
        &harness,
        1,
        &format!(
            r#"{ADD_FRAME}
        const frame = await addFrame("/named");
        let doc = frame.contentDocument;
        let release;
        const gate = new Promise((resolve) => {{ release = resolve; }});
        let callbackCalled = false;
        const transition = doc.startViewTransition(() => {{ callbackCalled = true; return gate; }});
        const log = [];
        transition.ready.then(() => log.push("ready"), (e) => log.push("ready:" + (e && e.name)));
        transition.finished.then(
            () => log.push("finished"), (e) => log.push("finished:" + (e && e.name)));
        for (let i = 0; i < 100 && !callbackCalled; i++) await sleep(20);

        frame.remove();
        await sleep(200);
        doc.body.textContent = "";
        doc = null;
        for (let round = 0; round < 20; round++) {{
            const junk = [];
            for (let i = 0; i < 100000; i++) junk.push({{ i, a: [i] }});
            await sleep(10);
        }}
        release();
        await sleep(500);

        // The engine is still there, and so are the transitions of the parent.
        const later = document.startViewTransition(() => {{
            document.body.style.background = "rgb(0, 255, 0)";
        }});
        return {{ callbackCalled, log, later: await settled(later.finished) }};
        "#
        ),
    );
    assert_eq!(res["callbackCalled"], true, "{res}");
    assert_eq!(strings(&res["log"])[0], "ready:InvalidStateError", "{res}");
    assert_eq!(res["later"], "fulfilled", "{res}");
}

#[test]
fn pass8c2_viewtransitions_frame_removed_while_animating() {
    let harness = LiveServoHarness::start(FRAMES_PAGE);
    let res = run(
        &harness,
        1,
        &format!(
            r#"{ADD_FRAME}
        const frame = await addFrame("/named");
        const win = frame.contentWindow;
        let doc = frame.contentDocument;
        const style = doc.createElement("style");
        style.textContent = `::view-transition-group(*), ::view-transition-old(*),
            ::view-transition-new(*) {{ animation-duration: 600s; animation-play-state: paused }}`;
        doc.head.appendChild(style);
        const transition = doc.startViewTransition(() => {{}});
        const ready = await settled(transition.ready);
        await nextFrame();
        const groupWidth =
            win.getComputedStyle(doc.documentElement, "::view-transition-group(n0)").width;

        frame.remove();
        await sleep(200);
        // A document that is not fully active does not start a transition either.
        const inactive = doc.startViewTransition(() => {{}});
        const inactiveReady = await settled(inactive.ready);
        doc = null;
        for (let round = 0; round < 10; round++) {{
            const junk = [];
            for (let i = 0; i < 100000; i++) junk.push({{ i, a: [i] }});
            await sleep(10);
        }}

        const later = document.startViewTransition(() => {{
            document.body.style.background = "rgb(0, 255, 0)";
        }});
        return {{ ready, groupWidth, inactiveReady, later: await settled(later.finished) }};
        "#
        ),
    );
    assert_eq!(res["ready"], "fulfilled", "{res}");
    assert_eq!(res["groupWidth"], "20px", "{res}");
    assert_eq!(res["inactiveReady"], "rejected:InvalidStateError", "{res}");
    assert_eq!(res["later"], "fulfilled", "{res}");
}

/// The pseudo-element tree is in a shadow tree of the document element that the page has no
/// way to, including when the document element is a custom element with `ElementInternals`.
#[test]
fn pass8c2_viewtransitions_custom_element_root_does_not_expose_the_tree() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        class XRoot extends HTMLElement {
            constructor() { super(); this.internals = this.attachInternals(); }
        }
        customElements.define("x-root", XRoot);
        const root = document.createElement("x-root");
        const body = document.createElement("body");
        body.textContent = "hello";
        root.appendChild(body);
        document.replaceChild(root, document.documentElement);
        await nextFrame();

        addStyleTo(body, `::view-transition-group(*) { animation-duration: 20s }`);
        const transition = document.startViewTransition(() => { body.textContent = "bye"; });
        const ready = await settled(transition.ready);
        const out = {
            ready,
            isCustom: document.documentElement === root && root.internals instanceof ElementInternals,
            internalsShadowRoot: String(root.internals.shadowRoot),
            shadowRoot: String(root.shadowRoot),
            oldAnimation: pseudoStyle("::view-transition-old(root)").animationName,
            bodySlot: String(body.assignedSlot),
            childNodes: Array.from(root.childNodes).map((node) => node.nodeName),
        };
        transition.skipTransition();
        out.finished = await settled(transition.finished);
        out.internalsShadowRootAfter = String(root.internals.shadowRoot);
        return out;
        "#,
    );
    assert_eq!(res["ready"], "fulfilled", "{res}");
    assert_eq!(res["isCustom"], true, "{res}");
    assert_eq!(res["internalsShadowRoot"], "null", "{res}");
    assert_eq!(res["shadowRoot"], "null", "{res}");
    assert_eq!(res["bodySlot"], "null", "{res}");
    assert_eq!(res["childNodes"], serde_json::json!(["BODY"]), "{res}");
    assert!(
        res["oldAnimation"].as_str().unwrap().contains("fade-out"),
        "the transition has its tree: {res}"
    );
    assert_eq!(res["finished"], "fulfilled", "{res}");
    assert_eq!(res["internalsShadowRootAfter"], "null", "{res}");
}

/// The style sheet that the engine makes for a transition is not the page's, so the policy of
/// the page for its inline styles does not stop it, while it still stops those of the page.
#[test]
fn pass8c2_viewtransitions_work_under_a_content_security_policy_for_styles() {
    const CSP_PAGE: &str = r#"<!doctype html><html><head>
      <meta http-equiv="Content-Security-Policy" content="style-src 'none'">
    </head><body><div id="box" style="width: 100px"></div></body></html>"#;
    let harness = LiveServoHarness::start(CSP_PAGE);
    let res = run(
        &harness,
        1,
        r#"
        const blocked = addStyle(`body { color: rgb(1, 2, 3) }`);
        const transition = document.startViewTransition(() => {});
        const ready = await settled(transition.ready);
        const out = {
            ready,
            pageSheet: String(blocked.sheet),
            bodyColor: getComputedStyle(document.body).color,
            groupWidth: pseudoStyle("::view-transition-group(root)").width,
            oldAnimation: pseudoStyle("::view-transition-old(root)").animationName,
        };
        // A style element that the page makes during the transition is the page's as well.
        const during = addStyle(`body { color: rgb(4, 5, 6) }`);
        out.pageSheetDuring = String(during.sheet);
        out.finished = await settled(transition.finished);
        return out;
        "#,
    );
    assert_eq!(res["ready"], "fulfilled", "{res}");
    assert_eq!(
        res["pageSheet"], "null",
        "the policy applies to the page: {res}"
    );
    assert_eq!(res["pageSheetDuring"], "null", "{res}");
    assert_eq!(res["bodyColor"], "rgb(0, 0, 0)", "{res}");
    assert_eq!(res["groupWidth"], "800px", "{res}");
    assert_eq!(
        res["oldAnimation"], "-ua-view-transition-fade-out, -ua-mix-blend-mode-plus-lighter",
        "{res}"
    );
    assert_eq!(res["finished"], "fulfilled", "{res}");
}

/// A selector owns the view transition names it was written with: it serializes the way it
/// was written whatever other documents, or this one, do with other names, and a rule that
/// is copied through its serialization still matches.
#[test]
fn pass8c2_viewtransitions_names_in_selectors_survive_other_names() {
    let harness = LiveServoHarness::start(FRAMES_PAGE);
    let res = run(
        &harness,
        1,
        &format!(
            r#"{ADD_FRAME}
        const style = addStyle(`::view-transition-group(card) {{ letter-spacing: 3px }}
            ::view-transition-old(hero), ::view-transition-new(\\31 23) {{ color: red }}`);
        const rules = style.sheet.cssRules;
        const read = () => [rules[0].selectorText, rules[1].selectorText, rules[0].cssText];
        const before = read();

        // Another document of the same process parses many more names, and has as many
        // elements with names captured in transitions.
        const frame = await addFrame("/other");
        const other = frame.contentWindow;
        let parsed = 0;
        for (let i = 0; i < 6000; i++) {{
            if (other.CSS.supports(`selector(::view-transition-group(evict-${{i}}))`)) parsed++;
        }}
        const div = other.document.createElement("div");
        div.style.cssText = "width: 10px; height: 10px";
        other.document.body.appendChild(div);
        for (let i = 0; i < 40; i++) {{
            div.style.viewTransitionName = "element-" + i;
            const transition = other.document.startViewTransition(() => {{}});
            await transition.ready;
            transition.skipTransition();
            await transition.finished;
        }}
        // And so does this one, in one selector list.
        const names = Array.from({{ length: 5000 }}, (_, i) => `::view-transition-group(list-${{i}})`);
        const list = names.join(", ");
        const long = addStyle(list + " {{ color: blue }}");
        const after = read();

        // The round trip that a library copying style sheets does.
        const copy = addStyle("");
        for (const rule of rules) copy.sheet.insertRule(rule.cssText, copy.sheet.cssRules.length);
        const copied = Array.from(copy.sheet.cssRules).map((rule) => rule.cssText);
        const longRoundTrips = long.sheet.cssRules[0].selectorText === list;
        style.remove();
        long.remove();

        document.documentElement.style.viewTransitionName = "card";
        const transition = document.startViewTransition(() => {{}});
        await transition.ready;
        const copiedRuleMatches = pseudoStyle("::view-transition-group(card)").letterSpacing;
        const otherNameDoesNotMatch = pseudoStyle("::view-transition-old(card)").color;
        transition.skipTransition();
        await transition.finished;
        return {{ before, parsed, after, copied, longRoundTrips, copiedRuleMatches,
            otherNameDoesNotMatch }};
        "#
        ),
    );
    let expected = serde_json::json!([
        "::view-transition-group(card)",
        "::view-transition-old(hero), ::view-transition-new(\\31 23)",
        "::view-transition-group(card) { letter-spacing: 3px; }"
    ]);
    assert_eq!(res["before"], expected, "{res}");
    assert_eq!(res["parsed"], 6000, "{res}");
    assert_eq!(res["after"], expected, "{res}");
    assert_eq!(
        res["copied"],
        serde_json::json!([
            "::view-transition-group(card) { letter-spacing: 3px; }",
            "::view-transition-old(hero), ::view-transition-new(\\31 23) { color: red; }"
        ]),
        "{res}"
    );
    assert_eq!(res["longRoundTrips"], true, "{res}");
    assert_eq!(res["copiedRuleMatches"], "3px", "{res}");
    assert_eq!(res["otherNameDoesNotMatch"], "rgb(0, 0, 0)", "{res}");
}

/// The images of a transition are textures that the renderer keeps for as long as the
/// transition lasts. A transition that would need too many of them is skipped.
#[test]
fn pass8c2_viewtransitions_image_memory_is_capped() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        const add = (count, size) => {
            const divs = [];
            for (let i = 0; i < count; i++) {
                const div = document.createElement("div");
                div.style.cssText = `position: absolute; left: 0; top: 0; width: ${size}px;
                    height: ${size}px; view-transition-name: big${i}`;
                document.body.appendChild(div);
                divs.push(div);
            }
            return divs;
        };
        const attempt = async () => {
            let callbackCalled = false;
            const transition = document.startViewTransition(() => { callbackCalled = true; });
            const ready = await settled(transition.ready);
            if (ready === "fulfilled") transition.skipTransition();
            return {
                ready,
                updateCallbackDone: await settled(transition.updateCallbackDone),
                finished: await settled(transition.finished),
                callbackCalled,
            };
        };

        // One element much larger than the viewport is fine.
        let divs = add(1, 3000);
        const one = await attempt();
        divs.forEach((div) => div.remove());

        // Eight of 4000 by 4000 would be a gigabyte of textures.
        divs = add(8, 4000);
        const many = await attempt();
        divs.forEach((div) => div.remove());

        // Too much in the new state only is too much as well.
        const transition = document.startViewTransition(() => { divs = add(8, 4000); });
        const grown = {
            ready: await settled(transition.ready),
            finished: await settled(transition.finished),
        };
        divs.forEach((div) => div.remove());

        return { one, many, grown, after: await attempt() };
        "#,
    );
    assert_eq!(res["one"]["ready"], "fulfilled", "{res}");
    assert_eq!(res["many"]["ready"], "rejected:InvalidStateError", "{res}");
    // A transition that is skipped still updates the page.
    assert_eq!(res["many"]["callbackCalled"], true, "{res}");
    assert_eq!(res["many"]["updateCallbackDone"], "fulfilled", "{res}");
    assert_eq!(res["many"]["finished"], "fulfilled", "{res}");
    assert_eq!(res["grown"]["ready"], "rejected:InvalidStateError", "{res}");
    assert_eq!(res["grown"]["finished"], "fulfilled", "{res}");
    assert_eq!(res["after"]["ready"], "fulfilled", "{res}");
}

/// The images of the new state are made again in every frame, at the size the elements have
/// by then. Elements that were small when the states were captured and grow past the budget
/// while the transition animates end the transition.
#[test]
fn pass8c2_viewtransitions_image_memory_is_capped_while_animating() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        addStyle(`::view-transition-group(*), ::view-transition-old(*),
            ::view-transition-new(*) { animation-duration: 600s; animation-play-state: paused }`);
        const add = (count) => {
            const divs = [];
            for (let i = 0; i < count; i++) {
                const div = document.createElement("div");
                div.style.cssText = `position: absolute; left: 0; top: 0; width: 10px;
                    height: 10px; view-transition-name: grow${i}`;
                document.body.appendChild(div);
                divs.push(div);
            }
            return divs;
        };
        const attempt = async (count, size) => {
            const divs = add(count);
            await nextFrame();
            const transition = document.startViewTransition(() => {});
            const ready = await settled(transition.ready);
            let finished = "pending";
            settled(transition.finished).then((state) => finished = state);
            await nextFrame();
            divs.forEach((div) => { div.style.width = div.style.height = size + "px"; });
            for (let i = 0; i < 5; i++) await nextFrame();
            const result = {
                ready,
                finished,
                root: pseudoStyle("::view-transition").display,
            };
            transition.skipTransition();
            await transition.finished;
            divs.forEach((div) => div.remove());
            return result;
        };
        // Growing within the budget goes on.
        const within = await attempt(2, 1000);
        // 24 of 4000 by 4000 would be a gigabyte and a half.
        const beyond = await attempt(24, 4000);
        return { within, beyond, after: await attempt(2, 1000) };
        "#,
    );
    assert_eq!(res["within"]["ready"], "fulfilled", "{res}");
    assert_eq!(res["within"]["finished"], "pending", "{res}");
    assert_eq!(res["within"]["root"], "block", "{res}");
    assert_eq!(res["beyond"]["ready"], "fulfilled", "{res}");
    // The transition was already animating: it is skipped, which fulfils `finished` and
    // removes the pseudo-elements, and with them the images.
    assert_eq!(res["beyond"]["finished"], "fulfilled", "{res}");
    assert_eq!(res["beyond"]["root"], "", "{res}");
    assert_eq!(res["after"]["finished"], "pending", "{res}");
    assert_eq!(res["after"]["root"], "block", "{res}");
}

/// What is not implemented is not there: `view-transition-class` and the selectors for it
/// are of Level 2. And the names in selectors serialize as they were written.
#[test]
fn pass8c2_viewtransitions_class_is_not_supported_and_names_serialize() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        const style = addStyle(`
            ::view-transition-group(card) { color: red }
            ::view-transition-old(*) { color: red }
            ::view-transition-new(\\31 23) { color: red }
            ::view-transition-group(*.wide) { color: red }
            ::view-transition-group(root) { letter-spacing: 3px }
        `);
        const selectors = Array.from(style.sheet.cssRules).map((rule) => rule.selectorText);
        // Nothing is kept for a name that no selector is left of.
        let parsed = 0;
        for (let i = 0; i < 6000; i++) {
            if (CSS.supports(`selector(::view-transition-group(spam-${i}))`)) parsed++;
        }
        const transition = document.startViewTransition(() => {});
        await transition.ready;
        const out = {
            selectors,
            parsed,
            classProperty: CSS.supports("view-transition-class", "card"),
            classStyle: "viewTransitionClass" in document.body.style,
            classSelector: CSS.supports("selector(::view-transition-group(*.wide))"),
            // Rules still match by name after that.
            cardBefore: pseudoStyle("::view-transition-group(root)").color,
            rootRule: pseudoStyle("::view-transition-group(root)").letterSpacing,
        };
        transition.skipTransition();
        await transition.finished;
        return out;
        "#,
    );
    assert_eq!(
        res["selectors"],
        serde_json::json!([
            "::view-transition-group(card)",
            "::view-transition-old(*)",
            "::view-transition-new(\\31 23)",
            "::view-transition-group(root)"
        ]),
        "{res}"
    );
    assert_eq!(res["parsed"], 6000, "{res}");
    assert_eq!(res["classProperty"], false, "{res}");
    assert_eq!(res["classStyle"], false, "{res}");
    assert_eq!(res["classSelector"], false, "{res}");
    // `::view-transition-group(card)` is not a rule for the group of the root.
    assert_eq!(res["cardBefore"], "rgb(0, 0, 0)", "{res}");
    assert_eq!(res["rootRule"], "3px", "{res}");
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

    /// A dark page, whose transitions take long enough to be seen in a few frames.
    const DARK_PAGE: &str = r#"<!doctype html><html><head><style>
      html, body { margin: 0; }
      html { background: rgb(0, 0, 0); }
      #box { position: absolute; left: 100px; top: 100px; width: 200px; height: 200px;
             background: rgb(0, 0, 0); view-transition-name: box; }
      ::view-transition-group(*) { animation-duration: 0.2s; animation-timing-function: linear; }
    </style></head><body><div id="box"></div></body></html>"#;

    /// The pseudo-element tree is only shown once the images of the new state exist. Without
    /// them the old images fade out over nothing, which shows as a flash of whatever is
    /// behind the page: no frame of a transition between two dark states is any brighter
    /// than the brighter of the two.
    #[test]
    fn pass8c2_viewtransitions_no_frame_is_brighter_than_the_old_and_new_states() {
        // The page, the named box, and a point near a corner.
        let harness = PixelHarness::start(DARK_PAGE, &[(400, 400), (200, 200), (790, 10)]);
        assert_eq!(harness.settled_colors(), [[0, 0, 0]; 3]);

        let before = harness.frames().len();
        let res = harness.run(
            1,
            r#"
            const results = [];
            for (let i = 0; i < 4; i++) {
                const transition = document.startViewTransition(() => {});
                results.push(await settled(transition.finished));
                await sleep(100);
            }
            return { results };
            "#,
        );
        assert_eq!(
            res["results"],
            serde_json::json!(["fulfilled", "fulfilled", "fulfilled", "fulfilled"])
        );
        harness.settled_colors();
        let frames = harness.frames().split_off(before);
        assert!(frames.len() >= 20, "only {} frames", frames.len());
        for frame in &frames {
            for color in &frame.colors {
                assert!(
                    close(*color, [0, 0, 0], 2),
                    "a frame of a transition from black to black shows {color:?}: {:?}",
                    frames
                        .iter()
                        .map(|frame| frame.colors.clone())
                        .collect::<Vec<_>>()
                );
            }
        }

        // From black to a dark gray: nothing is brighter than the gray, at any time.
        let before = harness.frames().len();
        let res = harness.run(
            2,
            r#"
            const transition = document.startViewTransition(() => {
                document.documentElement.style.background = "rgb(40, 40, 40)";
                document.getElementById("box").style.background = "rgb(40, 40, 40)";
            });
            return { finished: await settled(transition.finished) };
            "#,
        );
        assert_eq!(res["finished"], "fulfilled");
        assert_eq!(harness.settled_colors(), [[40, 40, 40]; 3]);
        let frames = harness.frames().split_off(before);
        let mut blended = false;
        for frame in &frames {
            for color in &frame.colors {
                assert!(
                    color.iter().all(|channel| *channel <= 42),
                    "a frame of a transition from black to rgb(40, 40, 40) shows {color:?}: {:?}",
                    frames
                        .iter()
                        .map(|frame| frame.colors.clone())
                        .collect::<Vec<_>>()
                );
                blended |= color[0] > 5 && color[0] < 35;
            }
        }
        assert!(blended, "the two states are cross-faded");
    }

    /// A page whose document element is a containing block for fixed positioned boxes, and
    /// which scrolls.
    const TRANSFORMED_ROOT_PAGE: &str = r#"<!doctype html><html><head><style>
      html, body { margin: 0; }
      html { transform: translateX(20px); }
      body { background: rgb(255, 0, 0); }
      #box { position: absolute; left: 50px; top: 100px; width: 100px; height: 100px;
             background: rgb(0, 0, 255); view-transition-name: box; }
      ::view-transition-group(*) { animation-duration: 0.3s; }
    </style></head><body><div id="box"></div><div style="height: 2000px"></div></body></html>"#;

    /// The pseudo-element tree covers the snapshot containing block, wherever the document
    /// element is and however far the page is scrolled: a transition between two equal
    /// states of a scrolled page with a transformed document element changes no pixel.
    #[test]
    fn pass8c2_viewtransitions_tree_is_placed_in_the_viewport_of_a_transformed_scrolled_root() {
        // The strip that the document element moved away from, which the canvas background
        // covers. Three points of the page, the last two below what the first screen of the
        // document shows once it is scrolled. And the named box: at 70 to 170 by 100 to 200,
        // and by 60 to 160 once the page is scrolled by 40.
        let harness = PixelHarness::start(
            TRANSFORMED_ROOT_PAGE,
            &[(5, 50), (400, 50), (400, 570), (780, 590), (120, 110)],
        );
        let expected = [RED, RED, RED, RED, BLUE];
        for (request_id, scroll_y) in [(1, 0), (2, 40), (3, 700)] {
            let res = harness.run(
                request_id,
                &format!(
                    "window.scrollTo(0, {scroll_y}); await nextFrame(); await nextFrame(); \
                     return {{ y: scrollY }};"
                ),
            );
            assert_eq!(res["y"], scroll_y, "{res}");
            // The box is out of view once the page is scrolled by 700.
            let expected = if scroll_y != 700 {
                expected.to_vec()
            } else {
                vec![RED; 5]
            };
            assert_eq!(harness.settled_colors(), expected, "scrolled by {scroll_y}");

            let before = harness.frames().len();
            let res = harness.run(
                request_id + 10,
                r#"
                const results = [];
                for (let i = 0; i < 2; i++) {
                    const transition = document.startViewTransition(() => {});
                    await transition.ready;
                    const tree = pseudoStyle("::view-transition");
                    results.push([tree.width, tree.height, await settled(transition.finished)]);
                    await sleep(100);
                }
                return { results };
                "#,
            );
            assert_eq!(
                res["results"],
                serde_json::json!([
                    ["800px", "600px", "fulfilled"],
                    ["800px", "600px", "fulfilled"]
                ]),
                "{res}"
            );
            harness.settled_colors();
            let frames = harness.frames().split_off(before);
            assert!(frames.len() >= 20, "only {} frames", frames.len());
            for frame in &frames {
                for (color, expected) in frame.colors.iter().zip(&expected) {
                    assert!(
                        close(*color, *expected, 2),
                        "scrolled by {scroll_y}, a frame of a transition between equal states \
                         shows {:?}, not {expected:?}",
                        frame.colors
                    );
                }
            }
        }
    }

    /// The memory that the process accounts for, textures included, in megabytes.
    fn footprint_mb(pid: u32) -> f64 {
        let output = Command::new("/usr/bin/footprint")
            .arg(pid.to_string())
            .output()
            .expect("run footprint");
        let text = String::from_utf8_lossy(&output.stdout);
        let line = text
            .lines()
            .find(|line| line.contains("Footprint:"))
            .unwrap_or_else(|| panic!("no footprint in `{text}`"));
        let mut words = line.split("Footprint:").nth(1).unwrap().split_whitespace();
        let value: f64 = words.next().unwrap().parse().unwrap();
        match words.next().unwrap() {
            "KB" => value / 1024.,
            "MB" => value,
            "GB" => value * 1024.,
            unit => panic!("unexpected unit {unit} in `{line}`"),
        }
    }

    /// Every path gives this page. At `/child` it has four large named elements, and starts
    /// a transition that it holds, then tells its parent.
    const TEARDOWN_PAGE: &str = r#"<!doctype html><html><head><style>
      html, body { margin: 0; }
      ::view-transition-group(*), ::view-transition-old(*), ::view-transition-new(*) {
        animation-duration: 600s; animation-play-state: paused;
      }
    </style></head><body><script>
      if (location.pathname === "/child") {
        for (let i = 0; i < 4; i++) {
          const div = document.createElement("div");
          div.style.cssText = `position: absolute; left: 0; top: 0; width: 2000px; height: 2000px;
            background: rgb(${i}, 200, 255); view-transition-name: big${i}`;
          document.body.appendChild(div);
        }
        requestAnimationFrame(() => requestAnimationFrame(() => {
          const transition = document.startViewTransition(() => {});
          transition.ready.then(
            () => requestAnimationFrame(() => requestAnimationFrame(
              () => parent.postMessage("ready", "*"))),
            (e) => parent.postMessage("failed:" + e.name, "*"));
        }));
      }
    </script></body></html>"#;

    /// The images of a transition are deleted when its document goes away in the middle of
    /// it. Each of these teardowns used to leave 128 MB of textures in the renderer for good.
    #[test]
    fn pass8c2_viewtransitions_images_are_deleted_when_the_document_goes_away() {
        let harness = PixelHarness::start(TEARDOWN_PAGE, &[(400, 300)]);
        harness.settled_colors();
        let teardowns = r#"
            const results = [];
            for (let i = 0; i < 3; i++) {
                const frame = document.createElement("iframe");
                frame.style.cssText = "width: 700px; height: 500px; border: 0";
                frame.src = "/child";
                const message = new Promise((resolve) => {
                    const listener = (event) => {
                        removeEventListener("message", listener);
                        resolve(event.data);
                    };
                    addEventListener("message", listener);
                });
                document.body.appendChild(frame);
                results.push(await Promise.race([message, sleep(8000).then(() => "no message")]));
                await sleep(200);
                frame.remove();
                await sleep(300);
            }
            for (let i = 0; i < 6; i++) {
                document.body.style.outline = (i % 2) + "px solid red";
                await sleep(100);
            }
            return { results };
        "#;

        // The first round also pays for whatever the engine sets up once.
        let res = harness.run(1, teardowns);
        assert_eq!(
            res["results"],
            serde_json::json!(["ready", "ready", "ready"])
        );
        let pid = harness.child.id();
        let after_first_round = footprint_mb(pid);

        let res = harness.run(2, teardowns);
        assert_eq!(
            res["results"],
            serde_json::json!(["ready", "ready", "ready"])
        );
        let res = harness.run(3, teardowns);
        assert_eq!(
            res["results"],
            serde_json::json!(["ready", "ready", "ready"])
        );
        let after_third_round = footprint_mb(pid);

        // Six more teardowns, of 128 MB of images each.
        let growth = after_third_round - after_first_round;
        assert!(
            growth < 150.,
            "the footprint went from {after_first_round} MB to {after_third_round} MB"
        );
    }
}
