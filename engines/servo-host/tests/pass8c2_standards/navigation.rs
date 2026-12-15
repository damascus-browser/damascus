// SPDX-License-Identifier: AGPL-3.0-only
//! Pass 8C-2B behavioral integration tests for the WHATWG Navigation API (`window.navigation`):
//! - `navigation.entries()` / `currentEntry` follow the real session history through
//!   `history.pushState` / `replaceState` / `back` / `forward` / `go`, fragment navigations and
//!   cross-document navigations (stable keys and ids, pruned forward entries, `dispose`)
//! - the cancelable `navigate` event for the history API, fragments, `location`, link clicks,
//!   form submissions, reloads and traversals, with `preventDefault()` really cancelling
//! - `intercept({ handler })` turning a navigation into a same-document one, with
//!   `navigation.transition`, `navigatesuccess` / `navigateerror` and the `committed` /
//!   `finished` promises of `navigate()`, `reload()`, `traverseTo()`, `back()` and `forward()`
//! - `navigation.navigate(url)` without interception loading a new document
//! - `currententrychange`, `getState()` and `updateCurrentEntry()`
//! - the JS of the `input.navigation_api` probe in `scripts/compat_audit.py`

use std::thread;
use std::time::{Duration, Instant};

use browser_core::{InputEvent, Modifiers, MouseButton};
use browser_ipc::ShellToEngine;

use crate::common;

use common::LiveServoHarness;

/// The test server answers every path with this page, so that a cross-document navigation
/// to any same-origin URL loads a new copy of it.
const PAGE: &str = r##"<!doctype html><html><body style="margin:0">
<a id="link" href="/linked?from=link" style="display:block;width:300px;height:60px">link</a>
<a id="fragment-link" href="#fragment-target">fragment</a>
<a id="cross-origin-link" href="http://cross-origin.invalid/">cross-origin</a>
<form id="post-form" method="post" action="/posted">
  <input name="field" value="posted value"><button id="post-submit" name="button" value="pressed">post</button>
</form>
<form id="get-form" method="get" action="/got"><input name="q" value="1"></form>
<div id="fragment-target">target</div>
</body></html>"##;

/// JS helpers shared by the tests.
const HELPERS: &str = r##"
    const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
    const once = (target, type) =>
        new Promise((resolve) => target.addEventListener(type, resolve, { once: true }));
    const settled = (promise) => promise.then(
        (value) => ({ ok: true, url: value && value.url ? path(value.url) : null, index: value ? value.index : null }),
        (error) => ({ ok: false, name: error && error.name, message: String(error) }),
    );
    const errorName = (fn) => {
        try { fn(); return "no error"; } catch (e) { return e.name; }
    };
    const path = (url) => url.replace(location.origin, "");
    const here = () => location.pathname + location.search + location.hash;
    const snapshot = () => ({
        length: navigation.entries().length,
        index: navigation.currentEntry.index,
        urls: navigation.entries().map((entry) => path(entry.url)),
        keys: navigation.entries().map((entry) => entry.key),
        ids: navigation.entries().map((entry) => entry.id),
        indices: navigation.entries().map((entry) => entry.index),
        canGoBack: navigation.canGoBack,
        canGoForward: navigation.canGoForward,
        historyLength: history.length,
        here: here(),
    });
    // What a `navigate` event says, as JSON.
    const describe = (event) => ({
        type: event.type,
        navigationType: event.navigationType,
        destination: path(event.destination.url),
        destinationKey: event.destination.key,
        destinationId: event.destination.id,
        destinationIndex: event.destination.index,
        sameDocument: event.destination.sameDocument,
        canIntercept: event.canIntercept,
        cancelable: event.cancelable,
        userInitiated: event.userInitiated,
        hashChange: event.hashChange,
        hasSignal: event.signal instanceof AbortSignal && !event.signal.aborted,
        formData: event.formData ? [...event.formData.entries()].map(([k, v]) => k + "=" + v) : null,
        downloadRequest: event.downloadRequest,
        info: event.info === undefined ? "undefined" : event.info,
        sourceElement: event.sourceElement ? event.sourceElement.id : null,
        isTrusted: event.isTrusted,
    });
"##;

fn run(harness: &LiveServoHarness, request_id: u64, body: &str) -> serde_json::Value {
    let script = format!("(async () => {{ {HELPERS} {body} }})()");
    harness.eval_js(request_id, &script, true)
}

/// Evaluates `expression` until it is true, for navigations that load a new document.
fn wait_until(harness: &LiveServoHarness, request_id: u64, expression: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut attempt = 0;
    loop {
        thread::sleep(Duration::from_millis(150));
        let script = format!(
            "(() => {{ try {{ return !!({expression}); }} catch (e) {{ return false; }} }})()"
        );
        let result = harness.eval_js(request_id * 1000 + attempt, &script, false);
        if result == serde_json::Value::Bool(true) {
            return;
        }
        attempt += 1;
        assert!(
            Instant::now() < deadline,
            "timed out waiting for `{expression}`"
        );
    }
}

fn click_at(harness: &LiveServoHarness, x: f32, y: f32) {
    let tab_id = harness.tab_id();
    let modifiers = Modifiers::default();
    for event in [
        InputEvent::PointerMove { x, y },
        InputEvent::PointerDown {
            x,
            y,
            button: MouseButton::Left,
            modifiers,
        },
        InputEvent::PointerUp {
            x,
            y,
            button: MouseButton::Left,
            modifiers,
        },
    ] {
        harness.send_to_engine(ShellToEngine::Input { tab_id, event });
    }
}

#[test]
fn pass8c2_navigation_interfaces_and_initial_entry() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r##"
        const entry = navigation.currentEntry;
        return {
            inWindow: "navigation" in window,
            constructors: [
                typeof Navigation, typeof NavigationHistoryEntry, typeof NavigationDestination,
                typeof NavigationTransition, typeof NavigateEvent,
                typeof NavigationCurrentEntryChangeEvent,
            ],
            methods: ["entries", "updateCurrentEntry", "navigate", "reload", "traverseTo", "back", "forward"]
                .map((name) => typeof navigation[name]),
            handlers: ["onnavigate", "onnavigatesuccess", "onnavigateerror", "oncurrententrychange"]
                .map((name) => name in navigation && navigation[name] === null),
            isEventTarget: navigation instanceof EventTarget && entry instanceof EventTarget,
            sameObject: navigation === window.navigation && entry === navigation.entries()[0] &&
                navigation.currentEntry === entry,
            illegalConstructor: errorName(() => new Navigation()),
            length: navigation.entries().length,
            index: entry.index,
            url: entry.url,
            href: location.href,
            keyIsUuid: /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(entry.key),
            idIsUuid: /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(entry.id),
            keyIsNotId: entry.key !== entry.id,
            sameDocument: entry.sameDocument,
            stateIsUndefined: entry.getState() === undefined,
            canGoBack: navigation.canGoBack,
            canGoForward: navigation.canGoForward,
            transition: navigation.transition,
            // Parts that are not implemented are absent, so that feature detection of them fails.
            hasActivation: "activation" in navigation,
            hasPrecommitController: typeof NavigationPrecommitController,
            missingInit: errorName(() => new NavigateEvent("navigate", {})),
        };
        "##,
    );
    assert_eq!(res["inWindow"], true, "{res}");
    assert_eq!(
        res["constructors"],
        serde_json::json!(vec!["function"; 6]),
        "{res}"
    );
    assert_eq!(
        res["methods"],
        serde_json::json!(vec!["function"; 7]),
        "{res}"
    );
    assert_eq!(res["handlers"], serde_json::json!(vec![true; 4]), "{res}");
    assert_eq!(res["isEventTarget"], true, "{res}");
    assert_eq!(res["sameObject"], true, "{res}");
    assert_eq!(res["illegalConstructor"], "TypeError", "{res}");
    assert_eq!(res["length"], 1, "{res}");
    assert_eq!(res["index"], 0, "{res}");
    assert_eq!(res["url"], res["href"], "{res}");
    assert_eq!(res["keyIsUuid"], true, "{res}");
    assert_eq!(res["idIsUuid"], true, "{res}");
    assert_eq!(res["keyIsNotId"], true, "{res}");
    assert_eq!(res["sameDocument"], true, "{res}");
    assert_eq!(res["stateIsUndefined"], true, "{res}");
    assert_eq!(res["canGoBack"], false, "{res}");
    assert_eq!(res["canGoForward"], false, "{res}");
    assert_eq!(res["transition"], serde_json::Value::Null, "{res}");
    assert_eq!(res["hasActivation"], false, "{res}");
    assert_eq!(res["hasPrecommitController"], "undefined", "{res}");
    assert_eq!(res["missingInit"], "TypeError", "{res}");
}

#[test]
fn pass8c2_navigation_entries_follow_the_history_api() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r##"
        const initial = snapshot();
        const disposed = [];
        const changes = [];
        navigation.addEventListener("currententrychange", (event) => {
            changes.push(event.navigationType + ":" + path(event.from.url) + ">" + here());
        });

        history.pushState({ n: 1 }, "", "/one");
        const afterPush1 = snapshot();
        history.pushState({ n: 2 }, "", "/two");
        const afterPush2 = snapshot();
        const entryTwo = navigation.currentEntry;
        entryTwo.addEventListener("dispose", () => disposed.push("two:" + entryTwo.index));

        history.replaceState({ n: 3 }, "", "/two-replaced");
        const afterReplace = snapshot();
        const replacedEntry = navigation.currentEntry;
        replacedEntry.addEventListener("dispose", () => disposed.push("two-replaced:" + replacedEntry.index));

        let change = once(navigation, "currententrychange");
        history.back();
        await change;
        const afterBack = snapshot();
        const stateAfterBack = history.state;

        change = once(navigation, "currententrychange");
        history.forward();
        await change;
        const afterForward = snapshot();

        change = once(navigation, "currententrychange");
        history.go(-2);
        await change;
        const afterGo = snapshot();

        // A push from the middle of the list drops the entries after it.
        const entryOne = navigation.entries()[1];
        entryOne.addEventListener("dispose", () => disposed.push("one:" + entryOne.index));
        history.pushState(null, "", "/branch");
        const afterBranch = snapshot();
        await sleep(50);

        return {
            initial, afterPush1, afterPush2, afterReplace, afterBack, stateAfterBack, afterForward,
            afterGo, afterBranch, disposed, changes,
            staleEntry: { index: entryOne.index, sameDocument: entryOne.sameDocument, url: entryOne.url === null ? null : path(entryOne.url) },
        };
        "##,
    );
    let initial_key = res["initial"]["keys"][0].clone();
    let initial_id = res["initial"]["ids"][0].clone();

    assert_eq!(
        res["afterPush1"]["urls"],
        serde_json::json!(["/", "/one"]),
        "{res}"
    );
    assert_eq!(res["afterPush1"]["index"], 1, "{res}");
    assert_eq!(res["afterPush1"]["canGoBack"], true, "{res}");
    assert_eq!(res["afterPush1"]["keys"][0], initial_key, "{res}");
    assert_eq!(res["afterPush1"]["ids"][0], initial_id, "{res}");

    assert_eq!(
        res["afterPush2"]["urls"],
        serde_json::json!(["/", "/one", "/two"]),
        "{res}"
    );
    assert_eq!(
        res["afterPush2"]["indices"],
        serde_json::json!([0, 1, 2]),
        "{res}"
    );
    assert_eq!(res["afterPush2"]["historyLength"], 3, "{res}");
    assert_eq!(
        res["afterPush2"]["keys"][1], res["afterPush1"]["keys"][1],
        "{res}"
    );
    assert_ne!(
        res["afterPush2"]["keys"][2], res["afterPush2"]["keys"][1],
        "{res}"
    );

    // A replace keeps the key, and makes a new id.
    assert_eq!(
        res["afterReplace"]["urls"],
        serde_json::json!(["/", "/one", "/two-replaced"]),
        "{res}"
    );
    assert_eq!(
        res["afterReplace"]["keys"], res["afterPush2"]["keys"],
        "{res}"
    );
    assert_ne!(
        res["afterReplace"]["ids"][2], res["afterPush2"]["ids"][2],
        "{res}"
    );
    assert_eq!(
        res["afterReplace"]["ids"][1], res["afterPush2"]["ids"][1],
        "{res}"
    );
    assert_eq!(res["afterReplace"]["historyLength"], 3, "{res}");

    // Traversals move the index, and keep the entries.
    assert_eq!(res["afterBack"]["index"], 1, "{res}");
    assert_eq!(res["afterBack"]["here"], "/one", "{res}");
    assert_eq!(res["afterBack"]["canGoForward"], true, "{res}");
    assert_eq!(
        res["afterBack"]["keys"], res["afterReplace"]["keys"],
        "{res}"
    );
    assert_eq!(res["afterBack"]["ids"], res["afterReplace"]["ids"], "{res}");
    assert_eq!(
        res["stateAfterBack"],
        serde_json::json!({ "n": 1 }),
        "{res}"
    );
    assert_eq!(res["afterForward"]["index"], 2, "{res}");
    assert_eq!(res["afterForward"]["here"], "/two-replaced", "{res}");
    assert_eq!(res["afterForward"]["canGoForward"], false, "{res}");
    assert_eq!(res["afterGo"]["index"], 0, "{res}");
    assert_eq!(res["afterGo"]["here"], "/", "{res}");
    assert_eq!(res["afterGo"]["canGoBack"], false, "{res}");
    assert_eq!(res["afterGo"]["length"], 3, "{res}");

    // Forward entries are pruned by a push.
    assert_eq!(
        res["afterBranch"]["urls"],
        serde_json::json!(["/", "/branch"]),
        "{res}"
    );
    assert_eq!(res["afterBranch"]["index"], 1, "{res}");
    assert_eq!(res["afterBranch"]["historyLength"], 2, "{res}");
    assert_eq!(res["afterBranch"]["keys"][0], initial_key, "{res}");
    assert_eq!(res["afterBranch"]["ids"][0], initial_id, "{res}");
    assert_eq!(res["staleEntry"]["index"], -1, "{res}");
    assert_eq!(
        res["disposed"],
        serde_json::json!(["two:-1", "one:-1", "two-replaced:-1"]),
        "{res}"
    );
    assert_eq!(
        res["changes"],
        serde_json::json!([
            "push:/>/one",
            "push:/one>/two",
            "replace:/two>/two-replaced",
            "traverse:/two-replaced>/one",
            "traverse:/one>/two-replaced",
            "traverse:/two-replaced>/",
            "push:/>/branch",
        ]),
        "{res}"
    );
}

#[test]
fn pass8c2_navigation_navigate_event_for_same_document_navigations() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r##"
        const events = [];
        const successes = [];
        let cancelNext = false;
        let captured = null;
        navigation.addEventListener("navigate", (event) => {
            events.push(describe(event));
            captured = event;
            if (cancelNext) {
                cancelNext = false;
                event.preventDefault();
            }
        });
        navigation.addEventListener("navigatesuccess", () => successes.push(here()));

        // Each navigation is left to finish: a new one aborts the one before it.
        let success = once(navigation, "navigatesuccess");
        history.pushState({ a: 1 }, "", "/pushed");
        await success;
        success = once(navigation, "navigatesuccess");
        history.replaceState(null, "", "/replaced");
        await success;
        success = once(navigation, "navigatesuccess");
        location.hash = "#fragment-target";
        await success;
        success = once(navigation, "navigatesuccess");
        document.getElementById("fragment-link").click();
        await success;
        success = once(navigation, "navigatesuccess");
        location.hash = "#other";
        await success;
        const before = snapshot();
        const stateBefore = history.state;

        // A canceled pushState changes nothing.
        cancelNext = true;
        history.pushState({ canceled: true }, "", "/canceled");
        const afterCanceledPush = snapshot();
        const stateAfterCanceledPush = history.state;
        // A canceled fragment navigation does not move either.
        cancelNext = true;
        location.hash = "#canceled";
        const afterCanceledFragment = snapshot();
        cancelNext = true;
        history.replaceState(null, "", "/canceled-replace");
        const afterCanceledReplace = snapshot();
        await sleep(50);

        // Events made by script are not trusted, and cannot intercept anything.
        const synthetic = new NavigateEvent("navigate", {
            destination: captured.destination,
            signal: new AbortController().signal,
            canIntercept: true,
            cancelable: true,
            navigationType: "replace",
            hashChange: true,
            userInitiated: true,
            info: 7,
        });
        return {
            events, successes, before, afterCanceledPush, afterCanceledFragment, afterCanceledReplace,
            stateUnchanged: JSON.stringify(stateBefore) === JSON.stringify(stateAfterCanceledPush),
            synthetic: describe(synthetic),
            syntheticIntercept: errorName(() => synthetic.intercept()),
            syntheticScroll: errorName(() => synthetic.scroll()),
            interceptAfterDispatch: errorName(() => captured.intercept()),
            interceptOptionsType: errorName(() => captured.intercept({ handler: 5 })),
        };
        "##,
    );
    let events = res["events"].as_array().expect("events");
    assert_eq!(events.len(), 8, "{res}");

    assert_eq!(events[0]["navigationType"], "push", "{res}");
    assert_eq!(events[0]["destination"], "/pushed", "{res}");
    assert_eq!(events[0]["sameDocument"], true, "{res}");
    assert_eq!(events[0]["canIntercept"], true, "{res}");
    assert_eq!(events[0]["cancelable"], true, "{res}");
    assert_eq!(events[0]["userInitiated"], false, "{res}");
    assert_eq!(events[0]["hashChange"], false, "{res}");
    assert_eq!(events[0]["hasSignal"], true, "{res}");
    assert_eq!(events[0]["formData"], serde_json::Value::Null, "{res}");
    assert_eq!(
        events[0]["downloadRequest"],
        serde_json::Value::Null,
        "{res}"
    );
    assert_eq!(events[0]["info"], "undefined", "{res}");
    assert_eq!(events[0]["sourceElement"], serde_json::Value::Null, "{res}");
    assert_eq!(events[0]["isTrusted"], true, "{res}");
    // The destination of a push is not an entry yet.
    assert_eq!(events[0]["destinationKey"], "", "{res}");
    assert_eq!(events[0]["destinationId"], "", "{res}");
    assert_eq!(events[0]["destinationIndex"], -1, "{res}");

    assert_eq!(events[1]["navigationType"], "replace", "{res}");
    assert_eq!(events[1]["destination"], "/replaced", "{res}");
    assert_eq!(events[1]["hashChange"], false, "{res}");

    assert_eq!(events[2]["navigationType"], "push", "{res}");
    assert_eq!(
        events[2]["destination"], "/replaced#fragment-target",
        "{res}"
    );
    assert_eq!(events[2]["hashChange"], true, "{res}");
    assert_eq!(events[2]["sameDocument"], true, "{res}");

    // A click on a link to the fragment that the document is at already.
    assert_eq!(
        events[3]["destination"], "/replaced#fragment-target",
        "{res}"
    );
    assert_eq!(events[3]["sourceElement"], "fragment-link", "{res}");
    assert_eq!(events[3]["hashChange"], false, "{res}");
    assert_eq!(events[4]["destination"], "/replaced#other", "{res}");
    assert_eq!(events[4]["hashChange"], true, "{res}");

    assert_eq!(
        res["before"]["urls"],
        serde_json::json!([
            "/",
            "/replaced",
            "/replaced#fragment-target",
            "/replaced#fragment-target",
            "/replaced#other"
        ]),
        "{res}"
    );
    assert_eq!(
        res["successes"],
        serde_json::json!([
            "/pushed",
            "/replaced",
            "/replaced#fragment-target",
            "/replaced#fragment-target",
            "/replaced#other"
        ]),
        "{res}"
    );

    // Cancelled navigations leave the URL, the entries and the history alone.
    assert_eq!(events[5]["destination"], "/canceled", "{res}");
    assert_eq!(events[6]["destination"], "/replaced#canceled", "{res}");
    assert_eq!(events[7]["destination"], "/canceled-replace", "{res}");
    for after in [
        "afterCanceledPush",
        "afterCanceledFragment",
        "afterCanceledReplace",
    ] {
        assert_eq!(res[after], res["before"], "{after}: {res}");
    }
    assert_eq!(res["stateUnchanged"], true, "{res}");

    assert_eq!(res["synthetic"]["isTrusted"], false, "{res}");
    assert_eq!(res["synthetic"]["navigationType"], "replace", "{res}");
    assert_eq!(res["synthetic"]["canIntercept"], true, "{res}");
    assert_eq!(res["synthetic"]["hashChange"], true, "{res}");
    assert_eq!(res["synthetic"]["userInitiated"], true, "{res}");
    assert_eq!(res["synthetic"]["info"], 7, "{res}");
    assert_eq!(res["syntheticIntercept"], "SecurityError", "{res}");
    assert_eq!(res["syntheticScroll"], "SecurityError", "{res}");
    assert_eq!(res["interceptAfterDispatch"], "InvalidStateError", "{res}");
    assert_eq!(res["interceptOptionsType"], "TypeError", "{res}");
}

#[test]
fn pass8c2_navigation_intercept_makes_a_same_document_navigation() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r##"
        window.__sameDocumentMarker = "kept";
        const log = [];
        let release;
        const gate = new Promise((resolve) => { release = resolve; });
        let seen = null;
        let duringHandler = null;
        navigation.addEventListener("navigate", (event) => {
            seen = describe(event);
            event.intercept({
                async handler() {
                    log.push("handler:" + here());
                    duringHandler = {
                        transitionType: navigation.transition && navigation.transition.navigationType,
                        transitionFrom: navigation.transition && path(navigation.transition.from.url),
                        transitionTo: navigation.transition && path(navigation.transition.to.url),
                        entry: path(navigation.currentEntry.url),
                        state: navigation.currentEntry.getState(),
                    };
                    await gate;
                    log.push("handler done");
                },
            });
            log.push("intercepted:" + here());
        }, { once: true });
        navigation.addEventListener("currententrychange", () => log.push("currententrychange:" + here()), { once: true });
        navigation.addEventListener("navigatesuccess", () => log.push("navigatesuccess"), { once: true });

        const before = snapshot();
        const result = navigation.navigate("/spa/route?x=1", { state: { view: "detail" }, info: { via: "test" } });
        const afterCall = snapshot();
        const transition = navigation.transition;
        const committed = await settled(result.committed);
        log.push("committed");
        let finishedEarly = false;
        result.finished.then(() => { finishedEarly = true; });
        await sleep(100);
        const pendingWhileHandlerRuns = !finishedEarly && navigation.transition === transition && transition !== null;
        const transitionCommitted = await settled(transition.committed);
        release();
        const finished = await settled(result.finished);
        log.push("finished");
        await transition.finished;
        const after = snapshot();
        const stateAfter = navigation.currentEntry.getState();
        const transitionAfter = navigation.transition;

        // A handler that fails turns into `navigateerror`, with the navigation committed.
        let errorEvent = null;
        navigation.addEventListener("navigateerror", (event) => {
            errorEvent = { message: event.message, isError: event.error instanceof RangeError, text: String(event.error) };
        }, { once: true });
        let abortedSignal = null;
        navigation.addEventListener("navigate", (event) => {
            abortedSignal = event.signal;
            event.intercept({ handler: () => Promise.reject(new RangeError("handler failed")) });
        }, { once: true });
        const failing = navigation.navigate("/spa/failing", { history: "replace" });
        const failingCommitted = await settled(failing.committed);
        const failingFinished = await settled(failing.finished);
        const afterFailure = snapshot();

        // A handler that throws, and several handlers at once.
        navigation.addEventListener("navigate", (event) => {
            event.intercept({ handler() { throw new TypeError("thrown"); } });
        }, { once: true });
        const throwing = await settled(navigation.navigate("/spa/throwing").finished);
        let handlersRun = 0;
        navigation.addEventListener("navigate", (event) => {
            event.intercept({ async handler() { handlersRun += 1; } });
            event.intercept({ async handler() { await sleep(20); handlersRun += 10; } });
            event.intercept();
        }, { once: true });
        const several = await settled(navigation.navigate("/spa/several").finished);

        return {
            seen, duringHandler, log, before, afterCall, committed, pendingWhileHandlerRuns,
            transitionCommitted, finished, after,
            stateAfter, transitionAfter,
            marker: window.__sameDocumentMarker,
            errorEvent, failingCommitted, failingFinished, afterFailure,
            signalAborted: abortedSignal.aborted,
            signalReason: String(abortedSignal.reason),
            throwing, several, handlersRun,
            final: snapshot(),
        };
        "##,
    );
    assert_eq!(res["seen"]["navigationType"], "push", "{res}");
    assert_eq!(res["seen"]["destination"], "/spa/route?x=1", "{res}");
    assert_eq!(res["seen"]["sameDocument"], false, "{res}");
    assert_eq!(res["seen"]["canIntercept"], true, "{res}");
    assert_eq!(
        res["seen"]["info"],
        serde_json::json!({ "via": "test" }),
        "{res}"
    );

    // The URL and the entries change as soon as the event is dispatched, without a load.
    assert_eq!(res["afterCall"]["here"], "/spa/route?x=1", "{res}");
    assert_eq!(
        res["afterCall"]["urls"],
        serde_json::json!(["/", "/spa/route?x=1"]),
        "{res}"
    );
    assert_eq!(res["afterCall"]["index"], 1, "{res}");
    assert_eq!(res["afterCall"]["historyLength"], 2, "{res}");
    assert_eq!(res["duringHandler"]["transitionType"], "push", "{res}");
    assert_eq!(res["duringHandler"]["transitionFrom"], "/", "{res}");
    assert_eq!(
        res["duringHandler"]["transitionTo"], "/spa/route?x=1",
        "{res}"
    );
    assert_eq!(res["duringHandler"]["entry"], "/spa/route?x=1", "{res}");
    assert_eq!(
        res["duringHandler"]["state"],
        serde_json::json!({ "view": "detail" }),
        "{res}"
    );
    assert_eq!(res["committed"]["ok"], true, "{res}");
    assert_eq!(res["committed"]["url"], "/spa/route?x=1", "{res}");
    assert_eq!(res["committed"]["index"], 1, "{res}");
    assert_eq!(res["pendingWhileHandlerRuns"], true, "{res}");
    assert_eq!(res["transitionCommitted"]["ok"], true, "{res}");
    assert_eq!(res["finished"]["ok"], true, "{res}");
    assert_eq!(res["finished"]["url"], "/spa/route?x=1", "{res}");
    assert_eq!(
        res["log"],
        serde_json::json!([
            "intercepted:/",
            "currententrychange:/spa/route?x=1",
            "handler:/spa/route?x=1",
            "committed",
            "handler done",
            "navigatesuccess",
            "finished",
        ]),
        "{res}"
    );
    assert_eq!(res["after"], res["afterCall"], "{res}");
    assert_eq!(
        res["stateAfter"],
        serde_json::json!({ "view": "detail" }),
        "{res}"
    );
    assert_eq!(res["marker"], "kept", "{res}");
    assert_eq!(res["transitionAfter"], serde_json::Value::Null, "{res}");

    assert_eq!(res["failingCommitted"]["ok"], true, "{res}");
    assert_eq!(res["failingCommitted"]["url"], "/spa/failing", "{res}");
    assert_eq!(res["failingFinished"]["ok"], false, "{res}");
    assert_eq!(res["failingFinished"]["name"], "RangeError", "{res}");
    assert_eq!(res["errorEvent"]["isError"], true, "{res}");
    assert_eq!(
        res["errorEvent"]["text"], "RangeError: handler failed",
        "{res}"
    );
    assert_eq!(res["signalAborted"], true, "{res}");
    assert_eq!(res["signalReason"], "RangeError: handler failed", "{res}");
    assert_eq!(
        res["afterFailure"]["urls"],
        serde_json::json!(["/", "/spa/failing"]),
        "{res}"
    );
    assert_eq!(res["afterFailure"]["keys"], res["after"]["keys"], "{res}");
    assert_ne!(
        res["afterFailure"]["ids"][1], res["after"]["ids"][1],
        "{res}"
    );

    assert_eq!(res["throwing"]["ok"], false, "{res}");
    assert_eq!(res["throwing"]["name"], "TypeError", "{res}");
    assert_eq!(res["several"]["ok"], true, "{res}");
    assert_eq!(res["handlersRun"], 11, "{res}");
    assert_eq!(
        res["final"]["urls"],
        serde_json::json!(["/", "/spa/failing", "/spa/throwing", "/spa/several"]),
        "{res}"
    );
    assert_eq!(res["final"]["historyLength"], 4, "{res}");
}

#[test]
fn pass8c2_navigation_navigate_without_intercept_loads_a_new_document() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r##"
        window.__firstDocument = true;
        const first = snapshot();
        sessionStorage.setItem("first", JSON.stringify(first));
        let seen = null;
        navigation.addEventListener("navigate", (event) => { seen = describe(event); });
        navigation.navigate("/next?x=1", { state: { from: "first" } });
        return { first, seen, hereAfterCall: here() };
        "##,
    );
    // The call only starts the load: the URL of this document does not change.
    assert_eq!(res["hereAfterCall"], "/", "{res}");
    assert_eq!(res["seen"]["navigationType"], "push", "{res}");
    assert_eq!(res["seen"]["destination"], "/next?x=1", "{res}");
    assert_eq!(res["seen"]["sameDocument"], false, "{res}");
    assert_eq!(res["seen"]["cancelable"], true, "{res}");

    wait_until(
        &harness,
        2,
        r##"location.pathname === "/next" && document.readyState === "complete" && window.__firstDocument === undefined"##,
    );
    let res = run(
        &harness,
        3,
        r##"
        const first = JSON.parse(sessionStorage.getItem("first"));
        const second = snapshot();
        const previous = navigation.entries()[0];
        sessionStorage.setItem("second", JSON.stringify(second));
        window.__secondDocument = true;
        return {
            first, second,
            isNewDocument: window.__firstDocument === undefined,
            search: location.search,
            state: navigation.currentEntry.getState(),
            currentSameDocument: navigation.currentEntry.sameDocument,
            previousSameDocument: previous.sameDocument,
            previousState: errorName(() => previous.getState()),
        };
        "##,
    );
    assert_eq!(res["isNewDocument"], true, "{res}");
    assert_eq!(res["search"], "?x=1", "{res}");
    assert_eq!(
        res["second"]["urls"],
        serde_json::json!(["/", "/next?x=1"]),
        "{res}"
    );
    assert_eq!(res["second"]["index"], 1, "{res}");
    assert_eq!(res["second"]["historyLength"], 2, "{res}");
    // The entry of the first document keeps its key and id across documents.
    assert_eq!(res["second"]["keys"][0], res["first"]["keys"][0], "{res}");
    assert_eq!(res["second"]["ids"][0], res["first"]["ids"][0], "{res}");
    assert_eq!(
        res["state"],
        serde_json::json!({ "from": "first" }),
        "{res}"
    );
    assert_eq!(res["currentSameDocument"], true, "{res}");
    assert_eq!(res["previousSameDocument"], false, "{res}");
    assert_eq!(res["previousState"], "no error", "{res}");

    // `navigation.back()` across documents. The document goes away, so what its `navigate`
    // event says is left in the session storage.
    run(
        &harness,
        4,
        r##"
        navigation.addEventListener("navigate", (event) => {
            sessionStorage.setItem("traverse", JSON.stringify(describe(event)));
        });
        setTimeout(() => {
            const result = navigation.back();
            result.committed.catch(() => {});
            result.finished.catch(() => {});
        }, 0);
        return true;
        "##,
    );
    wait_until(
        &harness,
        5,
        r##"location.pathname === "/" && window.__secondDocument === undefined"##,
    );
    let back = run(
        &harness,
        6,
        r##"
        const second = JSON.parse(sessionStorage.getItem("second"));
        return {
            second, now: snapshot(), seen: JSON.parse(sessionStorage.getItem("traverse")),
            state: navigation.entries()[1].getState(),
        };
        "##,
    );
    // The traversal is announced, but a cross-document one can be neither canceled nor
    // intercepted.
    assert_eq!(back["seen"]["navigationType"], "traverse", "{back}");
    assert_eq!(back["seen"]["destination"], "/", "{back}");
    assert_eq!(back["seen"]["sameDocument"], false, "{back}");
    assert_eq!(back["seen"]["canIntercept"], false, "{back}");
    assert_eq!(back["seen"]["cancelable"], false, "{back}");
    assert_eq!(back["seen"]["destinationIndex"], 0, "{back}");
    assert_eq!(
        back["state"],
        serde_json::json!({ "from": "first" }),
        "{back}"
    );
    assert_eq!(back["now"]["index"], 0, "{back}");
    assert_eq!(
        back["now"]["urls"],
        serde_json::json!(["/", "/next?x=1"]),
        "{back}"
    );
    assert_eq!(back["now"]["keys"], back["second"]["keys"], "{back}");
    assert_eq!(back["now"]["ids"], back["second"]["ids"], "{back}");
    assert_eq!(back["now"]["canGoForward"], true, "{back}");
    assert_eq!(back["now"]["canGoBack"], false, "{back}");

    // A reload that is not intercepted loads the document again, into the same entry.
    run(
        &harness,
        7,
        r##"
        window.__beforeReload = true;
        setTimeout(() => {
            const result = navigation.reload({ state: { reloaded: true } });
            result.committed.catch(() => {});
            result.finished.catch(() => {});
        }, 0);
        return true;
        "##,
    );
    wait_until(
        &harness,
        8,
        r##"window.__beforeReload === undefined && document.readyState === "complete" && navigation.currentEntry.getState() !== undefined"##,
    );
    let reloaded = run(
        &harness,
        9,
        r##"return { now: snapshot(), state: navigation.currentEntry.getState() };"##,
    );
    assert_eq!(reloaded["now"]["urls"], back["now"]["urls"], "{reloaded}");
    assert_eq!(reloaded["now"]["keys"], back["now"]["keys"], "{reloaded}");
    assert_eq!(reloaded["now"]["ids"], back["now"]["ids"], "{reloaded}");
    assert_eq!(reloaded["now"]["index"], 0, "{reloaded}");
    assert_eq!(reloaded["now"]["historyLength"], 2, "{reloaded}");
    assert_eq!(
        reloaded["state"],
        serde_json::json!({ "reloaded": true }),
        "{reloaded}"
    );

    // The reload button of the browser is not announced, and keeps the entry too.
    run(
        &harness,
        10,
        r##"
        window.__beforeReload = true;
        navigation.addEventListener("navigate", () => sessionStorage.setItem("uiReload", "announced"));
        return true;
        "##,
    );
    harness.send_to_engine(ShellToEngine::Reload {
        tab_id: harness.tab_id(),
    });
    wait_until(
        &harness,
        11,
        r##"window.__beforeReload === undefined && document.readyState === "complete""##,
    );
    let reloaded_again = run(
        &harness,
        12,
        r##"return { now: snapshot(), state: navigation.currentEntry.getState(), announced: sessionStorage.getItem("uiReload") };"##,
    );
    assert_eq!(reloaded_again["now"], reloaded["now"], "{reloaded_again}");
    assert_eq!(
        reloaded_again["state"],
        serde_json::json!({ "reloaded": true }),
        "{reloaded_again}"
    );
    assert_eq!(
        reloaded_again["announced"],
        serde_json::Value::Null,
        "{reloaded_again}"
    );
}

#[test]
fn pass8c2_navigation_navigate_event_for_links_forms_and_location() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r##"
        window.__sameDocumentMarker = "kept";
        const events = [];
        let action = "cancel";
        navigation.addEventListener("navigate", (event) => {
            const description = describe(event);
            if (action === "cancel") {
                event.preventDefault();
            } else if (action === "intercept") {
                description.interceptError = errorName(() => event.intercept({ async handler() {} }));
                // What cannot be intercepted is canceled, to keep this document.
                if (description.interceptError !== "no error") event.preventDefault();
            }
            events.push(description);
        });

        document.getElementById("link").click();
        document.getElementById("cross-origin-link").click();
        location.assign("/assigned");
        location.replace("/location-replaced");
        location.href = "/href";
        location.reload();
        // Form submissions navigate from a task.
        document.getElementById("post-form").requestSubmit(document.getElementById("post-submit"));
        await sleep(100);
        document.getElementById("get-form").submit();
        await sleep(100);
        const afterCanceled = snapshot();

        // The same navigations, intercepted: they become same-document navigations.
        action = "intercept";
        document.getElementById("link").click();
        const afterInterceptedLink = snapshot();
        document.getElementById("post-form").requestSubmit();
        await sleep(100);
        const afterInterceptedForm = snapshot();
        document.getElementById("cross-origin-link").click();
        await sleep(50);
        return {
            events, afterCanceled, afterInterceptedLink, afterInterceptedForm,
            marker: window.__sameDocumentMarker,
        };
        "##,
    );
    let events = res["events"].as_array().expect("events");
    assert_eq!(events.len(), 11, "{res}");

    assert_eq!(events[0]["navigationType"], "push", "{res}");
    assert_eq!(events[0]["destination"], "/linked?from=link", "{res}");
    assert_eq!(events[0]["sourceElement"], "link", "{res}");
    assert_eq!(events[0]["sameDocument"], false, "{res}");
    assert_eq!(events[0]["canIntercept"], true, "{res}");
    assert_eq!(events[0]["cancelable"], true, "{res}");
    assert_eq!(events[0]["hashChange"], false, "{res}");
    // `click()` is not a user activation.
    assert_eq!(events[0]["userInitiated"], false, "{res}");

    // A cross-origin destination can be canceled, but not intercepted.
    assert_eq!(
        events[1]["destination"], "http://cross-origin.invalid/",
        "{res}"
    );
    assert_eq!(events[1]["canIntercept"], false, "{res}");
    assert_eq!(events[1]["cancelable"], true, "{res}");
    assert_eq!(events[1]["sourceElement"], "cross-origin-link", "{res}");

    assert_eq!(events[2]["destination"], "/assigned", "{res}");
    assert_eq!(events[2]["navigationType"], "push", "{res}");
    assert_eq!(events[3]["destination"], "/location-replaced", "{res}");
    assert_eq!(events[3]["navigationType"], "replace", "{res}");
    assert_eq!(events[4]["destination"], "/href", "{res}");
    assert_eq!(events[4]["navigationType"], "push", "{res}");
    assert_eq!(events[5]["destination"], "/", "{res}");
    assert_eq!(events[5]["navigationType"], "reload", "{res}");
    assert_eq!(events[5]["sameDocument"], false, "{res}");

    assert_eq!(events[6]["destination"], "/posted", "{res}");
    assert_eq!(events[6]["navigationType"], "push", "{res}");
    assert_eq!(
        events[6]["formData"],
        serde_json::json!(["field=posted value", "button=pressed"]),
        "{res}"
    );
    assert_eq!(events[6]["sourceElement"], "post-submit", "{res}");
    // The entry list of a GET submission is in the URL, not in `formData`.
    assert_eq!(events[7]["destination"], "/got?q=1", "{res}");
    assert_eq!(events[7]["formData"], serde_json::Value::Null, "{res}");
    assert_eq!(events[7]["sourceElement"], "get-form", "{res}");

    // Nothing navigated while the events were canceled.
    assert_eq!(res["afterCanceled"]["here"], "/", "{res}");
    assert_eq!(res["afterCanceled"]["length"], 1, "{res}");
    assert_eq!(res["afterCanceled"]["historyLength"], 1, "{res}");

    assert_eq!(events[8]["interceptError"], "no error", "{res}");
    assert_eq!(
        res["afterInterceptedLink"]["here"], "/linked?from=link",
        "{res}"
    );
    assert_eq!(
        res["afterInterceptedLink"]["urls"],
        serde_json::json!(["/", "/linked?from=link"]),
        "{res}"
    );
    assert_eq!(events[9]["interceptError"], "no error", "{res}");
    assert_eq!(
        events[9]["formData"],
        serde_json::json!(["field=posted value"]),
        "{res}"
    );
    assert_eq!(res["afterInterceptedForm"]["here"], "/posted", "{res}");
    assert_eq!(res["afterInterceptedForm"]["length"], 3, "{res}");
    assert_eq!(events[10]["interceptError"], "SecurityError", "{res}");
    assert_eq!(res["marker"], "kept", "{res}");
}

#[test]
fn pass8c2_navigation_user_click_and_browser_ui_navigations() {
    let harness = LiveServoHarness::start(PAGE);
    run(
        &harness,
        1,
        r##"
        window.__events = [];
        navigation.addEventListener("navigate", (event) => {
            window.__events.push(describe(event));
            if (event.navigationType !== "traverse") {
                event.intercept();
            } else if (window.__cancelTraversals) {
                event.preventDefault();
            }
        });
        return true;
        "##,
    );
    // A real click on the link, which the listener turns into a same-document navigation.
    click_at(&harness, 30.0, 30.0);
    wait_until(
        &harness,
        2,
        r##"window.__events.length === 1 && location.pathname === "/linked""##,
    );
    let res = run(
        &harness,
        3,
        "return { events: window.__events, now: snapshot() };",
    );
    assert_eq!(res["events"][0]["navigationType"], "push", "{res}");
    assert_eq!(res["events"][0]["userInitiated"], true, "{res}");
    assert_eq!(res["events"][0]["sourceElement"], "link", "{res}");
    assert_eq!(
        res["events"][0]["destination"], "/linked?from=link",
        "{res}"
    );
    assert_eq!(
        res["now"]["urls"],
        serde_json::json!(["/", "/linked?from=link"]),
        "{res}"
    );

    // The back button of the browser: the page is told, and cannot cancel it.
    run(
        &harness,
        4,
        "window.__cancelTraversals = true; return true;",
    );
    harness.send_to_engine(ShellToEngine::GoBack {
        tab_id: harness.tab_id(),
    });
    wait_until(
        &harness,
        5,
        r##"location.pathname === "/" && navigation.currentEntry.index === 0"##,
    );
    let res = run(
        &harness,
        6,
        "return { events: window.__events, now: snapshot() };",
    );
    assert_eq!(res["events"][1]["navigationType"], "traverse", "{res}");
    assert_eq!(res["events"][1]["userInitiated"], true, "{res}");
    assert_eq!(res["events"][1]["cancelable"], false, "{res}");
    assert_eq!(res["events"][1]["destination"], "/", "{res}");
    assert_eq!(res["events"][1]["destinationIndex"], 0, "{res}");
    assert_eq!(res["events"][1]["sameDocument"], true, "{res}");
    assert_eq!(res["now"]["index"], 0, "{res}");
    assert_eq!(res["now"]["length"], 2, "{res}");

    harness.send_to_engine(ShellToEngine::GoForward {
        tab_id: harness.tab_id(),
    });
    wait_until(
        &harness,
        7,
        r##"location.pathname === "/linked" && navigation.currentEntry.index === 1"##,
    );

    // A load that the browser UI starts is not announced to the page, and really loads.
    run(&harness, 8, "window.__oldDocument = true; return true;");
    harness.send_to_engine(ShellToEngine::Navigate {
        tab_id: harness.tab_id(),
        url: origin(&harness) + "/typed",
    });
    wait_until(
        &harness,
        9,
        r##"location.pathname === "/typed" && document.readyState === "complete" && window.__oldDocument === undefined"##,
    );
    let res = run(&harness, 10, "return snapshot();");
    assert_eq!(
        res["urls"],
        serde_json::json!(["/", "/linked?from=link", "/typed"]),
        "{res}"
    );
    assert_eq!(res["index"], 2, "{res}");
}

fn origin(harness: &LiveServoHarness) -> String {
    harness
        .eval_js(999_999, "location.origin", false)
        .as_str()
        .expect("origin")
        .to_owned()
}

#[test]
fn pass8c2_navigation_traversal_methods_and_promises() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r##"
        const events = [];
        let cancelNext = false;
        let interceptNext = false;
        navigation.addEventListener("navigate", (event) => {
            if (event.navigationType !== "traverse") return;
            events.push(describe(event));
            if (cancelNext) {
                cancelNext = false;
                event.preventDefault();
            } else if (interceptNext) {
                interceptNext = false;
                event.intercept({ async handler() { await sleep(30); window.__traverseHandlerRan = here(); } });
            }
        });
        const noEntries = {
            back: await settled(navigation.back().finished),
            forward: await settled(navigation.forward().committed),
            unknownKey: await settled(navigation.traverseTo("no-such-key").finished),
        };
        const current = navigation.traverseTo(navigation.currentEntry.key);
        const toCurrent = { committed: await settled(current.committed), finished: await settled(current.finished) };

        history.pushState({ n: 1 }, "", "/one");
        history.pushState({ n: 2 }, "", "/two");
        const keys = navigation.entries().map((entry) => entry.key);
        const popstates = [];
        window.addEventListener("popstate", (event) => popstates.push(JSON.stringify(event.state) + "@" + here()));

        const back = navigation.back({ info: "going back" });
        const hereAfterBackCall = here();
        const backCommitted = await settled(back.committed);
        const backFinished = await settled(back.finished);
        const afterBack = snapshot();

        const first = navigation.traverseTo(keys[0]);
        const repeated = navigation.traverseTo(keys[0]);
        const samePromises = first.committed === repeated.committed && first.finished === repeated.finished;
        const firstFinished = await settled(first.finished);
        const afterTraverseTo = snapshot();

        const forwardFinished = await settled(navigation.forward().finished);
        const afterForward = snapshot();

        // A canceled traversal stays where it is.
        cancelNext = true;
        const canceled = navigation.traverseTo(keys[2]);
        const canceledCommitted = await settled(canceled.committed);
        const canceledFinished = await settled(canceled.finished);
        await sleep(100);
        const afterCanceled = snapshot();
        cancelNext = true;
        history.back();
        await sleep(200);
        const afterCanceledHistoryBack = snapshot();

        // An intercepted traversal waits for its handler.
        interceptNext = true;
        const intercepted = navigation.traverseTo(keys[2]);
        const interceptedCommitted = await settled(intercepted.committed);
        const ranAtCommit = window.__traverseHandlerRan;
        const interceptedFinished = await settled(intercepted.finished);
        const afterIntercepted = snapshot();

        return {
            noEntries, toCurrent, events, popstates, hereAfterBackCall, backCommitted, backFinished,
            afterBack, samePromises, firstFinished, afterTraverseTo, forwardFinished, afterForward,
            canceledCommitted, canceledFinished, afterCanceled, afterCanceledHistoryBack,
            interceptedCommitted, ranAtCommit: ranAtCommit === undefined, interceptedFinished,
            afterIntercepted, traverseHandlerRan: window.__traverseHandlerRan, keys,
        };
        "##,
    );
    for case in ["back", "forward", "unknownKey"] {
        assert_eq!(res["noEntries"][case]["ok"], false, "{case}: {res}");
        assert_eq!(
            res["noEntries"][case]["name"], "InvalidStateError",
            "{case}: {res}"
        );
    }
    assert_eq!(res["toCurrent"]["committed"]["url"], "/", "{res}");
    assert_eq!(res["toCurrent"]["finished"]["url"], "/", "{res}");

    // Traversals are asynchronous.
    assert_eq!(res["hereAfterBackCall"], "/two", "{res}");
    assert_eq!(res["backCommitted"]["url"], "/one", "{res}");
    assert_eq!(res["backFinished"]["url"], "/one", "{res}");
    assert_eq!(res["backFinished"]["index"], 1, "{res}");
    assert_eq!(res["afterBack"]["index"], 1, "{res}");
    assert_eq!(res["afterBack"]["here"], "/one", "{res}");
    assert_eq!(res["samePromises"], true, "{res}");
    assert_eq!(res["firstFinished"]["url"], "/", "{res}");
    assert_eq!(res["afterTraverseTo"]["index"], 0, "{res}");
    assert_eq!(res["forwardFinished"]["url"], "/one", "{res}");
    assert_eq!(res["afterForward"]["index"], 1, "{res}");
    assert_eq!(res["afterForward"]["length"], 3, "{res}");

    let events = res["events"].as_array().expect("events");
    assert_eq!(events.len(), 6, "{res}");
    assert_eq!(events[0]["navigationType"], "traverse", "{res}");
    assert_eq!(events[0]["destination"], "/one", "{res}");
    assert_eq!(events[0]["destinationKey"], res["keys"][1], "{res}");
    assert_eq!(events[0]["destinationIndex"], 1, "{res}");
    assert_eq!(events[0]["sameDocument"], true, "{res}");
    assert_eq!(events[0]["cancelable"], true, "{res}");
    assert_eq!(events[0]["canIntercept"], true, "{res}");
    assert_eq!(events[0]["userInitiated"], false, "{res}");
    assert_eq!(events[0]["info"], "going back", "{res}");
    assert_eq!(events[1]["destinationIndex"], 0, "{res}");
    assert_eq!(events[2]["destinationIndex"], 1, "{res}");

    assert_eq!(res["canceledCommitted"]["ok"], false, "{res}");
    assert_eq!(res["canceledCommitted"]["name"], "AbortError", "{res}");
    assert_eq!(res["canceledFinished"]["name"], "AbortError", "{res}");
    assert_eq!(res["afterCanceled"], res["afterForward"], "{res}");
    assert_eq!(events[4]["destinationIndex"], 0, "{res}");
    assert_eq!(
        res["afterCanceledHistoryBack"], res["afterForward"],
        "{res}"
    );

    assert_eq!(res["interceptedCommitted"]["url"], "/two", "{res}");
    assert_eq!(res["ranAtCommit"], true, "{res}");
    assert_eq!(res["interceptedFinished"]["url"], "/two", "{res}");
    assert_eq!(res["traverseHandlerRan"], "/two", "{res}");
    assert_eq!(res["afterIntercepted"]["index"], 2, "{res}");
    assert_eq!(
        res["popstates"],
        serde_json::json!([
            r##"{"n":1}@/one"##,
            "null@/",
            r##"{"n":1}@/one"##,
            r##"{"n":2}@/two"##
        ]),
        "{res}"
    );
}

#[test]
fn pass8c2_navigation_reload_and_navigate_options() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r##"
        window.__sameDocumentMarker = "kept";
        const events = [];
        let mode = "intercept";
        navigation.addEventListener("navigate", (event) => {
            events.push(describe(event));
            if (mode === "intercept") event.intercept();
            else if (mode === "cancel") event.preventDefault();
        });
        navigation.updateCurrentEntry({ state: { kept: 1 } });
        const idBefore = navigation.currentEntry.id;

        // An intercepted reload does not load anything, and keeps the entry.
        const reload = navigation.reload({ info: "reloading" });
        const reloadFinished = await settled(reload.finished);
        const afterReload = {
            sameId: navigation.currentEntry.id === idBefore,
            state: navigation.currentEntry.getState(),
            length: navigation.entries().length,
        };
        const reloadWithState = await settled(navigation.reload({ state: { replaced: 2 } }).finished);
        const stateAfterReloadWithState = navigation.currentEntry.getState();

        const replaced = await settled(navigation.navigate("/replaced", { history: "replace", state: "s" }).finished);
        const afterReplace = snapshot();
        // Navigating to the URL of the document is a "replace" by default.
        const same = await settled(navigation.navigate(location.href).finished);
        const fragment = await settled(navigation.navigate("#fragment-target", { state: [1, 2] }).finished);
        const stateAfterFragment = navigation.currentEntry.getState();
        const afterFragment = snapshot();

        mode = "cancel";
        const canceled = navigation.navigate("/canceled");
        const canceledCommitted = await settled(canceled.committed);
        const canceledFinished = await settled(canceled.finished);
        const canceledReload = await settled(navigation.reload().finished);
        const afterCanceled = snapshot();

        mode = "none";
        const errors = {
            invalidUrl: await settled(navigation.navigate("http://[invalid").finished),
            javascriptUrl: await settled(navigation.navigate("javascript:void 0").committed),
            unserializableState: await settled(navigation.navigate("/x", { state: () => {} }).finished),
            unserializableReloadState: await settled(navigation.reload({ state: window }).finished),
            badHistory: errorName(() => navigation.navigate("/x", { history: "sideways" })),
        };
        return {
            events: events.map((event) => [event.navigationType, event.destination, event.info, event.hashChange, event.sameDocument]),
            reloadFinished, afterReload, reloadWithState, stateAfterReloadWithState, replaced,
            afterReplace, same, fragment, stateAfterFragment, afterFragment, canceledCommitted,
            canceledFinished, canceledReload, afterCanceled, errors,
            eventsAfterErrors: events.length,
            marker: window.__sameDocumentMarker,
        };
        "##,
    );
    assert_eq!(
        res["events"],
        serde_json::json!([
            ["reload", "/", "reloading", false, false],
            ["reload", "/", "undefined", false, false],
            ["replace", "/replaced", "undefined", false, false],
            ["replace", "/replaced", "undefined", false, false],
            ["push", "/replaced#fragment-target", "undefined", true, true],
            ["push", "/canceled", "undefined", false, false],
            [
                "reload",
                "/replaced#fragment-target",
                "undefined",
                false,
                false
            ],
        ]),
        "{res}"
    );
    assert_eq!(res["reloadFinished"]["ok"], true, "{res}");
    assert_eq!(res["afterReload"]["sameId"], true, "{res}");
    assert_eq!(
        res["afterReload"]["state"],
        serde_json::json!({ "kept": 1 }),
        "{res}"
    );
    assert_eq!(res["afterReload"]["length"], 1, "{res}");
    assert_eq!(res["reloadWithState"]["ok"], true, "{res}");
    assert_eq!(
        res["stateAfterReloadWithState"],
        serde_json::json!({ "replaced": 2 }),
        "{res}"
    );
    assert_eq!(res["replaced"]["url"], "/replaced", "{res}");
    assert_eq!(res["afterReplace"]["length"], 1, "{res}");
    assert_eq!(res["afterReplace"]["historyLength"], 1, "{res}");
    assert_eq!(res["same"]["ok"], true, "{res}");
    assert_eq!(res["fragment"]["url"], "/replaced#fragment-target", "{res}");
    assert_eq!(
        res["stateAfterFragment"],
        serde_json::json!([1, 2]),
        "{res}"
    );
    assert_eq!(res["afterFragment"]["length"], 2, "{res}");

    assert_eq!(res["canceledCommitted"]["name"], "AbortError", "{res}");
    assert_eq!(res["canceledFinished"]["name"], "AbortError", "{res}");
    assert_eq!(res["canceledReload"]["name"], "AbortError", "{res}");
    assert_eq!(res["afterCanceled"], res["afterFragment"], "{res}");

    assert_eq!(res["errors"]["invalidUrl"]["name"], "SyntaxError", "{res}");
    assert_eq!(
        res["errors"]["javascriptUrl"]["name"], "NotSupportedError",
        "{res}"
    );
    assert_eq!(
        res["errors"]["unserializableState"]["name"], "DataCloneError",
        "{res}"
    );
    assert_eq!(
        res["errors"]["unserializableReloadState"]["name"], "DataCloneError",
        "{res}"
    );
    assert_eq!(res["errors"]["badHistory"], "TypeError", "{res}");
    assert_eq!(res["eventsAfterErrors"], 7, "{res}");
    assert_eq!(res["marker"], "kept", "{res}");
}

#[test]
fn pass8c2_navigation_state_and_current_entry_change() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r##"
        const changes = [];
        navigation.addEventListener("currententrychange", (event) => {
            changes.push({
                navigationType: event.navigationType,
                from: path(event.from.url),
                fromIsEntry: event.from instanceof NavigationHistoryEntry,
                to: path(navigation.currentEntry.url),
                isTrusted: event.isTrusted,
            });
        });
        const first = navigation.currentEntry;
        navigation.updateCurrentEntry({ state: { count: 1, nested: { list: [1, "two", null] } } });
        const firstState = first.getState();
        // Each call deserializes a new copy.
        const copies = first.getState() !== first.getState();
        const sameEntry = navigation.currentEntry === first;

        const errors = {
            missingState: errorName(() => navigation.updateCurrentEntry({})),
            noOptions: errorName(() => navigation.updateCurrentEntry()),
            unserializable: errorName(() => navigation.updateCurrentEntry({ state: () => {} })),
        };
        const stateAfterErrors = first.getState();

        // Platform objects that can be serialized are a part of the state.
        navigation.updateCurrentEntry({ state: { rect: new DOMRect(1, 2, 3, 4), when: new Date(5), map: new Map([["k", 1n]]) } });
        const rich = first.getState();
        const richState = {
            isRect: rich.rect instanceof DOMRect, width: rich.rect.width,
            when: rich.when instanceof Date && rich.when.getTime(),
            map: rich.map instanceof Map && String(rich.map.get("k")),
        };
        navigation.updateCurrentEntry({ state: firstState });

        // The history API does not carry the navigation API state over; a fragment navigation does.
        history.pushState({ classic: true }, "", "/pushed");
        const pushedState = navigation.currentEntry.getState();
        navigation.updateCurrentEntry({ state: "pushed state" });
        location.hash = "#fragment-target";
        const fragmentState = navigation.currentEntry.getState();
        history.replaceState(null, "", "/replaced");
        const replacedState = navigation.currentEntry.getState();

        // The state of an entry survives traversals, and is readable from the other entries.
        await navigation.traverseTo(first.key).finished;
        const firstStateAfterTraversal = navigation.currentEntry.getState();
        const otherStates = navigation.entries().map((entry) => entry.getState());
        const historyStateAtFirst = history.state;

        return {
            firstState, copies, sameEntry, errors, stateAfterErrors, richState,
            pushedStateIsUndefined: pushedState === undefined, fragmentState,
            replacedStateIsUndefined: replacedState === undefined,
            firstStateAfterTraversal,
            otherStates: otherStates.map((state) => state === undefined ? "undefined" : state),
            historyStateAtFirst, changes,
        };
        "##,
    );
    let state = serde_json::json!({ "count": 1, "nested": { "list": [1, "two", null] } });
    assert_eq!(res["firstState"], state, "{res}");
    assert_eq!(res["copies"], true, "{res}");
    assert_eq!(res["sameEntry"], true, "{res}");
    assert_eq!(res["errors"]["missingState"], "TypeError", "{res}");
    assert_eq!(res["errors"]["noOptions"], "TypeError", "{res}");
    assert_eq!(res["errors"]["unserializable"], "DataCloneError", "{res}");
    assert_eq!(res["stateAfterErrors"], state, "{res}");
    assert_eq!(
        res["richState"],
        serde_json::json!({ "isRect": true, "width": 3, "when": 5, "map": "1" }),
        "{res}"
    );
    assert_eq!(res["pushedStateIsUndefined"], true, "{res}");
    assert_eq!(res["fragmentState"], "pushed state", "{res}");
    assert_eq!(res["replacedStateIsUndefined"], true, "{res}");
    assert_eq!(res["firstStateAfterTraversal"], state, "{res}");
    assert_eq!(
        res["otherStates"],
        serde_json::json!([state, "pushed state", "undefined"]),
        "{res}"
    );
    assert_eq!(res["historyStateAtFirst"], serde_json::Value::Null, "{res}");

    let changes = res["changes"].as_array().expect("changes");
    assert_eq!(changes.len(), 8, "{res}");
    // `updateCurrentEntry()` is not a navigation.
    assert_eq!(
        changes[0]["navigationType"],
        serde_json::Value::Null,
        "{res}"
    );
    assert_eq!(changes[0]["from"], "/", "{res}");
    assert_eq!(changes[0]["to"], "/", "{res}");
    assert_eq!(changes[0]["fromIsEntry"], true, "{res}");
    assert_eq!(changes[0]["isTrusted"], true, "{res}");
    assert_eq!(
        changes[1]["navigationType"],
        serde_json::Value::Null,
        "{res}"
    );
    assert_eq!(
        changes[2]["navigationType"],
        serde_json::Value::Null,
        "{res}"
    );
    assert_eq!(changes[3]["navigationType"], "push", "{res}");
    assert_eq!(
        changes[4]["navigationType"],
        serde_json::Value::Null,
        "{res}"
    );
    assert_eq!(changes[5]["navigationType"], "push", "{res}");
    assert_eq!(changes[5]["to"], "/pushed#fragment-target", "{res}");
    assert_eq!(changes[6]["navigationType"], "replace", "{res}");
    assert_eq!(changes[7]["navigationType"], "traverse", "{res}");
    assert_eq!(changes[7]["from"], "/replaced", "{res}");
    assert_eq!(changes[7]["to"], "/", "{res}");
}

#[test]
fn pass8c2_navigation_a_new_navigation_aborts_the_ongoing_one() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r##"
        const errors = [];
        navigation.addEventListener("navigateerror", (event) => errors.push(event.error.name));
        let firstSignal = null;
        navigation.addEventListener("navigate", (event) => {
            if (!firstSignal) firstSignal = event.signal;
            event.intercept({ handler: () => sleep(200) });
        });
        const first = navigation.navigate("/first");
        const firstCommitted = await settled(first.committed);
        const second = navigation.navigate("/second");
        const firstFinished = await settled(first.finished);
        const abortedBeforeSecondFinished = firstSignal.aborted;
        const secondFinished = await settled(second.finished);

        // `window.stop()` aborts as well.
        const third = navigation.navigate("/third");
        await third.committed;
        window.stop();
        const thirdFinished = await settled(third.finished);
        return {
            firstCommitted, firstFinished, abortedBeforeSecondFinished, secondFinished, thirdFinished,
            reason: firstSignal.reason && firstSignal.reason.name,
            errors, now: snapshot(), transition: navigation.transition,
        };
        "##,
    );
    assert_eq!(res["firstCommitted"]["url"], "/first", "{res}");
    assert_eq!(res["firstFinished"]["ok"], false, "{res}");
    assert_eq!(res["firstFinished"]["name"], "AbortError", "{res}");
    assert_eq!(res["abortedBeforeSecondFinished"], true, "{res}");
    assert_eq!(res["reason"], "AbortError", "{res}");
    assert_eq!(res["secondFinished"]["url"], "/second", "{res}");
    assert_eq!(res["thirdFinished"]["name"], "AbortError", "{res}");
    assert_eq!(
        res["errors"],
        serde_json::json!(["AbortError", "AbortError"]),
        "{res}"
    );
    assert_eq!(
        res["now"]["urls"],
        serde_json::json!(["/", "/first", "/second", "/third"]),
        "{res}"
    );
    assert_eq!(res["transition"], serde_json::Value::Null, "{res}");
}

/// Every navigable has its own entries, which are a part of the joint session history of the
/// tab. A document with an opaque origin has none.
#[test]
fn pass8c2_navigation_child_navigables_and_opaque_origins() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r##"
        const frame = document.createElement("iframe");
        frame.src = "/frame";
        document.body.append(frame);
        await once(frame, "load");
        const inner = frame.contentWindow;
        const innerSnapshot = () => ({
            length: inner.navigation.entries().length,
            index: inner.navigation.currentEntry.index,
            urls: inner.navigation.entries().map((entry) => path(entry.url)),
        });
        const innerInitial = innerSnapshot();
        const topInitial = snapshot();

        inner.history.pushState(null, "", "/frame/one");
        inner.history.pushState(null, "", "/frame/two");
        const innerAfterPushes = innerSnapshot();
        const topAfterPushes = snapshot();

        const innerEvents = [];
        const topEvents = [];
        inner.navigation.addEventListener("navigate", (event) => {
            innerEvents.push([event.navigationType, event.cancelable, path(event.destination.url)]);
            event.preventDefault();
        });
        navigation.addEventListener("navigate", (event) => topEvents.push(event.navigationType));
        const disposed = [];
        const last = inner.navigation.currentEntry;
        last.addEventListener("dispose", () => disposed.push(path(last.url)));

        // The history of the tab goes back, which moves the frame only.
        const change = once(inner.navigation, "currententrychange");
        history.back();
        await change;
        const innerAfterBack = innerSnapshot();
        const topAfterBack = snapshot();
        const innerHere = inner.location.pathname;
        const topEventsAfterBack = topEvents.slice();

        // A push in the top-level navigable drops the forward entry of the frame.
        history.pushState(null, "", "/top-pushed");
        await sleep(200);
        const innerAfterTopPush = innerSnapshot();
        const topAfterTopPush = snapshot();

        const sandboxed = document.createElement("iframe");
        sandboxed.sandbox = "allow-scripts";
        sandboxed.srcdoc = `<script>
            const errorName = (fn) => { try { fn(); return "no error"; } catch (e) { return e.name; } };
            (async () => {
                const settled = (promise) => promise.then(() => "resolved", (e) => e.name);
                parent.postMessage({
                    inWindow: "navigation" in window,
                    length: navigation.entries().length,
                    current: navigation.currentEntry,
                    canGoBack: navigation.canGoBack,
                    canGoForward: navigation.canGoForward,
                    update: errorName(() => navigation.updateCurrentEntry({ state: 1 })),
                    back: await settled(navigation.back().finished),
                    traverseTo: await settled(navigation.traverseTo("key").committed),
                }, "*");
            })();
        <\/script>`;
        const message = once(window, "message");
        document.body.append(sandboxed);
        const opaque = (await message).data;

        return {
            innerInitial, topInitial, innerAfterPushes, topAfterPushes, innerEvents,
            topEventsAfterBack, innerAfterBack, topAfterBack, innerHere, innerAfterTopPush,
            topAfterTopPush, disposed, opaque,
        };
        "##,
    );
    assert_eq!(res["innerInitial"]["length"], 1, "{res}");
    assert_eq!(
        res["innerInitial"]["urls"],
        serde_json::json!(["/frame"]),
        "{res}"
    );
    assert_eq!(res["topInitial"]["length"], 1, "{res}");
    assert_eq!(res["topInitial"]["historyLength"], 1, "{res}");

    assert_eq!(
        res["innerAfterPushes"]["urls"],
        serde_json::json!(["/frame", "/frame/one", "/frame/two"]),
        "{res}"
    );
    assert_eq!(res["innerAfterPushes"]["index"], 2, "{res}");
    assert_eq!(res["topAfterPushes"]["length"], 1, "{res}");
    assert_eq!(res["topAfterPushes"]["canGoBack"], false, "{res}");
    assert_eq!(res["topAfterPushes"]["historyLength"], 3, "{res}");

    // A traversal of a child navigable cannot be canceled.
    assert_eq!(
        res["innerEvents"],
        serde_json::json!([["traverse", false, "/frame/one"]]),
        "{res}"
    );
    assert_eq!(res["topEventsAfterBack"], serde_json::json!([]), "{res}");
    assert_eq!(res["innerAfterBack"]["index"], 1, "{res}");
    assert_eq!(res["innerAfterBack"]["length"], 3, "{res}");
    assert_eq!(res["innerHere"], "/frame/one", "{res}");
    assert_eq!(res["topAfterBack"]["index"], 0, "{res}");
    assert_eq!(res["topAfterBack"]["here"], "/", "{res}");

    assert_eq!(
        res["topAfterTopPush"]["urls"],
        serde_json::json!(["/", "/top-pushed"]),
        "{res}"
    );
    assert_eq!(res["topAfterTopPush"]["historyLength"], 3, "{res}");
    assert_eq!(
        res["innerAfterTopPush"]["urls"],
        serde_json::json!(["/frame", "/frame/one"]),
        "{res}"
    );
    assert_eq!(res["innerAfterTopPush"]["index"], 1, "{res}");
    assert_eq!(res["disposed"], serde_json::json!(["/frame/two"]), "{res}");

    assert_eq!(res["opaque"]["inWindow"], true, "{res}");
    assert_eq!(res["opaque"]["length"], 0, "{res}");
    assert_eq!(res["opaque"]["current"], serde_json::Value::Null, "{res}");
    assert_eq!(res["opaque"]["canGoBack"], false, "{res}");
    assert_eq!(res["opaque"]["canGoForward"], false, "{res}");
    assert_eq!(res["opaque"]["update"], "InvalidStateError", "{res}");
    assert_eq!(res["opaque"]["back"], "InvalidStateError", "{res}");
    assert_eq!(res["opaque"]["traverseTo"], "InvalidStateError", "{res}");
}

/// The entries of another origin in the same tab are not exposed, and neither are traversals
/// to them.
#[test]
fn pass8c2_navigation_entries_of_other_origins_are_hidden() {
    let harness = LiveServoHarness::start(PAGE);
    let first = run(
        &harness,
        1,
        r##"
        history.pushState({ secret: 1 }, "", "/private/one");
        navigation.updateCurrentEntry({ state: "secret state" });
        history.pushState(null, "", "/private/two");
        window.__firstOrigin = true;
        navigation.addEventListener("navigate", (event) => {
            if (event.navigationType === "traverse") sessionStorage.setItem("traverse", event.destination.url);
        });
        const first = snapshot();
        // The same server, under another host name: another origin.
        const other = "http://localhost:" + location.port + "/other-origin";
        setTimeout(() => { location.href = other; }, 0);
        return first;
        "##,
    );
    assert_eq!(first["length"], 3, "{first}");
    wait_until(
        &harness,
        2,
        r##"location.hostname === "localhost" && document.readyState === "complete""##,
    );
    let other = run(
        &harness,
        3,
        r##"
        navigation.addEventListener("navigate", (event) => {
            if (event.navigationType === "traverse") sessionStorage.setItem("traverse", event.destination.url);
        });
        const other = {
            now: snapshot(),
            back: await settled(navigation.back().finished),
        };
        setTimeout(() => history.back(), 0);
        return other;
        "##,
    );
    // The joint session history has four entries, of which this origin sees its own.
    assert_eq!(
        other["now"]["urls"],
        serde_json::json!(["/other-origin"]),
        "{other}"
    );
    assert_eq!(other["now"]["index"], 0, "{other}");
    assert_eq!(other["now"]["canGoBack"], false, "{other}");
    assert_eq!(other["now"]["historyLength"], 4, "{other}");
    assert_eq!(other["back"]["name"], "InvalidStateError", "{other}");

    wait_until(
        &harness,
        4,
        r##"location.hostname === "127.0.0.1" && navigation.currentEntry !== null"##,
    );
    let back = run(
        &harness,
        5,
        r##"
        return {
            now: snapshot(), traverse: sessionStorage.getItem("traverse"),
            state: navigation.entries()[1].getState(),
        };
        "##,
    );
    assert_eq!(back["now"]["urls"], first["urls"], "{back}");
    assert_eq!(back["now"]["keys"], first["keys"], "{back}");
    assert_eq!(back["now"]["index"], 2, "{back}");
    assert_eq!(back["now"]["canGoForward"], false, "{back}");
    assert_eq!(back["now"]["historyLength"], 4, "{back}");
    assert_eq!(back["state"], "secret state", "{back}");
    // Neither document was told about the traversal between the origins.
    assert_eq!(back["traverse"], serde_json::Value::Null, "{back}");

    // Session storage is per origin: look at what the other origin recorded as well.
    run(
        &harness,
        6,
        r##"setTimeout(() => history.forward(), 0); return true;"##,
    );
    wait_until(
        &harness,
        7,
        r##"location.hostname === "localhost" && navigation.currentEntry !== null"##,
    );
    let other_again = run(
        &harness,
        8,
        r##"return { now: snapshot(), traverse: sessionStorage.getItem("traverse") };"##,
    );
    assert_eq!(
        other_again["now"]["urls"],
        serde_json::json!(["/other-origin"]),
        "{other_again}"
    );
    assert_eq!(
        other_again["traverse"],
        serde_json::Value::Null,
        "{other_again}"
    );
}

/// A site that only feature-detects the API, and keeps using the history API, behaves as it
/// did before the API was there.
#[test]
fn pass8c2_navigation_feature_detecting_pages_keep_working() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r##"
        // A router that prefers the navigation API when it is there.
        const routes = [];
        const useNavigationApi = "navigation" in window && typeof navigation.addEventListener === "function";
        if (useNavigationApi) {
            navigation.addEventListener("navigate", (event) => {
                if (!event.canIntercept || event.hashChange || event.downloadRequest !== null) return;
                const url = new URL(event.destination.url);
                if (!url.pathname.startsWith("/app/")) return;
                event.intercept({ async handler() { routes.push(url.pathname); } });
            });
        }
        const popstates = [];
        const hashchanges = [];
        window.addEventListener("popstate", (event) => popstates.push(JSON.stringify(event.state)));
        window.addEventListener("hashchange", (event) => hashchanges.push(path(event.newURL)));

        await navigation.navigate("/app/inbox").finished;
        history.pushState({ page: 2 }, "", "/app/settings");
        const stateAfterPush = history.state;
        location.hash = "#section";
        await once(window, "hashchange");
        history.back();
        await once(window, "popstate");
        const afterBack = { here: here(), state: history.state };
        history.back();
        await once(window, "popstate");
        return {
            useNavigationApi, routes, popstates, hashchanges, stateAfterPush, afterBack,
            final: snapshot(), finalState: history.state,
        };
        "##,
    );
    assert_eq!(res["useNavigationApi"], true, "{res}");
    // The router handles the two navigations, and the traversal back to the first route.
    assert_eq!(
        res["routes"],
        serde_json::json!(["/app/inbox", "/app/settings", "/app/inbox"]),
        "{res}"
    );
    assert_eq!(
        res["popstates"],
        serde_json::json!([r##"{"page":2}"##, "null"]),
        "{res}"
    );
    assert_eq!(
        res["stateAfterPush"],
        serde_json::json!({ "page": 2 }),
        "{res}"
    );
    assert_eq!(
        res["hashchanges"],
        serde_json::json!(["/app/settings#section", "/app/settings"]),
        "{res}"
    );
    assert_eq!(res["afterBack"]["here"], "/app/settings", "{res}");
    assert_eq!(
        res["afterBack"]["state"],
        serde_json::json!({ "page": 2 }),
        "{res}"
    );
    assert_eq!(res["final"]["here"], "/app/inbox", "{res}");
    assert_eq!(res["final"]["index"], 1, "{res}");
    assert_eq!(res["final"]["length"], 4, "{res}");
    assert_eq!(res["final"]["historyLength"], 4, "{res}");
    assert_eq!(res["finalState"], serde_json::Value::Null, "{res}");
}

/// Extracts the JS of the `input.navigation_api` probe from `scripts/compat_audit.py`, which
/// is a Python f-string: doubled braces stand for single ones.
fn audit_probe_js() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/compat_audit.py");
    let source = std::fs::read_to_string(path).expect("read compat_audit.py");
    let start = source
        .find(r##"await runProbe("input.navigation_api""##)
        .expect("input.navigation_api probe");
    let end = start
        + source[start..]
            .find("\n      }});\n")
            .expect("end of the input.navigation_api probe")
        + "\n      }});".len();
    source[start..end].replace("{{", "{").replace("}}", "}")
}

#[test]
fn pass8c2_navigation_compat_audit_probe_passes() {
    let harness = LiveServoHarness::start(PAGE);
    let probe = audit_probe_js();
    assert!(
        probe.contains(r##""behavioral""##),
        "the probe must be behavioral: {probe}"
    );
    // The same helpers as in the audit page.
    let body = format!(
        r##"
        const pass = (detail) => ({{ status: "PASS", detail }});
        const partial = (detail) => ({{ status: "PARTIAL", detail }});
        const fail = (detail) => ({{ status: "FAIL", detail }});
        let outcome = null;
        const runProbe = async (id, category, severity, probeType, impact, fn) => {{
            try {{
                outcome = {{ id, probeType, ...(await fn()) }};
            }} catch (e) {{
                outcome = {{ id, probeType, status: "FAIL", detail: "exception: " + e }};
            }}
        }};
        const hrefBefore = location.href;
        {probe}
        return {{ outcome, restored: location.href === hrefBefore, entries: navigation.entries().length }};
        "##
    );
    let res = run(&harness, 1, &body);
    assert_eq!(res["outcome"]["id"], "input.navigation_api", "{res}");
    assert_eq!(res["outcome"]["probeType"], "behavioral", "{res}");
    assert_eq!(res["outcome"]["status"], "PASS", "{res}");
    assert_eq!(res["restored"], true, "{res}");
}
