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
pub(crate) fn wait_until(harness: &LiveServoHarness, request_id: u64, expression: &str) {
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

pub(crate) fn click_at(harness: &LiveServoHarness, x: f32, y: f32) {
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

/// What a document of another origin may see of the session history, as JSON.
const OTHER_ORIGIN_VIEW: &str = r##"
    const view = () => ({
        href: location.href,
        origin: self.origin,
        urls: navigation.entries().map((entry) => entry.url),
        states: navigation.entries().map((entry) => {
            try { return entry.getState() === undefined ? "undefined" : entry.getState(); }
            catch (error) { return "threw " + error; }
        }),
        index: navigation.currentEntry.index,
        canGoBack: navigation.canGoBack,
        canGoForward: navigation.canGoForward,
        historyLength: history.length,
    });
"##;

/// A cross-origin "replace" navigation gives the new document one session history entry. The
/// entries that the replaced document had made stay those of its origin: the new document
/// does not see their URLs, keys or state, is not told about traversals to them, and does not
/// get their URLs when it traverses back: the old document is loaded again instead.
#[test]
fn pass8c2_navigation_cross_origin_replace_does_not_expose_the_replaced_entries() {
    let harness = LiveServoHarness::start(PAGE);
    let first = run(
        &harness,
        1,
        r##"
        history.pushState({ classic: "secret" }, "", "/private/one?token=SECRET1");
        navigation.updateCurrentEntry({ state: "secret state" });
        location.hash = "#access_token=SECRET2";
        await sleep(50);
        history.pushState(null, "", "/private/two");
        window.__firstDocument = true;
        const first = snapshot();
        setTimeout(() => { location.replace("http://localhost:" + location.port + "/evil"); }, 0);
        return first;
        "##,
    );
    assert_eq!(first["length"], 4, "{first}");
    wait_until(
        &harness,
        2,
        r##"location.hostname === "localhost" && document.readyState === "complete""##,
    );
    let other = run(
        &harness,
        3,
        &format!(
            r##"{OTHER_ORIGIN_VIEW}
            const record = (what) => sessionStorage.setItem(
                "seen", (sessionStorage.getItem("seen") || "") + what + " ");
            navigation.addEventListener("navigate", (event) => record("navigate:" + event.destination.url));
            navigation.addEventListener("currententrychange", () => record("currententrychange:" + location.href));
            addEventListener("popstate", () => record("popstate:" + location.href));
            addEventListener("hashchange", () => record("hashchange:" + location.href));
            const other = {{
                view: view(),
                key: navigation.currentEntry.key,
                back: await settled(navigation.back().finished),
                traverseToFirstKey: await settled(navigation.traverseTo("{}").finished),
            }};
            setTimeout(() => history.back(), 0);
            return other;
            "##,
            first["keys"][0].as_str().unwrap()
        ),
    );
    let port = other["view"]["href"]
        .as_str()
        .unwrap()
        .trim_start_matches("http://localhost:")
        .trim_end_matches("/evil")
        .to_owned();
    assert_eq!(
        other["view"]["urls"],
        serde_json::json!([format!("http://localhost:{port}/evil")]),
        "{other}"
    );
    assert_eq!(
        other["view"]["states"],
        serde_json::json!(["undefined"]),
        "{other}"
    );
    assert_eq!(other["view"]["index"], 0, "{other}");
    assert_eq!(other["view"]["canGoBack"], false, "{other}");
    assert_eq!(other["view"]["canGoForward"], false, "{other}");
    // The joint session history keeps its length: the entry was replaced.
    assert_eq!(other["view"]["historyLength"], 4, "{other}");
    assert_eq!(other["back"]["name"], "InvalidStateError", "{other}");
    assert_eq!(
        other["traverseToFirstKey"]["name"], "InvalidStateError",
        "{other}"
    );
    // The entry that replaced one of another origin does not keep its key.
    assert!(
        !first["keys"].as_array().unwrap().contains(&other["key"]),
        "{other} {first}"
    );
    assert!(!other.to_string().contains("SECRET"), "{other}");
    assert!(!other.to_string().contains("secret"), "{other}");

    // Going back loads the replaced document's entry again, as a document of its own origin.
    wait_until(
        &harness,
        4,
        r##"location.hostname === "127.0.0.1" && document.readyState === "complete""##,
    );
    let back = run(
        &harness,
        5,
        r##"
        return {
            now: snapshot(),
            origin: self.origin,
            documentURL: document.URL,
            firstDocument: window.__firstDocument === true,
            states: navigation.entries().map((entry) => entry.getState() === undefined ? "undefined" : entry.getState()),
        };
        "##,
    );
    assert_eq!(back["origin"], format!("http://127.0.0.1:{port}"), "{back}");
    assert_eq!(
        back["documentURL"],
        format!("http://127.0.0.1:{port}/private/one?token=SECRET1#access_token=SECRET2"),
        "{back}"
    );
    assert_eq!(back["firstDocument"], false, "{back}");
    // Its origin sees its own three entries again, and not the one of the other origin.
    assert_eq!(
        back["now"]["urls"],
        serde_json::json!([
            "/",
            "/private/one?token=SECRET1",
            "/private/one?token=SECRET1#access_token=SECRET2"
        ]),
        "{back}"
    );
    assert_eq!(back["now"]["index"], 2, "{back}");
    assert_eq!(back["now"]["canGoForward"], false, "{back}");
    assert_eq!(back["now"]["historyLength"], 4, "{back}");
    assert_eq!(
        back["now"]["keys"].as_array().unwrap()[..3],
        first["keys"].as_array().unwrap()[..3],
        "{back}"
    );
    assert_eq!(
        back["states"],
        serde_json::json!(["undefined", "secret state", "secret state"]),
        "{back}"
    );

    // The other origin's document was never told about any of this.
    run(
        &harness,
        6,
        r##"setTimeout(() => history.forward(), 0); return true;"##,
    );
    wait_until(
        &harness,
        7,
        r##"location.hostname === "localhost" && document.readyState === "complete""##,
    );
    let other_again = run(
        &harness,
        8,
        &format!(
            r##"{OTHER_ORIGIN_VIEW} return {{ view: view(), seen: sessionStorage.getItem("seen") }};"##
        ),
    );
    assert_eq!(
        other_again["seen"],
        serde_json::Value::Null,
        "{other_again}"
    );
    assert_eq!(
        other_again["view"]["urls"],
        serde_json::json!([format!("http://localhost:{port}/evil")]),
        "{other_again}"
    );
    assert!(!other_again.to_string().contains("SECRET"), "{other_again}");
}

/// After a cross-origin "replace" navigation, `history.back()` never gives the new document
/// the URL of an entry of the replaced one: `document.URL` and `location` stay of the
/// document's own origin. This is about the session history itself, so it has to hold
/// whether or not the documents ever use the Navigation API.
fn replace_then_back_keeps_the_url_of_the_document(use_navigation_api: bool) {
    let harness = LiveServoHarness::start(PAGE);
    let touch = if use_navigation_api {
        "navigation.entries(); navigation.currentEntry;"
    } else {
        ""
    };
    let script = |body: &str| format!("(async () => {{ {touch} {body} }})()");
    let first = harness.eval_js(
        1,
        &script(
            r##"
            history.pushState({ a: 1 }, "", "/private/one?token=SECRET1");
            history.pushState(null, "", "/private/two");
            setTimeout(() => { location.replace("http://localhost:" + location.port + "/evil"); }, 0);
            return { port: location.port };
            "##,
        ),
        true,
    );
    let port = first["port"].as_str().unwrap().to_owned();
    wait_until(
        &harness,
        2,
        r##"location.hostname === "localhost" && document.readyState === "complete""##,
    );
    // The document keeps a record of every URL that it is ever given, where its origin can
    // read it again later.
    let other = harness.eval_js(
        3,
        &script(
            r##"
            const record = () => sessionStorage.setItem(
                "urls", (sessionStorage.getItem("urls") || "") + location.href + " " + document.URL + " ");
            record();
            addEventListener("popstate", record);
            addEventListener("hashchange", record);
            addEventListener("pagehide", record);
            setInterval(record, 5);
            setTimeout(() => history.back(), 20);
            return { href: location.href, origin: self.origin, historyLength: history.length };
            "##,
        ),
        true,
    );
    assert_eq!(
        other["href"],
        format!("http://localhost:{port}/evil"),
        "{other}"
    );
    assert_eq!(other["historyLength"], 3, "{other}");

    // The entry of the replaced document is loaded again, as a document of its origin.
    wait_until(
        &harness,
        4,
        r##"location.hostname === "127.0.0.1" && document.readyState === "complete""##,
    );
    let back = harness.eval_js(
        5,
        &script(
            r##"
            const back = { href: location.href, documentURL: document.URL, origin: self.origin, state: history.state };
            setTimeout(() => history.forward(), 0);
            return back;
            "##,
        ),
        true,
    );
    assert_eq!(
        back["href"],
        format!("http://127.0.0.1:{port}/private/one?token=SECRET1"),
        "{back}"
    );
    assert_eq!(back["documentURL"], back["href"], "{back}");
    assert_eq!(back["origin"], format!("http://127.0.0.1:{port}"), "{back}");

    wait_until(
        &harness,
        6,
        r##"location.hostname === "localhost" && document.readyState === "complete""##,
    );
    let other_again = harness.eval_js(
        7,
        &script(r##"return { urls: sessionStorage.getItem("urls"), href: location.href, origin: self.origin };"##),
        true,
    );
    let urls = other_again["urls"].as_str().unwrap();
    assert!(!urls.is_empty(), "{other_again}");
    for url in urls.split_whitespace() {
        assert_eq!(
            url,
            format!("http://localhost:{port}/evil"),
            "{other_again}"
        );
    }
    assert_eq!(
        other_again["href"],
        format!("http://localhost:{port}/evil"),
        "{other_again}"
    );
}

#[test]
fn pass8c2_navigation_replace_then_back_keeps_the_url_of_the_document() {
    replace_then_back_keeps_the_url_of_the_document(true);
}

#[test]
fn pass8c2_navigation_replace_then_back_keeps_the_url_of_the_document_that_never_uses_the_api() {
    replace_then_back_keeps_the_url_of_the_document(false);
}

/// Sets up the session history of the tests of a traversal that loads a document again:
/// a document of 127.0.0.1 makes three entries, of which the second has state, and
/// replaces the third with a document of localhost.
fn replace_the_last_of_three_entries_from_another_origin(harness: &LiveServoHarness) -> String {
    let first = run(
        harness,
        1,
        r##"
        history.pushState({ classic: "secret" }, "", "/private/one?token=SECRET1");
        navigation.updateCurrentEntry({ state: "secret state" });
        history.pushState(null, "", "/private/two");
        setTimeout(() => { location.replace("http://localhost:" + location.port + "/evil"); }, 0);
        return { port: location.port };
        "##,
    );
    wait_until(
        harness,
        2,
        r##"location.hostname === "localhost" && document.readyState === "complete""##,
    );
    first["port"].as_str().unwrap().to_owned()
}

/// What the old document sees while a traversal loads the document of another entry.
const PENDING_TRAVERSAL_VIEW: &str = r##"
    const view = () => ({
        href: location.href,
        urls: navigation.entries().map((entry) => entry.url),
        states: navigation.entries().map((entry) => {
            try { return String(entry.getState()); } catch (error) { return "threw " + error; }
        }),
        current: navigation.currentEntry ? navigation.currentEntry.url : null,
        currentState: navigation.currentEntry ? String(navigation.currentEntry.getState()) : null,
        canGoBack: navigation.canGoBack,
        canGoForward: navigation.canGoForward,
    });
"##;

fn assert_nothing_of_the_other_origin(view: &serde_json::Value) {
    let text = view.to_string();
    for secret in ["SECRET", "secret", "127.0.0.1", "/private"] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
}

/// A traversal to an entry whose document has to be loaded again makes that entry the
/// current one at once, while the old document stays until the new one is ready. The old
/// document does not see the entry, nor its neighbours, when that is the first time that it
/// uses the Navigation API.
#[test]
fn pass8c2_navigation_pending_traversal_does_not_expose_entries_on_first_use() {
    let harness = LiveServoHarness::start(PAGE);
    replace_the_last_of_three_entries_from_another_origin(&harness);
    let seen = run(
        &harness,
        3,
        &format!(
            r##"{PENDING_TRAVERSAL_VIEW}
            history.back();
            return view();
            "##
        ),
    );
    assert_nothing_of_the_other_origin(&seen);
    assert_eq!(seen["urls"], serde_json::json!([]), "{seen}");
    assert_eq!(seen["current"], serde_json::Value::Null, "{seen}");
}

/// The same when the old document already had its entries, and makes the Navigation API
/// look at the session history again. What it does to the session history in the meantime
/// is not recorded either: the entries of the other document are as they were, and the
/// document that is loaded again gets the classic history API state of its entry back.
#[test]
fn pass8c2_navigation_pending_traversal_does_not_expose_or_change_entries() {
    let harness = LiveServoHarness::start(PAGE);
    let port = replace_the_last_of_three_entries_from_another_origin(&harness);
    let seen = run(
        &harness,
        3,
        &format!(
            r##"{PENDING_TRAVERSAL_VIEW}
            const seen = {{ before: view(), events: [] }};
            navigation.addEventListener("currententrychange", (event) =>
                seen.events.push(["currententrychange", event.from && event.from.url]));
            navigation.addEventListener("navigate", (event) =>
                seen.events.push(["navigate", event.destination.url, String(event.destination.getState())]));
            history.back();
            seen.afterBack = view();
            history.replaceState(null, "", "/evil2");
            seen.afterReplaceState = view();
            history.pushState({{ evil: 1 }}, "", "/evil3");
            seen.afterPushState = view();
            location.hash = "#evil4";
            seen.afterFragment = view();
            navigation.updateCurrentEntry({{ state: "evil state" }});
            seen.afterUpdate = view();
            seen.traverse = await Promise.race([
                settled(navigation.traverseTo(navigation.entries()[0].key).finished),
                sleep(100).then(() => "pending"),
            ]);
            return seen;
            "##
        ),
    );
    assert_eq!(
        seen["before"]["urls"],
        serde_json::json!([format!("http://localhost:{port}/evil")]),
        "{seen}"
    );
    let mut without_own_urls = seen.clone();
    for key in [
        "before",
        "afterBack",
        "afterReplaceState",
        "afterPushState",
        "afterFragment",
        "afterUpdate",
    ] {
        let view = &mut without_own_urls[key];
        let href = view["href"].as_str().unwrap().to_owned();
        assert!(
            href.starts_with(&format!("http://localhost:{port}/evil")),
            "{seen}"
        );
        for url in view["urls"].as_array().unwrap() {
            assert!(
                url.as_str()
                    .unwrap()
                    .starts_with(&format!("http://localhost:{port}/evil")),
                "{seen}"
            );
        }
    }
    assert_nothing_of_the_other_origin(&seen);

    // The document of 127.0.0.1 is loaded again at its second entry, and finds the session
    // history as it left it: two entries of its own and one of the other origin after them.
    wait_until(
        &harness,
        4,
        r##"location.hostname === "127.0.0.1" && document.readyState === "complete""##,
    );
    let back = run(
        &harness,
        5,
        r##"
        return {
            href: here(),
            historyLength: history.length,
            historyState: history.state,
            urls: navigation.entries().map((entry) => path(entry.url)),
            states: navigation.entries().map((entry) => String(entry.getState())),
            index: navigation.currentEntry.index,
            canGoForward: navigation.canGoForward,
        };
        "##,
    );
    assert_eq!(back["href"], "/private/one?token=SECRET1", "{back}");
    assert_eq!(back["historyLength"], 3, "{back}");
    assert_eq!(
        back["historyState"],
        serde_json::json!({ "classic": "secret" }),
        "{back}"
    );
    assert_eq!(
        back["urls"],
        serde_json::json!(["/", "/private/one?token=SECRET1"]),
        "{back}"
    );
    assert_eq!(
        back["states"],
        serde_json::json!(["undefined", "secret state"]),
        "{back}"
    );
    assert_eq!(back["index"], 1, "{back}");
    assert_eq!(back["canGoForward"], false, "{back}");
}

/// A document that is loaded again because its entry was traversed to gets the classic
/// history API state of that entry back, without a `popstate` event, whether the entry was
/// made by `pushState()` or is the one that the document started with.
#[test]
fn pass8c2_navigation_reloaded_entries_get_their_history_state_back() {
    let harness = LiveServoHarness::start(PAGE);
    run(
        &harness,
        1,
        r##"
        history.replaceState({ entry: "zero" }, "", "/zero");
        history.pushState({ entry: "one" }, "", "/one");
        location.hash = "#fragment";
        await sleep(50);
        history.pushState({ entry: "two" }, "", "/two");
        setTimeout(() => { location.replace("/three"); }, 0);
        return true;
        "##,
    );
    wait_until(
        &harness,
        2,
        r##"location.pathname === "/three" && document.readyState === "complete""##,
    );
    // Two steps back, to the entry of "/one": its document is loaded again, with the state of
    // the entry and without an event.
    run(
        &harness,
        3,
        r##"window.__old = true; setTimeout(() => history.go(-2), 0); return true;"##,
    );
    wait_until(
        &harness,
        4,
        r##"window.__old === undefined && location.pathname === "/one" && location.hash === "" && document.readyState === "complete""##,
    );
    let at_one = run(
        &harness,
        5,
        r##"
        const events = [];
        addEventListener("popstate", (event) => events.push(["popstate", here(), event.state]));
        const out = { here: here(), state: history.state };
        await sleep(100);
        out.eventsOnLoad = events.splice(0);
        // The other entries of the document are entries of this document again. That of
        // the fragment navigation has no state.
        history.forward();
        await sleep(300);
        out.afterForward = { here: here(), state: history.state };
        history.go(-2);
        await sleep(300);
        out.afterBack = { here: here(), state: history.state, fresh: window.__old === undefined };
        out.events = events;
        return out;
        "##,
    );
    assert_eq!(at_one["here"], "/one", "{at_one}");
    assert_eq!(
        at_one["state"],
        serde_json::json!({ "entry": "one" }),
        "{at_one}"
    );
    assert_eq!(at_one["eventsOnLoad"], serde_json::json!([]), "{at_one}");
    assert_eq!(at_one["afterForward"]["here"], "/one#fragment", "{at_one}");
    assert_eq!(
        at_one["afterForward"]["state"],
        serde_json::Value::Null,
        "{at_one}"
    );
    assert_eq!(at_one["afterBack"]["here"], "/zero", "{at_one}");
    assert_eq!(
        at_one["afterBack"]["state"],
        serde_json::json!({ "entry": "zero" }),
        "{at_one}"
    );
    assert_eq!(
        at_one["events"],
        serde_json::json!([
            ["popstate", "/one#fragment", null],
            ["popstate", "/zero", { "entry": "zero" }]
        ]),
        "{at_one}"
    );
}

/// A reload whose response redirects to another origin gives the session history entry a
/// document of that origin, which sees nothing of what the entry was, nor of the other
/// entries of the document that was reloaded.
#[test]
fn pass8c2_navigation_reload_redirected_to_another_origin_does_not_expose_entries() {
    let harness = LiveServoHarness::start(PAGE);
    // The server answers this path with the page once, and redirects to the other origin
    // from then on.
    run(
        &harness,
        1,
        r##"
        const target = "http://localhost:" + location.port + "/landed";
        setTimeout(() => { location.href = "/__redirect_after_first__/reload?to=" + target; }, 0);
        return true;
        "##,
    );
    wait_until(
        &harness,
        2,
        r##"location.pathname.startsWith("/__redirect_after_first__/") && document.readyState === "complete""##,
    );
    let first = run(
        &harness,
        3,
        r##"
        location.hash = "#one";
        await sleep(50);
        navigation.updateCurrentEntry({ state: "secret state" });
        location.hash = "#two";
        await sleep(50);
        navigation.updateCurrentEntry({ state: "second secret state" });
        const first = { now: snapshot(), states: navigation.entries().map((entry) => String(entry.getState())) };
        setTimeout(() => location.reload(), 0);
        return first;
        "##,
    );
    assert_eq!(first["now"]["length"], 4, "{first}");
    assert_eq!(first["now"]["index"], 3, "{first}");
    assert_eq!(
        first["states"],
        serde_json::json!([
            "undefined",
            "undefined",
            "secret state",
            "second secret state"
        ]),
        "{first}"
    );
    wait_until(
        &harness,
        4,
        r##"location.hostname === "localhost" && document.readyState === "complete""##,
    );
    let other = run(
        &harness,
        5,
        &format!(
            r##"{OTHER_ORIGIN_VIEW}
            const other = {{
                view: view(),
                key: navigation.currentEntry.key,
                id: navigation.currentEntry.id,
                back: await settled(navigation.back().finished),
            }};
            return other;
            "##
        ),
    );
    assert_eq!(
        other["view"]["urls"].as_array().unwrap().len(),
        1,
        "{other}"
    );
    assert!(
        other["view"]["urls"][0]
            .as_str()
            .unwrap()
            .starts_with("http://localhost:"),
        "{other}"
    );
    assert_eq!(
        other["view"]["states"],
        serde_json::json!(["undefined"]),
        "{other}"
    );
    assert_eq!(other["view"]["canGoBack"], false, "{other}");
    assert_eq!(other["view"]["historyLength"], 4, "{other}");
    assert_eq!(other["back"]["name"], "InvalidStateError", "{other}");
    assert!(
        !first["now"]["keys"]
            .as_array()
            .unwrap()
            .contains(&other["key"]),
        "{other} {first}"
    );
    assert!(
        !first["now"]["ids"]
            .as_array()
            .unwrap()
            .contains(&other["id"]),
        "{other} {first}"
    );
    assert!(!other.to_string().contains("secret"), "{other}");
    assert!(!other.to_string().contains("127.0.0.1"), "{other}");
}

/// The page of the cross-origin iframe test. The frame at `/victim-frame` makes session
/// history entries of its own.
const FRAMES_PAGE: &str = r##"<!doctype html><html><body><script>
if (location.pathname === "/victim-frame") {
    // Servo does not let a document call `location.replace()` on a cross-origin frame
    // yet, so the embedder asks the frame to do it.
    addEventListener("message", (event) => location.replace(event.data));
    addEventListener("load", () => setTimeout(() => {
        history.pushState(null, "", "/victim-frame/private?token=SECRET1");
        navigation.updateCurrentEntry({ state: "secret state" });
        location.hash = "#access_token=SECRET2";
        setTimeout(() => parent.postMessage("victim-ready", "*"), 50);
    }, 0));
}
</script></body></html>"##;

/// Replacing the document of a cross-origin frame with one of the embedder's origin does not
/// let the embedder read the session history entries that the frame had made.
#[test]
fn pass8c2_navigation_replaced_cross_origin_iframe_does_not_expose_its_entries() {
    let harness = LiveServoHarness::start(FRAMES_PAGE);
    let res = run(
        &harness,
        1,
        r##"
        const topEvents = [];
        navigation.addEventListener("navigate", (event) => topEvents.push(event.destination.url));
        const frame = document.createElement("iframe");
        const ready = new Promise((resolve) => addEventListener("message", (event) => {
            if (event.data === "victim-ready") resolve();
        }));
        frame.src = "http://localhost:" + location.port + "/victim-frame";
        document.body.append(frame);
        await ready;
        const lengthWithVictimEntries = history.length;
        let crossOriginAccess;
        try { crossOriginAccess = String(frame.contentWindow.navigation); } catch (error) { crossOriginAccess = error.name; }

        // Replace the document of the frame with one of this origin.
        const loaded = once(frame, "load");
        frame.contentWindow.postMessage(location.origin + "/attacker-frame", "*");
        await loaded;
        const inner = frame.contentWindow;
        const frameEvents = [];
        inner.navigation.addEventListener("navigate", (event) => frameEvents.push(event.destination.url));
        const out = {
            lengthWithVictimEntries,
            crossOriginAccess,
            href: inner.location.href.replace(location.origin, ""),
            urls: inner.navigation.entries().map((entry) => entry.url.replace(location.origin, "")),
            states: inner.navigation.entries().map((entry) => String(entry.getState())),
            canGoBack: inner.navigation.canGoBack,
            back: await settled(inner.navigation.back().finished),
            topUrls: navigation.entries().map((entry) => path(entry.url)),
        };

        // Going back gives the frame its old document again, which this document cannot read.
        inner.history.back();
        for (let i = 0; i < 100; i++) {
            await sleep(50);
            try { out.afterBack = frame.contentWindow.location.href; } catch (error) { out.afterBack = error.name; break; }
        }
        out.frameEvents = frameEvents;
        out.topEvents = topEvents;
        out.topUrlsAfterBack = navigation.entries().map((entry) => path(entry.url));
        return out;
        "##,
    );
    assert_eq!(res["crossOriginAccess"], "SecurityError", "{res}");
    assert_eq!(res["lengthWithVictimEntries"], 3, "{res}");
    assert_eq!(res["href"], "/attacker-frame", "{res}");
    assert_eq!(res["urls"], serde_json::json!(["/attacker-frame"]), "{res}");
    assert_eq!(res["states"], serde_json::json!(["undefined"]), "{res}");
    assert_eq!(res["canGoBack"], false, "{res}");
    assert_eq!(res["back"]["name"], "InvalidStateError", "{res}");
    assert_eq!(res["afterBack"], "SecurityError", "{res}");
    assert_eq!(res["frameEvents"], serde_json::json!([]), "{res}");
    assert_eq!(res["topEvents"], serde_json::json!([]), "{res}");
    assert_eq!(res["topUrls"], serde_json::json!(["/"]), "{res}");
    assert_eq!(res["topUrlsAfterBack"], serde_json::json!(["/"]), "{res}");
    assert!(!res.to_string().contains("SECRET"), "{res}");
    assert!(!res.to_string().contains("secret"), "{res}");
}

/// The promises of `navigation.navigate()` stay alive when script, and the garbage
/// collector with it, runs between their creation and the `navigate` event: here a
/// `navigateerror` listener that allocates a lot, called for the navigation that the new
/// one aborts.
#[test]
fn pass8c2_navigation_method_promises_survive_garbage_collection() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r##"
        navigation.addEventListener("navigate", (event) => {
            if (event.canIntercept) event.intercept({ handler: () => new Promise(() => {}) });
        });
        const pressure = () => {
            for (let round = 0; round < 4; round++) {
                let junk = [];
                for (let i = 0; i < 1500000; i++) junk.push({ i, s: "x" + i });
                junk = null;
                for (let i = 0; i < 4; i++) new ArrayBuffer(48 * 1024 * 1024);
            }
        };
        let collections = 0;
        navigation.addEventListener("navigateerror", () => { pressure(); collections++; });
        const results = [];
        let previous = navigation.navigate("#start");
        previous.finished.catch(() => {});
        await previous.committed;
        for (const [name, start] of [
            ["navigate", () => navigation.navigate("#navigated", { state: { big: "x".repeat(1000) }, info: { some: "info" } })],
            ["reload", () => navigation.reload({ state: "reloaded", info: ["info"] })],
            ["back", () => navigation.back({ info: "back" })],
        ]) {
            const result = start();
            result.finished.catch(() => {});
            pressure();
            const committed = await Promise.race([
                result.committed.then((entry) => "committed " + path(entry.url), (error) => "rejected " + error.name),
                sleep(5000).then(() => "timeout"),
            ]);
            results.push([name, committed, Object.prototype.toString.call(result.committed), Object.prototype.toString.call(result.finished)]);
        }
        return { results, collections, here: here() };
        "##,
    );
    assert_eq!(
        res["results"],
        serde_json::json!([
            [
                "navigate",
                "committed /#navigated",
                "[object Promise]",
                "[object Promise]"
            ],
            [
                "reload",
                "committed /#navigated",
                "[object Promise]",
                "[object Promise]"
            ],
            [
                "back",
                "committed /#start",
                "[object Promise]",
                "[object Promise]"
            ],
        ]),
        "{res}"
    );
    assert_eq!(res["collections"], 3, "{res}");
    // The engine is still there.
    assert_eq!(harness.eval_js(2, "1 + 1", false).as_f64(), Some(2.0));
}

/// A page cannot hold up the browser's Back button with the `navigate` event of a traversal
/// of its own: the traversal that the user asks for goes ahead, and that of the page is
/// dropped.
#[test]
fn pass8c2_navigation_browser_back_does_not_wait_for_a_navigate_listener() {
    let harness = LiveServoHarness::start(PAGE);
    run(
        &harness,
        1,
        r##"setTimeout(() => { location.href = "http://localhost:" + location.port + "/b"; }, 0); return true;"##,
    );
    wait_until(
        &harness,
        2,
        r##"location.hostname === "localhost" && document.readyState === "complete""##,
    );
    run(
        &harness,
        3,
        r##"
        history.pushState(null, "", "/b2");
        navigation.addEventListener("navigate", (event) => {
            if (event.navigationType !== "traverse") return;
            // Busy for much longer than the user is willing to wait.
            const start = Date.now();
            while (Date.now() - start < 6000) {}
        });
        setTimeout(() => history.back(), 100);
        return true;
        "##,
    );
    thread::sleep(Duration::from_millis(600));
    let start = Instant::now();
    let tab_id = harness.tab_id();
    harness.send_to_engine(ShellToEngine::GoBack { tab_id });
    harness.send_to_engine(ShellToEngine::GoBack { tab_id });
    // The first document is of another origin, and so it is not held up by the busy one.
    let deadline = start + Duration::from_secs(4);
    let mut attempt = 0;
    loop {
        thread::sleep(Duration::from_millis(100));
        let reached = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            harness.eval_js(
                4000 + attempt,
                r##"location.hostname === "127.0.0.1""##,
                false,
            )
        }));
        if matches!(reached, Ok(serde_json::Value::Bool(true))) {
            break;
        }
        attempt += 1;
        assert!(
            Instant::now() < deadline,
            "the browser's Back button was held up by a `navigate` listener"
        );
    }
}

/// A traversal that script asks for waits for the `navigate` event that can cancel it, but
/// not for long: a document that takes its time is not asked anymore, and the traversal is
/// applied.
#[test]
fn pass8c2_navigation_traversal_does_not_wait_long_for_a_navigate_listener() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r##"
        history.pushState(null, "", "/quick");
        history.pushState(null, "", "/slow");
        // A listener that is quick enough can cancel the traversal.
        let cancel = true;
        const events = [];
        navigation.addEventListener("navigate", (event) => {
            if (event.navigationType !== "traverse") return;
            events.push([path(event.destination.url), event.cancelable]);
            if (cancel) { event.preventDefault(); return; }
            // One that is too slow cannot: the traversal has gone ahead by the time that
            // it is done.
            const start = Date.now();
            while (Date.now() - start < 2500) {}
            event.preventDefault();
        });
        const others = [];
        navigation.addEventListener("navigateerror", (event) => others.push("navigateerror " + event.error.name));
        navigation.addEventListener("navigatesuccess", () => others.push("navigatesuccess"));
        navigation.addEventListener("currententrychange", () => others.push("currententrychange " + here()));
        const canceled = navigation.back();
        const canceledResult = [await settled(canceled.committed), await settled(canceled.finished)];
        const afterCanceled = here();
        const othersAfterCanceled = others.splice(0);
        cancel = false;
        // What the page is told agrees with what happens: the traversal that was canceled
        // too late is not reported as canceled.
        const slow = navigation.back();
        const slowResult = [await settled(slow.committed), await settled(slow.finished)];
        await sleep(300);
        return {
            afterCanceled, canceledResult, othersAfterCanceled,
            afterSlow: here(), slowResult, othersAfterSlow: others,
            events, index: navigation.currentEntry.index,
        };
        "##,
    );
    assert_eq!(res["afterCanceled"], "/slow", "{res}");
    assert_eq!(res["canceledResult"][0]["name"], "AbortError", "{res}");
    assert_eq!(res["canceledResult"][1]["name"], "AbortError", "{res}");
    assert_eq!(
        res["othersAfterCanceled"],
        serde_json::json!(["navigateerror AbortError"]),
        "{res}"
    );
    assert_eq!(res["afterSlow"], "/quick", "{res}");
    assert_eq!(res["slowResult"][0]["url"], "/quick", "{res}");
    assert_eq!(res["slowResult"][1]["url"], "/quick", "{res}");
    assert_eq!(
        res["othersAfterSlow"],
        serde_json::json!(["currententrychange /quick", "navigatesuccess"]),
        "{res}"
    );
    assert_eq!(
        res["events"],
        serde_json::json!([["/quick", true], ["/quick", true]]),
        "{res}"
    );
    assert_eq!(res["index"], 1, "{res}");
}

/// The session history does not keep navigation API state of any size, and a document is
/// shown a bounded number of entries: those nearest to its current one.
#[test]
fn pass8c2_navigation_state_size_and_entry_count_are_bounded() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r##"
        const out = {};
        const large = "x".repeat(5 * 1024 * 1024);
        navigation.updateCurrentEntry({ state: "kept" });
        out.updateCurrentEntry = errorName(() => navigation.updateCurrentEntry({ state: large }));
        out.stateAfterRejectedUpdate = navigation.currentEntry.getState();
        out.navigate = await settled(navigation.navigate("#large", { state: large }).committed);
        out.reload = await settled(navigation.reload({ state: large }).committed);
        out.hereAfterRejected = here();
        // A state under the limit is fine.
        navigation.updateCurrentEntry({ state: "y".repeat(1024 * 1024) });
        out.megabyte = navigation.currentEntry.getState().length;

        for (let i = 0; i < 300; i++) history.pushState(null, "", "/entry/" + i);
        out.length = navigation.entries().length;
        out.index = navigation.currentEntry.index;
        out.first = path(navigation.entries()[0].url);
        out.last = path(navigation.entries().at(-1).url);
        out.historyLength = history.length;
        out.indicesInOrder = navigation.entries().every((entry, index) => entry.index === index);
        // The entries that are shown can be traversed to.
        const firstKey = navigation.entries()[0].key;
        out.traversed = await settled(navigation.traverseTo(firstKey).finished);
        out.hereAfterTraversal = here();
        out.lengthAfterTraversal = navigation.entries().length;
        out.indexAfterTraversal = navigation.currentEntry.index;
        // The entries before it are shown again, now that they are nearer.
        out.canGoBackAfterTraversal = navigation.canGoBack;
        return out;
        "##,
    );
    assert_eq!(res["updateCurrentEntry"], "DataCloneError", "{res}");
    assert_eq!(res["stateAfterRejectedUpdate"], "kept", "{res}");
    assert_eq!(res["navigate"]["name"], "DataCloneError", "{res}");
    assert_eq!(res["reload"]["name"], "DataCloneError", "{res}");
    assert_eq!(res["hereAfterRejected"], "/", "{res}");
    assert_eq!(res["megabyte"], 1024 * 1024, "{res}");
    assert_eq!(res["length"], 256, "{res}");
    assert_eq!(res["index"], 255, "{res}");
    assert_eq!(res["first"], "/entry/44", "{res}");
    assert_eq!(res["last"], "/entry/299", "{res}");
    assert_eq!(res["historyLength"], 301, "{res}");
    assert_eq!(res["indicesInOrder"], true, "{res}");
    assert_eq!(res["traversed"]["ok"], true, "{res}");
    assert_eq!(res["hereAfterTraversal"], "/entry/44", "{res}");
    assert_eq!(res["lengthAfterTraversal"], 256, "{res}");
    assert_eq!(res["canGoBackAfterTraversal"], true, "{res}");
}

/// Makes the session history of the tests of a traversal whose load is redirected: three
/// entries of 127.0.0.1, of which the second has classic and navigation API state and is
/// loaded again when it is traversed to. `second` is its path.
fn make_an_entry_with_state_that_is_loaded_again(harness: &LiveServoHarness, second: &str) {
    run(
        harness,
        1,
        &format!(r##"setTimeout(() => {{ location.href = "{second}"; }}, 0); return true;"##),
    );
    wait_until(
        harness,
        2,
        r##"location.pathname.startsWith("/__") && document.readyState === "complete""##,
    );
    run(
        harness,
        3,
        r##"
        history.replaceState({ classic: "CLASSIC_SECRET" }, "");
        navigation.updateCurrentEntry({ state: "NAVIGATION_SECRET" });
        history.pushState(null, "", "/after");
        setTimeout(() => { location.replace("/replaced"); }, 0);
        return true;
        "##,
    );
    wait_until(
        harness,
        4,
        r##"location.pathname === "/replaced" && document.readyState === "complete""##,
    );
}

/// A traversal that loads the document of an entry again can be redirected to another
/// origin. The document that it then gets is not given the classic history API state of the
/// entry, nor its navigation API state: both were set by a document of another origin.
#[test]
fn pass8c2_navigation_traversal_redirected_to_another_origin_gets_no_state() {
    let harness = LiveServoHarness::start(PAGE);
    let port = harness.eval_js(100, "location.port", false);
    let port = port.as_str().unwrap();
    make_an_entry_with_state_that_is_loaded_again(
        &harness,
        &format!("/__redirect_after_first__/cross?to=http://localhost:{port}/landed"),
    );
    run(
        &harness,
        5,
        r##"setTimeout(() => history.back(), 0); return true;"##,
    );
    wait_until(
        &harness,
        6,
        r##"location.hostname === "localhost" && document.readyState === "complete""##,
    );
    let landed = run(
        &harness,
        7,
        r##"
        const out = {
            href: here(),
            historyState: history.state,
            urls: navigation.entries().map((entry) => path(entry.url)),
            states: navigation.entries().map((entry) => String(entry.getState())),
            historyLength: history.length,
        };
        // Nor does the state come back by way of the entries that this document makes.
        const states = [];
        addEventListener("popstate", (event) => states.push(event.state));
        history.pushState(null, "", "/pushed");
        history.back();
        await sleep(300);
        out.afterPushAndBack = { href: here(), historyState: history.state, states };
        return out;
        "##,
    );
    assert_eq!(landed["href"], "/landed", "{landed}");
    assert_eq!(landed["historyState"], serde_json::Value::Null, "{landed}");
    assert_eq!(landed["urls"], serde_json::json!(["/landed"]), "{landed}");
    assert_eq!(
        landed["states"],
        serde_json::json!(["undefined"]),
        "{landed}"
    );
    assert_eq!(landed["historyLength"], 3, "{landed}");
    assert_eq!(landed["afterPushAndBack"]["href"], "/landed", "{landed}");
    assert_eq!(
        landed["afterPushAndBack"]["historyState"],
        serde_json::Value::Null,
        "{landed}"
    );
    assert_eq!(
        landed["afterPushAndBack"]["states"],
        serde_json::json!([null]),
        "{landed}"
    );
    let text = landed.to_string();
    assert!(!text.contains("SECRET"), "{text}");
}

/// When the redirect stays within the origin, the entry keeps its state.
#[test]
fn pass8c2_navigation_traversal_redirected_within_the_origin_keeps_its_state() {
    let harness = LiveServoHarness::start(PAGE);
    make_an_entry_with_state_that_is_loaded_again(
        &harness,
        "/__redirect_after_first__/same?to=/landed",
    );
    run(
        &harness,
        5,
        r##"setTimeout(() => history.back(), 0); return true;"##,
    );
    wait_until(
        &harness,
        6,
        r##"location.pathname === "/landed" && document.readyState === "complete""##,
    );
    let landed = run(
        &harness,
        7,
        r##"
        return {
            historyState: history.state,
            urls: navigation.entries().map((entry) => path(entry.url)),
            state: navigation.currentEntry.getState(),
            index: navigation.currentEntry.index,
        };
        "##,
    );
    assert_eq!(
        landed["historyState"],
        serde_json::json!({ "classic": "CLASSIC_SECRET" }),
        "{landed}"
    );
    assert_eq!(landed["state"], "NAVIGATION_SECRET", "{landed}");
    assert_eq!(
        landed["urls"],
        serde_json::json!(["/", "/landed", "/replaced"]),
        "{landed}"
    );
    assert_eq!(landed["index"], 1, "{landed}");
}

/// A traversal that has to load a document again, and gets no document, is undone: the
/// document that is still there keeps its place in the session history, and what it does
/// next is recorded.
#[test]
fn pass8c2_navigation_traversal_without_a_document_is_undone() {
    let harness = LiveServoHarness::start(PAGE);
    run(
        &harness,
        1,
        r##"setTimeout(() => { location.href = "/__no_content_after_first__/entry"; }, 0); return true;"##,
    );
    wait_until(
        &harness,
        2,
        r##"location.pathname.startsWith("/__") && document.readyState === "complete""##,
    );
    run(
        &harness,
        3,
        r##"
        history.pushState(null, "", "/two");
        setTimeout(() => { location.replace("/three"); }, 0);
        return true;
        "##,
    );
    wait_until(
        &harness,
        4,
        r##"location.pathname === "/three" && document.readyState === "complete""##,
    );
    let res = run(
        &harness,
        5,
        r##"
        const out = { before: snapshot() };
        history.back();
        await sleep(1500);
        out.afterBack = snapshot();
        history.pushState({ mine: 1 }, "", "/four");
        history.pushState({ mine: 2 }, "", "/five");
        out.afterPushes = snapshot();
        history.back();
        await sleep(300);
        out.afterSecondBack = snapshot();
        out.state = history.state;
        return out;
        "##,
    );
    let urls = |snapshot: &serde_json::Value| snapshot["urls"].clone();
    assert_eq!(
        urls(&res["before"]),
        serde_json::json!(["/", "/__no_content_after_first__/entry", "/three"]),
        "{res}"
    );
    assert_eq!(res["afterBack"]["here"], "/three", "{res}");
    assert_eq!(res["afterBack"]["index"], 2, "{res}");
    assert_eq!(urls(&res["afterBack"]), urls(&res["before"]), "{res}");
    assert_eq!(res["afterBack"]["historyLength"], 3, "{res}");
    assert_eq!(res["afterPushes"]["historyLength"], 5, "{res}");
    assert_eq!(res["afterPushes"]["index"], 4, "{res}");
    assert_eq!(res["afterSecondBack"]["here"], "/four", "{res}");
    assert_eq!(res["afterSecondBack"]["index"], 3, "{res}");
    assert_eq!(res["state"], serde_json::json!({ "mine": 1 }), "{res}");
}

/// The state that `navigation.navigate()` is given is for a document of the origin that
/// called it: a navigation that a redirect takes to another origin does not hand it over.
#[test]
fn pass8c2_navigation_navigate_state_does_not_follow_a_redirect_to_another_origin() {
    let harness = LiveServoHarness::start(PAGE);
    run(
        &harness,
        1,
        r##"
        navigation.navigate("/__redirect__?to=/same-origin", { state: "STATE" }).committed.catch(() => {});
        return true;
        "##,
    );
    wait_until(
        &harness,
        2,
        r##"location.pathname === "/same-origin" && document.readyState === "complete""##,
    );
    let same = run(
        &harness,
        3,
        r##"
        const state = navigation.currentEntry.getState();
        navigation.navigate("/__redirect__?to=http://localhost:" + location.port + "/other-origin", { state: "STATE" })
            .committed.catch(() => {});
        return { state };
        "##,
    );
    assert_eq!(same["state"], "STATE", "{same}");
    wait_until(
        &harness,
        4,
        r##"location.hostname === "localhost" && document.readyState === "complete""##,
    );
    let other = run(
        &harness,
        5,
        r##"return { here: here(), state: String(navigation.currentEntry.getState()) };"##,
    );
    assert_eq!(other["here"], "/other-origin", "{other}");
    assert_eq!(other["state"], "undefined", "{other}");
}

/// The budget for navigation API state is per origin: a document that fills its own does not
/// push out the state of the entries of another origin in the same tab.
#[test]
fn pass8c2_navigation_state_budget_is_per_origin() {
    let harness = LiveServoHarness::start(PAGE);
    run(
        &harness,
        1,
        r##"
        history.pushState(null, "", "/kept");
        navigation.updateCurrentEntry({ state: "kept" + "z".repeat(3.5 * 1024 * 1024) });
        setTimeout(() => { location.href = "http://localhost:" + location.port + "/other"; }, 0);
        return true;
        "##,
    );
    wait_until(
        &harness,
        2,
        r##"location.hostname === "localhost" && document.readyState === "complete""##,
    );
    run(
        &harness,
        3,
        r##"
        const large = "y".repeat(3.5 * 1024 * 1024);
        for (let i = 0; i < 12; i++) {
            history.pushState(null, "", "/state/" + i);
            navigation.updateCurrentEntry({ state: i + large });
        }
        setTimeout(() => history.go(-13), 0);
        return true;
        "##,
    );
    wait_until(
        &harness,
        4,
        r##"location.hostname === "127.0.0.1" && location.pathname === "/kept""##,
    );
    // A new document of 127.0.0.1, which has to ask for the state.
    run(
        &harness,
        5,
        r##"window.__old = true; setTimeout(() => location.reload(), 0); return true;"##,
    );
    wait_until(
        &harness,
        6,
        r##"window.__old === undefined && location.pathname === "/kept" && document.readyState === "complete""##,
    );
    let res = run(
        &harness,
        7,
        r##"
        const state = navigation.currentEntry.getState();
        return { state: state === undefined ? "undefined" : state.slice(0, 4) };
        "##,
    );
    assert_eq!(res["state"], "kept", "{res}");
}

/// A page for the tests of the sandbox of frames. At the top, it keeps something in its
/// storage and cookies, and collects what the documents in its frames report: their origin,
/// and what they get to see of that. A document in a frame reports when it is loaded, and
/// runs the scripts that the page at the top sends to it. `id` in the URL of a document in a
/// frame tells which frame it is. The page at the top makes a frame by itself when the query
/// of its URL is the sandbox of it.
const SANDBOX_PAGE: &str = r##"<!doctype html><html><body><script>
const FRAME_SCRIPT = `
    const attempt = (read) => { try { return read(); } catch (e) { return e.name; } };
    const id = window.frameId || new URLSearchParams(location.search).get("id");
    addEventListener("message", (event) => {
        if (event.data.run) (0, eval)(event.data.run);
        // What a popup reports to the frame that opened it.
        else top.postMessage(event.data, "*");
    });
    // Once it is loaded, so that navigating it then adds an entry instead of replacing one.
    addEventListener("load", () => setTimeout(() => (opener || top).postMessage({
        id,
        path: location.href.split("?")[0].replace(/^http:..[^/]*/, ""),
        origin: self.origin,
        storage: attempt(() => localStorage.getItem("embedder")),
        cookie: attempt(() => document.cookie),
    }, "*"), 20));
`;
if (self !== top || opener) {
    (0, eval)(FRAME_SCRIPT);
} else {
    localStorage.setItem("embedder", "EMBEDDER_STORAGE");
    document.cookie = "sid=EMBEDDER_COOKIE";
    window.reports = [];
    addEventListener("message", (event) => reports.push({ source: event.source, ...event.data }));
    const of = (id) => reports.filter((report) => report.id === id);
    const strip = ({ source, id, ...report }) => report;
    const count = (id, n) => new Promise((resolve, reject) => {
        const start = performance.now();
        const timer = setInterval(() => {
            if (of(id).length >= n) { clearInterval(timer); resolve(strip(of(id)[n - 1])); }
            else if (performance.now() - start > 8000) {
                clearInterval(timer);
                resolve("no report " + n + " of " + id + ": " + JSON.stringify(reports.map(strip)));
            }
        }, 20);
    });
    // Runs a script in the document of a frame, and waits for the next one to report.
    window.next = (id, run) => {
        const reported = of(id);
        reported[reported.length - 1].source.postMessage({ run }, "*");
        return count(id, reported.length + 1);
    };
    window.count = count;
    window.first = (id) => count(id, 1);
    window.frame = (id, sandbox, attributes = { src: "/entry?id=" + id }) => {
        const iframe = document.createElement("iframe");
        if (sandbox !== null) iframe.setAttribute("sandbox", sandbox);
        for (const [name, value] of Object.entries(attributes)) iframe.setAttribute(name, value);
        document.body.append(iframe);
        return iframe;
    };
    window.srcdoc = (id) => "<script>window.frameId = '" + id + "'; " + FRAME_SCRIPT + "<\/script>";
    // Replaces the document of an entry, so that the entry has to be loaded again, and goes
    // back to it.
    window.replaceDocument = (id) => next(id,
        "history.pushState(1, ''); location.replace('" + location.origin + "/replaced?id=" + id + "')");
    window.goBack = (id) => next(id, "history.back()");
    if (location.search) frame("initial", decodeURIComponent(location.search.slice(1)));
}
</script></body></html>"##;

fn assert_sandboxed(report: &serde_json::Value, path: &str, context: &serde_json::Value) {
    assert_eq!(
        *report,
        serde_json::json!({
            "path": path,
            "origin": "null",
            "storage": "SecurityError",
            "cookie": "SecurityError",
        }),
        "{context:#}"
    );
}

fn assert_has_the_origin_of_the_page(
    report: &serde_json::Value,
    path: &str,
    context: &serde_json::Value,
) {
    assert_eq!(report["path"], path, "{context:#}");
    let origin = report["origin"].as_str().unwrap_or_default();
    assert!(origin.starts_with("http://127.0.0.1:"), "{context:#}");
    assert_eq!(report["storage"], "EMBEDDER_STORAGE", "{context:#}");
    assert_eq!(report["cookie"], "sid=EMBEDDER_COOKIE", "{context:#}");
}

/// A sandboxed document that goes back to an entry whose document is gone is still
/// sandboxed after that entry was loaded again.
#[test]
fn pass8c2_navigation_sandbox_survives_a_traversal_that_loads_the_document_again() {
    let harness = LiveServoHarness::start(SANDBOX_PAGE);
    let res = run(
        &harness,
        1,
        r##"
        const out = {};
        for (const [id, sandbox] of [["plain", "allow-scripts"], ["same", "allow-scripts allow-same-origin"], ["none", null]]) {
            frame(id, sandbox);
            out[id] = [await first(id), await replaceDocument(id), await goBack(id), await next(id, "location.reload()")];
        }
        return out;
        "##,
    );
    for (index, path) in ["/entry", "/replaced", "/entry", "/entry"]
        .into_iter()
        .enumerate()
    {
        assert_sandboxed(&res["plain"][index], path, &res);
        // A sandbox with `allow-same-origin` leaves a document its origin.
        assert_has_the_origin_of_the_page(&res["same"][index], path, &res);
        assert_has_the_origin_of_the_page(&res["none"][index], path, &res);
    }
}

/// The same for an entry whose document was discarded because it is far back.
#[test]
fn pass8c2_navigation_sandbox_survives_a_traversal_to_a_discarded_document() {
    let harness = LiveServoHarness::start(SANDBOX_PAGE);
    let res = run(
        &harness,
        1,
        r##"
        frame("many", "allow-scripts");
        const out = { first: await first("many") };
        for (let i = 1; i <= 23; i++) {
            out.last = await next("many", "location.href = '/many/" + i + "?id=many'");
        }
        out.back = await next("many", "history.go(-23)");
        return out;
        "##,
    );
    assert_sandboxed(&res["first"], "/entry", &res);
    assert_sandboxed(&res["last"], "/many/23", &res);
    assert_sandboxed(&res["back"], "/entry", &res);
}

/// A frame in a sandboxed document has the sandbox of that document, also when an entry of
/// the inner frame, or the one of the document around it, is loaded again.
#[test]
fn pass8c2_navigation_sandbox_of_a_nested_frame_survives_a_traversal() {
    let harness = LiveServoHarness::start(SANDBOX_PAGE);
    let res = run(
        &harness,
        1,
        r##"
        const out = {};
        const addInner = `
            const inner = document.createElement("iframe");
            inner.src = "/inner?id=inner";
            document.body.append(inner);
        `;
        frame("outer", "allow-scripts");
        await first("outer");
        const outer = reports.find((report) => report.id === "outer").source;
        outer.postMessage({ run: addInner }, "*");
        out.inner = [await first("inner"), await replaceDocument("inner"), await goBack("inner"), await next("inner", "location.reload()")];
        out.outer = [await replaceDocument("outer"), await goBack("outer")];
        const again = reports.filter((report) => report.id === "outer").pop().source;
        const before = reports.filter((report) => report.id === "inner").length;
        again.postMessage({ run: addInner }, "*");
        while (reports.filter((report) => report.id === "inner").length === before) await sleep(20);
        out.innerOfReloadedOuter = [await goBackAndForth()];
        async function goBackAndForth() { await replaceDocument("inner"); return goBack("inner"); }
        return out;
        "##,
    );
    for (index, path) in ["/inner", "/replaced", "/inner", "/inner"]
        .into_iter()
        .enumerate()
    {
        assert_sandboxed(&res["inner"][index], path, &res);
    }
    assert_sandboxed(&res["outer"][0], "/replaced", &res);
    assert_sandboxed(&res["outer"][1], "/entry", &res);
    assert_sandboxed(&res["innerOfReloadedOuter"][0], "/inner", &res);
}

/// The sandbox that counts for a document that is loaded again is the one that the `iframe`
/// has at that time, not the one that it had when the entry was made.
#[test]
fn pass8c2_navigation_changed_sandbox_applies_to_documents_loaded_again() {
    let harness = LiveServoHarness::start(SANDBOX_PAGE);
    let res = run(
        &harness,
        1,
        r##"
        const STRICT = "allow-scripts", LOOSE = "allow-scripts allow-same-origin";
        const out = {};
        const cases = {
            tightened: [LOOSE, (iframe) => { iframe.sandbox = STRICT; }],
            added: [null, (iframe) => { iframe.setAttribute("sandbox", STRICT); }],
            loosened: [STRICT, (iframe) => { iframe.sandbox = LOOSE; }],
            removed: [STRICT, (iframe) => { iframe.removeAttribute("sandbox"); }],
        };
        for (const [name, [sandbox, change]] of Object.entries(cases)) {
            for (const how of ["traversal", "reload", "navigation"]) {
                const id = name + "-" + how;
                const iframe = frame(id, sandbox);
                const before = [await first(id)];
                if (how === "traversal") before.push(await replaceDocument(id));
                change(iframe);
                const after = how === "traversal" ? await goBack(id)
                    : how === "reload" ? await next(id, "location.reload()")
                    : await next(id, "location.href = '/entry?id=" + id + "&again'");
                out[id] = { before: before[0], after };
                iframe.remove();
            }
        }
        return out;
        "##,
    );
    for how in ["traversal", "reload", "navigation"] {
        for (name, sandboxed_after) in [
            ("tightened", true),
            ("added", true),
            ("loosened", false),
            ("removed", false),
        ] {
            let case = &res[format!("{name}-{how}")];
            let (sandboxed, unsandboxed) = if sandboxed_after {
                (&case["after"], &case["before"])
            } else {
                (&case["before"], &case["after"])
            };
            assert_sandboxed(sandboxed, "/entry", &res);
            assert_has_the_origin_of_the_page(unsandboxed, "/entry", &res);
        }
    }
}

/// A sandboxed `srcdoc` document, which would have the origin of the page without the
/// sandbox, is still sandboxed when it is loaded again.
#[test]
fn pass8c2_navigation_sandbox_of_a_srcdoc_frame_survives_a_traversal() {
    let harness = LiveServoHarness::start(SANDBOX_PAGE);
    let res = run(
        &harness,
        1,
        r##"
        const out = {};
        for (const [id, sandbox] of [["plain", "allow-scripts"], ["same", "allow-scripts allow-same-origin"]]) {
            frame(id, sandbox, { srcdoc: srcdoc(id) });
            out[id] = [await first(id), await replaceDocument(id), await goBack(id)];
        }
        return out;
        "##,
    );
    for (index, path) in ["about:srcdoc", "/replaced", "about:srcdoc"]
        .into_iter()
        .enumerate()
    {
        let mut plain = res["plain"][index].clone();
        let mut same = res["same"][index].clone();
        if path == "about:srcdoc" {
            // The engine gives no `srcdoc` document any cookies, sandboxed or not.
            for (report, usual) in [
                (&mut plain, "SecurityError"),
                (&mut same, "sid=EMBEDDER_COOKIE"),
            ] {
                assert_eq!(report["cookie"], "", "{res:#}");
                report["cookie"] = usual.into();
            }
        }
        assert_sandboxed(&plain, path, &res);
        assert_has_the_origin_of_the_page(&same, path, &res);
    }
}

/// When the browser reloads the page, its frames are sandboxed as before, and stay so when
/// they go back in their history.
#[test]
fn pass8c2_navigation_sandbox_survives_a_reload_by_the_browser() {
    let harness = LiveServoHarness::start(SANDBOX_PAGE);
    run(
        &harness,
        1,
        r##"setTimeout(() => { location.href = "/?allow-scripts"; }, 0); return true;"##,
    );
    wait_until(&harness, 2, r##"location.search && reports.length"##);
    let before = run(
        &harness,
        3,
        r##"
        window.old = true;
        return [await first("initial"), await replaceDocument("initial"), await goBack("initial")];
        "##,
    );
    harness.send_to_engine(ShellToEngine::Reload {
        tab_id: harness.tab_id(),
    });
    wait_until(
        &harness,
        4,
        r##"window.old === undefined && location.search && reports.length"##,
    );
    let after = run(
        &harness,
        5,
        r##"
        return [await first("initial"), await replaceDocument("initial"), await goBack("initial")];
        "##,
    );
    for reports in [&before, &after] {
        for (index, path) in ["/entry", "/replaced", "/entry"].into_iter().enumerate() {
            assert_sandboxed(&reports[index], path, reports);
        }
    }
}

/// A popup that a sandboxed document opens has the sandbox of that document, also when it
/// goes back to an entry whose document is gone.
#[test]
fn pass8c2_navigation_sandbox_of_a_popup_survives_a_traversal() {
    let harness = LiveServoHarness::start(SANDBOX_PAGE);
    let res = run(
        &harness,
        1,
        r##"
        frame("opener", "allow-scripts allow-popups");
        await first("opener");
        // The popup reports to the frame, which passes it on and sends scripts back.
        const inFrame = (run) => reports.find((report) => report.id === "opener").source.postMessage({ run }, "*");
        const inPopup = (run) => {
            const n = reports.filter((report) => report.id === "popup").length;
            inFrame("popup.postMessage({ run: " + JSON.stringify(run) + " }, '*')");
            return count("popup", n + 1);
        };
        inFrame("window.popup = open('/popup?id=popup')");
        return [
            await first("popup"),
            await inPopup("history.pushState(1, ''); location.replace('/replaced?id=popup')"),
            await inPopup("history.back()"),
            await inPopup("location.reload()"),
        ];
        "##,
    );
    for (index, path) in ["/popup", "/replaced", "/popup", "/popup"]
        .into_iter()
        .enumerate()
    {
        assert_sandboxed(&res[index], path, &res);
    }
}

/// All origins together keep 64 MiB of navigation API state in a tab. An origin that has
/// more of it than another one cannot make that one lose its state.
#[test]
fn pass8c2_navigation_state_of_all_origins_together_is_bounded() {
    let harness = LiveServoHarness::start(SANDBOX_PAGE);
    let res = run(
        &harness,
        1,
        r##"
        // The page at the top has a little state. Three frames of another origin try to keep
        // 28 MiB each.
        navigation.updateCurrentEntry({ state: "kept" + "z".repeat(3 * 1024 * 1024) });
        const other = "http://localhost:" + location.port;
        const states = (id) => next(id, `
            (async () => {
                const kept = navigation.entries().map((entry) => entry.getState()).filter((state) => state !== undefined);
                top.postMessage({ id: ` + JSON.stringify(id) + `, kept: kept.map((state) => state.slice(0, 2)) }, "*");
            })()`);
        for (const id of ["f0", "f1", "f2"]) {
            frame(id, null, { src: other + "/entry?id=" + id });
            await first(id);
            await next(id, `
                for (let i = 0; i < 8; i++) {
                    if (i) history.pushState(null, "", "/entry?id=${id}&" + i);
                    navigation.updateCurrentEntry({ state: "#" + i + "y".repeat(3.5 * 1024 * 1024) });
                }
                top.postMessage({ id: "${id}" }, "*");
            `);
        }
        // New documents, which have to ask for the state.
        const out = {};
        for (const id of ["f0", "f1", "f2"]) {
            await next(id, "location.reload()");
            out[id] = (await states(id)).kept;
        }
        return out;
        "##,
    );
    let kept = |id: &str| res[id].as_array().map_or(0, Vec::len);
    let total = kept("f0") + kept("f1") + kept("f2");
    // 61 MiB of 3.5 MiB each are left for the other origin.
    assert_eq!(total, 17, "{res}");
    // Its oldest entries lost their state, and those of the last frame did not.
    assert_eq!(kept("f2"), 8, "{res}");
    assert_eq!(kept("f1"), 8, "{res}");
    assert_eq!(res["f0"], serde_json::json!(["#7"]), "{res}");

    run(
        &harness,
        2,
        r##"window.old = true; setTimeout(() => location.reload(), 0); return true;"##,
    );
    wait_until(
        &harness,
        3,
        r##"window.old === undefined && document.readyState === "complete""##,
    );
    let state = run(
        &harness,
        4,
        r##"return String(navigation.currentEntry.getState()).slice(0, 4);"##,
    );
    assert_eq!(state, "kept");
}

/// What a page sees of the limit for a whole tab does not tell it whether another origin
/// keeps a little navigation API state or none.
#[test]
fn pass8c2_navigation_state_limit_does_not_tell_what_other_origins_keep() {
    // How many bytes the other origin keeps, and how many are left below the limit.
    for (other, gap, oldest_is_kept) in [
        (0, 2000, true),
        (60 * 1024, 2000, true),
        (0, -2000, false),
        (60 * 1024, -2000, false),
    ] {
        let harness = LiveServoHarness::start(SANDBOX_PAGE);
        let res = run(
            &harness,
            1,
            &format!(
                r##"
                const OTHER = {other}, GAP = {gap};
                if (OTHER) navigation.updateCurrentEntry({{ state: "o".repeat(OTHER) }});
                const MiB = 1024 * 1024, LARGE = 3.5 * MiB;
                // 64 KiB of an origin do not count.
                const LAST = 64 * MiB + 64 * 1024 - 18 * LARGE - GAP;
                const sizes = {{ f0: Array(8).fill(LARGE), f1: Array(8).fill(LARGE), f2: [LARGE, LARGE, LAST] }};
                for (const id in sizes) {{
                    frame(id, null, {{ src: "http://localhost:" + location.port + "/entry?id=" + id }});
                    await first(id);
                    await next(id, `
                        ${{JSON.stringify(sizes[id])}}.forEach((size, i) => {{
                            if (i) history.pushState(null, "", "/entry?id=${{id}}&" + i);
                            navigation.updateCurrentEntry({{ state: i + "y".repeat(size) }});
                        }});
                        top.postMessage({{ id: "${{id}}" }}, "*");
                    `);
                }}
                // New documents, which have to ask for the state.
                const kept = {{}};
                for (const id in sizes) {{
                    await next(id, "location.reload()");
                    kept[id] = (await next(id, `
                        const kept = navigation.entries().map((entry) => entry.getState()).map((state) => state && state[0]);
                        top.postMessage({{ id: "${{id}}", kept: kept.join() }}, "*");
                    `)).kept;
                }}
                return kept;
                "##
            ),
        );
        let context = format!("other: {other}, gap: {gap}: {res}");
        let f0 = if oldest_is_kept {
            "0,1,2,3,4,5,6,7"
        } else {
            ",1,2,3,4,5,6,7"
        };
        assert_eq!(res["f0"], f0, "{context}");
        assert_eq!(res["f1"], "0,1,2,3,4,5,6,7", "{context}");
        assert_eq!(res["f2"], "0,1,2", "{context}");
    }
}

/// The entries of a frame keep 32 MiB of navigation API state between them. Past that, the
/// entries that are farthest from the current one lose theirs: `getState()` returns
/// `undefined` for them in every document that had not read the state yet, and the page is
/// warned in the console.
#[test]
fn pass8c2_navigation_state_of_a_frame_is_bounded() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r##"
        const large = "z".repeat(3.5 * 1024 * 1024);
        for (let i = 0; i < 12; i++) {
            history.pushState(null, "", "/state/" + i);
            navigation.updateCurrentEntry({ state: i + large });
        }
        // The document that set the states has its own copies of them.
        const own = navigation.entries().map((entry) => typeof entry.getState());
        window.__old = true;
        setTimeout(() => location.reload(), 0);
        return { own };
        "##,
    );
    assert_eq!(
        res["own"].as_array().unwrap()[1..],
        vec![serde_json::json!("string"); 12],
        "{res}"
    );
    wait_until(
        &harness,
        2,
        r##"window.__old === undefined && document.readyState === "complete""##,
    );
    let reloaded = run(
        &harness,
        3,
        r##"
        return {
            here: here(),
            states: navigation.entries().map((entry) => {
                const state = entry.getState();
                return state === undefined ? "undefined" : state.slice(0, 2).replace("z", "");
            }),
        };
        "##,
    );
    assert_eq!(reloaded["here"], "/state/11", "{reloaded}");
    // Nine states of 3.5 MiB fit in 32 MiB: those of the nine entries nearest to the
    // current one, which is the last.
    assert_eq!(
        reloaded["states"],
        serde_json::json!([
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "3",
            "4",
            "5",
            "6",
            "7",
            "8",
            "9",
            "10",
            "11"
        ]),
        "{reloaded}"
    );
}

/// The entry of a fragment navigation has no classic history API state, whichever way it is
/// reached, and the entry that the navigation left gets its own back.
#[test]
fn pass8c2_navigation_fragment_entries_have_no_classic_history_state() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r##"
        const out = {};
        const states = [];
        addEventListener("popstate", (event) => states.push([here(), event.state]));
        history.pushState({ a: 1 }, "", "/with-state");
        out.pushed = history.state;
        location.hash = "#fragment";
        await sleep(50);
        out.afterFragment = history.state;
        history.back();
        await sleep(200);
        out.afterBack = [here(), history.state];
        history.forward();
        await sleep(200);
        out.afterForward = [here(), history.state];
        history.back();
        await sleep(200);
        out.afterBackAgain = [here(), history.state];
        // A fragment navigation that replaces the entry drops its state too.
        location.replace("#replaced");
        await sleep(50);
        out.afterReplace = [here(), history.state];
        history.back();
        await sleep(200);
        history.forward();
        await sleep(200);
        out.afterReplaceRoundTrip = [here(), history.state];
        out.states = states;
        return out;
        "##,
    );
    assert_eq!(res["pushed"], serde_json::json!({ "a": 1 }), "{res}");
    assert_eq!(res["afterFragment"], serde_json::Value::Null, "{res}");
    assert_eq!(
        res["afterBack"],
        serde_json::json!(["/with-state", { "a": 1 }]),
        "{res}"
    );
    assert_eq!(
        res["afterForward"],
        serde_json::json!(["/with-state#fragment", null]),
        "{res}"
    );
    assert_eq!(
        res["afterBackAgain"],
        serde_json::json!(["/with-state", { "a": 1 }]),
        "{res}"
    );
    assert_eq!(
        res["afterReplace"],
        serde_json::json!(["/with-state#replaced", null]),
        "{res}"
    );
    assert_eq!(
        res["afterReplaceRoundTrip"],
        serde_json::json!(["/with-state#replaced", null]),
        "{res}"
    );
    assert_eq!(
        res["states"].as_array().unwrap()[..3],
        serde_json::json!([
            ["/with-state", { "a": 1 }],
            ["/with-state#fragment", null],
            ["/with-state", { "a": 1 }]
        ])
        .as_array()
        .unwrap()[..],
        "{res}"
    );
}

/// `NavigationHistoryEntry.url` is null for the entry of another document that was
/// requested with a referrer policy of "no-referrer" or "origin".
#[test]
fn pass8c2_navigation_entry_url_follows_the_referrer_policy() {
    let harness = LiveServoHarness::start(PAGE);
    run(
        &harness,
        1,
        r##"
        navigation.entries();
        const link = document.createElement("a");
        link.href = "/hidden";
        link.referrerPolicy = "no-referrer";
        document.body.append(link);
        setTimeout(() => link.click(), 0);
        return true;
        "##,
    );
    wait_until(
        &harness,
        2,
        r##"location.pathname === "/hidden" && document.readyState === "complete""##,
    );
    let hidden = run(
        &harness,
        3,
        r##"
        history.pushState(null, "", "/hidden/pushed");
        const hidden = {
            urls: navigation.entries().map((entry) => entry.url === null ? null : path(entry.url)),
            sameDocument: navigation.entries().map((entry) => entry.sameDocument),
            referrer: document.referrer,
        };
        setTimeout(() => { location.href = "/next"; }, 0);
        return hidden;
        "##,
    );
    // The document sees its own URLs.
    assert_eq!(
        hidden["urls"],
        serde_json::json!(["/", "/hidden", "/hidden/pushed"]),
        "{hidden}"
    );
    assert_eq!(hidden["referrer"], "", "{hidden}");
    wait_until(
        &harness,
        4,
        r##"location.pathname === "/next" && document.readyState === "complete""##,
    );
    let next = run(
        &harness,
        5,
        r##"
        return {
            urls: navigation.entries().map((entry) => entry.url === null ? null : path(entry.url)),
            keys: navigation.entries().map((entry) => typeof entry.key),
        };
        "##,
    );
    // Other documents do not.
    assert_eq!(
        next["urls"],
        serde_json::json!(["/", null, null, "/next"]),
        "{next}"
    );
    assert_eq!(
        next["keys"],
        serde_json::json!(["string", "string", "string", "string"]),
        "{next}"
    );
}
