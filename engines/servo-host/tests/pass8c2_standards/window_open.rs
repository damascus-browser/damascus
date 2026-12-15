// SPDX-License-Identifier: AGPL-3.0-only
//! Behavioral integration tests for navigating another window with `window.open()`, links,
//! forms and `location`:
//! - the document that asks for the navigation is its initiator: its origin, its referrer, its
//!   base URL and its policies count, not those of the document that is navigated
//! - "allowed by sandboxing to navigate": what a sandboxed document may navigate
//! - the user activation that counts is the one of the initiator
//!
//! The documents are of two origins of one site, so they are in one script thread.

use browser_core::{InputEvent, Modifiers, MouseButton};
use browser_ipc::ShellToEngine;

use crate::common;
use crate::navigation::{click_at, wait_until};

use common::{LiveServoHarness, TestHttpServer};

/// Every document of these tests. It runs the scripts that other windows send to it with
/// `ask()`, and tells its parent or opener that it was loaded.
const PAGE: &str = r##"<!doctype html><html><head></head><body><script>
window.loads = [];
let asked = 0;
const answers = new Map();
addEventListener("message", async (event) => {
    const data = event.data;
    if (data.loaded) loads.push(data.loaded);
    if (data.answer) answers.get(data.answer)?.(data);
    if (!data.ask) return;
    let answer = {};
    try {
        answer.value = await (0, eval)("(async () => {" + data.run + "})()");
    } catch (error) {
        answer.error = error.name;
    }
    event.source.postMessage({ answer: data.ask, ...answer }, "*");
});
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
// Runs a script in the document of a window, and resolves with what it returns.
const ask = (target, run) => new Promise((resolve) => {
    const id = "a" + ++asked;
    answers.set(id, resolve);
    setTimeout(() => resolve({ error: "no answer" }), 25000);
    target.postMessage({ ask: id, run }, "*");
}).then(({ value, error }) => error ? "threw " + error : value);
const until = async (condition, ms = 5000) => {
    for (const start = performance.now(); performance.now() - start < ms; await sleep(20)) {
        try { if (await condition()) return true; } catch (e) {}
    }
    return false;
};
const loaded = (path, ms) => until(() => loads.some((load) => load.path === path), ms);
const load = (path) => loads.filter((load) => load.path === path).at(-1);
// Makes a frame or a popup, and waits until its document is loaded.
let made = 0;
const frame = async (name, origin, sandbox = null, path = "/frame" + ++made) => {
    const iframe = document.createElement("iframe");
    iframe.name = name;
    if (sandbox !== null) iframe.setAttribute("sandbox", sandbox);
    iframe.src = origin + path;
    document.body.append(iframe);
    if (!await loaded(path)) throw new Error("no frame " + name);
    return iframe.contentWindow;
};
const popup = async (name, origin, path = "/popup" + ++made) => {
    const popup = open(origin + path, name);
    if (!await loaded(path)) throw new Error("no popup " + name);
    return popup;
};
// The ways to navigate a window that a name, or an expression, stands for.
const byOpen = (name, url) => void open(url, name);
const byLink = (name, url) => {
    const link = document.createElement("a");
    link.target = name;
    link.href = url;
    document.body.append(link);
    link.click();
};
const byForm = (name, url, method = "get") => {
    const form = document.createElement("form");
    form.target = name;
    form.action = url;
    form.method = method;
    document.body.append(form);
    form.submit();
};
// Tells which documents of this origin there are.
const channel = new BroadcastChannel("here");
channel.onmessage = ({ data }) => { if (data === "who?") channel.postMessage(location.pathname); };
const documents = async () => {
    const paths = [];
    const ask = new BroadcastChannel("here");
    ask.onmessage = ({ data }) => { if (data !== "who?") paths.push(data); };
    ask.postMessage("who?");
    await sleep(400);
    ask.close();
    return paths.sort();
};
addEventListener("load", () => setTimeout(() => {
    const report = {
        path: location.pathname + location.search + location.hash,
        origin: self.origin,
        referrer: document.referrer,
        name: window.name,
    };
    window.report = report;
    // For windows that nobody has a reference to: the server sees what they report.
    if (location.search === "?report") new Image().src = "/report" + location.pathname + "/" + self.origin.replace("//", "");
    (opener || (parent !== self ? parent : null))?.postMessage({ loaded: report }, "*");
}, 0));
</script></body></html>"##;

struct Pages {
    harness: LiveServoHarness,
    other: TestHttpServer,
}

impl Pages {
    fn start() -> Self {
        Self {
            harness: LiveServoHarness::start(PAGE),
            other: TestHttpServer::start(PAGE),
        }
    }

    /// Runs a script in the page at the top, where `HERE` is its origin and `OTHER` is
    /// another origin of the same site.
    fn run(&self, request_id: u64, body: &str) -> serde_json::Value {
        let other = self.other.origin();
        self.harness.eval_js(
            request_id,
            &format!(
                r##"(async () => {{
                    const HERE = location.origin, OTHER = "{other}";
                    try {{ {body} }} catch (error) {{ return "threw " + error; }}
                }})()"##
            ),
            true,
        )
    }
}

/// A `javascript:` URL runs in another window only for a document of the same origin,
/// however that document asks for it and wherever the other window is.
#[test]
fn pass8c2_window_open_javascript_urls_need_the_same_origin() {
    let pages = Pages::start();
    let res = pages.run(
        1,
        r##"
        window.name = "main";
        const out = { targetOrigin: HERE };
        const victim = await frame("victim", HERE);
        const popupVictim = await popup("popup-victim", HERE);
        const hits = () => [window, victim, popupVictim].flatMap((target) => target.hits || []);
        for (const [who, origin] of [["other", OTHER], ["same", HERE]]) {
            const callers = {
                frame: [await frame("caller-" + who, origin), ["_parent", "_top", "victim", "popup-victim"]],
                popup: [await popup("popup-caller-" + who, origin), ["main", "victim"]],
            };
            const asked = [];
            for (const [where, [caller, names]] of Object.entries(callers)) {
                for (const name of names) {
                    for (const way of ["open", "link", "form", "href", "assignment", "replace"]) {
                        const label = [who, where, name, way].join(" ");
                        const url = JSON.stringify(
                            "javascript:void (window.hits = (window.hits || []).concat('" + label + "'))");
                        // `open("", name)` gives the window without navigating it.
                        const target = { _parent: "parent", _top: "top" }[name] || "open('', '" + name + "')";
                        asked.push(label);
                        await ask(caller, {
                            open: `byOpen("${name}", ${url})`,
                            link: `byLink("${name}", ${url})`,
                            form: `byForm("${name}", ${url})`,
                            href: `${target}.location.href = ${url}`,
                            assignment: `${target}.location = ${url}`,
                            replace: `${target}.location.replace(${url})`,
                        }[way]);
                        await sleep(60);
                    }
                }
            }
            await sleep(500);
            const ran = hits();
            out[who] = { asked: asked.length, ran, notRun: asked.filter((label) => !ran.includes(label)) };
            for (const target of [window, victim, popupVictim]) target.hits = [];
        }
        return out;
        "##,
    );
    assert_eq!(res["other"]["asked"], 36, "{res:#}");
    assert_eq!(res["other"]["ran"], serde_json::json!([]), "{res:#}");
    // The same pages with one origin: everything runs.
    assert_eq!(res["same"]["asked"], 36, "{res:#}");
    assert_eq!(res["same"]["notRun"], serde_json::json!([]), "{res:#}");
}

fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request.lines().find_map(|line| {
        let (header, value) = line.split_once(':')?;
        header.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// The document that navigates another window is the one that its request and the new
/// document are told about, and not the document that is navigated.
#[test]
fn pass8c2_window_open_requests_come_from_the_initiator() {
    let pages = Pages::start();
    let res = pages.run(
        1,
        r##"
        // `history.replaceState()` gives every document a URL of its own, to see whose URL is
        // the referrer.
        const victim = await frame("victim", HERE);
        victim.history.replaceState(null, "", "/victim");
        const out = {};
        for (const [who, origin] of [["other", OTHER], ["same", HERE]]) {
            const caller = await frame("caller-" + who, origin);
            await ask(caller, `history.replaceState(null, "", "/caller")`);
            for (const [way, run] of Object.entries({
                open: (url) => `byOpen("victim", "${url}")`,
                link: (url) => `byLink("victim", "${url}")`,
                form: (url) => `byForm("victim", "${url}", "post")`,
                href: (url) => `parent.frames.victim.location.href = "${url}"`,
                replace: (url) => `parent.frames.victim.location.replace("${url}")`,
                noreferrer: (url) => `open("${url}", "victim", "noreferrer")`,
                popup: (url) => `open("${url}", "popup-${who}")`,
            })) {
                const path = "/" + who + "/" + way;
                await ask(caller, run(HERE + path));
                // A popup reports to its opener, which is the caller.
                const report = way === "popup" ? (await ask(caller, `await loaded("${path}"); return load("${path}");`))
                    : (await loaded(path), load(path));
                out[path] = report ? report.referrer : "not loaded";
            }
        }
        return { out, caller: { other: OTHER + "/", same: HERE + "/caller" } };
        "##,
    );
    for (who, site) in [("other", "same-site"), ("same", "same-origin")] {
        for way in [
            "open",
            "link",
            "form",
            "href",
            "replace",
            "popup",
            "noreferrer",
        ] {
            let path = format!("/{who}/{way}");
            let expected = match way {
                "noreferrer" => "",
                _ => res["caller"][who].as_str().unwrap(),
            };
            assert_eq!(res["out"][&path], expected, "{path}: {res:#}");
            let request = pages
                .harness
                .server()
                .request_for(&path)
                .expect("the server sees the request");
            assert_eq!(
                header(&request, "Referer").unwrap_or_default(),
                expected,
                "{path}: {request}"
            );
            assert_eq!(
                header(&request, "Sec-Fetch-Site"),
                Some(site),
                "{path}: {request}"
            );
            if way == "form" {
                let origin = expected.trim_end_matches("caller").trim_end_matches('/');
                assert_eq!(
                    header(&request, "Origin"),
                    Some(origin),
                    "{path}: {request}"
                );
            }
        }
    }
}

/// `about:blank` in another window gets the origin, the base URL and the Content Security
/// Policy of the document that asked for it.
#[test]
fn pass8c2_window_open_about_blank_inherits_from_the_initiator() {
    let pages = Pages::start();
    let res = pages.run(
        1,
        r##"
        const out = {};
        let n = 0;
        for (const url of ["about:blank", "about:srcdoc"]) {
            for (const way of ["open", "link", "form", "href"]) {
                const name = "victim" + ++n;
                const victim = await frame(name, HERE);
                const caller = await frame("caller" + n, OTHER, null, "/directory/caller" + n);
                // Blocks inline scripts, but not `eval()`, which `ask()` needs.
                await ask(caller, `
                    const meta = document.createElement("meta");
                    meta.httpEquiv = "Content-Security-Policy";
                    meta.content = "script-src 'unsafe-eval'";
                    document.head.append(meta);
                `);
                await ask(caller, {
                    open: `byOpen("${name}", "${url}")`,
                    link: `byLink("${name}", "${url}")`,
                    form: `byForm("${name}", "${url}")`,
                    href: `parent.frames.${name}.location.href = "${url}"`,
                }[way]);
                out[url + " " + way] = {
                    // The window of the new document belongs to the caller now.
                    caller: await ask(caller, `
                        const victim = parent.frames["${name}"];
                        const mine = await until(() => victim.document.readyState === "complete", 2000);
                        if (!mine) return "no access";
                        const script = victim.document.createElement("script");
                        script.textContent = "window.inlineScriptRan = true";
                        victim.document.documentElement.append(script);
                        return {
                            origin: victim.origin,
                            base: victim.document.baseURI.replace(location.origin, ""),
                            inlineScriptRan: victim.inlineScriptRan === true,
                        };
                    `),
                    expectedBase: "/directory/caller" + n,
                    embedder: (() => {
                        try { return victim.document ? "access" : "none"; } catch (e) { return e.name; }
                    })(),
                };
            }
        }
        return { out, OTHER };
        "##,
    );
    for (what, views) in res["out"].as_object().expect("views") {
        assert_eq!(
            views["caller"],
            serde_json::json!({
                "origin": res["OTHER"],
                "base": views["expectedBase"],
                "inlineScriptRan": false,
            }),
            "{what}: {res:#}"
        );
        assert_eq!(views["embedder"], "SecurityError", "{what}: {res:#}");
    }
}

/// The Content Security Policy that decides about a `javascript:` URL is the one of the
/// document that asks for it.
#[test]
fn pass8c2_window_open_javascript_urls_follow_the_policy_of_the_initiator() {
    let pages = Pages::start();
    let res = pages.run(
        1,
        r##"
        const strict = `
            const meta = document.createElement("meta");
            meta.httpEquiv = "Content-Security-Policy";
            meta.content = "script-src 'unsafe-eval'";
            document.head.append(meta);
        `;
        const out = {};
        for (const strictOne of ["nobody", "caller", "victim"]) {
            const caller = await frame("caller-" + strictOne, HERE);
            const victim = await frame("victim-" + strictOne, HERE);
            if (strictOne === "caller") await ask(caller, strict);
            if (strictOne === "victim") await ask(victim, strict);
            await ask(caller, `byOpen("victim-${strictOne}", "javascript:void (window.hit = true)")`);
            await sleep(400);
            out[strictOne] = victim.hit === true;
        }
        return out;
        "##,
    );
    assert_eq!(
        res,
        serde_json::json!({ "nobody": true, "caller": false, "victim": true })
    );
}

/// What documents in frames may navigate: a frame that is not sandboxed may navigate all
/// the windows that it can reach, and a sandboxed one only itself, what is inside it, and
/// the page at the top if its sandbox says so.
#[test]
fn pass8c2_window_open_sandbox_decides_what_a_frame_may_navigate() {
    let pages = Pages::start();
    let ready = pages.run(
        1,
        r##"
        window.name = "main";
        window.run = async (sandbox, origin) => {
            // main > middle > caller > inner, and a sibling and a popup of the page.
            const middle = await frame("middle", HERE);
            const sibling = await frame("sibling", HERE);
            const popupSibling = await popup("popup-sibling", HERE);
            middle.eval(`frame("caller", "${origin}", ${JSON.stringify(sandbox)}, "/caller")`);
            await ask(middle, "await loaded('/caller')");
            const caller = middle.frames.caller;
            const inner = await ask(caller, `return !!await frame("inner", location.origin, null, "/inner")`);
            if (inner !== true) throw new Error("no inner frame: " + inner);

            // Fragment navigations, to see what happens without loading anything.
            const targets = {
                self: ["_self", "self", caller], parent: ["_parent", "parent", middle],
                top: ["_top", "top", window], sibling: ["sibling", "top.frames.sibling", sibling],
                popup: ["popup-sibling", "open('', 'popup-sibling')", popupSibling],
                inner: ["inner", "frames.inner", null],
            };
            const out = {};
            for (const [target, [name, expression, reference]] of Object.entries(targets)) {
                const url = target === "self" || target === "inner"
                    ? origin + (target === "self" ? "/caller" : "/inner")
                    : reference.location.href.split("#")[0];
                const went = [];
                const errors = [];
                for (const way of ["open", "link", "href", "replace"]) {
                    const hash = "#" + way;
                    const to = JSON.stringify(url + hash);
                    const answer = await ask(caller, {
                        open: `byOpen("${name}", ${to})`,
                        link: `byLink("${name}", ${to})`,
                        href: `${expression}.location.href = ${to}`,
                        replace: `${expression}.location.replace(${to})`,
                    }[way]);
                    if (answer !== undefined) errors.push(way + " " + answer);
                    const hashOf = () => target === "self" ? ask(caller, "return location.hash")
                        : target === "inner" ? ask(caller, "return frames.inner.location.hash")
                        : reference.location.hash;
                    if (await until(async () => await hashOf() === hash, 250)) went.push(way);
                }
                out[target] = went.length === 4 && !errors.length ? "yes"
                    : !went.length && errors.join() === "open threw SecurityError,href threw SecurityError,replace threw SecurityError" ? "no"
                    : { went, errors };
            }
            popupSibling.close();
            for (const iframe of document.querySelectorAll("iframe")) iframe.remove();
            loads.length = 0;
            history.replaceState(null, "", location.pathname);
            await sleep(100);
            return out;
        };
        return true;
        "##,
    );
    assert_eq!(ready, true);
    let table = |parent: &str, top: &str| {
        serde_json::json!({
            "self": "yes",
            "inner": "yes",
            "parent": parent,
            "sibling": parent,
            "popup": parent,
            "top": top,
        })
    };
    let mut request_id = 2;
    for origin in ["OTHER", "HERE"] {
        for (sandbox, expected) in [
            (None, table("yes", "yes")),
            (Some(""), table("no", "no")),
            (Some("allow-top-navigation"), table("no", "yes")),
            // Nobody clicked.
            (
                Some("allow-top-navigation-by-user-activation"),
                table("no", "no"),
            ),
            (
                Some("allow-top-navigation allow-top-navigation-by-user-activation"),
                table("no", "yes"),
            ),
        ] {
            let attribute = sandbox
                .map(|tokens| format!("allow-scripts allow-same-origin allow-popups {tokens}"));
            let attribute = serde_json::to_string(&attribute).unwrap();
            let res = pages.run(request_id, &format!("return run({attribute}, {origin});"));
            request_id += 1;
            assert_eq!(res, expected, "{origin}, {sandbox:?}: {res:#}");
        }
    }
}

/// Forms obey the sandbox as links do. `allow-forms` is only about submitting them at all.
#[test]
fn pass8c2_window_open_sandbox_decides_where_forms_go() {
    let pages = Pages::start();
    let res = pages.run(
        1,
        r##"
        const out = {};
        for (const [who, sandbox] of [
            ["none", null],
            ["sandbox", "allow-scripts allow-same-origin allow-forms"],
        ]) {
            const sibling = await frame("sibling-" + who, HERE);
            const caller = await frame("caller-" + who, OTHER, sandbox);
            for (const method of ["get", "post"]) {
                const path = `/${who}/${method}`;
                await ask(caller, `byForm("sibling-${who}", "${HERE}${path}", "${method}")`);
                out[path] = await loaded(path, 1500) || await loaded(path + "?", 10);
            }
            // Its own frame, and one inside it.
            out[who + " inner"] = await ask(caller, `
                await frame("inner", location.origin);
                byForm("inner", location.origin + "/inner-form", "post");
                return loaded("/inner-form");
            `);
            byForm("caller-" + who, OTHER + "/from-embedder-" + who, "post");
            out[who + " embedder"] = await loaded("/from-embedder-" + who);
        }
        return out;
        "##,
    );
    assert_eq!(
        res,
        serde_json::json!({
            "/none/get": true,
            "/none/post": true,
            "none inner": true,
            "none embedder": true,
            "/sandbox/get": false,
            "/sandbox/post": false,
            "sandbox inner": true,
            "sandbox embedder": true,
        })
    );
}

/// A sandboxed frame that may open popups loads pages in them, with and without an opener,
/// and may navigate those that it opened.
///
/// This guards what worked before the sandbox was checked. It does not show a defect of the
/// engine from before that.
#[test]
fn pass8c2_window_open_sandboxed_frames_navigate_their_own_popups() {
    let pages = Pages::start();
    let res = pages.run(
        1,
        r##"
        const out = {};
        for (const [who, sandbox] of [
            ["none", null],
            ["same-origin", "allow-scripts allow-same-origin allow-popups"],
            ["escaping", "allow-scripts allow-same-origin allow-popups allow-popups-to-escape-sandbox"],
            ["opaque", "allow-scripts allow-popups"],
            ["opaque-escaping", "allow-scripts allow-popups allow-forms allow-popups-to-escape-sandbox"],
            ["no-popups", "allow-scripts allow-same-origin"],
        ]) {
            const caller = await frame("caller-" + who, OTHER, sandbox);
            out[who] = await ask(caller, `
                const popup = open("${OTHER}/${who}/open", "own-${who}");
                if (!popup) return "no popup";
                const first = await loaded("/${who}/open", 3000);
                // An opaque origin has a script thread of its own, and so does each of its
                // popups. Navigating a window of another script thread is not implemented.
                let second = "SecurityError";
                try {
                    popup.location.href = "${OTHER}/${who}/href";
                    second = await loaded("/${who}/href", 3000);
                    open("${OTHER}/${who}/name", "own-${who}");
                    second &&= await loaded("/${who}/name", 3000);
                } catch (error) { second = error.name; }
                return [first, second];
            `);
            await ask(caller, `
                open("${OTHER}/${who}/noopener?report", "_blank", "noopener");
                byLink("_blank", "${OTHER}/${who}/blank?report");
                byForm("_blank", "${OTHER}/${who}/form?report", "post");
            `);
        }
        // A popup without an opener reports to nobody. The server sees its request.
        await sleep(1500);
        return out;
        "##,
    );
    let yes = serde_json::json!([true, true]);
    assert_eq!(
        res,
        serde_json::json!({
            "none": yes,
            "same-origin": yes,
            "escaping": yes,
            "opaque": [true, "SecurityError"],
            "opaque-escaping": [true, "SecurityError"],
            "no-popups": "no popup",
        })
    );
    let other = pages.other.origin().replace("//", "");
    for (who, origin) in [
        ("none", Some(&*other)),
        ("same-origin", Some(&*other)),
        ("escaping", Some(&*other)),
        // The popup has the sandbox of the frame that opened it.
        ("opaque", Some("null")),
        ("opaque-escaping", Some(&*other)),
        ("no-popups", None),
    ] {
        for popup in ["noopener", "blank", "form"] {
            if popup == "form" && !["none", "opaque-escaping"].contains(&who) {
                // Without `allow-forms` nothing is submitted.
                continue;
            }
            let request = pages.other.request_for(&format!("/{who}/{popup}?report"));
            assert_eq!(request.is_some(), origin.is_some(), "{who} {popup}");
            if let Some(origin) = origin {
                let report = format!("/report/{who}/{popup}/{origin}");
                assert!(pages.other.request_for(&report).is_some(), "{report}");
            }
        }
    }
}

/// With `allow-top-navigation-by-user-activation`, a frame may navigate the page at the top
/// after a click in that frame. A click in the page at the top does not count.
#[test]
fn pass8c2_window_open_sandbox_top_navigation_needs_activation_of_the_frame() {
    let pages = Pages::start();
    let res = pages.run(
        1,
        r##"
        document.body.style.margin = 0;
        window.out = {};
        window.callers = {};
        let left = 0;
        for (const [who, sandbox] of [
            ["by-user-activation", "allow-scripts allow-same-origin allow-top-navigation-by-user-activation"],
            ["sandbox", "allow-scripts allow-same-origin"],
        ]) {
            callers[who] = await frame(who, OTHER, sandbox);
            const iframe = document.querySelector(`[name="${who}"]`);
            iframe.style = `position:absolute;top:100px;left:${left}px;width:150px;height:150px;border:0`;
            left += 200;
        }
        window.attempt = async (who, label) => {
            const [active, error] = await ask(callers[who], `
                let error = "none";
                const active = navigator.userActivation.isActive;
                try { top.location.href = "${HERE}/#${who}-${label}"; } catch (e) { error = e.name; }
                return [active, error];
            `);
            await sleep(200);
            return { active, error, went: location.hash === `#${who}-${label}` };
        };
        return {
            "by-user-activation": await attempt("by-user-activation", "early"),
            sandbox: await attempt("sandbox", "early"),
        };
        "##,
    );
    let refused = |active: bool| serde_json::json!({ "active": active, "error": "SecurityError", "went": false });
    assert_eq!(res["by-user-activation"], refused(false), "{res:#}");
    assert_eq!(res["sandbox"], refused(false), "{res:#}");

    // A click in the page at the top.
    click_at(&pages.harness, 600.0, 400.0);
    wait_until(&pages.harness, 2, "navigator.userActivation.isActive");
    let res = pages.run(3, r##"return attempt("by-user-activation", "top");"##);
    assert_eq!(res, refused(false), "{res:#}");

    // A click in each frame.
    for (who, x, expected) in [
        ("sandbox", 275.0, refused(true)),
        (
            "by-user-activation",
            75.0,
            serde_json::json!({ "active": true, "error": "none", "went": true }),
        ),
    ] {
        click_at(&pages.harness, x, 175.0);
        let res = pages.run(
            4,
            &format!(
                r##"
                await until(() => ask(callers["{who}"], "return navigator.userActivation.isActive"));
                return attempt("{who}", "clicked");
                "##
            ),
        );
        assert_eq!(res, expected, "{who}: {res:#}");
    }
}

/// A popup without an opener is out of reach for the frame that opened it: a name that it
/// was given finds nothing, so using the name again opens another popup.
#[test]
fn pass8c2_window_open_popups_without_an_opener_are_not_navigated_again() {
    let pages = Pages::start();
    let res = pages.run(
        1,
        r##"
        const out = {};
        for (const [who, sandbox] of [
            ["none", null],
            ["sandbox", "allow-scripts allow-same-origin allow-popups allow-forms"],
        ]) {
            const caller = await frame("caller-" + who, OTHER, sandbox);
            out[who] = await ask(caller, `
                const out = {};
                for (const first of ["open", "blank"]) {
                    for (const [way, again] of Object.entries({
                        open: (name, url) => void open(url, name),
                        noopener: (name, url) => void open(url, name, "noopener"),
                        link: byLink,
                        form: (name, url) => byForm(name, url, "post"),
                    })) {
                        const name = first + "-" + way;
                        const path = "/${who}/" + name;
                        // Names of popups with an opener are shared by all callers.
                        const target = "${who}-" + name;
                        open(first === "blank" ? "about:blank" : path + "/first", target, "noopener");
                        if (first === "open") await until(async () => (await documents()).includes(path + "/first"), 3000);
                        again(target, location.origin + path + "/second");
                        await until(async () => (await documents()).includes(path + "/second"), 3000);
                        out[name] = (await documents()).filter((found) => found.startsWith(path)).map((found) => found.replace(path, ""));
                    }
                }
                return out;
            `);
        }
        return out;
        "##,
    );
    for who in ["none", "sandbox"] {
        for way in ["open", "noopener", "link", "form"] {
            assert_eq!(
                res[who][format!("open-{way}")],
                serde_json::json!(["/first", "/second"]),
                "{who} {way}: {res:#}"
            );
            // The first popup is at `about:blank`, where it does not say that it is there.
            assert_eq!(
                res[who][format!("blank-{way}")],
                serde_json::json!(["/second"]),
                "{who} {way}: {res:#}"
            );
        }
    }
}

/// A new window runs a `javascript:` URL as the document that opened it.
///
/// This guards what worked before navigations got a source document.
#[test]
fn pass8c2_window_open_javascript_urls_in_new_windows() {
    let pages = Pages::start();
    let res = pages.run(
        1,
        r##"
        const out = {};
        for (const [who, origin] of [["other", OTHER], ["same", HERE]]) {
            const caller = await frame("caller-" + who, origin);
            const text = await ask(caller, `
                const popup = open("javascript:'<p>' + self.origin + '</p>'", "popup-${who}");
                await until(() => popup.document.querySelector("p"));
                return popup.document.querySelector("p").textContent;
            `);
            out[who] = text === origin;
        }
        return out;
        "##,
    );
    assert_eq!(res, serde_json::json!({ "other": true, "same": true }));
}

/// The policies that the server gives to a document whose path starts with `/csp/NAME/`,
/// and one that it does not know. They let the scripts of the page itself run.
const POLICIES: [&str; 4] = ["default-none", "default-self", "connect-self", "nothing"];

/// The directives of a Content Security Policy about fetches do not stop the navigations of
/// its document. This is the same before and after navigations got a source document.
#[test]
fn pass8c2_window_open_fetch_directives_do_not_block_navigations() {
    let pages = Pages::start();
    const WAYS: [&str; 9] = [
        "link", "form", "post", "href", "replace", "self", "existing", "new", "refresh",
    ];
    for (index, policy) in POLICIES.into_iter().enumerate() {
        let res = pages.run(
            index as u64 + 1,
            &format!(
                r##"
                const out = {{}};
                for (const [who, origin] of [["same", HERE], ["other", OTHER]]) {{
                    for (const way of {WAYS:?}) {{
                        const id = `{policy}-${{who}}-${{way}}`;
                        const caller = await frame("caller-" + id, HERE, null, `/csp/{policy}/${{id}}`);
                        await frame("existing-" + id, HERE);
                        const url = JSON.stringify(origin + "/went/" + id);
                        // The answer does not always arrive, since the caller may be gone.
                        await Promise.race([sleep(150), ask(caller, {{
                            link: `byLink("_self", ${{url}})`,
                            form: `byForm("_self", ${{url}})`,
                            post: `byForm("_self", ${{url}}, "post")`,
                            href: `location.href = ${{url}}`,
                            replace: `location.replace(${{url}})`,
                            self: `open(${{url}}, "_self")`,
                            existing: `open(${{url}}, "existing-${{id}}")`,
                            new: `open(${{url}}, "new-${{id}}")`,
                            refresh: `
                                const meta = document.createElement("meta");
                                meta.httpEquiv = "refresh";
                                meta.content = "0;url=" + ${{url}};
                                document.head.append(meta);
                            `,
                        }}[way])]);
                        if (way !== "new") {{
                            out[id] = await until(() => loads.some((load) =>
                                load.path.startsWith("/went/" + id) && load.origin === origin));
                        }} else {{
                            out[id] = await ask(caller, `return loaded("/went/${{id}}")`);
                        }}
                    }}
                }}
                // A reload, and a redirect to the other origin.
                const path = "/csp/{policy}/reload";
                const caller = await frame("reload", HERE, null, path);
                await Promise.race([sleep(150), ask(caller, "location.reload()")]);
                out.reload = await until(() => loads.filter((load) => load.path === path).length === 2);
                const id = "/went/{policy}-redirect";
                caller.location.href = HERE + "/csp/{policy}/redirecting";
                await loaded("/csp/{policy}/redirecting");
                await Promise.race([sleep(150), ask(caller, `location.href = "/__redirect__?to=${{OTHER}}${{id}}"`)]);
                out.redirect = await loaded(id);
                return out;
                "##
            ),
        );
        let results = res.as_object().unwrap_or_else(|| panic!("{policy}: {res}"));
        assert_eq!(results.len(), 2 * WAYS.len() + 2, "{policy}: {res:#}");
        let blocked: Vec<_> = results
            .iter()
            .filter(|(_, went)| **went != serde_json::Value::Bool(true))
            .collect();
        assert!(blocked.is_empty(), "{policy}: {blocked:#?}");
    }
}

/// The same policies do stop the fetches and the frames of their document.
#[test]
fn pass8c2_window_open_fetch_directives_still_block_fetches_and_frames() {
    let pages = Pages::start();
    for (index, (policy, expected)) in POLICIES
        .into_iter()
        .zip([
            // fetch() of the same and of the other origin, and the same for frames.
            [false, false, false, false],
            [true, false, true, false],
            [true, false, true, true],
            [true, true, true, true],
        ])
        .enumerate()
    {
        let res = pages.run(
            index as u64 + 1,
            &format!(
                r##"
                const caller = await frame("{policy}", HERE, null, "/csp/{policy}/caller");
                await ask(caller, `
                    for (const [who, origin] of [["same", "${{HERE}}"], ["other", "${{OTHER}}"]]) {{
                        await fetch(origin + "/fetch/{policy}/" + who, {{ mode: "no-cors" }}).catch(() => {{}});
                        const iframe = document.createElement("iframe");
                        iframe.src = origin + "/iframe/{policy}/" + who;
                        document.body.append(iframe);
                    }}
                `);
                await sleep(1000);
                return true;
                "##
            ),
        );
        assert_eq!(res, true, "{policy}");
        let mut seen = Vec::new();
        for what in ["fetch", "iframe"] {
            for (who, server) in [("same", pages.harness.server()), ("other", &pages.other)] {
                let path = format!("/{what}/{policy}/{who}");
                seen.push(server.request_for(&path).is_some());
            }
        }
        assert_eq!(seen, expected, "{policy}");
    }
}

/// Documents for `about:blank`, `about:srcdoc` and `javascript:` URLs have the policy of the
/// document that asked for them, and a policy that blocks every fetch does not block them.
#[test]
fn pass8c2_window_open_local_documents_inherit_fetch_directives() {
    let pages = Pages::start();
    let res = pages.run(
        1,
        r##"
        const out = {};
        for (const policy of ["default-none", "nothing"]) {
            const caller = await frame(policy, HERE, null, `/csp/${policy}/caller`);
            for (const [what, url] of [
                ["blank", "about:blank"], ["srcdoc", "about:srcdoc"], ["javascript", "javascript:'<p>made</p>'"],
            ]) {
                for (const where of ["existing", "new"]) {
                    // Only frames have `about:srcdoc`.
                    if (what === "srcdoc" && where === "new") continue;
                    const id = [policy, what, where].join("-");
                    if (where === "existing") {
                        // A `javascript:` URL leaves its target with the policy that it has.
                        const path = what === "javascript" ? `/csp/${policy}/${id}` : "/" + id;
                        await frame(id, HERE, null, path);
                    }
                    out[id] = await ask(caller, `
                        const target = open(${JSON.stringify(url)}, "${id}");
                        const there = await until(() => target.document.readyState === "complete" &&
                            (${what !== "javascript"} ? target.document.URL === "${url}" : target.document.querySelector("p")));
                        if (!there) return "no document";
                        return target.fetch("${HERE}/fetched").then(() => "fetched", (error) => error.name);
                    `);
                }
            }
        }
        return out;
        "##,
    );
    let results = res.as_object().expect("results");
    assert_eq!(results.len(), 10, "{res:#}");
    for (id, result) in results {
        let expected = if id.starts_with("nothing") {
            "fetched"
        } else {
            "TypeError"
        };
        assert_eq!(result, expected, "{id}: {res:#}");
    }
}

/// A page that is not a secure context does not get a window that is one by navigating it to
/// a URL without a host of its own.
#[test]
fn pass8c2_window_open_local_documents_inherit_the_secure_context() {
    let pages = Pages::start();
    let res = pages.run(
        1,
        r##"
        // 0.0.0.0 reaches the same server, but it is not potentially trustworthy.
        const insecure = HERE.replace("127.0.0.1", "0.0.0.0");
        const out = {};
        for (const [who, origin] of [["secure", HERE], ["insecure", insecure]]) {
            const opener = await popup(who, origin);
            out[who] = await ask(opener, `
                const out = { page: isSecureContext };
                const target = open("about:blank", "${who}-target");
                out.initial = target.isSecureContext;
                const step = async (name, act) => {
                    // Not on the window, which the initial document leaves to the next one.
                    target.document.mark = true;
                    act();
                    const changed = await until(() => !target.document.mark && target.document.readyState === "complete");
                    out[name] = changed ? target.isSecureContext : "no new document";
                };
                await step("blank", () => { target.location.href = "about:blank"; });
                await step("javascript", () => { target.location.href = "javascript:'<p>made</p>'"; });
                await step("javascript again", () => void open("javascript:'<p>again</p>'", "${who}-target"));
                await step("reload", () => target.location.reload());
                const other = open("javascript:'<p>new</p>'", "${who}-other");
                await until(() => other.document.querySelector("p"));
                out["new javascript"] = other.isSecureContext;
                return out;
            `);
        }
        return out;
        "##,
    );
    for (who, secure) in [("secure", true), ("insecure", false)] {
        assert_eq!(
            res[who],
            serde_json::json!({
                "page": secure,
                "initial": secure,
                "blank": secure,
                "javascript": secure,
                "javascript again": secure,
                "reload": secure,
                "new javascript": secure,
            }),
            "{who}: {res:#}"
        );
    }
}

/// A link to a `javascript:` URL that is opened in a new window without an opener neither
/// runs its script there nor in the page, and the page goes on.
#[test]
fn pass8c2_window_open_javascript_links_in_new_windows_do_not_run() {
    let pages = Pages::start();
    let click = |button, modifiers| {
        let tab_id = pages.harness.tab_id();
        let (x, y) = (50.0, 50.0);
        let key = || "x".to_owned();
        for event in [
            // The engine takes the modifiers of a click from the last event of the keyboard.
            InputEvent::KeyDown {
                key: key(),
                modifiers,
            },
            InputEvent::PointerMove { x, y },
            InputEvent::PointerDown {
                x,
                y,
                button,
                modifiers,
            },
            InputEvent::PointerUp {
                x,
                y,
                button,
                modifiers,
            },
            InputEvent::KeyUp {
                key: key(),
                modifiers: Modifiers::default(),
            },
        ] {
            pages
                .harness
                .send_to_engine(ShellToEngine::Input { tab_id, event });
        }
    };
    // What opens links in a new tab. Both are set, for macOS and for the others.
    let new_tab = Modifiers {
        platform: cfg!(target_os = "macos"),
        control: !cfg!(target_os = "macos"),
        ..Default::default()
    };
    let plain = Modifiers::default();
    let mut request_id = 1;
    for (name, attributes, button, modifiers, runs) in [
        ("click", "", MouseButton::Left, plain, true),
        ("middle", "", MouseButton::Middle, plain, false),
        (
            "middle-blank",
            "target=_blank",
            MouseButton::Middle,
            plain,
            false,
        ),
        ("modifier", "", MouseButton::Left, new_tab, false),
        ("blank", "target=_blank", MouseButton::Left, plain, false),
        (
            "noreferrer",
            "target=other rel=noreferrer",
            MouseButton::Left,
            plain,
            false,
        ),
        // With an opener, the new window belongs to this page.
        (
            "opener",
            "target=_blank rel=opener",
            MouseButton::Left,
            plain,
            true,
        ),
    ] {
        // The script tells the server that it ran, from whatever window that is in.
        for (kind, href) in [
            (
                "script",
                format!("javascript:void (new Image().src = '/ran/{name}')"),
            ),
            ("page", format!("/opened/{name}")),
        ] {
            if kind == "page" && name == "click" {
                // This one navigates the page itself.
                continue;
            }
            let href = href.replace(
                "'/ran/",
                &format!("'{}/ran/", pages.harness.server().origin()),
            );
            let set = pages.run(
                request_id,
                &format!(
                    r##"
                    document.body.innerHTML = "";
                    const link = document.createElement("a");
                    link.style = "position:fixed;inset:0;display:block";
                    link.href = {};
                    for (const attribute of {}.split(" ").filter(Boolean)) link.setAttribute(...attribute.split("="));
                    window.clicks = 0;
                    for (const type of ["click", "auxclick"]) link.addEventListener(type, () => clicks++);
                    document.body.append(link);
                    await new Promise((resolve) => requestAnimationFrame(() => setTimeout(resolve, 50)));
                    return true;
                    "##,
                    serde_json::to_string(&href).unwrap(),
                    serde_json::to_string(attributes).unwrap(),
                ),
            );
            assert_eq!(set, true);
            click(button, modifiers);
            let clicked = pages.run(
                request_id + 1,
                "const clicked = await until(() => clicks); await sleep(700); return clicked;",
            );
            request_id += 2;
            assert_eq!(clicked, true, "{name} {kind}");
            let server = pages.harness.server();
            if kind == "script" {
                let ran = server.request_for(&format!("/ran/{name}")).is_some();
                assert_eq!(ran, runs, "{name}");
            } else {
                // The control: the same click does open a page.
                assert!(server.request_for(&href).is_some(), "{name}");
            }
        }
    }
}

/// Whether a `javascript:` URL may run is up to the policy of the document that asked for it,
/// and not to that of the window that it runs in.
#[test]
fn pass8c2_window_open_javascript_urls_follow_the_policy_of_the_source() {
    let pages = Pages::start();
    let res = pages.run(
        1,
        r##"
        const out = {};
        // Allows `eval()`, which these tests need, but no inline scripts.
        const restrict = (win) => ask(win, `
            const meta = document.createElement("meta");
            meta.httpEquiv = "Content-Security-Policy";
            meta.content = "script-src 'unsafe-eval'";
            document.head.append(meta);
        `);
        for (const who of ["neither", "source", "target"]) {
            const source = await frame("source-" + who, HERE);
            const target = await frame("target-" + who, HERE);
            if (who === "source") await restrict(source);
            if (who === "target") await restrict(target);
            for (const way of ["byOpen", "byLink", "byForm"]) {
                await ask(source, `${way}("target-${who}", "javascript:void (window.ran_${way} = 1)")`);
                await sleep(300);
                out[who + " " + way] = target["ran_" + way] === 1;
            }
        }
        return out;
        "##,
    );
    assert_eq!(
        res,
        serde_json::json!({
            "neither byOpen": true, "neither byLink": true, "neither byForm": true,
            "source byOpen": false, "source byLink": false, "source byForm": false,
            "target byOpen": true, "target byLink": true, "target byForm": true,
        }),
        "{res:#}"
    );
}
