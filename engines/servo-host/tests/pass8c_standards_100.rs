//! Pass 8C-1: genuine behavioral integration tests for the 5 tractable W3C/WHATWG web standards
//! (`input.navigation_api`, `css.view_transitions`, `gfx2d.svg_smil`,
//! `css.scroll_driven_animations`, `css.anchor_positioning`) plus the 8 MiB Stylo style-worker
//! stack size regression test for deeply nested DOMs (servo/servo#43888).

mod common;

use common::LiveServoHarness;

#[test]
fn pass8c_navigation_api_lifecycle_and_intercept() {
    let html = r#"<!doctype html><html><body><div id="out"></div></body></html>"#;
    let harness = LiveServoHarness::start(html);
    let res = harness.eval_js(
        1,
        r##"(async () => {
          const nav = window.navigation;
          const initialLen = nav.entries().length;
          const entry0 = nav.currentEntry;
          const initCanBack = nav.canGoBack;
          const initCanFwd = nav.canGoForward;

          let changeCount = 0;
          nav.addEventListener("currententrychange", () => { changeCount++; });
          nav.updateCurrentEntry({ state: { step: 0, label: "root" } });
          const state0 = nav.currentEntry.getState();

          let interceptedUrl = null;
          let handlerRan = false;
          let successCount = 0;
          nav.addEventListener("navigatesuccess", () => { successCount++; });
          nav.addEventListener("navigate", (ev) => {
            if (ev.destination.url.endsWith("#cancel")) {
              ev.preventDefault();
              return;
            }
            if (ev.canIntercept) {
              if (!interceptedUrl) interceptedUrl = ev.destination.url;
              ev.intercept({
                handler: async () => {
                  await Promise.resolve();
                  handlerRan = true;
                  document.getElementById("out").textContent = "intercepted";
                }
              });
            }
          });

          const r1 = nav.navigate("#section-1", { state: { step: 1 } });
          const committed1 = await r1.committed;
          const finished1 = await r1.finished;
          const lenAfterPush = nav.entries().length;
          const canBackAfterPush = nav.canGoBack;

          // Canceled navigation must reject and keep currentEntry intact.
          let cancelRejected = false;
          try {
            await nav.navigate("#cancel").committed;
          } catch (e) {
            cancelRejected = (e && e.name === "AbortError");
          }
          const keyAfterCancel = nav.currentEntry.key;

          // Traverse back to entry0, then forward again.
          await nav.back().finished;
          const afterBackKey = nav.currentEntry.key;
          const canFwdAfterBack = nav.canGoForward;

          await nav.forward().finished;
          const afterFwdKey = nav.currentEntry.key;

          await nav.traverseTo(entry0.key).finished;
          const afterTraverseKey = nav.currentEntry.key;

          return {
            initialLen,
            initCanBack,
            initCanFwd,
            state0Step: state0 && state0.step,
            changeCount,
            interceptedEndsWithHash: !!(interceptedUrl && interceptedUrl.endsWith("#section-1")),
            handlerRan,
            outText: document.getElementById("out").textContent,
            sameEntry: committed1.key === finished1.key,
            step1: finished1.getState() && finished1.getState().step,
            lenAfterPush,
            canBackAfterPush,
            successCount,
            cancelRejected,
            keptEntryOnCancel: keyAfterCancel === finished1.key,
            backMatchedEntry0: afterBackKey === entry0.key,
            canFwdAfterBack,
            fwdMatchedEntry1: afterFwdKey === finished1.key,
            traverseMatchedEntry0: afterTraverseKey === entry0.key,
          };
        })()"##,
        true,
    );
    assert_eq!(res["initialLen"].as_u64(), Some(1), "res={res}");
    assert_eq!(res["initCanBack"], false, "res={res}");
    assert_eq!(res["initCanFwd"], false, "res={res}");
    assert_eq!(res["state0Step"].as_u64(), Some(0), "res={res}");
    assert_eq!(res["interceptedEndsWithHash"], true, "res={res}");
    assert_eq!(res["handlerRan"], true, "res={res}");
    assert_eq!(res["outText"], "intercepted", "res={res}");
    assert_eq!(res["sameEntry"], true, "res={res}");
    assert_eq!(res["step1"].as_u64(), Some(1), "res={res}");
    assert_eq!(res["lenAfterPush"].as_u64(), Some(2), "res={res}");
    assert_eq!(res["canBackAfterPush"], true, "res={res}");
    assert_eq!(res["cancelRejected"], true, "res={res}");
    assert_eq!(res["keptEntryOnCancel"], true, "res={res}");
    assert_eq!(res["backMatchedEntry0"], true, "res={res}");
    assert_eq!(res["canFwdAfterBack"], true, "res={res}");
    assert_eq!(res["fwdMatchedEntry1"], true, "res={res}");
    assert_eq!(res["traverseMatchedEntry0"], true, "res={res}");
    assert!(res["successCount"].as_u64().unwrap_or(0) >= 4, "res={res}");
}

#[test]
fn pass8c_view_transitions_lifecycle_and_skip() {
    let html = r#"<!doctype html><html><head><style>
      #box { view-transition-name: hero; view-transition-class: card; }
    </style></head><body><div id="box">before</div></body></html>"#;
    let harness = LiveServoHarness::start(html);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const order = [];
          const vt = document.startViewTransition({
            update: async () => {
              order.push("update");
              document.getElementById("box").textContent = "after";
            },
            types: ["slide", "fade"]
          });
          const hasSlide = vt.types.has("slide");
          const typesSize = vt.types.size;

          await vt.updateCallbackDone;
          order.push("updateDone");
          await vt.ready;
          order.push("ready");
          await vt.finished;
          order.push("finished");

          // Test skipTransition() rejecting `ready` while still finishing cleanly.
          const vt2 = document.startViewTransition(() => {
            document.getElementById("box").textContent = "skipped-update";
          });
          vt2.skipTransition();
          let readyRejected = false;
          try {
            await vt2.ready;
          } catch (e) {
            readyRejected = (e && e.name === "AbortError");
          }
          await vt2.updateCallbackDone;
          await vt2.finished;

          return {
            order,
            hasSlide,
            typesSize,
            boxText: document.getElementById("box").textContent,
            readyRejected,
            supportsName: CSS.supports("view-transition-name", "hero"),
            computedName: getComputedStyle(document.getElementById("box")).viewTransitionName
          };
        })()"#,
        true,
    );
    assert_eq!(
        res["order"],
        serde_json::json!(["update", "updateDone", "ready", "finished"]),
        "res={res}"
    );
    assert_eq!(res["hasSlide"], true, "res={res}");
    assert_eq!(res["typesSize"].as_u64(), Some(2), "res={res}");
    assert_eq!(res["boxText"], "skipped-update", "res={res}");
    assert_eq!(res["readyRejected"], true, "res={res}");
    assert_eq!(res["supportsName"], true, "res={res}");
    assert_eq!(res["computedName"], "hero", "res={res}");
}

#[test]
fn pass8c_svg_smil_animation_elements_and_interpolation() {
    let html = r#"<!doctype html><html><body>
      <svg width="200" height="200">
        <rect id="r" x="10" y="10" width="20" height="20" fill="red">
          <animate id="anim" attributeName="x" from="10" to="110" dur="100ms" fill="freeze" begin="indefinite"/>
          <animateTransform id="at" attributeName="transform" type="translate" from="0 0" to="50 20" dur="80ms" fill="freeze" begin="indefinite"/>
          <animateMotion id="am" dur="1s" begin="indefinite"/>
          <set id="st" attributeName="fill" to="green" begin="indefinite"/>
        </rect>
      </svg>
    </body></html>"#;
    let harness = LiveServoHarness::start(html);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const r = document.getElementById("r");
          const anim = document.getElementById("anim");
          const at = document.getElementById("at");
          const am = document.getElementById("am");
          const st = document.getElementById("st");

          const typesOk = (
            anim instanceof SVGAnimateElement &&
            anim instanceof SVGAnimationElement &&
            at instanceof SVGAnimateTransformElement &&
            am instanceof SVGAnimateMotionElement &&
            st instanceof SVGSetElement
          );
          const targetOk = anim.targetElement === r;
          const dur = anim.getSimpleDuration();

          anim.beginElement();
          at.beginElement();
          st.beginElement();

          await new Promise((resolve) => setTimeout(resolve, 260));

          return {
            typesOk,
            targetOk,
            dur,
            finalX: parseFloat(r.getAttribute("x")),
            finalFill: r.getAttribute("fill"),
            finalTransform: r.getAttribute("transform"),
            curTime: anim.getCurrentTime()
          };
        })()"#,
        true,
    );
    assert_eq!(res["typesOk"], true, "res={res}");
    assert_eq!(res["targetOk"], true, "res={res}");
    assert!((res["dur"].as_f64().unwrap_or(0.0) - 0.1).abs() < 0.01, "res={res}");
    assert!((res["finalX"].as_f64().unwrap_or(0.0) - 110.0).abs() < 1.0, "res={res}");
    assert_eq!(res["finalFill"], "green", "res={res}");
    assert_eq!(res["finalTransform"], "translate(50 20)", "res={res}");
}

#[test]
fn pass8c_scroll_driven_animations_css_and_timelines() {
    let html = r#"<!doctype html><html><head><style>
      #scroller { width: 200px; height: 200px; overflow-y: scroll; scroll-timeline-name: --sc; }
      #spacer { height: 1200px; position: relative; }
      #subject { position: absolute; top: 400px; height: 100px; width: 100px; view-timeline-name: --vt; }
      #anim { animation-timeline: scroll(); animation-range: entry 0% cover 100%; }
    </style></head><body>
      <div id="scroller"><div id="spacer"><div id="subject"></div></div></div>
      <div id="anim"></div>
    </body></html>"#;
    let harness = LiveServoHarness::start(html);
    let res = harness.eval_js(
        1,
        r#"(() => {
          const scroller = document.getElementById("scroller");
          const subject = document.getElementById("subject");
          const st = new ScrollTimeline({ source: scroller, axis: "block" });
          const vt = new ViewTimeline({ subject, axis: "block" });

          scroller.scrollTop = 0;
          const t0 = st.currentTime;
          const v0 = vt.currentTime;

          const maxScroll = scroller.scrollHeight - scroller.clientHeight;
          scroller.scrollTop = maxScroll / 2;
          const t50 = st.currentTime;
          const v50 = vt.currentTime;

          scroller.scrollTop = maxScroll;
          const t100 = st.currentTime;
          const v100 = vt.currentTime;

          return {
            supportsScroll: CSS.supports("animation-timeline", "scroll()"),
            supportsView: CSS.supports("animation-timeline", "view()"),
            supportsScrollName: CSS.supports("scroll-timeline-name", "--sc"),
            supportsViewName: CSS.supports("view-timeline-name", "--vt"),
            supportsRange: CSS.supports("animation-range", "entry 0% cover 100%"),
            sourceMatch: st.source === scroller,
            subjectMatch: vt.subject === subject,
            axis: st.axis,
            startOffset: vt.startOffset,
            endOffset: vt.endOffset,
            t0, t50, t100,
            v0, v50, v100
          };
        })()"#,
        false,
    );
    assert_eq!(res["supportsScroll"], true, "res={res}");
    assert_eq!(res["supportsView"], true, "res={res}");
    assert_eq!(res["supportsScrollName"], true, "res={res}");
    assert_eq!(res["supportsViewName"], true, "res={res}");
    assert_eq!(res["supportsRange"], true, "res={res}");
    assert_eq!(res["sourceMatch"], true, "res={res}");
    assert_eq!(res["subjectMatch"], true, "res={res}");
    assert_eq!(res["axis"], "block", "res={res}");
    assert!((res["t0"].as_f64().unwrap_or(-1.0) - 0.0).abs() < 1.0, "res={res}");
    assert!((res["t50"].as_f64().unwrap_or(-1.0) - 50.0).abs() < 2.0, "res={res}");
    assert!((res["t100"].as_f64().unwrap_or(-1.0) - 100.0).abs() < 1.0, "res={res}");
    assert!(
        res["v100"].as_f64().unwrap_or(0.0) > res["v0"].as_f64().unwrap_or(0.0),
        "ViewTimeline currentTime must advance as container scrolls past subject: {res}"
    );
}

#[test]
fn pass8c_css_anchor_positioning_layout_resolution() {
    let html = r#"<!doctype html><html><head><style>
      body { margin: 0; }
      #anchor {
        position: absolute;
        left: 100px;
        top: 80px;
        width: 120px;
        height: 40px;
        anchor-name: --btn;
      }
      #tip {
        position: absolute;
        position-anchor: --btn;
        top: anchor(bottom);
        left: anchor(left);
        width: anchor-size(width);
        height: 30px;
      }
    </style></head><body>
      <div id="anchor">Anchor</div>
      <div id="tip">Tooltip</div>
    </body></html>"#;
    let harness = LiveServoHarness::start(html);
    let res = harness.eval_js(
        1,
        r#"(() => {
          const a = document.getElementById("anchor").getBoundingClientRect();
          const t = document.getElementById("tip").getBoundingClientRect();
          return {
            supportsAnchorName: CSS.supports("anchor-name", "--btn"),
            supportsPositionAnchor: CSS.supports("position-anchor", "--btn"),
            supportsAnchorFn: CSS.supports("top", "anchor(bottom)"),
            supportsAnchorSize: CSS.supports("width", "anchor-size(width)"),
            supportsPositionArea: CSS.supports("position-area", "bottom center"),
            anchorBottom: a.bottom,
            anchorLeft: a.left,
            anchorWidth: a.width,
            tipTop: t.top,
            tipLeft: t.left,
            tipWidth: t.width,
            tipHeight: t.height
          };
        })()"#,
        false,
    );
    assert_eq!(res["supportsAnchorName"], true, "res={res}");
    assert_eq!(res["supportsPositionAnchor"], true, "res={res}");
    assert_eq!(res["supportsAnchorFn"], true, "res={res}");
    assert_eq!(res["supportsAnchorSize"], true, "res={res}");
    assert_eq!(res["supportsPositionArea"], true, "res={res}");
    assert!(
        (res["tipTop"].as_f64().unwrap_or(0.0) - res["anchorBottom"].as_f64().unwrap_or(-1.0)).abs()
            < 1.0,
        "tip top should align to anchor bottom (120px): {res}"
    );
    assert!(
        (res["tipLeft"].as_f64().unwrap_or(0.0) - res["anchorLeft"].as_f64().unwrap_or(-1.0)).abs()
            < 1.0,
        "tip left should align to anchor left (100px): {res}"
    );
    assert!(
        (res["tipWidth"].as_f64().unwrap_or(0.0) - res["anchorWidth"].as_f64().unwrap_or(-1.0))
            .abs()
            < 1.0,
        "tip width should match anchor width (120px): {res}"
    );
}

#[test]
fn pass8c_stylo_deep_dom_stack_size_8mb() {
    let html = r#"<!doctype html><html><head><style>
      .n { color: rgb(12, 34, 56); padding-left: 1px; }
      div.n > div.n[data-depth] { border-top: 0px solid transparent; }
    </style></head><body><div id="root"></div></body></html>"#;
    let harness = LiveServoHarness::start(html);
    let res = harness.eval_js(
        1,
        r#"(() => {
          let cur = document.getElementById("root");
          for (let i = 0; i < 500; i++) {
            const d = document.createElement("div");
            d.className = "n";
            d.setAttribute("data-depth", String(i));
            cur.appendChild(d);
            cur = d;
          }
          cur.id = "leaf";
          cur.textContent = "deep-leaf";
          const rect = cur.getBoundingClientRect();
          const cs = getComputedStyle(cur);
          return {
            color: cs.color,
            left: rect.left,
            height: rect.height
          };
        })()"#,
        false,
    );
    assert_eq!(res["color"], "rgb(12, 34, 56)", "res={res}");
    assert!(
        res["left"].as_f64().unwrap_or(0.0) >= 490.0,
        "500 nested 1px-padded divs should accumulate >= 490px left offset: {res}"
    );
    assert!(res["height"].as_f64().unwrap_or(0.0) > 0.0, "res={res}");
}

#[test]
fn pass8c_dark_mode_unstyled_page_uses_light_canvas_text_contrast() {
    // Plain unstyled HTML (NO <meta name="color-scheme">, NO CSS color/background), matching
    // the exact Dark Mode contrast regression from #275/#276.
    let html = r#"<!doctype html><html><head><title>Warmup</title></head><body><p id="p">Engine bootstrap ready.</p><p id="darkOpt" style="color-scheme: light dark; color: CanvasText; background: Canvas;">Opted-in dark</p></body></html>"#;
    let harness = LiveServoHarness::start_with_theme(html, browser_core::ResolvedTheme::Dark);

    let res = harness.eval_js(
        1,
        r#"(() => {
          const p = document.getElementById("p");
          const darkOpt = document.getElementById("darkOpt");
          const pColor = getComputedStyle(p).color;
          const darkOptColor = getComputedStyle(darkOpt).color;
          const darkOptBg = getComputedStyle(darkOpt).backgroundColor;
          const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
          return { pColor, darkOptColor, darkOptBg, prefersDark };
        })()"#,
        false,
    );
    assert_eq!(res["prefersDark"], true, "WebView should report prefers-color-scheme: dark: {res}");
    // Unstyled <p> without `color-scheme: dark` MUST resolve CanvasText to dark/black (`rgb(0, 0, 0)`),
    // NOT light grey `rgb(232, 232, 232)` on a white canvas!
    assert_eq!(
        res["pColor"], "rgb(0, 0, 0)",
        "unstyled page in Dark Mode must keep black text on white canvas (>=21:1 contrast): {res}"
    );
    // Opted-in `color-scheme: light dark` element MUST still receive dark Canvas + light CanvasText!
    assert_eq!(res["darkOptColor"], "rgb(232, 232, 232)", "res={res}");
    assert_eq!(res["darkOptBg"], "rgb(30, 30, 30)", "res={res}");
}
