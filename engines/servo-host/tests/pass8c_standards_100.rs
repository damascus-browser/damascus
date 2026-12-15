//! Pass 8C-1 + Fable Remediation behavioral integration tests:
//! - Genuine CSS Anchor Positioning (`anchor-name`, `position-anchor`, `anchor()`, `anchor-size()`)
//! - Genuine SVG SMIL (`href` targeting, smooth RGB color interpolation, `fill="freeze"` &
//!   `fill="remove"` base-attribute restoration, `animateTransform`, `set`)
//! - Honest default-off gating for incomplete APIs (Fable P1-10 Navigation API, P1-11
//!   scroll-driven animations, P1-13 View Transitions) so real websites never hit broken shims
//! - 8 MiB Stylo style-worker stack size regression test (servo/servo#43888)
//! - Dark Mode UA contrast fix regression test (servo/servo#48630)

mod common;

use common::LiveServoHarness;

#[test]
fn pass8c_incomplete_apis_honestly_gated_off_by_default() {
    let html = r#"<!doctype html><html><body></body></html>"#;
    let harness = LiveServoHarness::start(html);
    let res = harness.eval_js(
        1,
        r#"(() => ({
          hasNavigation: "navigation" in window && window.navigation !== undefined,
          hasStartViewTransition: typeof document.startViewTransition === "function",
          supportsScrollTimeline: CSS.supports("animation-timeline", "scroll()"),
          supportsViewTimeline: CSS.supports("animation-timeline", "view()")
        }))()"#,
        false,
    );
    // The Navigation API is implemented against the real session history since Pass 8C-2B
    // (see `tests/pass8c2_standards/navigation.rs`), so it is no longer gated off.
    assert_eq!(res["hasNavigation"], true, "Navigation API must be exposed: {res}");
    // View Transitions are implemented for real since Pass 8C-2B (see
    // `pass8c2_standards/viewtransitions.rs`), and are no longer gated off.
    assert_eq!(res["hasStartViewTransition"], true, "View Transitions are implemented: {res}");
    assert_eq!(res["supportsScrollTimeline"], true, "scroll() timeline is implemented: {res}");
    assert_eq!(res["supportsViewTimeline"], true, "view() timeline is implemented: {res}");
}

#[test]
fn pass8c_svg_smil_href_color_interpolation_and_base_restore() {
    let html = r##"<!doctype html><html><body>
      <svg width="200" height="200">
        <rect id="r" x="10" y="10" width="20" height="20" fill="#ff0000">
          <animate id="animFreeze" attributeName="x" from="10" to="110" dur="80ms" fill="freeze" begin="indefinite"/>
          <animate id="animRemove" attributeName="y" to="90" dur="80ms" fill="remove" begin="indefinite"/>
          <animateTransform id="at" attributeName="transform" type="translate" from="0 0" to="50 20" dur="80ms" fill="freeze" begin="indefinite"/>
          <animateMotion id="am" dur="1s" begin="indefinite"/>
          <set id="st" attributeName="stroke" to="green" fill="freeze" begin="indefinite"/>
        </rect>
        <rect id="hrefTarget" x="5" y="5" width="20" height="20" fill="#ff0000"/>
        <animate id="animColor" href="#hrefTarget" attributeName="fill" from="#ff0000" to="#0000ff" dur="200ms" fill="remove" begin="indefinite"/>
      </svg>
    </body></html>"##;
    let harness = LiveServoHarness::start(html);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const r = document.getElementById("r");
          const hrefTarget = document.getElementById("hrefTarget");
          const animFreeze = document.getElementById("animFreeze");
          const animRemove = document.getElementById("animRemove");
          const animColor = document.getElementById("animColor");
          const at = document.getElementById("at");
          const am = document.getElementById("am");
          const st = document.getElementById("st");

          const typesOk = (
            animFreeze instanceof SVGAnimateElement &&
            animFreeze instanceof SVGAnimationElement &&
            at instanceof SVGAnimateTransformElement &&
            am instanceof SVGAnimateMotionElement &&
            st instanceof SVGSetElement
          );
          const parentTargetOk = animFreeze.targetElement === r;
          const hrefTargetOk = animColor.targetElement === hrefTarget;
          const dur = animFreeze.getSimpleDuration();

          animFreeze.beginElement();
          animRemove.beginElement();
          animColor.beginElement();
          at.beginElement();
          st.beginElement();

          // Mid-flight color interpolation check (~90ms into 200ms #ff0000 -> #0000ff).
          await new Promise((resolve) => setTimeout(resolve, 90));
          const midFill = hrefTarget.getAttribute("fill");

          // Wait past completion of all animations.
          await new Promise((resolve) => setTimeout(resolve, 260));

          return {
            typesOk,
            parentTargetOk,
            hrefTargetOk,
            dur,
            finalX: parseFloat(r.getAttribute("x")),
            restoredY: parseFloat(r.getAttribute("y")),
            finalStroke: r.getAttribute("stroke"),
            finalTransform: r.getAttribute("transform"),
            midFill,
            restoredColor: hrefTarget.getAttribute("fill"),
            curTime: animFreeze.getCurrentTime()
          };
        })()"#,
        true,
    );
    assert_eq!(res["typesOk"], true, "res={res}");
    assert_eq!(res["parentTargetOk"], true, "res={res}");
    assert_eq!(res["hrefTargetOk"], true, "href=#hrefTarget must resolve: {res}");
    assert!((res["dur"].as_f64().unwrap_or(0.0) - 0.08).abs() < 0.01, "res={res}");
    assert!((res["finalX"].as_f64().unwrap_or(0.0) - 110.0).abs() < 1.0, "freeze must hold 110: {res}");
    assert!((res["restoredY"].as_f64().unwrap_or(0.0) - 10.0).abs() < 0.5, "fill=remove must restore base y=10: {res}");
    assert_eq!(res["finalStroke"], "green", "res={res}");
    assert_eq!(res["finalTransform"], "translate(50 20)", "res={res}");
    assert!(
        res["midFill"].as_str().unwrap_or("").starts_with("rgb("),
        "color animation should interpolate smoothly to rgb(...): {res}"
    );
    assert_eq!(
        res["restoredColor"], "#ff0000",
        "fill=remove must restore original #ff0000 color: {res}"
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
    assert_eq!(
        res["pColor"], "rgb(0, 0, 0)",
        "unstyled page in Dark Mode must keep black text on white canvas (>=21:1 contrast): {res}"
    );
    assert_eq!(res["darkOptColor"], "rgb(232, 232, 232)", "res={res}");
    assert_eq!(res["darkOptBg"], "rgb(30, 30, 30)", "res={res}");
}
