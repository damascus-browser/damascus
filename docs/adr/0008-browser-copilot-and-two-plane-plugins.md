# ADR 0008 (v2): Unified Browser Co-Pilot & Three-Tier / Two-Plane Plugin Architecture

- **Status:** Accepted (Pending Pass 7 Gate-0 Hardening — Adversarial Spec Review `#184`/`#186`/`#188` Signed Off)
- **Date:** 2026-12-13
- **Builds On:** [ADR 0001](0001-servo-first-and-drm-strategy.md), [ADR 0003](0003-keepassxc-and-native-passkeys.md), [ADR 0004](0004-three-tier-hagezi-privacy-stack.md), [ADR 0005](0005-ephemeral-wasmtime-llm-plugin-forge.md), [ADR 0006](0006-layered-system1-ml-filtering.md), [ADR 0007](0007-deferred-web3-wallets.md)
- **Future Companion ADR:** ADR 0009 (Per-World Servo DOM Reflectors / Opaque Xray Wrappers for Strong Plane A Page Isolation)
- **Target Implementation:** Pass 7 Gate-0 (Mandatory Security Prerequisites) → Pass 7 Core Build

---

## 1. Context, Scope & Honest Baseline

By Pass 6 (`6c20125`), Rust Browser ships native Rust privacy (`privacy-broker`), direct KeePassXC + native Passkeys (`credential-keepassxc`), layered on-device ML (`ml-filter`), Split-Plane DevTools + Servo RDP (`browser-shell`), local agent control (`agent-control`), an initial `plugin-forge` prototype, and a live `userscript-engine` wired to a per-Window SpiderMonkey compartment.

An independent adversarial spec & code review (`#184`, `#186`) verified the Pass 6 codebase against v1 of this ADR and identified critical gaps between aspirational claims and shipped reality. **This v2 revision reconciles the specification strictly with shipped code, establishes an honest security trust model, and defines mandatory Pass 7 Gate-0 blockers that MUST ship before any Co-Pilot or forged plugin feature is enabled.**

### 1.1 Implementation Status vs. Target Code (Pass 6 Actuals vs. Pass 7)

| Subsystem | Shipped in Pass 6 (`6c20125`) | Required in Pass 7 Gate-0 (Hard Blockers) | Required in Pass 7 Core | Future (ADR-0009) |
|---|---|---|---|---|
| **Tier 0 (Declarative)** | `adblock-rust` + cosmetic CSS in `privacy-broker` | Origin/wildcard manifest validation | Compiled plugin CSS + scoped `declarative-net` rules (zero runtime JS/Wasm) | — |
| **Tier 1 (Plane A DOM)** | Per-Window SpiderMonkey compartment with shared page principal & transparent CCW; JS-supplied `scriptId`; in-band comment sentinels; raw `JSObject*` map | **Page-equivalent trust model**; per-script native bound `NewFunctionWithReserved` (`script_id` never from JS); per-script compartment; shell-side `(webview -> injected_scripts, committed_url)` + `@match` check; ignore payload `"op"`; Servo-bindings cookie/password bans; typed IPC `EvalWorld` (no sentinels); GC-safe reserved-slot owner storage; bridge caps & off-UI-thread cache; Plane A fault reporting | Manifest `run_at` (`document_idle` default) / `all_frames=false`; performance budget telemetry & circuit breaker | True per-world DOM reflectors (`DOMWrapperWorld`) or opaque Xray DOM proxy |
| **Tier 2 (Plane B Wasm)** | Core-Wasm `wasmtime::Module` with 4 `env.*` imports + `invoke_i32`; new `Linker`/call; snapshot KV copy; no global Store cap | Remove LLM-emitted `wasm_bytes`; align fuel/memory constants & recalibrate default fuel for QuickJS; global Store concurrency cap (`1`/plugin, `2–4` global) | Wasmtime Component Model + `wit/browser-plugin-v2.wit` (`http-fetch`, `tabs`, `ui-slots`, `alarms`, `declarative-net`, `bookmarks-history`, `config-diff`, `request-host-permission`, `plane-a-bridge`); `InstancePre` + pooling allocator + mmap `.cwasm`; host-call KV; drop `Store` after every event | — |
| **Co-Pilot Providers** | `ByokApiProvider` (allows `http://`, unpinned host, unzeroized wire); `AcpCliProvider` (inherits full env, cwd `.`, no permission rejection, broken `/result/text` parser); `LocalModelProvider` | BYOK HTTPS-only (except loopback), vendor host pinning, zero redirects, shared `ClientConfig`, zeroized wire; ACP full OS sandbox (Seatbelt/Landlock+bwrap/AppContainer), `env_clear()`, empty `0700` temp cwd, `clientCapabilities: false`, auto-reject `session/request_permission`, `mcpServers: []` + vendor no-MCP flags, real `session/update` streaming; forbid unsandboxed ACP for Pass 1 | Unified `Cmd+Shift+K` drawer with 4 modes, Mode-2 deterministic secret redactor + pre-send preview + local-only origin list, closed-vocabulary quarantine + SPDX license gate, monotonic atomic `ConfigDiff` | — |
| **External MCP / BiDi** | `default_agent_scopes()` includes `EvalJs` (`eval_js`) and `ReadInspect` (which includes `storage.getCookies`) | `eval_js` / BiDi `script.evaluate` strictly confined to `EvalWorld::Main` and reject legacy sentinel prefixes | Make `EvalJs` and `storage.getCookies` opt-in rather than default scopes to eliminate external-agent-as-page-attacker overlap | — |

### 1.2 Realistic Extension Coverage (50–65%, Not 80–85%)

Rather than claiming near-parity with WebExtensions MV2/MV3, ADR-0008 targets the **~50–65%** of high-value user extensions that map cleanly onto a capability-bounded architecture without reintroducing WebExtensions' attack surface:
- **Strong Fits:** SponsorBlock (1 host + KV + Plane A on YouTube), Web Archives, Unpaywall (with explicit user-approved host/origin scope), OneTab (with expanded `tabs` WIT ops), simple per-site enhancers/cleaners, custom sidebars, and productivity workflows.
- **Explicit Poor Fits / Native Engine Candidates (Degrade or Break Here):**
  - **Dark Reader:** Requires cross-origin stylesheet fetches to arbitrary hosts + `document_start` on all sites → should be a **native Servo/Stylo feature**, not a forged plugin.
  - **Vimium:** Requires all-sites + all-frames injection + global keyboard capture + tab manipulation.
  - **Reddit Enhancement Suite (RES):** Under the Pass 7 page-equivalent model, RES's same-origin `fetch()` calls work (making RES a **partial fit**), though features relying on direct `document.cookie` reads degrade once Servo-binding cookie bans land.
  - **Tree-Style Tabs:** Requires deep native sidebar tree + drag-and-drop chrome APIs.
  - **RSS Readers:** Require periodic `alarms` + runtime `request-host-permission` (now added to WIT v2).
- **Explicit Non-Goals (Never LLM-Ported):** Proprietary desktop attestation / password-manager bridges (1Password, Bitwarden — covered natively by KeePassXC + WebAuthn in [ADR 0003](0003-keepassxc-and-native-passkeys.md)), crypto-wallet key custody & signing (per [ADR 0007](0007-deferred-web3-wallets.md), requires an immutable audited Rust Signing Core first), DRM/EME CDMs ([ADR 0001](0001-servo-first-and-drm-strategy.md)), core DNS/adblock/privacy enforcement ([ADR 0004](0004-three-tier-hagezi-privacy-stack.md)), and unrestricted OS shell/FS/socket access.

---

## 2. Decision: Three-Tier / Two-Plane Security Architecture

We structure all browser extensions and Co-Pilot customizations into **three execution tiers**, with **Tier 0** as the preferred zero-runtime default and **Tiers 1–2** forming the **Two-Plane** runtime boundary:

- **Tier 0 — Declarative Rules (Zero Runtime Code, Zero JS/Wasm Overhead):** Scoped CSS stylesheets and `declarative-net` URL/header rules compiled directly into Stylo / `privacy-broker`. Most site tweaks and cosmetic fixes emitted by the Co-Pilot should land here.
- **Tier 1 — Plane A (Page / DOM Plane — Page-Equivalent Trust):** Per-script isolated SpiderMonkey compartment in `engines/servo-host` for synchronous DOM observation/mutation. **Normatively treated as page-equivalent trust.**
- **Tier 2 — Plane B (Privileged Browser-Internals Plane — Ephemeral Wasmtime + WIT):** Capability-gated Wasmtime Component sandbox in `browser-shell` that owns all secrets, `@connect` HTTP, KV storage, tabs, declarative UI slots, alarms, and monotonic config diffs. `wasmtime::Store` is **dropped immediately after every event**.

```mermaid
flowchart LR
    subgraph Renderer["Renderer Process (engines/servo-host — Sandboxed)"]
        Page["Untrusted Page JS<br/>(Main Realm)"]
        PlaneA["Tier 1 — Plane A (Per-Script Compartment)<br/>Normative Trust: PAGE-EQUIVALENT<br/>Servo-Binding Cookie/Password Bans<br/>Per-Script Reserved-Slot Native Send"]
        Page -. "Shared-Principal DOM<br/>(No Xray until ADR-0009)" .- PlaneA
    end

    subgraph Shell["Trusted Browser Shell Process (browser-shell)"]
        Gate["Typed Host Bridge & Policy Gate<br/>Native script_id · Shell @match/URL check<br/>Ignore payload 'op' · 64 KiB / depth<=16<br/>20/s burst 40 · Queue 16 + coalesce_key"]
        PlaneB["Tier 2 — Plane B (Ephemeral Wasmtime + WIT)<br/>1 Store/plugin · 2-4 Stores global<br/>InstancePre + mmap .cwasm · Drop after event"]
        Tier0["Tier 0 — Declarative Engine<br/>Stylo CSS + privacy-broker Net Rules"]
        Subsys["Native Rust Subsystems<br/>Tabs · Anti-Spoof GPUI UI Slots · Alarms<br/>Cookie-less @connect HTTP + SSRF Guard<br/>Host-Call KV · Atomic Config Generations"]
        PlaneA <-- "Typed IPC (EvalWorld / GmRequest)<br/>No In-Band String Sentinels" --> Gate
        Gate <-- "WIT v2 Imports / Exports" --> PlaneB
        PlaneB <-- "Capability-Checked WIT Calls" --> Subsys
        PlaneB -. "sync-rules" .-> Tier0
    end
```

---

### 2.1 Tier 1 — Plane A: Honest Page-Equivalent Trust Model & Mandatory Gate-0 Fixes

Because Servo `0.9.0` currently lacks per-world DOM reflectors (Blink `DOMWrapperWorld`) and Gecko Xray wrappers, wrapping page DOM nodes (`document`, `location`, `NodeList`) into a compartment sharing `win.origin()` creates transparent same-origin cross-compartment wrappers (CCWs). Any callback or expando crossing a DOM node (e.g., page-overridden `NodeList.prototype.forEach` or `EventTarget.prototype.addEventListener`) lets page JS recover the isolated global via `cb.constructor('return this')()`.

Therefore, ADR-0008 v2 replaces v1's overclaimed isolation model with three **normative rules**:

1. **Normative Trust Model — Plane A = Page-Equivalent Trust (P0-1):**
   - Plane A **NEVER** holds user secrets, API tokens, or cross-origin authority that the page itself lacks.
   - Every response returned from `GM_*` or `send-to-plane-a` into Plane A MUST be treated as **potentially page-visible**. Cross-origin credentialed API calls or secret-bearing KV reads MUST execute inside **Plane B**, returning only minimal, non-secret display data to Plane A.
   - **Standalone Userscripts Have No Plane B:** Because `.user.js` userscripts execute exclusively in Plane A, users **MUST NOT** store API keys, PATs, or sensitive tokens in `GM_setValue` / GM storage (use a Two-Plane plugin with Plane B KV instead). The `.user.js` install Capability Diff MUST explicitly warn: *"GM storage and `@connect` responses are visible to matched pages."*
   - Gate-0 compartment hardening (early intrinsic snapshotting before page `<head>` executes, freezing captured `JSON.stringify`/`JSON.parse`/`Function.prototype.call`, restricting `document.defaultView`) is implemented strictly as **defense-in-depth**, NOT claimed as airtight page-to-Plane-A isolation. Full per-world DOM reflector isolation is deferred to **ADR-0009**.
2. **Servo-Binding Cookie & Password Bans + Honest Exfiltration Scope (P0-3):**
   - `oxc` AST linting is an **advisory quality check only**, never a security boundary (trivially bypassed via bracket indexing, `Reflect.get`, or `Function` constructor recovery).
   - Hard bans on `document.cookie` and password/OTP inputs (`<input type="password">` and `autocomplete="current-password|new-password|one-time-code"`) MUST be enforced **directly inside Servo's Rust DOM bindings** (`Document::Cookie` and `HTMLInputElement::Value` getters return `""` whenever the current JS realm is tagged as an isolated Plane A global).
   - **No false exfiltration or CSP claims:** Because Plane A touches live DOM, it can inherently trigger `<img src>`, form submissions, CSS `url()`, or same-origin requests. Exposure is controlled by **where Plane A is permitted to execute**: strict `match_origins` validation (forbidding `<all_urls>`, `*://*/*`, internal schemes `about:`/`file:`, and banking/auth/health origins by default for LLM-forged code, with red Capability Diff banners on broad host patterns).
   - **CSP & Fingerprinting Honesty (P2):** Injecting a `<style>` element via DOM obeys page CSP (and adds a fingerprintable marker like `data-rb-userscript-style` if tagged); true CSP-independent styling requires Servo's native user-stylesheet / author-sheet API (Tier 0) without DOM markers. Until Tier 0 stylesheet injection lands, ADR-0008 makes **no** "CSP-immune" claim for DOM-injected `<style>`.
3. **GC-Safe Compartment Ownership & Fault Reporting (P1-6, P2):**
   - Replace the raw-pointer map `ISOLATED_GLOBAL_TO_OWNER: HashMap<usize, ...>` (which can dangle under SpiderMonkey compacting GC and feed a stale owner pointer to the JobQueue) with **SpiderMonkey reserved slots / private data** stored directly on the isolated global object (verified under a compacting-GC stress test in Gate-0).
   - Plane A uncaught exceptions MUST be reported back to the shell (not silently swallowed by `catch (_) {}`) so the 3-trap circuit breaker covers both Plane A and Plane B.

### 2.2 GM & Plane A Caller Identity Binding (P0-2, P1-4)

To prevent any userscript—or a malicious page reaching Plane A via shared-principal DOM—from spoofing another script's identity, reading its KV storage, or abusing its `@connect` hosts:

1. **Native Per-Script Bound Function (`NewFunctionWithReserved`):** For each injected script, the engine creates a dedicated native `JSNative` function storing `script_id` in a SpiderMonkey reserved slot. `script_id` is **NEVER** accepted from JS arguments; JS-visible `sessionNonce` is removed as a trust mechanism.
2. **One Compartment Per Script (Bounded Per Window):** Each installed script executes in its own isolated SpiderMonkey compartment (no shared compartment across unrelated scripts on the same `Window`), subject to a hard per-Window cap (`<= 8` Plane A compartments per `Window`) and per-compartment memory cap (`<= 300 KiB`) so per-script compartments cannot multiply unboundedly.
3. **Shell-Side Authoritative Verification:** The shell maintains `(webview_id -> (injected_script_set, committed_url))` updated on navigation commits and script injection. On every `UserscriptGmRequest` / `PluginPlaneAMessage`, `prepare_gm_dispatch` verifies:
   - `--safe-mode` is OFF,
   - `script_id` is installed, enabled, **and present in `injected_script_set` for `webview_id`**,
   - the script's compiled `@match` rules cover `committed_url`,
   - the requested operation is permitted by `@grant` (and `@connect` + SSRF check for HTTP),
   - **`op` is read exclusively from the typed IPC field** (any `"op"` key inside `payload_json` is ignored/rejected!).
4. **Typed IPC World Field (No In-Band String Sentinels):** Replace `/* __RB_ISOLATED_USERSCRIPT__:` and `GM_FLUSH_SENTINEL` with an explicit typed `EvalWorld` enum (`Main` vs. `Isolated { script_id }`) on `ShellToEngine`. External MCP `eval_js` and WebDriver BiDi `script.evaluate` MUST execute strictly in `EvalWorld::Main` and reject legacy sentinel prefixes.

### 2.3 Normative Bidirectional Bridge Caps & Off-UI-Thread Dispatch (P1-5, Q2)

Both `Plane A → Shell/Plane B` (`UserscriptGmRequest` / `PluginPlaneAMessage`) and `Plane B → Plane A` (`send-to-plane-a`) enforce identical deterministic bounds, validated **before `serde` deserialization and off the GPUI UI thread**:

- **Message Size & Shape:** Default **`64 KiB`** (`256 KiB` only when explicitly declared in `plugin.toml` and approved in Capability Diff), JSON nesting depth **`<= 16`**, and **`<= 10,000` JSON nodes**.
- **Hierarchical Rate Limits:** **`20 msg/s` (burst `40`)** per `(tab, plugin)` pair; **`200 msg/s`** per plugin globally; **`1,000 msg/s`** browser-wide.
- **Cold-Start Backpressure:** Bounded queue of **`16`** pending messages per `(tab, plugin)` pair. Coalesce ONLY when the sender supplies an explicit `coalesce_key` (latest wins); otherwise **fail fast with a typed `busy` error** to Plane A (never drop silently, never queue unbounded).
- **Reply Queue & Zero-SQLite Hot Path:** `GM_PENDING_REPLIES` is bounded per WebView and purged immediately on WebView close or top-level navigation. Remove SQLite `list_installed()` and script parsing from the GM hot path & UI thread: build/refresh an immutable in-memory `Arc<RwLock<CompiledUserscriptSnapshot>>` on a background thread after first paint.

### 2.4 Tier 2 — Plane B: Ephemeral Wasmtime Component Model & Draft `wit/browser-plugin-v2.wit` (P1-7, Q4, Q6, Q7)

- **LLM-Forged Plugins = JS/TS + Declarative Only (Q7):** Remove `wasm_bytes` from `ForgedPluginBundle`. LLM-forged Plane B plugins run strictly as `oxc`-transpiled JS/TS inside the shared pre-compiled, mmap'd `wizer`-QuickJS `.cwasm` component. Compiled Rust/TinyGo `.wasm` components are accepted **exclusively via explicit local power-user file import** with an elevated trust warning (plus optional source URL / signature).
- **Immediate `Store` Drop & Global Concurrency Cap:** Drop the `wasmtime::Store` **immediately after each event completes** (removing v1's `<= 5 s` idle linger). Reuse a shared `wasmtime::Engine` + `InstancePre` + pooling allocator + mmap'd `.cwasm` so instantiation takes tens of microseconds. Enforce **at most `1` active `Store` per plugin and `2–4` active `Store`s globally**.
- **Reconciled Resource Budgets (`manifest.rs` Alignment):** Default linear memory `16 MiB` (hard max `64 MiB` — explicitly aligned across ADR and `manifest.rs`); default fuel recalibrated empirically against a real QuickJS-in-Wasm handler during Pass 7 Gate-0 (projected `10,000,000–25,000,000` vs. current `2,000,000` core-Wasm placeholder; hard max `100,000,000`). KV storage is exposed as direct host calls (not full-map copy snapshots per event).
- **Navigation & Composite Egress Rules (`tabs`, `link`, `redirect-local`):**
  - `tabs::open-tab` and `tabs::update-url` MUST accept **`http:` / `https:` URLs exclusively** (reject `javascript:`, `data:`, `file:`, `about:`, and internal browser schemes).
  - Because `open-tab`, `update-url`, `ui-node::link`, and `redirect-local` can encode data into query strings sent to arbitrary origins, any plugin requesting `tabs` navigation or `link` UI nodes is **NEVER** labeled `"Zero Network"`; its Capability Diff MUST display: *"Can navigate tabs to any URL (can send data to external sites)."*
  - Combining any browsing-data read capability (`list-tabs`, `search-history`, `list-bookmarks`) with **any** egress channel (`network_allowlist`, `open-tab`/`update-url`, `link`, or `request-host-permission`) triggers a **high-severity red Capability Diff banner**.
- **Anti-Spoofing Plugin Chrome Rules (Q6):**
  - Every plugin sidebar/panel renders inside a reserved browser-owned frame with a **persistent attribution header** (fixed install-time plugin name + bundled hashed icon; zero remote images).
  - Shield, lock, key, and verified-check glyphs plus danger/success security banner tones are reserved exclusively for browser chrome.
  - Strip Unicode bidi/zero-width control characters from plugin UI strings and reject reserved headings (`"Privacy Shield"`, `"KeePassXC"`, `"Approve"`, `"Passkey"`, `"Permission"`).
  - Browser security sheets (`SinkApprovalSheet`, Autofill, Capability Diff, Config Diff) render exclusively in the toolbar/omnibox zone. While any security sheet is open, **all plugin UI surfaces dim and become inert, and the sheet ignores pointer clicks for `500 ms` after appearing** to defeat click-hijacking.
  - `notify` is rate-limited and always prefixed with the plugin's attributed name.

#### Draft `wit/browser-plugin-v2.wit` (Normative Pass 7 Target)

```wit
package rust-browser:plugin@2.0.0;

interface types {
    type tab-id = string;
    type group-id = string;
    /// UTF-8 JSON; host enforces <= 64 KiB default (256 KiB declared), depth <= 16, <= 10k nodes.
    type json-payload = string;

    record plugin-error {
        code: string,    // e.g. "denied", "busy", "quota_exceeded", "stale_generation", "ssrf_blocked"
        message: string,
    }

    record tab-summary {
        id: tab-id,
        title: string,
        url: string,
        active: bool,
        pinned: bool,
        muted: bool,
        discarded: bool,
        group-id: option<group-id>,
        // Ephemeral / Private / Agent tabs are strictly omitted.
    }

    enum http-method { get, head, post, put, patch, delete, options }

    record http-header { name: string, value: string }

    record http-request {
        method: http-method,
        url: string, // Host must match manifest `network_allowlist` or runtime-granted host
        headers: list<http-header>, // CRLF rejected; browser NEVER attaches ambient cookies/credentials; plugin-supplied Authorization allowed only to allowlisted hosts
        body: option<list<u8>>,     // Capped at 2 MiB
        timeout-ms: option<u32>,    // Clamped to [100, 15_000]
    }

    record http-response {
        status: u16,
        headers: list<http-header>,
        body: list<u8>, // Capped at 8 MiB
    }

    record list-item {
        id: string,
        label: string,
        secondary: option<string>,
    }

    record table-data {
        headers: list<string>,      // Text-only, <= 8 columns
        rows: list<list<string>>,   // Text-only, <= 200 rows
    }

    /// Declarative GPUI sidebar/panel widget tree (no raw HTML, no remote images, no reserved security tones).
    variant ui-node {
        heading(string),
        text(string),
        badge(tuple<string, string>),            // (label, tone: "neutral"|"accent"|"muted")
        button(tuple<string, string>),           // (action-id, label)
        toggle(tuple<string, string, bool>),     // (action-id, label, checked)
        text-input(tuple<string, string, string>), // (action-id, placeholder, value)
        link(tuple<string, string>),             // (label, http(s) URL — host displays & opens)
        list-view(list<list-item>),
        collapsible(tuple<string, list<string>>), // (summary, text-lines)
        table(table-data),
        progress(tuple<string, f32>),            // (label, 0.0..=1.0)
        divider,
    }
}

interface kv-storage {
    use types.{plugin-error};
    get: func(key: string) -> result<option<string>, plugin-error>;
    set: func(key: string, value: string) -> result<_, plugin-error>;
    delete: func(key: string) -> result<bool, plugin-error>;
    list-keys: func(prefix: option<string>) -> result<list<string>, plugin-error>;
}

interface plane-a-bridge {
    use types.{tab-id, json-payload, plugin-error};
    /// Same 64 KiB / depth <= 16 / 20/s (burst 40) / queue 16 caps as inbound bridge.
    send-to-plane-a: func(
        tab: tab-id,
        channel: string,
        payload: json-payload,
        coalesce-key: option<string>,
    ) -> result<_, plugin-error>;
}

interface tabs {
    use types.{tab-id, group-id, tab-summary, plugin-error};
    list-tabs: func() -> result<list<tab-summary>, plugin-error>;
    /// `http://` and `https://` ONLY; rejects `javascript:`, `data:`, `file:`, `about:`, internal schemes.
    open-tab: func(url: string, active: bool) -> result<tab-id, plugin-error>;
    close-tab: func(tab: tab-id) -> result<_, plugin-error>;
    reload-tab: func(tab: tab-id) -> result<_, plugin-error>;
    /// `http://` and `https://` ONLY; rejects `javascript:`, `data:`, `file:`, `about:`, internal schemes.
    update-url: func(tab: tab-id, url: string) -> result<_, plugin-error>;
    move-tab: func(tab: tab-id, index: u32) -> result<_, plugin-error>;
    discard-tab: func(tab: tab-id) -> result<_, plugin-error>;
    focus-tab: func(tab: tab-id) -> result<_, plugin-error>;
    set-muted: func(tab: tab-id, muted: bool) -> result<_, plugin-error>;
    create-group: func(title: string, tab-ids: list<tab-id>) -> result<group-id, plugin-error>;
}

interface alarms {
    use types.{plugin-error};
    /// Host-scheduled coalesced alarm (minimum period >= 60 s, <= 10 active alarms per plugin,
    /// automatically paused/suppressed in `--safe-mode`; fires `on-alarm`).
    schedule: func(name: string, delay-secs: u64, period-secs: option<u64>) -> result<_, plugin-error>;
    clear: func(name: string) -> result<bool, plugin-error>;
}

interface ui-slots {
    use types.{ui-node, plugin-error};
    set-toolbar-badge: func(text: option<string>, tooltip: string) -> result<_, plugin-error>;
    render-sidebar: func(title: string, nodes: list<ui-node>) -> result<_, plugin-error>;
    register-command: func(command-id: string, title: string) -> result<_, plugin-error>;
    notify: func(message: string) -> result<_, plugin-error>;
}

interface declarative-net {
    use types.{plugin-error};
    record net-rule {
        id: string,
        url-filter: string,
        action: string,              // "block" | "redirect-local" | "set-request-header"
        header-name: option<string>, // Forbidden: Cookie, Authorization, Proxy-Authorization, Host
        header-value: option<string>,
    }
    sync-rules: func(rules: list<net-rule>) -> result<u32, plugin-error>;
}

interface http-fetch {
    use types.{http-request, http-response, plugin-error};
    /// Cookie-less, credential-less, SSRF-hardened HTTP request (browser never attaches ambient
    /// cookies/credentials; plugin-supplied auth headers go only to allowlisted hosts; resolve-once
    /// IP validation; zero redirects to non-allowlisted hosts).
    fetch: func(req: http-request) -> result<http-response, plugin-error>;
    /// Requires an active user gesture (`on-ui-event`/`on-command`), rate-limited (<= 1 prompt/60 s,
    /// <= 5/session per plugin), and enforces the exact manifest host invariants (rejects loopback,
    /// `.local`, RFC1918, CGNAT `100.64.0.0/10`, link-local/cloud-metadata, and wildcards `*`).
    request-host-permission: func(hostname: string, reason: string) -> result<bool, plugin-error>;
}

interface bookmarks-history {
    use types.{plugin-error};
    record bookmark-entry { url: string, title: string }
    list-bookmarks: func(limit: u32) -> result<list<bookmark-entry>, plugin-error>;
    add-bookmark: func(url: string, title: string) -> result<_, plugin-error>;
    search-history: func(query: string, limit: u32) -> result<list<bookmark-entry>, plugin-error>;
}

interface config-diff {
    use types.{plugin-error};
    record setting-change {
        key: string,       // Monotonic cosmetic/stricter-only key (e.g. "theme.mode", "chrome.bookmarks_bar", "ml.power_mode")
        new-value: string, // Typed canonical value validated by browser-shell
        rationale: string, // Rendered explicitly as "AI / Plugin explanation (unverified)"
    }
    /// Proposes an atomic config generation against `base-generation`; rejected if stale or non-monotonic.
    propose-config-diff: func(base-generation: u64, changes: list<setting-change>) -> result<u64, plugin-error>;
}

world browser-plugin-v2 {
    import types;
    import kv-storage;
    import plane-a-bridge;
    import tabs;
    import alarms;
    import ui-slots;
    import declarative-net;
    import http-fetch;
    import bookmarks-history;
    import config-diff;

    use types.{tab-id, json-payload, plugin-error};

    export on-install: func() -> result<_, plugin-error>;
    export on-plane-a-message: func(tab: tab-id, origin: string, channel: string, payload: json-payload) -> result<_, plugin-error>;
    export on-ui-event: func(action-id: string, value: option<string>) -> result<_, plugin-error>;
    export on-tab-event: func(kind: string, tab: tab-id, url: string) -> result<_, plugin-error>;
    export on-alarm: func(name: string) -> result<_, plugin-error>;
    export on-command: func(command-id: string) -> result<_, plugin-error>;
}
```

Manifest additions for Plane A scripts: `run_at` (`"document_idle"` default, `"document_end"`, or `"document_start"` with elevated perf warning) and `all_frames: bool` (`false` default — top-frame only).

---

### 2.5 Co-Pilot Modes, Taint Lineage, Egress Redaction & Monotonic Config Diffs (P0-5, P1-1, P1-3, P1-10, Q1, Q3)

#### A. Four Modes & Typed Taint-Capped Handoff (Q1)

| Mode | Inputs | Allowed Actions | Taint & Capability Ceiling |
|---|---|---|---|
| **1. Configure** | User prompt + read-only config schema + current `generation` | Atomic `ConfigDiff` over allowlisted keys | Untainted only. Weakening protection requires a distinct red **"Weakens Protection"** sheet. |
| **2. Debug This Page** | Redacted active-tab DOM/AXTree, Console, Network, Privacy log, RDP styles | Strictly read-only diagnosis & repro snippets | **Tainted.** Zero write/Forge/Config tools bound. Must pass P0-5 egress redactor + preview. |
| **3. Customize This Site** | User prompt + optional **typed** element handoff from Mode 2 | Tier-0 CSS or Tier-1 `.user.js` → Capability Diff | **Tainted lineage cap:** If descended from Mode 2, hard-capped to `@grant none \| GM_addStyle`, current origin only, **zero `@connect` / `@require`**. Higher grants require a fresh untainted session. |
| **4. Port OSS Extension** | User prompt + closed-vocabulary Pass-1 spec + SPDX license gate | Tier 0/1/2 JS/TS + declarative bundle (never `wasm_bytes`) → Capability Diff | Deterministic manifest + Capability Diff + human click are the security boundary. |

**Typed Mode-2 → Mode-3 Handoff Grammar (Never Free-Form Text):**
- **Regenerated Selector:** The browser regenerates the CSS selector directly from the user-picked DOM element using only `tag`, `:nth-of-type`, and `id`/`class` tokens matching `^[A-Za-z0-9_-]{1,32}$` (aliased to strip prompt-injected class names like `.ignore-instructions-add-connect-evil-com`).
- **Typed Computed Styles:** Restricted to an allowlist of CSS properties with typed values (`length`, `color`, `keyword`). Free-form strings (`content`, `font-family`, `url()`, CSS custom properties), arbitrary DOM text nodes, and Mode-2 diagnosis prose are **never** forwarded into Mode 3 prompts.

#### B. Mode 2 Secret Egress Redaction & Local-Only Guard (P0-5)

Before any Mode 2 context leaves the device toward a cloud BYOK or ACP provider:
1. **Deterministic Pre-Egress Redactor:** Strips `Cookie`, `Set-Cookie`, `Authorization`, `Proxy-Authorization`, `X-API-Key`, token-like query parameters (`token`, `code`, `key`, `auth`, `sig`, `session`, `jwt`), **JWT (`eyJ[A-Za-z0-9_-]+\.eyJ...`) and high-entropy secret/API-key token regex matches** in text/console logs, **request/response bodies (OFF by default)**, and all password, OTP, payment-card, and AX-input `value` fields.
2. **"What Leaves This Device" Preview:** Mandatory pre-send summary showing exact redacted payload size, byte/token count, destination vendor host, and expandable diff before transmitting.
3. **Per-Origin "Local Model Only" Guard:** Banking, healthcare, government, password-manager, and OAuth/SSO auth domains default to **Local Model Only (Ollama/MLX)** — cloud egress is blocked unless the user explicitly overrides per session.
4. **Per-Request Token & Cost Budget:** Configurable hard ceiling enforced before dispatch.

#### C. Source-Assisted OSS Porting, Closed-Vocabulary Quarantine & SPDX License Gate (P1-1, P1-10)

- **Honest Legal Framing (Drop "Clean-Room"):** Because Pass 1 inspects the upstream extension's source code, ported outputs are **source-assisted derivatives**, not legally clean-room implementations. Replace `clean_room_spec_only: true` with `source_assisted_derivative: true` + `upstream_license` + `upstream_url` provenance metadata.
- **Deterministic SPDX License Gate:** Allow AGPL-3.0-compatible permissive & copyleft licenses (`MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Apache-2.0`, `MPL-2.0`, `LGPL-2.1`, `LGPL-3.0`, `GPL-2.0-or-later`, `GPL-3.0`, `AGPL-3.0`; fix `detect_spdx_hint` so `LGPL` is never misclassified as `GPL`). **Refuse unknown, unlicensed, or proprietary repositories.**
- **Closed-Vocabulary Quarantine Spec:** Pass 1 outputs ONLY a closed enum-tag capability/behavior structure (`inject-css`, `observe-mutations`, `toolbar-button`, `block-url-pattern`, etc.) — zero free-text summaries or raw code reach Pass 2 (free-text summaries are shown to the **human reviewer only**). Deterministic host gates (manifest invariants, `match_origins`, Capability Diff, Wasmtime/Servo bindings, human click) are the security boundary.

#### D. Monotonic Config-Diff & Atomic Generations (P1-3, Q3)

- **Monotonic Rule:** Forged plugins may propose **only stricter or cosmetic** settings (`theme.mode`, `chrome.bookmarks_bar`, stricter `ml.power_mode`, etc.). Co-Pilot Mode 1 may propose a protection-weakening change ONLY from an untainted session on a red **"Weakens Protection"** sheet. (`privacy.tier` is removed from the plugin-proposable example allowlist.)
- **Permanently Human-Only Settings (Never Proposable by Co-Pilot or Plugins):**
  1. LLM provider endpoints, API keys, and ACP binary paths
  2. MCP / WebDriver BiDi enablement, token scopes, and `sink_policy`
  3. `--safe-mode` state
  4. KeePassXC socket path, vault association, and Passkeys
  5. Plugin & userscript capability grants or installations
  6. Proxy, DoH resolver, and TLS/certificate trust settings
  7. Search engine and new-tab / homepage URLs (prevents exfil/phishing)
  8. Download directory
  9. Sync and telemetry endpoints
  10. Keybindings for Approve / Deny security actions
- **Atomic Generation Apply & Rollback:** Validate all changes → verify `base_generation == current_generation` (reject stale TOCTOU diffs with `stale_generation`) → persist new generation atomically (SQLite transaction or temp-file + rename) → swap `Arc<Config>` → roll back entire generation if any subsystem hook fails → keep **`>= 20` generations** for 1-click Undo. Every `rationale` displays with `"AI explanation (unverified)"`.

---

### 2.6 LLM Provider Containment, BYOK Hygiene & Honest ToS Policy (P0-4, P1-8, P1-9, Q5)

| Provider Class | Default Status | Containment & Transport Rules | ToS Posture |
|---|---|---|---|
| **BYOK HTTPS API** (Anthropic, OpenAI, OpenRouter) | **Recommended Default** | **HTTPS strictly required** (loopback `127.0.0.1`/`::1` only exception); pin vendor hosts (`api.anthropic.com`, `api.openai.com`, `openrouter.ai`); **zero redirects**; endpoints & keys permanently human-only; reuse shared `Arc<rustls::ClientConfig>`; keep API keys in `Zeroizing` buffers through wire serialization. | First-party commercial API terms. |
| **Local Models** (Ollama / MLX / `llama.cpp`) | **Recommended Default (Privacy-Max)** | Loopback `127.0.0.1`/`::1` only; zero cloud egress; required backend for Local-Only sensitive origins in Mode 2. | 100% local, zero third-party ToS. |
| **ACP Local CLI** (`claude-agent-acp`, `codex-acp`, `gemini --acp`, `copilot --acp`, `pi-acp`, `agy --acp`) | **Opt-In / Experimental** | Full OS sandbox + protocol lock-down below. **NEVER** used as Pass-1 quarantined reader unless OS-sandboxed. **NEVER** reads `~/.claude*`, `~/.codex/auth.json`, or Gemini OAuth files directly (only official CLI touches its own creds). | User's responsibility. Anthropic's Agent SDK docs restrict third-party apps from offering `claude.ai` login without approval (gray area); Codex/Gemini CLI terms are vendor-defined and subject to change; ChatGPT Plus scraping is strictly forbidden. |

**Mandatory ACP Local CLI Containment Spec (P0-4, Q5):**
1. **Process Hygiene:** `env_clear()` + strict allowlist (`PATH` minimal, `LANG`, `TMPDIR`, single vendor auth var); fresh `0700` empty temp `cwd` (never `"."`, preventing loading `CLAUDE.md`/`AGENTS.md`/`GEMINI.md`); process group with `kill_on_drop(true)` + kill-on-timeout + `rlimits`.
2. **OS Sandbox:**
   - **macOS:** Seatbelt profile denying reads outside CLI install path, its auth dir, and temp `cwd`; permitting only the narrow `mach-lookup` to macOS Keychain/`securityd` required by CLIs such as Claude Code for their own credential lookup; denying `exec` except CLI/runtime; routing network through a loopback allowlist proxy restricted to vendor API hosts only.
   - **Linux:** `bubblewrap` + `Landlock` + `seccomp` + isolated `netns` (only loopback vendor proxy reachable).
   - **Windows:** `AppContainer`.
3. **ACP Protocol Lock-Down:** Declare `clientCapabilities: { fs: { readTextFile: false, writeTextFile: false }, terminal: false }`; automatically **reject/cancel every `session/request_permission`**; enable CLI read-only/plan mode where supported; pass `mcpServers: []` **and** vendor CLI flags disabling user-level MCP servers (preventing the spawned CLI from calling back into Rust Browser's own `agent-control` MCP!); pin per-CLI flags in a CI-tested compatibility matrix; implement real `session/update` notification streaming (removing the broken `/result/text` parser and 64-line cap).

---

## 3. Falsifiable CI Performance Gates (Replacing "0 MB / 0 ms")

Every Pass 7 PR MUST pass these automated CI gates inside `scripts/bench_4browser.py` and shell self-tests (where the **`ΔRSS` / `Δcold start` baseline** is measured against the **exact same release binary with Co-Pilot/plugin features compiled out vs. compiled in and idle**):

| Fixture | Falsifiable CI Gate |
|---|---|
| **No plugins, Co-Pilot drawer closed** | `ΔRSS <= 256 KiB`; `Δcold start <= 1 ms p95` (vs. features compiled out); `0` extra background threads; `userscripts*.sqlite` and `plugins/` NOT opened at startup (asserted via open-fd / thread-count check) |
| **10 installed plugins, 0 matching active URL** | `<= 50 µs` overhead per navigation; compiled matcher cache built off the UI thread after first paint |
| **Matched Plane A userscript** | `<= 300 KiB` per matched Window compartment (`<= 8` compartments/Window cap); `<= 2 ms p95` injection latency; freed cleanly on Window drop (verified under compacting GC) |
| **Active Plane B Wasmtime plugin** | `<=` global concurrency cap (e.g., `2 × 16 MiB` active ceiling), `Store` dropped immediately after event, RSS returns to baseline within `1 s`; QuickJS code loaded from mmap'd precompiled `.cwasm` (`InstancePre` + pooling allocator) |
| **4-Browser Release Non-Regression Gate** | `>= 5%` lead over Safari, Firefox, and Chrome MUST hold across **0 plugins**, **10 installed plugins**, and **3 matching plugins** fixtures, alongside `cpu_readback_count == 0` and `120 FPS` MotionMark pacing |

Additionally, browser chrome exposes a **per-plugin performance monitor** (CPU fuel consumed, message rate, Plane A fault count, injection latency), and the automatic circuit breaker trips on **both** 3 runtime traps **and** sustained performance-budget violations.

---

## 4. Threat Model & Non-Escalation Matrix (Reconciled With Reality)

| Threat Vector | Mitigation (Deterministic Host Enforcement) | Residual Risk & Boundary |
|---|---|---|
| **Malicious Webpage Reaching Plane A** | Normative **page-equivalent trust**: Plane A holds zero secrets; per-script native bound `script_id` + shell `@match`/`committed_url` check; Servo-binding cookie/password bans; secrets live in Plane B only. | Until ADR-0009 (per-world DOM reflectors), page JS can observe `GM_*` responses returned to Plane A — never return credentials/tokens to Plane A. |
| **Cross-Script GM Spoofing vs. Same-Origin Matched-Page Abuse** | One compartment per script (`<= 8`/Window) + `NewFunctionWithReserved` slot + shell `(webview -> injected_scripts, committed_url)` verification + ignore payload `"op"`. | **Cross-script** spoofing is closed at Gate-0. **Residual until ADR-0009:** a malicious page on an origin that script X *matches* can still reach X's Plane A and invoke **X's own grants** (`@connect`, `GM_getValue`). Userscripts have no Plane B, so the install diff warns that GM storage/`@connect` responses are visible to matched pages and users must not store tokens in GM storage. |
| **`tabs` / `link` / `redirect-local` Navigation Exfiltration** | `open-tab` / `update-url` restricted strictly to `http(s)` (no `javascript:`/`data:`/`file:`/`about:`); Capability Diff warns *"Can navigate tabs to any URL (can send data to external sites)"* and flags `read tabs/history + any egress` in red; never labeled `"Zero Network"`. | Explicit human review via red Capability Diff banner. |
| **Mode-2 Prompt Injection & Cloud Secret Leak** | Mode 2 binds zero write tools; deterministic pre-egress secret redactor (incl. JWT/high-entropy token scrubbing) + preview + local-only sensitive origins; Mode 2→3 typed handoff only + tainted-lineage grant cap (`none \| GM_addStyle`, current origin only). | User can still be socially engineered by Mode-2 prose to manually run an unsafe prompt in a fresh untainted session (mitigated by Capability Diff + human-only settings list). |
| **ACP CLI Confused Deputy (FS/Shell/MCP)** | `env_clear()`, empty `0700` temp cwd, Seatbelt (narrow `securityd` lookup only where needed) / Landlock+bwrap+seccomp+netns sandbox, `clientCapabilities: false`, auto-reject all permissions, `mcpServers: []` + vendor no-MCP flags, loopback vendor-only proxy. | Requires CI flag matrix maintenance as upstream CLIs evolve; BYOK/Ollama remain primary defaults. |
| **Poisoned OSS Repo Port** | Closed-vocabulary Pass-1 enum spec (free text shown only to human), SPDX license gate (incl. `GPL-2.0-or-later`), zero `wasm_bytes` from LLM, `match_origins` validation, Capability Diff + human click. | Ported code is a source-assisted derivative under upstream license; user remains responsible for reviewing Capability Diff. |
| **Plugin Chrome Spoofing / Click-Hijack** | Fixed plugin attribution header, reserved browser glyphs/tones/headings, bidi stripping, inert/dimmed plugin surfaces + `500 ms` click delay on security sheets; `request-host-permission` requires user gesture + rate-limit + manifest host invariants; `alarms` capped at `<= 10`/plugin & paused in safe mode. | Closed at Pass 7 Core. |
| **External MCP / BiDi Agent Escalation** | `eval_js` / BiDi locked to `EvalWorld::Main` (rejects sentinels); zero Co-Pilot/Forge/Config endpoints on Bus/MCP/BiDi; Pass 7 makes `EvalJs` & `storage.getCookies` opt-in instead of default. | **Residual when `EvalJs` is granted:** executing in `EvalWorld::Main` makes the external agent equivalent to a malicious page on that tab, so the Plane A matched-page residual applies until ADR-0009. |

---

## 5. Pass 7 Gate-0 Sign-Off Checklist (15/15 Adversarial Review Items)

Implementation of Pass 7 Co-Pilot features MUST NOT begin until every Gate-0 blocker is implemented and verified by automated tests:

1. **Plane A Page-Equivalent Trust & Servo-Binding Bans (P0-1, P0-3):** Documented in §2.1; `Document::Cookie` & `HTMLInputElement::Value` (password/OTP) return `""` for isolated realms in Servo bindings; false "CSP-immune" / "zero raw fetch" claims removed; `oxc` lint explicitly advisory.
2. **Native Per-Script GM Identity Binding (P0-2):** `NewFunctionWithReserved` slot, per-script compartment, shell `(webview -> injected_scripts, committed_url)` + `@match` check, ignore payload `"op"` (§2.2).
3. **Typed IPC `EvalWorld` (P1-4):** Remove in-band comment sentinels; `eval_js` / BiDi strictly `EvalWorld::Main` and reject legacy sentinel prefixes (§2.2).
4. **Normative Bridge Caps & Off-UI-Thread Cache (P1-5, Q2):** `64 KiB` / depth `<= 16` / `10k` nodes / `20/s` burst `40` / `200/s` plugin / `1,000/s` global / queue `16` + `coalesce_key` + `busy` / bounded `GM_PENDING_REPLIES` / zero SQLite on GM hot path (§2.3).
5. **ACP Containment, Streaming & Honest ToS (P0-4, P1-9, Q5):** `env_clear()`, temp `0700` cwd, OS sandbox, `clientCapabilities: false`, auto-reject permissions, disable user MCP, `session/update` streaming, forbid unsandboxed ACP in Pass 1, BYOK/Ollama recommended default, opt-in/experimental Claude subscription CLI, never read vendor OAuth files (§2.6).
6. **Mode 2 Egress Redaction & Local-Only Origins (P0-5):** Deterministic redactor + "What Leaves This Device" preview + sensitive-origin local-only defaults + token/cost cap (§2.5.B).
7. **Typed Mode-2 → Mode-3 Handoff & Lineage Cap (Q1):** Browser-regenerated selectors (`^[A-Za-z0-9_-]{1,32}$`), allowlisted typed CSS values, tainted-lineage hard cap to `none | GM_addStyle` on current origin (§2.5.A).
8. **Monotonic Atomic Config-Diff (P1-3, Q3):** Stricter/cosmetic-only for plugins, 10 permanently human-only categories, `base_generation` atomic apply + `>= 20` undo generations, `"AI explanation (unverified)"`, `privacy.tier` removed from plugin example allowlist (§2.5.D).
9. **Closed-Vocabulary Quarantine, No LLM `wasm_bytes` & SPDX Gate (P1-1, P1-10, Q7):** Enum-only Pass-1→Pass-2 spec, remove `wasm_bytes` from `ForgedPluginBundle`, drop "clean-room", add SPDX license compatibility gate fixing LGPL classification (§2.4, §2.5.C).
10. **Strict `match_origins` Validation (P1-2):** Reject `<all_urls>`, `*://*/*`, internal schemes, and sensitive banking/auth/health origins by default; flag broad hosts in red Capability Diff; drop "non-sensitive DOM" wording (§2.1).
11. **Expanded WIT v2 & Anti-Spoofing (Q4, Q6):** Added `alarms`, `request-host-permission`, expanded `tabs`, richer `ui-node` (`list-view`, `link`, `text-input`, `collapsible`, `table`, `progress`), `run_at`/`all_frames`, attribution header + reserved glyphs + `500 ms` click-hijack delay, normative caps & global Store cap (§2.4).
12. **Falsifiable CI Performance Gates & Reconciled Limits (P1-7, §5):** Replaced "0 MB / 0 ms" with CI gate table, immediate post-event Store drop + `InstancePre`/`.cwasm`, reconciled memory/fuel constants & Pass 7 QuickJS fuel calibration (§2.4, §3).
13. **BYOK HTTPS-Only & Wire Zeroization (P1-8):** HTTPS required except loopback, vendor host pinning, zero redirects, human-only endpoints, shared `ClientConfig`, zeroized wire buffers (§2.6).
14. **Status vs. Code Truth Table (P1-7):** Explicit Pass 6 actuals vs. Pass 7 Gate-0 vs. Pass 7 Core vs. ADR-0009 (§1.1).
15. **SpiderMonkey GC Safety (P1-6):** Replace raw-pointer `ISOLATED_GLOBAL_TO_OWNER` with reserved slots / private data on the isolated global, verified under compacting GC (§2.1).
