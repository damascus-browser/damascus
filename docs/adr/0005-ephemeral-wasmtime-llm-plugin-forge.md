# ADR 0005: Ephemeral Wasmtime/QuickJS Runtime & Self-Modifying LLM Plugin Forge

- **Status:** Accepted
- **Date:** 2026-12-12

## Context

With privacy (ADR 0004) and credentials (ADR 0003) built natively in Rust, the remaining ~75–85% of traditional browser extensions consist of lightweight UI, workflow, and site-tweak utilities (Dark Reader, OneTab, Unpaywall, Web Archives, Tampermonkey userscripts, custom sidebars). Maintaining a full WebExtensions store/compatibility layer for these is disproportionate; instead, modern LLMs enable a **"malleable browser"** where users describe what they want—optionally referencing an open-source extension repo—and the browser builds and hot-reloads a minimal, audited, capability-sandboxed plugin in seconds without recompiling the browser.

Verification surfaced three critical pitfalls that must be engineered out from Day 1:
1. **Wasm Linear Memory Leak Trap:** Wasm linear memory grows monotonically and never returns pages to the OS while an instance stays alive; keeping 15–20 plugins permanently instantiated silently pins 60–250+ MB of RAM.
2. **Subscription OAuth ToS Risk:** Scraping or replaying consumer subscription OAuth tokens (Claude Pro/Max, ChatGPT Plus) inside a third-party app violates provider ToS; even delegating to official local CLIs over ACP carries ongoing vendor policy risk (notably Anthropic).
3. **Indirect Prompt Injection via Poisoned OSS Repos:** Pointing a Forge agent at an untrusted or compromised GitHub repo whose README/comments contain prompt injections could trick the agent into generating a credential-exfiltrating plugin.

## Decision

Build a 3-layer zero-recompile **Plugin Forge** (`plugin-forge`) in Milestone 3:

### 1. Runtime Architecture (`<50 ms` Edit-to-Live-Reload, Zero Memory Leak)
- **Layer 1 — Declarative Manifest (`plugin.toml`):** Declares UI chrome slots (toolbar action, sidebar panel, context menu, keybinding), declarative URL/CSS rules, and **explicit least-privilege capabilities** (`match_origins`, `network_allowlist`, `storage_quota`, `ui_slots`, `dom_read/write`).
- **Layer 2 — Ephemeral Wasmtime Component Model (WIT) + `wizer`-Snapshotted QuickJS:**
  - Ship **one** ~2 MB pre-compiled, `wizer`-snapshotted QuickJS Wasm component (`componentize-qjs` / `wasm-rquickjs`) plus an embedded Rust `oxc` TypeScript transpiler (`<5 ms` transpile, zero external toolchain).
  - Execute plugin events **ephemerally**: instantiate from the shared pre-compiled `wasmtime::Component` (`<2 ms`), enforce strict CPU fuel + memory caps (16–32 MB), and **drop the Wasmtime `Store` on idle** so linear memory is immediately reclaimed.
  - Also accept compiled Rust/TinyGo `.wasm` components targeting the exact same `.wit` contract for compute-heavy power-user plugins.
- **Layer 3 — Isolated-World Page Tweaks & Native Tampermonkey Userscripts:**
  - Inject scoped CSS and content scripts into Servo's isolated JS world (CSP-immune without stripping site CSP headers).
  - Power a native Tampermonkey-compatible userscript engine (`==UserScript==`, `@match`, `@run-at`, `GM_getValue`/`GM_setValue`, `GM_addStyle`, `GM_registerMenuCommand`, and `@connect`-gated `GM_xmlhttpRequest`) on the same substrate.

### 2. Three Equal-Citizen LLM Providers (ToS-Safe — Zero OAuth Scraping)
1. **ACP Local CLI Delegation (`stdio`):** Spawn the user's installed official CLIs (`gemini --acp`, `copilot --acp --stdio`, `codex-acp`, `claude-agent-acp`, `pi`).
2. **BYOK API Keys / OpenRouter:** Stored in OS Keychain / `dev-pass` (never plaintext files).
3. **100% Offline Local Models:** Ollama / MLX / `llama.cpp` on `localhost`.
*(Never depend exclusively on ACP so a vendor CLI policy change cannot brick the Forge.)*

### 3. Hard Security Boundaries & Poisoned-OSS-Repo Defense
- **Forge vs. Browsing Isolation:** Untrusted web pages and external MCP browsing agents have **zero access** to Forge IPC, plugin storage, or activation endpoints. Only an explicit trusted chrome gesture (`Cmd+Shift+P → Forge Plugin`) can invoke the Forge.
- **CaMeL 2-Pass Quarantined OSS Repo Reader:** When the user supplies an OSS repo as reference:
  - *Pass 1 (Quarantined LLM, zero write/Forge tools):* Reads the repo and emits a strict, schema-validated behavioral spec stripped of raw code, URLs, and endpoints (recording license provenance metadata).
  - *Pass 2 (Privileged Forge LLM):* Generates the plugin strictly from the sanitized spec + user prompt.
- **Default-Deny Capabilities:** `network_allowlist = []` (zero egress) by default, and the Servo bridge **hard-blocks `<input type="password">` and `document.cookie` reads** for forged plugins. Any requested network host triggers a prominent red-banner **Capability Diff** approval showing exact hosts + code diff.
- **Pre-Activation Gate & Recovery:** `oxc` AST lint → optional `Laya Guard` semantic audit → Wasmtime dry-run → git-versioned `plugins/<id>/vN` → automatic 3-trap circuit breaker, 1-click Rollback, and `--safe-mode` startup flag.

## Consequences

- **Positive:**
  - Delivers `<50 ms` zero-recompile browser self-modification with strong Wasmtime memory/capability isolation and bounded idle RAM.
  - Cleanly covers userscripts, site tweaks, UI widgets, and productivity tools while explicitly excluding proprietary desktop bridges (ADR 0003) and key-custody crypto signing (ADR 0007).
- **Negative / Risks:**
  - Ephemeral `Store` drop means plugins cannot hold arbitrary long-lived in-memory JS state across idle windows; persistent state must go through the WIT KV storage API.
  - Anthropic or other vendors could restrict third-party ACP wrappers around consumer CLI subscriptions; BYOK and local models mitigate lock-in.

## Alternatives Considered

- **Rust → `wasm32-wasip2` Only (Zed extension model):** Rejected as default because requiring `cargo`/`rustc` and 5–30s compiles breaks interactive seconds-long self-modification (kept as an optional power-user path against the same WIT ABI).
- **SpiderMonkey `componentize-js`:** Rejected due to 13–29 MB per-plugin Wasm bloat and slow compilation.
- **Full Firefox WebExtensions Compatibility:** Rejected as disproportionate engineering/maintenance overhead for non-core utilities.
