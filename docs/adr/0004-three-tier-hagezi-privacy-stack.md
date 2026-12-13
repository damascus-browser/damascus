# ADR 0004: Uniform Rust Network Broker & 3-Tier HaGeZi Privacy Stack

- **Status:** Accepted
- **Date:** 2026-12-12

## Context

The user's active Firefox/Zen profile relies heavily on privacy extensions that depend on Firefox-only MV2/MV3 APIs:
- **uBlock Origin** (`webRequestBlocking`, `dns`, `publicSuffix`, `filterResponseData`)
- **Privacy Badger** (`webRequestBlocking`, `privacy`)
- **Decentraleyes** (`webRequestBlocking`)
- **ClearURLs** (`webRequestBlocking`)
- **Facebook Container** (`contextualIdentities` — Firefox-only)
- **AdBlocker for YouTube** (`declarativeNetRequest`)

Running these as JS extensions carries higher RAM/CPU overhead, startup-race leak risks, and forces a full Firefox MV2 extension runtime. Because ADR 0001 makes **Servo** our sole rendering engine, 100% of browser traffic passes through a single Rust Network & Privacy Broker (`privacy-broker`), allowing us to deliver **strictly stronger, faster, zero-startup-leak privacy natively in Rust** while matching the user's request for **3 configurable privacy tiers built on HaGeZi + user-configurable lists**.

## Decision

Build a unified, two-layer Rust Network & Privacy Broker (`privacy-broker`) with **3 opinionated presets** (`Balanced`, `Strict`, `Paranoid`), custom list subscriptions, and 1-click per-site overrides:

### Pipeline Architecture (Zero-Leak Cold Start `<20 ms`)
1. **Layer 0 — DNS Sinkhole & Post-CNAME Uncloaking (`hickory-dns`):**
   - Resolve domains over DoH/DoT/system resolver, inspect the **resolved CNAME chain**, and check both requested and canonical domains against a memory-mapped Rust **FST / radix domain set** (~1–5 MB RAM, O(1) lookup) compiled from **HaGeZi** `domains.txt`.
   - Avoids bloating `adblock-rust` with 300k–500k raw DNS domains while neutralizing CNAME-cloaked trackers before TCP/TLS handshakes.
2. **Layer 1 — HTTP / Cosmetic / Scriptlet / HTML Engine:**
   - **`adblock-rust`** (Brave's uBO-compatible Rust crate): EasyList, EasyPrivacy, uBO filters, Annoyances, cosmetic CSS hiding, procedural filters, and trusted uBO scriptlets (`resource-assembler` + `requiresTrust` masks).
   - **`lol-html`**: Streaming HTML response-body filtering (`$$` / `replace=` rules) before Servo parses HTML.
   - **LocalCDN Bundle** (superseding legacy Decentraleyes' ~14 libs with 100+ modern libs across cdnjs, jsDelivr, Google, unpkg, FontAwesome): Intercepts matching GETs and synthesizes `200 OK` responses with verified Subresource Integrity (SRI) checks.
   - **ClearURLs Sanitizer:** Strips tracking query params (`utm_*`, `fbclid`, `gclid`, `mc_eid`), unwraps redirectors, and disables `<a ping>`.
   - **Privacy Badger Equivalents:** `Sec-GPC: 1` + `navigator.globalPrivacyControl = true`, `DNT: 1`, strict **First-Party Storage Partitioning**, EFF pre-trained seed & yellowlist cookie/Referer stripping on dual-use CDNs, `fp_scripts` blocking, and click-to-activate social/comment embed placeholders. *(Local heuristic learning is kept opt-in/ephemeral to avoid creating a fingerprintable per-user blocklist.)*
   - **Native Container Tabs:** Isolated cookie/IndexedDB/localStorage/cache partitions per container/workspace/domain with automatic bounce-tracker purging.

### 3-Tier Privacy Preset Matrix

| Subsystem | **Tier 1: Balanced** *(~0% breakage)* | **Tier 2: Strict (Default)** *(~2–3% minor breakage)* | **Tier 3: Paranoid** *(10–25% breakage; 1-click override)* |
| :--- | :--- | :--- | :--- |
| **DNS (`hickory-dns` + CNAME)** | HaGeZi **Multi Normal** + **TIF Mini** | HaGeZi **Multi Pro** + **TIF (Full)** + **Popup Ads** + **Fake/Scams** | HaGeZi **Multi Pro++** *(or **Ultimate** toggle)* + **TIF (Full)** + **Popup** + **Fake** + **Badware Hosters** + **NRD (14d)** |
| **HTTP / Cosmetic / Scriptlets** | uBO Filters + EasyList + EasyPrivacy | Tier 1 + **uBO Annoyances** + **Peter Lowe's** + **HTML filtering (`lol-html`)** | Tier 2 + **Dynamic 3rd-party script/frame blocking** + block remote fonts / WebGPU prompt |
| **Tracker & Signal Defense** | `Sec-GPC: 1`, `DNT: 1`, First-Party Storage Partitioning, HTTPS-Only | Tier 1 + **EFF Seed & Yellowlist** + `fp_scripts` + click-to-activate embeds | Tier 2 + Same-origin Referer + ephemeral cookies + **RFP anti-fingerprinting** (canvas/audio noise, spoofed `prefers-color-scheme: light`) |
| **Local CDN** | **LocalCDN Core** (SRI-verified) | **LocalCDN Full** (100+ libs) | Tier 2 + block unbundled 3rd-party CDN fallback |
| **URL Sanitizer** | **ClearURLs Core** | **ClearURLs Full** + redirect unwrap + `<a ping>` strip | Tier 2 + aggressive redirector param stripping |
| **Containers** | Auto-contain Meta/Facebook | Tier 1 + Named Workspace Containers + bounce-tracker purge | Ephemeral per-domain container by default (pin to stay signed in) |

### Extensibility & Operational Guarantees
- **Controllable Fingerprint Resistance (Levels `0`–`4`, Global + Per-Domain Override):** Decoupled from the 3 network-filter presets so users can dial anti-fingerprinting strength independently per site (`0: Off`, `1: Passive Hygiene`, `2: Balanced Farbling [Default]` with per-eTLD+1/session deterministic Canvas/WebGL/Audio/hardware farbling, `3: Strict RFP Uniformity`, `4: Max Tor-Class Lockdown` with letterboxing & readback blanking).
- **Custom List Subscriptions:** Users can subscribe to additional HaGeZi add-ons (`Native Trackers`, `Ultimate`, etc.), ABP/uBO lists, or hosts/domain URLs. Lists update asynchronously via anonymized ETag requests (zero client IDs) and compile into memory-mapped binary caches (`FST` + `adblock-rust` `.dat`).
- **Per-Site Controls:** 1-click toolbar shield steps any domain up/down a tier or fingerprint level (`0`–`4`), paired with an element picker and structured request logger feeding the ML cascade (ADR 0006).

## Consequences

- **Positive:**
  - Natively replaces 6 active privacy extensions with lower RAM, `<20 ms` cold startup, zero startup-race leaks, and Firefox-grade CNAME uncloaking + HTML filtering.
  - Clean separation between fast DNS FST sinkholing (HaGeZi) and granular HTTP/DOM filtering (`adblock-rust`).
- **Negative / Risks:**
  - Staying current against aggressive anti-adblockers (notably YouTube) requires tracking uBO's upstream filter-list syntax and scriptlet library closely.
  - Paranoid tier's RFP spoofing and dynamic 3rd-party blocking will break complex SPAs/OAuth flows, making the 1-click per-site shield override essential to daily usability.

## Alternatives Considered

- **Shipping uBO / Privacy Badger / Decentraleyes as Firefox WebExtensions:** Rejected because Servo has 0% WebExtensions support and reimplementing MV2 `webRequestBlocking` + `dns` + `filterResponseData` + `contextualIdentities` is a multi-year effort.
- **Loading HaGeZi directly into `adblock-rust`:** Rejected to avoid ~10x higher memory usage and slower compile times compared to a dedicated Rust domain FST at the DNS layer.
- **Local MITM HTTPS Proxy:** Rejected; hooking Servo's Rust network stack directly preserves native TLS/HTTP3 semantics and avoids installing a local root CA.
