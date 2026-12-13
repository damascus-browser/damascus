# ADR 0006: Layered Real-Time System-1 ML Content & Security Filtering

- **Status:** Accepted
- **Date:** 2026-12-12

## Context

Deterministic filter lists (ADR 0004) handle ~90–95% of ads, trackers, and known malware, but struggle with dynamically generated native/sponsored DOM containers, zero-day phishing forms, obfuscated scripts, and prompt-injection payloads targeting AI browser agents.

The user specifically expressed interest in **Convai Innovations' Laya** (a calibrated System-1 decision model built on 322M–421M ModernBERT/mmBERT backbones with an `act-vs-escalate` head and `Laya Guard` security variants) and welcomed lighter complementary models for real-time performance.

Verification revealed critical hardware and training constraints:
- Running a 322M–421M Laya model resident on every network request or DOM mutation consumes **350–900 MB RAM** and takes **33–53 ms** on Apple Metal—and **200–800+ ms** on Linux CPU FP16 (60–180 ms quantized INT8)—making it unsuitable for the synchronous `<1–5 ms` browsing hot path.
- Standard `ort` (ONNX Runtime) is **inference-only** (no backprop, and INT8 weights are non-trainable), and full 421M fine-tuning requires ~21 GB VRAM. Real-time on-device learning on consumer laptops must therefore train **only lightweight heads on top of frozen embeddings**.

## Decision

Implement a **3-Tier Real-Time ML Cascade** (`ml-filter`) in Milestone 3 that keeps always-on RAM under **~60 MB** and latency under **5 ms on every laptop CPU**, while preserving Laya's calibrated semantic strength where it shines:

### Cascade Architecture
1. **Tier 0 — Deterministic Fast Path (`<0.05 ms`, ~5–15 MB):**
   - `hickory-dns` + HaGeZi FST + `adblock-rust` + exact user rules (handles ~90–95% of traffic; user "Block/Allow this element" clicks always write an immediate Tier 0 rule for instant UX).
2. **Tier 1 — Always-On Real-Time Behavioral & Semantic Pre-Screen (`<5 ms` CPU, ~25–60 MB total):**
   - **Tier 1A (`0.05–0.3 ms`, ~2–5 MB):** `AdFlush`/`WebGraph`-style GBDT (`forust`/`linfa`) + online FTRL scoring network request & DOM-graph structural features.
   - **Tier 1B/C (`0.1–6 ms` CPU, ~8–45 MB):** Frozen **`model2vec-rs` (`potion-base-8M/32M`)** or frozen **`Ettin-17M/32M`** (ModernBERT-family 8K-context encoder in `ort` INT8) paired with a pure-Rust **online linear/FTRL or k-NN prototype head**.
   - **Live Learning (`<5 ms`, zero backprop):** Every user Block/Allow/Phishing correction updates the online FTRL/k-NN head immediately on frozen embeddings—working identically on macOS and Linux CPUs with zero GPU requirement.
3. **Tier 2 — Lazy-Loaded / Idle-Evicted Semantic Brain & Guardrail (`Laya` + `Laya Guard`):**
   - Invoked **only on escalation**: (a) Tier 1 uncertain probability band (`0.35 < p < 0.75`), (b) suspicious login/phishing forms, (c) AI Agent tool-call / untrusted-page prompt-injection screening (`Laya Guard`), and (d) Plugin Forge pre-activation security audits.
   - **Runtime:** `laya-rust` (`candle`, Metal/CUDA) on macOS/NVIDIA; quantized INT8 `ort` / `laya.cpp` on Linux CPU.
   - **Memory & Cold-Wake Discipline:** Evict Laya after an idle TTL to reclaim 350–900 MB RAM. Because reloading takes **1–3 seconds**, Tier 2 browsing escalations run **strictly asynchronously** (never blocking page load), while high-stakes Agent sink gates and Forge audits run synchronously with a brief progress indicator.
   - **User Power Modes:** **Eco** (Tier 0+1 only, `<60 MB`), **Balanced** (lazy Laya, default), **Max** (resident Laya).
4. **Hard Privacy Invariant & Local Adaptation:**
   - **Zero browsing URLs, DOM snippets, or gradients ever leave the device.**
   - Local feedback lives in an encrypted, ring-buffered, user-inspectable, one-click-wipeable SQLite replay store.
   - Tier 2 adapts via instant per-category threshold/temperature ($\tau$) calibration plus optional AC-power/idle lightweight head/LoRA updates via `candle` autograd, gated by an automated regression check against bundled benign/malicious fixtures with 1-click rollback.
5. **Phase-2 Research Path ("Mini-Laya"):**
   - Because **Ettin (`32M`/`68M`)** shares Laya's exact ModernBERT architecture (RoPE, GeGLU, 8K context), we have a clean future path to distill a calibrated `act-vs-escalate` Mini-Laya head onto `Ettin-32M/68M` (~35–70 MB INT8, `4–10 ms` Linux CPU).

## Consequences

- **Positive:**
  - Delivers genuine real-time (`<5 ms`) trainable on-device ML on both Apple Silicon and modest Linux CPUs without draining battery or starving Servo/GPUI of RAM.
  - Reuses Laya's calibrated `act-vs-escalate` semantics across both user browsing security (zero-day phishing/ads) and AI Agent / Plugin Forge safety (`Laya Guard`).
- **Negative / Risks:**
  - Adds a C++ FFI dependency (`ort`) if `Ettin` INT8 or Linux INT8 Laya uses ONNX Runtime (mitigated by keeping `model2vec-rs` + `forust` + `candle` pure-Rust fallbacks).
  - Lazy Laya cold-wake (1–3s) causes a brief noticeable pause on the first Agent sink check or Forge audit after idle eviction.

## Alternatives Considered

- **Resident Laya on Every Request / DOM Element:** Rejected — 350–900 MB permanent RAM overhead and 60–800 ms latency on Linux CPUs violates browsing latency and laptop battery budgets.
- **Compact Generative SLMs (`Gemma-3-270M`, `SmolLM2`, `Qwen3-0.6B`):** Rejected for real-time filtering due to autoregressive decoding latency, structured-output fragility, and weaker probability calibration than encoder/decision heads.
- **On-Device Contrastive `SetFit` Backprop in `ort`:** Rejected — `ort` is inference-only and CPU backprop through a 17M–68M encoder takes tens of seconds to minutes; frozen embeddings + `<5 ms` online FTRL/k-NN heads achieve live learning cleanly.
