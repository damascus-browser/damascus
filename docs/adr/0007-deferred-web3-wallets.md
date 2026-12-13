# ADR 0007: Deferred Web3 Wallet Strategy (Opt-In Core vs. Split-Custody LLM)

- **Status:** Deferred (Post-v1 / Phase 4+)
- **Date:** 2026-12-12

## Context

The user's local Firefox/Zen extension audit showed one active Web3 wallet extension (**Solflare Wallet**, MV2) and one disabled wallet (**MetaMask**, MV2). Both inject `window.*` provider globals into webpages, manage private key custody, simulate transactions, and display signing approval popups.

Because Profile C+ deliberately omits a third-party WebExtensions runtime (ADRs 0001, 0003) and uses an LLM-driven Plugin Forge for non-security utilities (ADR 0005), Web3 wallet support requires an explicit security boundary: **LLM-generated code must never be trusted with seed phrases, private keys, or unchecked transaction signing holding real funds.**

The user elected to defer Web3 wallet implementation for now, preserving a choice between (1) an opt-in compiled Rust wallet module and (2) making an LLM-based approach secure enough for wallet workflows.

## Decision

1. **Zero Web3 Footprint in v1/v2:** Ship zero Web3 crates, zero cryptographic wallet storage, and zero injected `window.solflare` / `window.ethereum` globals in Milestones 0–3.
2. **Reserve a Convergent Split-Custody Architecture for Future Evaluation:**
   - Analysis shows that **Path 1** and **Path 2** are not mutually exclusive—**Path 2 strictly depends on building Path 1's immutable, audited Rust Signing Core first**:

   - **Path 1 — Opt-In Built-In Rust Wallet Module:**
     - Gated behind a compile-time Cargo feature AND a runtime setting (**OFF by default** = zero attack surface).
     - Pure-Rust audited crypto primitives (`ed25519-dalek` for Solana, `k256` for EVM, `bip39`, `zeroize`), **hardware-wallet-first** (Ledger/Trezor USB HID + WalletConnect v2) so hot browser keys are optional.
     - Built-in static providers for **Solana Wallet Standard** (`navigator.wallets`) and **EVM EIP-6963 / EIP-1193**, backed by an unspoofable native GPUI transaction simulation & OS-biometric confirmation sheet.

   - **Path 2 — Secure Split-Custody LLM-Forged Wallet Architecture:**
     - **Immutable, Audited Rust Signing Core (Browser-Owned):** Exclusively owns encrypted key material / hardware-wallet transport, deterministic transaction decoding & balance-delta simulation, domain verification, and the unspoofable native GPUI biometric confirmation sheet.
     - **Non-Custodial Wasmtime LLM Plugins (Sandboxed via ADR 0005):** Allowed *only* to build chain RPC parsers, portfolio views, and dApp provider adapters that submit a typed `UnsignedTxRequest` to the Rust Signing Core over a strict WIT interface. LLM-generated code is architecturally incapable of reading keys, spoofing displayed signing amounts/recipients, or auto-signing.

## Consequences

- **Positive:**
  - Keeps Milestones 0–3 focused, lean, and free of high-severity financial custody attack surface.
  - Establishes a clear, non-negotiable security invariant (split custody + immutable Signing Core) before any future Web3 work begins.
- **Negative / Risks:**
  - Users needing Solana/EVM dApp signing during v1/v2 must use WalletConnect (mobile wallet) or an external browser for Web3 transactions.

## Alternatives Considered

- **Allowing Full LLM-Forged Custodial Wallet Plugins:** Rejected outright — unacceptable risk of subtle signing bugs, key leakage, or prompt-injected transaction substitution.
- **Implementing a WebExtensions Runtime Solely for Solflare/MetaMask:** Rejected — disproportionate 6–12+ month complexity for a deferred secondary workflow.
