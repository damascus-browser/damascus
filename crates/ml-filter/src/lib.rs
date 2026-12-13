//! Privacy-preserving, on-device trainable 3-tier ML content & security filter (`ml-filter`).
//!
//! - **Tier 1A (`tier1_gbdt`):** Pure-Rust AdFlush/WebGraph 27-feature GBDT ensemble (`<0.2 ms`
//!   CPU) + online Per-Coordinate FTRL-Proximal residual (`<1 ms` live user updates).
//! - **Tier 1B (`tier1_embed`):** Pure-Rust INT8 static quantized embedding scorer
//!   (`Model2Vec`/Potion-compatible `M2V8` format, `<0.5 ms` CPU, `<32 MB` RAM) + online
//!   linear/k-NN prototype head (zero backprop).
//! - **Tier 2 (`tier2_laya`):** Lazy-loaded, idle-evicted Laya / `Laya Guard` semantic
//!   escalator with RLCD temperature calibration, `act-vs-escalate` head, and
//!   `Eco` / `Balanced` / `Max` power modes.
//! - **Replay Buffer (`replay_store`):** Local SQLite store with per-row XSalsa20-Poly1305 AEAD
//!   encryption, random 24-byte nonces, `0600` key material, ring-buffer cap, and `wipe_all()`.

pub mod cascade;
pub mod features;
pub mod replay_store;
pub mod tier1_embed;
pub mod tier1_gbdt;
pub mod tier2_laya;

pub use cascade::{
    CascadeAction, CascadeConfig, CascadeDecision, LayaGuardAuditor, MlContentFilter, MlFilterStats,
};
pub use features::{
    ExtractedFeatures, FEATURE_COUNT, FEATURE_NAMES, FilterCategory, FilterObservation,
    FilterResourceKind, extract_features, host_base_domain, shannon_entropy_norm,
};
pub use replay_store::{
    DEFAULT_MAX_REPLAY_ENTRIES, EncryptedReplayStore, ReplayEntryPayload, ReplayRecord,
};
pub use tier1_embed::{
    StaticInt8EmbeddingModel, Tier1EmbedFilter, Tier1EmbedScore, UserPrototype,
};
pub use tier1_gbdt::{
    DecisionTree, FtrlOnlineResidual, GbdtEnsemble, Tier1GbdtFilter, Tier1GbdtScore, TreeNode,
    sigmoid,
};
pub use tier2_laya::{
    BackendFactory, CalibratedLocalLayaBackend, LayaBackendConfig, LayaDecision,
    LayaLocalHttpBackend, LayaQuestionKind, LayaRequest, LayaVerdict, LazyLayaManager, PowerMode,
    SemanticGuardBackend,
};
