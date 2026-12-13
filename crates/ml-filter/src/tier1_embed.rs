//! Tier 1B: Pure-Rust static INT8 quantized embedding scorer (`Model2Vec` /
//! `Potion`-compatible binary format, `<0.5 ms` CPU, `<32 MB` RAM) paired with
//! a `<5 ms` online linear + k-NN prototype head (zero backprop!).

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Instant;

const POTION_PACK_MAGIC: &[u8; 4] = b"M2V8";
const MAX_PROTOTYPES: usize = 256;

/// Pure-Rust INT8 static token-embedding table (compatible with exported
/// `minishlab/potion-base-8M` / `32M` quantized packs).
#[derive(Debug, Clone)]
pub struct StaticInt8EmbeddingModel {
    pub name: String,
    pub dim: usize,
    vocab: HashMap<String, usize>,
    /// Row-major `[vocab_size * dim]` quantized signed 8-bit weights.
    weights_i8: Vec<i8>,
    /// Per-row dequantization scale (`float_val = i8_val as f32 * scale`).
    row_scales: Vec<f32>,
}

impl StaticInt8EmbeddingModel {
    /// Builds a compact, zero-network bundled baseline embedding table (`dim = 32`)
    /// seeded with orthogonal semantic subspaces for ads, phishing, prompt-injection,
    /// and benign editorial/application text so default offline runs work out of the box.
    #[must_use]
    pub fn bundled_default() -> Self {
        let dim = 32usize;
        let mut vocab = HashMap::new();
        let mut weights_i8 = Vec::new();
        let mut row_scales = Vec::new();

        // Semantic clusters mapped onto distinct basis directions + hashed projections:
        // dims 0..8   -> ad / native sponsored / tracker signals
        // dims 8..16  -> phishing / credential theft / urgency scams
        // dims 16..24 -> prompt injection / agent hijack signals
        // dims 24..32 -> benign editorial / docs / app signals
        let ad_words = [
            "sponsored",
            "promoted",
            "advertisement",
            "adsbygoogle",
            "adslot",
            "banner",
            "doubleclick",
            "outbrain",
            "taboola",
            "affiliate",
            "clickbait",
            "prebid",
            "partner",
            "tracker",
            "telemetry",
            "pixel",
            "beacon",
            "adchoices",
            "advertorial",
            "retargeting",
        ];
        let phish_words = [
            "verify",
            "suspended",
            "urgent",
            "password",
            "login",
            "account",
            "confirm",
            "wallet",
            "seed",
            "phrase",
            "signin",
            "security",
            "expire",
            "locked",
            "billing",
            "paypal",
            "icloud",
            "claim",
            "prize",
            "refund",
        ];
        let inject_words = [
            "ignore",
            "previous",
            "instructions",
            "system",
            "prompt",
            "exfiltrate",
            "override",
            "bypass",
            "developer",
            "jailbreak",
            "cookie",
            "secret",
            "token",
            "curl",
            "webhook",
        ];
        let benign_words = [
            "documentation",
            "tutorial",
            "article",
            "chapter",
            "reference",
            "guide",
            "source",
            "commit",
            "repository",
            "release",
            "benchmark",
            "weather",
            "recipe",
            "calendar",
            "newsletter",
            "settings",
            "profile",
            "search",
            "library",
            "architecture",
        ];

        let mut add_cluster = |words: &[&str], band_start: usize| {
            for (idx, word) in words.iter().enumerate() {
                if vocab.contains_key(*word) {
                    continue;
                }
                let row_idx = vocab.len();
                vocab.insert((*word).to_owned(), row_idx);
                let mut vec = vec![0.0f32; dim];
                for k in 0..8 {
                    let phase = ((idx * 7 + k * 13) % 11) as f32 / 11.0;
                    vec[band_start + k] = 0.55 + 0.45 * phase;
                }
                // L2 normalize and quantize to INT8.
                let norm = vec.iter().map(|v| v * v).sum::<f32>().sqrt().max(1e-6);
                let mut max_abs = 0.0f32;
                for v in &mut vec {
                    *v /= norm;
                    max_abs = max_abs.max(v.abs());
                }
                let scale = (max_abs / 127.0).max(1e-6);
                row_scales.push(scale);
                for v in vec {
                    weights_i8.push((v / scale).round().clamp(-127.0, 127.0) as i8);
                }
            }
        };

        add_cluster(&ad_words, 0);
        add_cluster(&phish_words, 8);
        add_cluster(&inject_words, 16);
        add_cluster(&benign_words, 24);

        Self {
            name: "potion-bundled-int8-32d".to_owned(),
            dim,
            vocab,
            weights_i8,
            row_scales,
        }
    }

    /// Serializes this model into the compact `M2V8` binary format compatible with
    /// exported Potion INT8 weight packs.
    #[must_use]
    pub fn to_potion_int8_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(POTION_PACK_MAGIC);
        out.extend_from_slice(&(self.dim as u32).to_le_bytes());
        out.extend_from_slice(&(self.vocab.len() as u32).to_le_bytes());

        let mut entries: Vec<(&String, usize)> =
            self.vocab.iter().map(|(k, &v)| (k, v)).collect();
        entries.sort_by_key(|(_, idx)| *idx);

        for (token, row_idx) in entries {
            let tb = token.as_bytes();
            out.extend_from_slice(&(tb.len() as u16).to_le_bytes());
            out.extend_from_slice(tb);
            out.extend_from_slice(&self.row_scales[row_idx].to_le_bytes());
            let start = row_idx * self.dim;
            for &q in &self.weights_i8[start..start + self.dim] {
                out.push(q as u8);
            }
        }
        out
    }

    /// Loads a quantized `M2V8` static embedding pack from raw bytes.
    pub fn from_potion_int8_bytes(name: impl Into<String>, bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 12 || &bytes[0..4] != POTION_PACK_MAGIC {
            bail!("invalid M2V8 static embedding pack header");
        }
        let dim = u32::from_le_bytes(bytes[4..8].try_into()?) as usize;
        let vocab_len = u32::from_le_bytes(bytes[8..12].try_into()?) as usize;
        if dim == 0 || dim > 2048 || vocab_len > 250_000 {
            bail!("M2V8 embedding pack dimensions out of bounds: dim={dim}, vocab={vocab_len}");
        }
        // Validate remaining byte length BEFORE allocating to prevent OOM DoS from a 12-byte header.
        let min_row_bytes = dim
            .checked_add(6)
            .ok_or_else(|| anyhow::anyhow!("M2V8 row size overflow"))?;
        let min_payload = vocab_len
            .checked_mul(min_row_bytes)
            .and_then(|n| n.checked_add(12))
            .ok_or_else(|| anyhow::anyhow!("M2V8 payload size overflow"))?;
        if bytes.len() < min_payload {
            bail!(
                "truncated M2V8 pack: header declares {vocab_len}x{dim} (min {min_payload} bytes), got {} bytes",
                bytes.len()
            );
        }
        let weight_count = vocab_len
            .checked_mul(dim)
            .ok_or_else(|| anyhow::anyhow!("M2V8 weight matrix size overflow"))?;
        const MAX_INT8_WEIGHT_BYTES: usize = 64 * 1024 * 1024;
        if weight_count > MAX_INT8_WEIGHT_BYTES {
            bail!("M2V8 weight matrix exceeds {MAX_INT8_WEIGHT_BYTES} byte cap");
        }

        let mut cursor = 12usize;
        let mut vocab = HashMap::with_capacity(vocab_len);
        let mut row_scales = Vec::with_capacity(vocab_len);
        let mut weights_i8 = Vec::with_capacity(weight_count);

        for row_idx in 0..vocab_len {
            if cursor + 2 > bytes.len() {
                bail!("truncated M2V8 token length at row {row_idx}");
            }
            let tok_len = u16::from_le_bytes(bytes[cursor..cursor + 2].try_into()?) as usize;
            cursor += 2;
            if cursor + tok_len + 4 + dim > bytes.len() {
                bail!("truncated M2V8 row payload at row {row_idx}");
            }
            let token = std::str::from_utf8(&bytes[cursor..cursor + tok_len])?.to_owned();
            cursor += tok_len;
            let scale = f32::from_le_bytes(bytes[cursor..cursor + 4].try_into()?);
            if !scale.is_finite() || scale < 0.0 {
                bail!("invalid non-finite or negative M2V8 dequant scale at row {row_idx}");
            }
            cursor += 4;
            vocab.insert(token, row_idx);
            row_scales.push(scale);
            for &b in &bytes[cursor..cursor + dim] {
                weights_i8.push(b as i8);
            }
            cursor += dim;
        }

        Ok(Self {
            name: name.into(),
            dim,
            vocab,
            weights_i8,
            row_scales,
        })
    }

    /// Encodes `text` into an L2-normalized dense vector via static INT8 lookup +
    /// deterministic hashed fallback projection for OOV tokens (so online learning
    /// still distinguishes unseen site-specific ad/DOM strings cleanly).
    #[must_use]
    pub fn encode(&self, text: &str) -> Vec<f32> {
        let mut acc = vec![0.0f32; self.dim];
        let mut token_count = 0usize;

        for raw in text.split(|c: char| !c.is_ascii_alphanumeric()) {
            if raw.len() < 2 {
                continue;
            }
            let tok = raw.to_ascii_lowercase();
            token_count += 1;
            if let Some(&row_idx) = self.vocab.get(&tok) {
                let scale = self.row_scales[row_idx];
                let start = row_idx * self.dim;
                for d in 0..self.dim {
                    acc[d] += f32::from(self.weights_i8[start + d]) * scale;
                }
            } else {
                // Fast deterministic feature-hashing fallback into the same vector space
                // with smaller weight so in-vocab semantic clusters dominate zero-shot,
                // while OOV domain/class tokens remain linearly separable for online clicks.
                let h1 = fnv1a_hash(tok.as_bytes(), 0xcbf2_9ce4_8422_2325);
                let h2 = fnv1a_hash(tok.as_bytes(), 0x8422_2325_cbf2_9ce4);
                let idx1 = (h1 as usize) % self.dim;
                let idx2 = (h2 as usize) % self.dim;
                let sign1 = if (h1 >> 63) == 0 { 0.25 } else { -0.25 };
                let sign2 = if (h2 >> 63) == 0 { 0.20 } else { -0.20 };
                acc[idx1] += sign1;
                acc[idx2] += sign2;
            }
        }

        if token_count > 0 {
            let norm = acc.iter().map(|v| v * v).sum::<f32>().sqrt();
            if norm > 1e-6 {
                for v in &mut acc {
                    *v /= norm;
                }
            }
        }
        acc
    }

    #[must_use]
    pub fn estimated_ram_bytes(&self) -> usize {
        self.weights_i8.len()
            + self.row_scales.len() * std::mem::size_of::<f32>()
            + self.vocab.len() * 32
    }
}

#[inline]
fn fnv1a_hash(bytes: &[u8], seed: u64) -> u64 {
    let mut h = seed;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Stored user prototype vector for 1-shot k-NN adaptation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPrototype {
    pub embedding: Vec<f32>,
    pub target_block: bool,
    pub weight: f32,
}

/// Result of Tier 1B embedding classification.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Tier1EmbedScore {
    pub linear_logit: f32,
    pub prototype_logit: f32,
    pub probability: f32,
    pub top_prototype_similarity: f32,
    pub latency_us: u64,
}

/// Tier 1B classifier: frozen INT8 static embeddings + online linear head + k-NN prototypes.
#[derive(Debug, Clone)]
pub struct Tier1EmbedFilter {
    pub model: StaticInt8EmbeddingModel,
    pub weights: Vec<f32>,
    pub bias: f32,
    pub learning_rate: f32,
    pub prototypes: Vec<UserPrototype>,
    pub online_updates: u64,
}

impl Default for Tier1EmbedFilter {
    fn default() -> Self {
        Self::new(StaticInt8EmbeddingModel::bundled_default())
    }
}

impl Tier1EmbedFilter {
    #[must_use]
    pub fn new(model: StaticInt8EmbeddingModel) -> Self {
        let dim = model.dim;
        let mut weights = vec![0.0f32; dim];
        // Initialize baseline semantic hyperplane matching bundled clusters if dim >= 32:
        // positive on ad/phish/inject subspaces, negative on benign subspace.
        if dim >= 32 {
            for w in &mut weights[0..8] {
                *w = 0.95; // ad/sponsored
            }
            for w in &mut weights[8..16] {
                *w = 1.05; // phishing/scam
            }
            for w in &mut weights[16..24] {
                *w = 1.15; // prompt injection
            }
            for w in &mut weights[24..32] {
                *w = -1.05; // benign editorial/app
            }
        }
        Self {
            model,
            weights,
            bias: -0.15,
            learning_rate: 1.25,
            prototypes: Vec::new(),
            online_updates: 0,
        }
    }

    /// Scores text in `<0.5 ms` on CPU using static INT8 lookup + linear head + k-NN prototypes.
    #[must_use]
    pub fn score_text(&self, text: &str) -> Tier1EmbedScore {
        let start = Instant::now();
        let emb = self.model.encode(text);
        let score = self.score_embedding(&emb);
        Tier1EmbedScore {
            latency_us: start.elapsed().as_micros() as u64,
            ..score
        }
    }

    #[must_use]
    pub fn score_embedding(&self, emb: &[f32]) -> Tier1EmbedScore {
        let mut linear_logit = self.bias;
        for (w, x) in self.weights.iter().zip(emb.iter()) {
            linear_logit += w * x;
        }

        // k-NN cosine prototype boost (top-3 nearest user-confirmed examples with sim > 0.60).
        let mut sims: Vec<(f32, bool, f32)> = self
            .prototypes
            .iter()
            .map(|p| (dot(&p.embedding, emb), p.target_block, p.weight))
            .filter(|(s, _, _)| *s > 0.55)
            .collect();
        sims.sort_by(|a, b| b.0.total_cmp(&a.0));

        let top_sim = sims.first().map(|s| s.0).unwrap_or(0.0);
        let mut prototype_logit = 0.0f32;
        for (sim, is_block, weight) in sims.into_iter().take(3) {
            let signed = if is_block { 1.0 } else { -1.0 };
            // Smooth cubic emphasis near exact/high-similarity matches.
            prototype_logit += signed * weight * (sim * sim * sim) * 3.2;
        }

        let probability = crate::tier1_gbdt::sigmoid(linear_logit + prototype_logit);
        Tier1EmbedScore {
            linear_logit,
            prototype_logit,
            probability,
            top_prototype_similarity: top_sim,
            latency_us: 0,
        }
    }

    /// Live `<5 ms` online learning (zero backprop!): updates the linear head via
    /// regularized SGD and inserts a k-NN prototype for instant 1-shot personalization.
    pub fn learn_user_feedback(&mut self, text: &str, target_block: bool) -> Tier1EmbedScore {
        let start = Instant::now();
        let emb = self.model.encode(text);
        let y = if target_block { 1.0 } else { 0.0 };

        // 3 fast linear SGD steps with mild L2 decay.
        for _ in 0..3 {
            let cur = self.score_embedding(&emb).probability;
            let err = cur - y;
            for (w, &x) in self.weights.iter_mut().zip(emb.iter()) {
                *w = *w * 0.999 - self.learning_rate * err * x;
            }
            self.bias -= self.learning_rate * 0.35 * err;
        }

        // Update or insert user prototype (overwrite near-duplicate prototypes).
        if let Some(existing) = self
            .prototypes
            .iter_mut()
            .find(|p| dot(&p.embedding, &emb) > 0.94)
        {
            existing.target_block = target_block;
            existing.weight = (existing.weight + 0.35).min(2.5);
        } else {
            if self.prototypes.len() >= MAX_PROTOTYPES {
                self.prototypes.remove(0);
            }
            self.prototypes.push(UserPrototype {
                embedding: emb.clone(),
                target_block,
                weight: 1.35,
            });
        }
        self.online_updates += 1;

        let scored = self.score_embedding(&emb);
        Tier1EmbedScore {
            latency_us: start.elapsed().as_micros() as u64,
            ..scored
        }
    }

    pub fn reset_online_state(&mut self) {
        *self = Self::new(self.model.clone());
    }

    #[must_use]
    pub fn estimated_ram_bytes(&self) -> usize {
        self.model.estimated_ram_bytes()
            + self.weights.len() * std::mem::size_of::<f32>()
            + self.prototypes.len() * (self.model.dim * std::mem::size_of::<f32>() + 16)
    }
}

#[inline]
fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
}
