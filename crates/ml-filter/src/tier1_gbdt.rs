//! Tier 1A: Pure-Rust AdFlush-style GBDT ensemble (<0.2 ms CPU) paired with an
//! online Per-Coordinate FTRL-Proximal residual learner (<1 ms update on user
//! Block / Allow corrections).

use crate::features::FEATURE_COUNT;
use serde::{Deserialize, Serialize};

/// Single node in a flat-array decision tree (zero pointer chasing).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeNode {
    /// Feature index into `[f32; FEATURE_COUNT]`, or `usize::MAX` for a leaf.
    pub feature_idx: usize,
    pub threshold: f32,
    pub left: usize,
    pub right: usize,
    pub leaf_value: f32,
}

impl TreeNode {
    #[must_use]
    pub const fn split(feature_idx: usize, threshold: f32, left: usize, right: usize) -> Self {
        Self {
            feature_idx,
            threshold,
            left,
            right,
            leaf_value: 0.0,
        }
    }

    #[must_use]
    pub const fn leaf(value: f32) -> Self {
        Self {
            feature_idx: usize::MAX,
            threshold: 0.0,
            left: 0,
            right: 0,
            leaf_value: value,
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_leaf(&self) -> bool {
        self.feature_idx == usize::MAX
    }
}

/// Compact compiled decision tree.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionTree {
    pub nodes: Vec<TreeNode>,
}

impl DecisionTree {
    /// Evaluates the tree on `features` with zero heap allocations.
    #[inline]
    #[must_use]
    pub fn predict(&self, features: &[f32; FEATURE_COUNT]) -> f32 {
        if self.nodes.is_empty() {
            return 0.0;
        }
        let mut idx = 0usize;
        for _ in 0..self.nodes.len() {
            let node = &self.nodes[idx];
            if node.is_leaf() {
                return node.leaf_value;
            }
            let val = features.get(node.feature_idx).copied().unwrap_or(0.0);
            idx = if val <= node.threshold {
                node.left
            } else {
                node.right
            };
            if idx >= self.nodes.len() {
                return 0.0;
            }
        }
        0.0
    }
}

/// Gradient-boosted decision tree ensemble outputting an additive log-odds score.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GbdtEnsemble {
    pub base_bias: f32,
    pub learning_rate: f32,
    pub trees: Vec<DecisionTree>,
}

impl GbdtEnsemble {
    /// Bundled AdFlush/WebGraph-inspired baseline ensemble covering ad/tracker URLs,
    /// third-party tracking beacons, cosmetic ad containers, and phishing/scam forms.
    #[must_use]
    pub fn bundled_default() -> Self {
        let trees = vec![
            // Tree 0: Third-party ad token density & beacon/pixel tracking
            DecisionTree {
                nodes: vec![
                    TreeNode::split(6, 0.5, 1, 2),  // is_third_party
                    TreeNode::split(5, 0.25, 3, 4), // 1p: ad_token_density
                    TreeNode::split(5, 0.12, 5, 6), // 3p: ad_token_density
                    TreeNode::leaf(-0.65),
                    TreeNode::leaf(0.55),
                    TreeNode::split(12, 0.5, 7, 8), // 3p + storage_or_cookie_write
                    TreeNode::leaf(1.45),
                    TreeNode::leaf(-0.15),
                    TreeNode::leaf(0.95),
                ],
            },
            // Tree 1: Tracking pixels, beacons & dynamic script injection chains
            DecisionTree {
                nodes: vec![
                    TreeNode::split(13, 0.5, 1, 2), // is_beacon_or_ping
                    TreeNode::split(14, 0.5, 3, 4), // is_tracking_pixel_size
                    TreeNode::leaf(1.25),
                    TreeNode::split(11, 0.5, 5, 6), // dynamic_script_injected
                    TreeNode::leaf(1.15),
                    TreeNode::leaf(-0.20),
                    TreeNode::split(10, 0.30, 7, 8), // initiator_chain_depth_norm
                    TreeNode::leaf(0.25),
                    TreeNode::leaf(0.85),
                ],
            },
            // Tree 2: Cosmetic DOM ad slots, sponsored labels & aggressive overlays
            DecisionTree {
                nodes: vec![
                    TreeNode::split(16, 0.5, 1, 2), // ad_slot_css_marker
                    TreeNode::split(17, 0.5, 3, 4), // sponsored_aria_or_text
                    TreeNode::leaf(1.55),
                    TreeNode::split(18, 0.5, 5, 6), // fixed_overlay_high_zindex
                    TreeNode::leaf(1.30),
                    TreeNode::leaf(-0.25),
                    TreeNode::split(15, 0.25, 7, 8), // iframe_nesting_depth_norm
                    TreeNode::leaf(0.35),
                    TreeNode::leaf(0.90),
                ],
            },
            // Tree 3: Phishing, credential-harvesting forms & brand impersonation
            DecisionTree {
                nodes: vec![
                    TreeNode::split(22, 0.5, 1, 2), // brand_impersonation_mismatch
                    TreeNode::split(21, 0.5, 3, 4), // password_field_insecure_or_untrusted
                    TreeNode::leaf(1.85),
                    TreeNode::split(19, 0.5, 5, 6), // cross_origin_form_action
                    TreeNode::leaf(1.75),
                    TreeNode::leaf(-0.20),
                    TreeNode::split(20, 0.20, 7, 8), // hidden_input_count_norm
                    TreeNode::leaf(0.45),
                    TreeNode::leaf(1.20),
                ],
            },
            // Tree 4: Suspicious host traits (IP literal, punycode, risky TLD, obfuscated JS)
            DecisionTree {
                nodes: vec![
                    TreeNode::split(9, 0.5, 1, 2),  // suspicious_tld
                    TreeNode::split(8, 0.5, 3, 4),  // has_punycode_or_homoglyph
                    TreeNode::leaf(1.05),
                    TreeNode::split(24, 0.30, 5, 6), // obfuscated_script_marker
                    TreeNode::leaf(1.10),
                    TreeNode::split(25, 0.40, 7, 8), // fingerprint_api_calls_norm
                    TreeNode::leaf(1.15),
                    TreeNode::leaf(-0.15),
                    TreeNode::leaf(0.90),
                ],
            },
        ];

        Self {
            base_bias: -0.60,
            learning_rate: 1.0,
            trees,
        }
    }

    #[inline]
    #[must_use]
    pub fn predict_logit(&self, features: &[f32; FEATURE_COUNT]) -> f32 {
        let mut sum = self.base_bias;
        for tree in &self.trees {
            sum += self.learning_rate * tree.predict(features);
        }
        sum
    }
}

/// Per-Coordinate FTRL-Proximal online linear residual learner (McMahan et al.).
/// Updates in `<0.05 ms` on every user Block/Allow correction with L1 sparsity
/// and L2 stability so noisy clicks do not cause catastrophic drift.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "RawFtrlOnlineResidual")]
pub struct FtrlOnlineResidual {
    pub alpha: f32,
    pub beta: f32,
    pub lambda1: f32,
    pub lambda2: f32,
    /// Feature weights + bias slot at index `FEATURE_COUNT`.
    pub z: Vec<f32>,
    pub n: Vec<f32>,
    pub update_count: u64,
}

#[derive(Deserialize)]
struct RawFtrlOnlineResidual {
    alpha: f32,
    beta: f32,
    lambda1: f32,
    lambda2: f32,
    z: Vec<f32>,
    n: Vec<f32>,
    update_count: u64,
}

impl TryFrom<RawFtrlOnlineResidual> for FtrlOnlineResidual {
    type Error = String;

    fn try_from(raw: RawFtrlOnlineResidual) -> Result<Self, Self::Error> {
        let expected = FEATURE_COUNT + 1;
        if raw.z.len() != expected || raw.n.len() != expected {
            return Err(format!(
                "invalid FTRL vector lengths (z={}, n={}, expected {expected})",
                raw.z.len(),
                raw.n.len()
            ));
        }
        if !raw.alpha.is_finite()
            || raw.alpha <= 0.0
            || !raw.beta.is_finite()
            || raw.beta < 0.0
            || !raw.lambda1.is_finite()
            || raw.lambda1 < 0.0
            || !raw.lambda2.is_finite()
            || raw.lambda2 < 0.0
            || raw.z.iter().any(|v| !v.is_finite())
            || raw.n.iter().any(|v| !v.is_finite() || *v < 0.0)
        {
            return Err("non-finite or invalid FTRL hyperparameters/weights".to_owned());
        }
        Ok(Self {
            alpha: raw.alpha,
            beta: raw.beta,
            lambda1: raw.lambda1,
            lambda2: raw.lambda2,
            z: raw.z,
            n: raw.n,
            update_count: raw.update_count,
        })
    }
}

impl Default for FtrlOnlineResidual {
    fn default() -> Self {
        Self::new(0.85, 1.0, 0.02, 0.15)
    }
}

impl FtrlOnlineResidual {
    #[must_use]
    pub fn new(alpha: f32, beta: f32, lambda1: f32, lambda2: f32) -> Self {
        let slots = FEATURE_COUNT + 1;
        Self {
            alpha,
            beta,
            lambda1,
            lambda2,
            z: vec![0.0; slots],
            n: vec![0.0; slots],
            update_count: 0,
        }
    }

    #[inline]
    fn weight_at(&self, i: usize) -> f32 {
        let Some(&zi) = self.z.get(i) else {
            return 0.0;
        };
        let Some(&ni) = self.n.get(i) else {
            return 0.0;
        };
        if zi.abs() <= self.lambda1 || self.alpha <= 0.0 {
            0.0
        } else {
            let sign = if zi < 0.0 { -1.0 } else { 1.0 };
            -(zi - sign * self.lambda1)
                / ((self.beta + ni.max(0.0).sqrt()) / self.alpha + self.lambda2)
        }
    }

    #[inline]
    #[must_use]
    pub fn predict_logit(&self, features: &[f32; FEATURE_COUNT]) -> f32 {
        let mut logit = self.weight_at(FEATURE_COUNT);
        for (i, &x) in features.iter().enumerate() {
            if x != 0.0 {
                logit += self.weight_at(i) * x;
            }
        }
        logit
    }

    /// Performs one FTRL-Proximal gradient step given the combined model probability `pred_prob`
    /// and ground-truth `target_block` (`true` = 1.0 block, `false` = 0.0 allow).
    pub fn update(
        &mut self,
        features: &[f32; FEATURE_COUNT],
        pred_prob: f32,
        target_block: bool,
        sample_weight: f32,
    ) {
        if self.z.len() < FEATURE_COUNT + 1 || self.n.len() < FEATURE_COUNT + 1 || self.alpha <= 0.0
        {
            return;
        }
        let y = if target_block { 1.0 } else { 0.0 };
        let grad_base = (pred_prob - y) * sample_weight.max(0.1);

        // Update each active feature coordinate + bias coordinate.
        for i in 0..=FEATURE_COUNT {
            let x = features.get(i).copied().unwrap_or(1.0);
            if x == 0.0 {
                continue;
            }
            let g = grad_base * x;
            let w = self.weight_at(i);
            let Some(n_slot) = self.n.get_mut(i) else {
                continue;
            };
            let Some(z_slot) = self.z.get_mut(i) else {
                continue;
            };
            let n_old = *n_slot;
            let n_new = n_old + g * g;
            let sigma = (n_new.sqrt() - n_old.sqrt()) / self.alpha;
            *z_slot += g - sigma * w;
            *n_slot = n_new;
        }
        self.update_count += 1;
    }

    /// Resets online learned weights back to zero.
    pub fn reset(&mut self) {
        self.z.fill(0.0);
        self.n.fill(0.0);
        self.update_count = 0;
    }
}

/// Combined Tier 1A scorer (frozen GBDT + online FTRL residual).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tier1GbdtFilter {
    pub ensemble: GbdtEnsemble,
    pub residual: FtrlOnlineResidual,
}

impl Default for Tier1GbdtFilter {
    fn default() -> Self {
        Self {
            ensemble: GbdtEnsemble::bundled_default(),
            residual: FtrlOnlineResidual::default(),
        }
    }
}

/// Output of Tier 1A GBDT+FTRL scoring.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Tier1GbdtScore {
    pub gbdt_logit: f32,
    pub residual_logit: f32,
    pub probability: f32,
}

impl Tier1GbdtFilter {
    #[inline]
    #[must_use]
    pub fn score(&self, features: &[f32; FEATURE_COUNT]) -> Tier1GbdtScore {
        let gbdt_logit = self.ensemble.predict_logit(features);
        let residual_logit = self.residual.predict_logit(features);
        let probability = sigmoid(gbdt_logit + residual_logit);
        Tier1GbdtScore {
            gbdt_logit,
            residual_logit,
            probability,
        }
    }

    /// Applies an immediate online user correction (`<1 ms`), performing a bounded
    /// multi-step FTRL update so a single explicit user click shifts the decision cleanly.
    pub fn learn_user_feedback(
        &mut self,
        features: &[f32; FEATURE_COUNT],
        target_block: bool,
        strength: u8,
    ) -> Tier1GbdtScore {
        let steps = strength.clamp(1, 8);
        for _ in 0..steps {
            let current = self.score(features);
            self.residual
                .update(features, current.probability, target_block, 1.5);
        }
        self.score(features)
    }

    #[must_use]
    pub fn estimated_ram_bytes(&self) -> usize {
        let tree_nodes: usize = self.ensemble.trees.iter().map(|t| t.nodes.len()).sum();
        tree_nodes * std::mem::size_of::<TreeNode>()
            + (self.residual.z.len() + self.residual.n.len()) * std::mem::size_of::<f32>()
    }
}

#[inline]
#[must_use]
pub fn sigmoid(x: f32) -> f32 {
    if x >= 0.0 {
        let e = (-x).exp();
        1.0 / (1.0 + e)
    } else {
        let e = x.exp();
        e / (1.0 + e)
    }
}
