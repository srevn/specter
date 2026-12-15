//! `StepOutput` — the engine's per-step buffer.
//!
//! Six streams ride one value; shapes and seal mechanisms differ because the consumers and roles
//! differ:
//!
//! - **`asks`** — the crate's `BTreeMap<ResourceId, SmallVec<[ContribKey; 1]>>`, the round's level:
//!   the slots a step owes the sensor a word on, each beside the claims that asked. Order is
//!   intrinsic to the [`ResourceId`] key, and a slot is owed once however many edges owe it. The
//!   round takes the least slot until none is left ([`crate::Engine::answer_watches`]), so no output
//!   [`crate::Engine::step`] hands on holds one.
//! - **`descents`** and **`doubts`** — the crate's `BTreeSet<ProfileId>`s, the round's too: the
//!   watches that look down their paths once no ask is left, a watch once a set however many handlers
//!   send it — to find its anchor, or to say whether it still holds it. The round takes both whole,
//!   a batch, so no output [`crate::Engine::step`] hands on holds one either.
//! - **`probe_ops`** — private `BTreeMap<ProfileId, ProbeOp>`. Order is intrinsic to the
//!   [`ProfileId`] key; sealed structurally — a per-owner last-writer-wins upsert
//!   ([`StepOutput::push_probe_op`]) makes "at most one op per owner, in owner order" unrepresentable
//!   to violate.
//! - **`effects`** — private `SmallVec<[Effect; 2]>`. Sorted by [`Effect::sort_key`]; resealed at
//!   the boundary by [`StepOutput::sort_for_emission`].
//! - **`diagnostics`** — `pub SmallVec<[Diagnostic; 2]>`. Insertion order, intentionally unsealed:
//!   operator-readable, not part of the determinism contract.
//!
//! Probe **correctness** is the engine's response gate, not this stream's. A stale or superseded
//! response folds to `StaleProbeResponse` regardless of op order; the per-owner shape mirrors the
//! sensor's `expected` map only to spare the missed-syscall stall an unstructured stream could
//! induce.
//!
//! Residual discipline: every `StepOutput`-returning entry point calls
//! [`StepOutput::sort_for_emission`] before returning, and so does the round,
//! [`crate::Engine::answer_watches`], which writes answers into one.

use crate::model::ContribKey;
use crate::probe::ProbeOp;
use smallvec::SmallVec;
use specter_core::{Diagnostic, Effect, ProfileId, ResourceId};
use std::collections::{BTreeMap, BTreeSet};

/// The streams a step hands on, owned ([`StepOutput::into_parts`]): its consumers name every field,
/// so a stream added is a compile error at each.
#[derive(Debug)]
pub struct StepOutputParts {
    /// The reads the step sends and cancels, by their owner.
    pub probe_ops: BTreeMap<ProfileId, ProbeOp>,
    /// The Effects the step runs, in emission order ([`Effect::sort_key`]).
    pub effects: SmallVec<[Effect; 2]>,
    /// The lines the step says, in the order said.
    pub diagnostics: SmallVec<[Diagnostic; 2]>,
}

/// What a step hands on: the reads it sends and cancels, the Effects it runs and the lines it says.
#[derive(Debug, Default)]
pub struct StepOutput {
    /// The slots the sensor is owed a word on, each beside the claims that asked for its watch.
    pub(crate) asks: BTreeMap<ResourceId, SmallVec<[ContribKey; 1]>>,
    /// The watches without their anchor that look down their paths once no ask is left.
    pub(crate) descents: BTreeSet<ProfileId>,
    /// The watches that hold their anchor, news of the directory each stands on having put that hold
    /// in doubt, that look down their paths once no ask is left.
    pub(crate) doubts: BTreeSet<ProfileId>,
    probe_ops: BTreeMap<ProfileId, ProbeOp>,
    effects: SmallVec<[Effect; 2]>,
    pub diagnostics: SmallVec<[Diagnostic; 2]>,
}

impl StepOutput {
    /// Append an [`Effect`] in unsorted (insertion) order. [`Self::sort_for_emission`] re-establishes
    /// the contract before the value is handed downstream.
    pub(crate) fn push_effect(&mut self, effect: Effect) {
        self.effects.push(effect);
    }

    /// The emitted effects: in sort order once the step reseals them, in push order before.
    #[must_use]
    pub fn effects(&self) -> &[Effect] {
        &self.effects
    }

    /// Record `op` under its owner, in place of the owner's last: the map's one writer, so a key is
    /// its op's owner. The `probe_ops` analogue of [`Self::push_effect`].
    ///
    /// The upsert silently swallows a `Cancel` when a `Probe` for the same owner lands in the same
    /// step — an anchor's loss cancels a walk in flight, and the Seed of the replacement the look
    /// after it finds sends its own. That is sound because probe submission *is* displacement:
    /// `WorkerProber::submit` (specter-sensor) overwrites the owner's expected correlation, so the
    /// superseded walk's late result drops at the pool exactly as an explicitly cancelled one would.
    /// A prober that queued per-owner instead of displacing would need the Cancel preserved — revisit
    /// this map's semantics before changing that contract.
    pub(crate) fn push_probe_op(&mut self, op: ProbeOp) {
        self.probe_ops.insert(op.owner(), op);
    }

    /// The reads the step sends and cancels, by their owner.
    #[must_use]
    pub const fn probe_ops(&self) -> &BTreeMap<ProfileId, ProbeOp> {
        &self.probe_ops
    }

    /// Consume into the streams a step hands on.
    #[must_use]
    pub fn into_parts(self) -> StepOutputParts {
        StepOutputParts {
            probe_ops: self.probe_ops,
            effects: self.effects,
            diagnostics: self.diagnostics,
        }
    }

    /// Seal the order-determined stream: `effects` by [`Effect::sort_key`]. `asks`, `descents`,
    /// `doubts` and `probe_ops` are key-ordered by construction (no reseal); `diagnostics` follow
    /// insertion order (not part of the contract).
    pub(crate) fn sort_for_emission(&mut self) {
        self.effects.sort_by_key(Effect::sort_key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use compact_str::CompactString;
    use specter_core::testkit::{self, key};
    use specter_core::{EffectKey, EffectTarget, ProbeCorrelation, ProbeRequest, SubId};
    use std::sync::Arc;

    /// Test fixture for an [`Effect`] when only `(key, target)` matter (sort tests). `anchor` doubles
    /// as the Subtree sort resource: setting it to `target` keeps `sort_key().1 == target` for the
    /// Subtree arm. The `PerFile` arm keys on its own `resource`, which the test always passes equal
    /// to `target`.
    fn effect(key: EffectKey, target: ResourceId) -> Effect {
        let shape = match key {
            EffectKey::Subtree { .. } => EffectTarget::Subtree { diff: None },
            EffectKey::PerFile { resource, .. } => EffectTarget::PerFile {
                resource,
                relative: CompactString::default(),
                diff: Arc::default(),
            },
        };
        Effect {
            sub: key.sub(),
            profile: key.profile(),
            anchor: target,
            target: shape,
            ..testkit::effect()
        }
    }

    /// Last-writer-wins per owner: a second op for an owner *replaces* the first, isomorphic to the
    /// sensor's `expected` map. This is what makes "at most one op per owner" structural — the
    /// violation is unrepresentable, not asserted-against.
    #[test]
    fn push_probe_op_replaces_prior_op_for_same_owner() {
        let profile = key(1);
        let mut out = StepOutput::default();
        out.push_probe_op(ProbeOp::Probe {
            request: ProbeRequest::AnchorFile {
                owner: profile,
                correlation: ProbeCorrelation::from(7),
                target_path: Arc::from(std::path::Path::new("/y")),
            },
        });
        out.push_probe_op(ProbeOp::Cancel { owner: profile });

        assert_eq!(out.probe_ops().len(), 1);
        assert!(
            matches!(out.probe_ops().get(&profile), Some(ProbeOp::Cancel { .. })),
            "the later Cancel must replace the earlier Probe (last-writer-wins)",
        );
    }

    /// Distinct owners are independent keys: both survive, in owner order however they were pushed,
    /// before any seal. The map is owner-keyed, not a single slot — the per-owner replace must not
    /// collapse different owners.
    #[test]
    fn push_probe_op_keeps_distinct_owners() {
        let profile1 = key(1);
        let profile2 = key(2);
        let mut out = StepOutput::default();
        out.push_probe_op(ProbeOp::Cancel { owner: profile2 });
        out.push_probe_op(ProbeOp::Probe {
            request: ProbeRequest::AnchorFile {
                owner: profile1,
                correlation: ProbeCorrelation::from(7),
                target_path: Arc::from(std::path::Path::new("/y")),
            },
        });

        assert_eq!(out.probe_ops().len(), 2);
        let owners: Vec<ProfileId> = out.probe_ops().values().map(ProbeOp::owner).collect();
        assert_eq!(owners, vec![profile1, profile2]);
    }

    /// `sort_for_emission` orders mixed-arm effects by `(sub, target)`. Mixing `PerFile` and
    /// `Subtree` in one step is the production case (a multi-Sub Profile firing both kinds
    /// simultaneously); the ordering interleaves them by sub and target rather than segregating by
    /// variant. The captured `Effect.target` survives any post-emission state churn — sort is
    /// independent of `ProfileMap`.
    #[test]
    fn sort_for_emission_orders_effects_by_sub_then_target() {
        let sub_a = key(2);
        let sub_b = key(5);
        let profile = key(7);
        let lower_resource = key(1);
        let higher_resource = key(9);
        // Push out of order: (sub_b, higher_resource), (sub_a, higher_resource), (sub_a,
        // lower_resource).
        let mut out = StepOutput::default();
        out.push_effect(effect(EffectKey::Subtree { sub: sub_b, profile }, higher_resource));
        out.push_effect(effect(
            EffectKey::PerFile { sub: sub_a, profile, resource: higher_resource },
            higher_resource,
        ));
        out.push_effect(effect(
            EffectKey::PerFile { sub: sub_a, profile, resource: lower_resource },
            lower_resource,
        ));

        out.sort_for_emission();

        let keys: Vec<(SubId, ResourceId)> = out.effects().iter().map(Effect::sort_key).collect();
        assert_eq!(
            keys,
            vec![(sub_a, lower_resource), (sub_a, higher_resource), (sub_b, higher_resource)]
        );
    }
}
