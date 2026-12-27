//! A step: one as it is taken, with what it owes before it ends ([`Step`]), and what it hands on
//! ([`StepOutput`]), what it asks of the prober among it ([`ProbeOp`]).

use crate::tree::ClaimKey;
use crate::watch::NoteOrigin;
use smallvec::SmallVec;
use specter_core::{Diagnostic, Effect, ProbeRequest, ResourceId, WatchId};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

/// What a step hands on: the reads it sends and cancels, the Effects it runs and the lines it says.
/// A consumer takes it apart by every field's name, so that a stream added is a compile error there.
#[derive(Debug, Default)]
pub struct StepOutput {
    /// The reads the step sends and cancels: one op an owner, in the owners' order.
    pub probe_ops: BTreeMap<WatchId, ProbeOp>,
    /// The Effects of the step's one fire, in the order their commands start.
    pub effects: SmallVec<[Effect; 2]>,
    /// The lines the step says, in the order said, which no replay is held to.
    pub diagnostics: SmallVec<[Diagnostic; 2]>,
}

/// What a step asks of the prober: a read of its owner's tree, in place of the owner's last, or that
/// the one in flight be let go.
#[derive(Debug, Clone)]
pub enum ProbeOp {
    Probe { request: ProbeRequest },
    Cancel { owner: WatchId },
}

impl ProbeOp {
    /// The watch whose read it is, by which [`StepOutput::probe_ops`] holds it.
    #[must_use]
    pub const fn owner(&self) -> WatchId {
        match self {
            Self::Probe { request } => request.owner,
            Self::Cancel { owner } => *owner,
        }
    }
}

/// One step as it is taken: the instant it is stepped at, what it owes before it ends, and what it
/// hands on, which its own methods alone write.
///
/// What it owes is levels, each raised wherever it is caused, however often, and settled in one
/// place: the round puts the asks and has the watches sent down their paths look
/// ([`crate::Engine::answer_watches`]), and the step's end rests what drains
/// ([`crate::Engine::step`]).
#[derive(Debug)]
pub(crate) struct Step {
    pub(crate) now: Instant,
    /// Who says what the round finds, to a claim that did not ask for it
    /// ([`crate::Engine::tell_news`]): an event, in the step of a drain, for nothing else leads that
    /// round anywhere; a bind another claim asked for, or none, in any other.
    pub(crate) origin: NoteOrigin,
    /// The slots the sensor is owed a word on, each beside the claims that asked for its watch.
    pub(crate) asks: BTreeMap<ResourceId, SmallVec<[ClaimKey; 1]>>,
    /// The watches that look down their paths once no ask is left, with nothing said of those. The
    /// input sends them, and nothing in the round does.
    pub(crate) looks: BTreeSet<WatchId>,
    /// The watches that hold their anchor, in doubt that they still do, that look down their paths
    /// once no ask is left.
    pub(crate) doubts: BTreeSet<WatchId>,
    /// The watches without their anchor that look down their paths once no ask is left.
    pub(crate) descents: BTreeSet<WatchId>,
    /// Whether a hold may have dropped: a watch that held another's run back, or stood between the
    /// two, may do so no longer, or a run kept past its watch has ended. As the step ends what drains
    /// is then asked again what holds it ([`crate::Engine::sweep_draining`]).
    pub(crate) hold_dropped: bool,
    out: StepOutput,
}

impl Step {
    /// A step at `now` that owes nothing yet, and hands on nothing.
    #[must_use]
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            now,
            origin: NoteOrigin::Other,
            asks: BTreeMap::new(),
            looks: BTreeSet::new(),
            doubts: BTreeSet::new(),
            descents: BTreeSet::new(),
            hold_dropped: false,
            out: StepOutput::default(),
        }
    }

    /// The sensor is owed a word of `resource`, asked for by the claim `asker` or by none: one word,
    /// however often it is owed ([`Self::asks`]).
    pub(crate) fn ask(&mut self, resource: ResourceId, asker: Option<ClaimKey>) {
        self.asks.entry(resource).or_default().extend(asker);
    }

    /// The step says `line`, after those it has said.
    pub(crate) fn say(&mut self, line: Diagnostic) {
        self.out.diagnostics.push(line);
    }

    /// Append an [`Effect`] of the step's one fire, in the order its commands start: nothing reorders
    /// them after.
    pub(crate) fn push_effect(&mut self, effect: Effect) {
        self.out.effects.push(effect);
    }

    /// Record `op` under its owner, in place of the owner's last: the map's one writer, so a key is
    /// its op's owner.
    ///
    /// The upsert silently swallows a `Cancel` when a `Probe` for the same owner lands in the same
    /// step — an anchor lost cancels a walk in flight, and one found again before the step's round
    /// ends sends its own. That is sound because probe submission *is* displacement:
    /// `WorkerProber::submit` (specter-sensor) overwrites the owner's expected correlation, so the
    /// superseded walk's late result drops at the pool exactly as an explicitly cancelled one would.
    /// A prober that queued per-owner instead of displacing would need the Cancel preserved — revisit
    /// this map's semantics before changing that contract.
    pub(crate) fn push_probe_op(&mut self, op: ProbeOp) {
        self.out.probe_ops.insert(op.owner(), op);
    }

    /// The step has ended: what it hands on.
    #[must_use]
    pub(crate) fn into_output(self) -> StepOutput {
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use specter_core::testkit::{anchor_file_request, key};
    use std::path::Path;

    /// Last-writer-wins per owner: a second op for an owner *replaces* the first, isomorphic to the
    /// sensor's `expected` map. This is what makes "at most one op per owner" structural — the
    /// violation is unrepresentable, not asserted-against.
    #[test]
    fn push_probe_op_replaces_prior_op_for_same_owner() {
        let watch = key(1);
        let mut step = Step::new(Instant::now());
        step.push_probe_op(ProbeOp::Probe {
            request: anchor_file_request(watch, Path::new("/y"), 7),
        });
        step.push_probe_op(ProbeOp::Cancel { owner: watch });

        let StepOutput { probe_ops, .. } = step.into_output();
        assert_eq!(probe_ops.len(), 1);
        assert!(
            matches!(probe_ops.get(&watch), Some(ProbeOp::Cancel { .. })),
            "the later Cancel must replace the earlier Probe (last-writer-wins)",
        );
    }

    /// Distinct owners are independent keys: both survive, in owner order however they were pushed.
    /// The map is owner-keyed, not a single slot — the per-owner replace must not collapse different
    /// owners.
    #[test]
    fn push_probe_op_keeps_distinct_owners() {
        let watch1 = key(1);
        let watch2 = key(2);
        let mut step = Step::new(Instant::now());
        step.push_probe_op(ProbeOp::Cancel { owner: watch2 });
        step.push_probe_op(ProbeOp::Probe {
            request: anchor_file_request(watch1, Path::new("/y"), 7),
        });

        let owners: Vec<WatchId> =
            step.into_output().probe_ops.values().map(ProbeOp::owner).collect();
        assert_eq!(owners, vec![watch1, watch2]);
    }
}
