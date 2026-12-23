//! `Engine` and its step: one input at a time, every watch the step asks for answered, and every
//! look it owes taken, through the watcher it is lent before the step hands anything on.

use crate::claim::release_watch;
use crate::counter::MonotonicCounter;
use crate::graft::release_view;
use crate::input::Input;
use crate::probe::ProbeOp;
use crate::step::{Step, StepOutput};
use crate::tree::{ClaimKey, Tree};
use crate::watch::{HeldAnchor, Watch, Watches};
use smallvec::SmallVec;
use specter_core::{
    CorrelationId, DescentWitness, DetachReason, Diagnostic, MintEntry, ProbeCorrelation,
    ResourceId, ResourceKind, ScanPath, SettleSpec, WatchId, WatchRequest, Watcher,
};
use std::sync::Arc;
use std::time::Instant;

/// `pub(crate)` field visibility lets sibling modules read/write engine state directly. External
/// consumers go through the public methods.
#[derive(Debug, Default)]
pub struct Engine {
    pub(crate) tree: Tree,
    pub(crate) watches: Watches,
    /// Monotonic counter for [`ProbeCorrelation`] minting: each walk sent takes the next id
    /// ([`crate::watch::Walk`]), so the answer of one displaced or let go echoes none in flight.
    /// Phantom-typed distinct from `effect_correlations`: the two id spaces stay structurally
    /// separate at the type level.
    pub(crate) correlations: MonotonicCounter<ProbeCorrelation>,
    /// Monotonic counter for [`CorrelationId`] minting: each emitted `Effect` takes the next id, so
    /// one fire's Effects take consecutive ones — the [`crate::watch::Run`] its burst awaits.
    /// Phantom-typed distinct from the probe-side counter: the two id spaces stay structurally
    /// separate at the type level.
    pub(crate) effect_correlations: MonotonicCounter<CorrelationId>,
    /// The scratch path the coverage relation's two hot consults thread — per-event routing and the
    /// per-fire Draining gate ([`crate::coverage`]) — owned at engine scope so its capacity survives
    /// across `step` calls: under a keeps-up storm they reuse its buffers rather than minting a
    /// [`ScanPath`] per classification. Cleared at the start of each build, so its cross-call residue
    /// is never observable state; the engine stays a pure `Input -> StepOutput` machine. Not
    /// thread-local, not interior-mutable: an explicit `&mut` threaded only into the two hot paths;
    /// the cold pure-derivation queries keep a local.
    pub(crate) coverage_scratch: ScanPath,
}

impl Engine {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `input` stepped at `now`; then every watch the step asks for is put to `watcher` and its
    /// answer handled, and every watch without its anchor looks down its path through it, until
    /// neither is left. So no later input is stepped by an engine that holds a watch the sensor
    /// refused, and a walk a step sends beside a held anchor's ask the sensor then refuses never
    /// leaves: the refusal's cancel leaves in its place. Last, where a hold may have dropped in it,
    /// each draining watch that nothing holds any more is rested for its reconfirm read.
    #[must_use]
    pub fn step(&mut self, input: Input, now: Instant, watcher: &mut impl Watcher) -> StepOutput {
        let mut step = self.dispatch(input, now);
        self.answer_watches(watcher, &mut step);
        // By the holds the step leaves: one let go and taken up again inside it, or cut and made
        // anew by a watch that takes another's place, releases no one.
        if step.hold_dropped {
            self.sweep_draining(&mut step);
        }
        step.into_output()
    }

    /// The pure step: `input` at `now`, deterministic and total, with no call out. What it owes is
    /// left owed ([`Step`]): its asks and its looks for the round ([`Self::answer_watches`]), and
    /// whether a hold may have dropped for the step's end ([`Self::step`]).
    #[must_use]
    pub(crate) fn dispatch(&mut self, input: Input, now: Instant) -> Step {
        let mut step = Step::new(now);
        match input {
            Input::FsEvent { resource, event } => self.on_fs_event(resource, event, &mut step),
            Input::ProbeResponse(response) => self.on_probe_response(response, &mut step),
            Input::Due => self.on_due(&mut step),
            Input::EffectComplete(completion) => self.on_effect_complete(completion, &mut step),
            Input::SensorOverflow => self.on_sensor_overflow(&mut step),
            Input::Watches(wanted) => self.on_watches(&wanted, &mut step),
            Input::ArmAbsorb { watch, duration } => self.on_arm_absorb(watch, duration, &mut step),
        }
        step
    }

    /// File the watch `request` asks for ([`Watch::requested`]) where its target says: at the anchor
    /// its path names, or, a dynamic watch, at the pattern's prefix. It holds no anchor, and looks
    /// down its path for it in the step's round ([`Self::descend`]). Nothing but intent stands behind
    /// a request, so an anchor its first look finds may have been there all along, and its Seed pins
    /// cold.
    ///
    /// No path is refused: the target's is one the Tree holds, by its type
    /// ([`specter_core::AttachPath`]), and each slot on it is made where the Tree holds none. No
    /// slot's kind starts or shortens the look down it.
    pub(crate) fn attach(&mut self, request: &WatchRequest, step: &mut Step) {
        let anchor = self.tree.ensure_path(request.target.path());
        let id = self.register(Watch::requested(anchor, request), step);
        step.descents.insert(id);
    }

    /// File the match `template` mints at `terminus`, entering its set as `entry` — the one way a
    /// match comes to be ([`Watch::minted`]). `terminus` is a live slot the pass has resolved, its
    /// snapshot lists it as `kind`, and `template` holds no match there (the pass's dedup); nothing
    /// is resolved or parsed here.
    ///
    /// The match takes its listing's word for its anchor and no look: it claims the terminus
    /// ([`Self::claim_anchor`]) and is held at that claim's answer, having seen of its path what
    /// the entry says — an enumeration pins cold, an appearance is measured against absence and runs.
    ///
    /// Narrates [`Diagnostic::DiscoveryMinted`] last, after the match's own `WatchAttached`.
    pub(crate) fn mint(
        &mut self, template: WatchId, terminus: ResourceId, kind: ResourceKind, entry: MintEntry,
        step: &mut Step,
    ) {
        let witness = match entry {
            MintEntry::Enumerated => DescentWitness::Unobserved,
            MintEntry::Appeared => DescentWitness::Appeared,
        };
        // Taken while the dynamic watch is at hand: the pass's line follows the match's filing, which
        // takes the engine whole.
        let Some((watch, reference)) = self.watches.get(template).and_then(|dynamic| {
            let path = self.tree.path_of(terminus)?;
            let watch = Watch::minted(template, dynamic, terminus, path, witness)?;
            Some((watch, dynamic.reference(template)))
        }) else {
            // A missed mint costs one pass: the pass is idempotent, and the next one mints it.
            debug_assert!(
                false,
                "mint: the pass hands over a live dynamic watch and terminus \
                 (template = {template:?}, terminus = {terminus:?})",
            );
            return;
        };
        let path = Arc::clone(&watch.seat.path);
        let id = self.register(watch, step);
        self.claim_anchor(id, step);
        step.say(Diagnostic::DiscoveryMinted { watch: reference, path: path.into(), kind, entry });
    }

    /// File `watch` and narrate [`Diagnostic::WatchAttached`] — the one point a watch enters the
    /// registry, for either entry, and the line's sole emitter.
    fn register(&mut self, watch: Watch, step: &mut Step) -> WatchId {
        let id = self.watches.insert(&mut self.tree, watch);
        let watch = self.watches.get(id).expect("a watch is held from its filing");
        step.say(Diagnostic::WatchAttached { watch: watch.reference(id) });
        id
    }

    /// What `id`'s bursts are timed by ([`Watches::settle_spec`]): a match's is its dynamic watch's.
    /// Read where an instant or a window is written, so a rebind moves the next one and leaves one
    /// written as it is. `None` for a number the registry lacks.
    #[must_use]
    pub(crate) fn settle_spec(&self, id: WatchId) -> Option<SettleSpec> {
        self.watches.get(id).map(|watch| self.watches.settle_spec(watch))
    }

    /// Detach `id`, which the registry holds: it is gone here, whatever it is doing. The read it
    /// has in flight is cancelled, each claim it holds is let go by its key — its view's, its
    /// anchor's, and the one above its anchor, on its prefix — and nothing of it is kept but a run
    /// it started ([`Watches::remove`]). Its [`Diagnostic::WatchDetached`] says `reason`, and what
    /// that run has still running; a number the registry does not hold is a breach, loud in a debug
    /// build, and detaches nothing.
    ///
    /// **A dynamic watch's matches leave first**, whatever `reason` removed it: each is detached,
    /// under [`DetachReason::TemplateDetached`], while the dynamic watch it reads through stands.
    /// No other watch leaves, so a caller may collect the watches it detaches before the first.
    pub(crate) fn detach(&mut self, id: WatchId, reason: DetachReason, step: &mut Step) {
        let Some(watch) = self.watches.get(id) else {
            debug_assert!(false, "a detach is handed a watch the registry holds (watch = {id:?})");
            return;
        };
        // Said first, so each match's lines read as what its detach caused.
        step.say(Diagnostic::WatchDetached {
            watch: watch.reference(id),
            reason,
            running: watch.state.held().and_then(HeldAnchor::outstanding),
        });
        let (anchor, prefix) = (watch.seat.anchor, watch.state.prefix());
        // Collected before the first detach, which writes the set it is read from.
        let matches: SmallVec<[WatchId; 4]> =
            self.watches.minted(id).map(|(_, watch)| watch).collect();
        for minted in matches {
            self.detach(minted, DetachReason::TemplateDetached, step);
        }
        // While the registry holds the watch, whose view names the claims under it. No detach runs
        // inside a step's round, so the claim above its anchor is on its prefix, or there is none.
        if let Some(held) = self.watches.get(id).and_then(|watch| watch.state.held()) {
            if held.walk().is_some() {
                step.push_probe_op(ProbeOp::Cancel { owner: id });
            }
            release_view(held, id, anchor, &mut self.tree, step);
        }
        release_watch(&mut self.tree, anchor, ClaimKey::Anchor(id), step);
        if let Some(prefix) = prefix {
            release_watch(&mut self.tree, prefix, ClaimKey::Prefix(id), step);
        }
        // The registry keeps a dynamic watch that still holds a match, which only a cascade above
        // that left one hands it: in a release build it then stands with its claims let go, inert.
        self.watches.remove(&mut self.tree, id);
        // One at rest too: it held no one itself, and another's hold may have passed through it.
        step.hold_dropped = true;
    }

    /// When the engine is next due: the earliest instant a burst acts at with nothing said to it,
    /// where [`Input::Due`] takes what fell.
    #[must_use]
    pub fn next_due(&self) -> Option<Instant> {
        self.watches.due().first().map(|&(at, _)| at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::Input;
    use crate::testkit::{DEFAULT_EVENTS, Harness, MAX_SETTLE, SETTLE, anchor_request};
    use specter_core::{ClassSet, FsEvent, WatchRequest};

    // Compile-time `Send + Sync` check on `Engine`. The bin loop parks `Engine` on its own thread;
    // `Send + Sync` is load-bearing for that.
    const _: fn() = || {
        const fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Engine>();
    };

    /// A burst that ended is due at nothing: a step at the instant its deadline was to fall takes
    /// nothing, and the engine is next due at the deadline of the burst after it, which a step there
    /// reaches. Here the Seed, ended by its first read, before the burst a write opens a settle
    /// later, whose closing read is in flight.
    #[test]
    fn a_burst_that_ended_is_due_at_nothing() {
        let mut harness = Harness::new(["/w/a"]);
        harness.attach(WatchRequest { events: DEFAULT_EVENTS, ..anchor_request("w", "/w") });
        let ended = harness.now() + MAX_SETTLE;
        harness.read("w");
        harness.advance(SETTLE);
        harness.disk_mut().write("/w/a", 1);
        harness.inject("/w/a", FsEvent::Changed(ClassSet::CONTENT));
        let held = harness.now() + MAX_SETTLE;
        harness.advance_to_read("w");
        let watch = harness.watch("w").id();
        let mut engine = harness.into_engine();

        let _ = engine.dispatch(Input::Due, ended);
        assert!(!engine.is_deadline_reached(watch), "the Seed's deadline takes nothing");
        assert_eq!(engine.next_due(), Some(held));
        let _ = engine.dispatch(Input::Due, held);
        assert!(engine.is_deadline_reached(watch), "the write's, a step there");
    }
}
