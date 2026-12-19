//! `Engine` and its step: one input at a time, every watch the step asks for answered, and every
//! look it owes taken, through the watcher it is lent before the step hands anything on.

use crate::claim::release_watch;
use crate::counter::MonotonicCounter;
use crate::graft::release_view;
use crate::input::Input;
use crate::model::{ClaimKey, TimerKind, Tree, Watch, Watches};
use crate::output::StepOutput;
use crate::path::empty_path;
use crate::timer::{TimerEntry, TimerHeap};
use smallvec::SmallVec;
use specter_core::{
    CorrelationId, DescentWitness, DetachReason, Diagnostic, MintEntry, ProbeCorrelation,
    ResourceId, ResourceKind, ScanPath, SettleSpec, TimerId, WatchId, WatchRequest, Watcher,
};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// `pub(crate)` field visibility lets sibling modules read/write engine state directly. External
/// consumers go through the public methods.
#[derive(Debug, Default)]
pub struct Engine {
    pub(crate) tree: Tree,
    pub(crate) watches: Watches,
    pub(crate) timers: TimerHeap,
    /// The engine-wide [`ProbeCorrelation`] monotone floor — the one engine-resident probe datum:
    /// every other probe-bearing fact homes on its owner's state slot ([`crate::probe`]). A launch
    /// mints in the expression that arms its slot, so no correlation is held outside one: a
    /// [`crate::model::ProbeSlot`] is born armed over it, and the slot's `Drop` tripwire guards it
    /// only from there. Phantom-typed distinct from `effect_correlations`: the two id spaces stay
    /// structurally separate at the type level.
    pub(crate) correlations: MonotonicCounter<ProbeCorrelation>,
    /// Monotonic counter for [`CorrelationId`] minting: each emitted `Effect` takes the next id, so
    /// one fire's Effects take consecutive ones — the [`crate::model::Run`] its burst awaits.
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
    /// Debug-only consume-once tripwire — the cross-step witness that no [`ProbeCorrelation`] reaches
    /// a `dispatch_*` arm twice. The structural laws (the slot's arm-once,
    /// [`Engine::take_owner_probe`] disarm-once) make the violation unconstructable; this records
    /// the per-owner high-water dispatched correlation so a property test or fuzzer surfaces a
    /// regression as a panic. Absent in release: zero cost, zero footprint.
    #[cfg(debug_assertions)]
    pub(crate) dispatch_ledger: crate::probe::DispatchLedger,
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
    /// leaves: the refusal's cancel leaves in its place.
    ///
    /// **MUST NOT be wrapped in `catch_unwind`.** A read in flight panics where it is dropped, but
    /// for during an unwind, where it is silent so as not to abort the process: that silence is sound
    /// only where a panic mid-`step` ends the process, and no other thread holds a read.
    #[must_use]
    pub fn step(&mut self, input: Input, now: Instant, watcher: &mut impl Watcher) -> StepOutput {
        let mut out = self.dispatch(input, now);
        self.answer_watches(watcher, now, &mut out);
        out
    }

    /// The pure step: `input` at `now`, deterministic and total, with no call out. What it hands
    /// back is sealed ([`StepOutput::sort_for_emission`]), the slots it owes the sensor a word on
    /// and the watches it sends down their paths left in it for the round ([`Self::answer_watches`]).
    #[must_use]
    pub(crate) fn dispatch(&mut self, input: Input, now: Instant) -> StepOutput {
        let mut out = StepOutput::default();
        match input {
            Input::FsEvent { resource, event } => {
                self.on_fs_event(resource, event, now, &mut out);
            }
            Input::ProbeResponse(probe_response) => {
                self.on_probe_response(probe_response, now, &mut out);
            }
            Input::TimerExpired { watch, kind, id } => {
                self.on_timer_expired(watch, kind, id, now, &mut out);
            }
            Input::EffectComplete(completion) => {
                self.on_effect_complete(completion, now, &mut out);
            }
            Input::SensorOverflow => {
                self.on_sensor_overflow(now, &mut out);
            }
            Input::Watches(wanted) => {
                self.on_watches(&wanted, &mut out);
            }
            Input::ArmAbsorb { watch, duration } => {
                self.on_arm_absorb(watch, duration, now, &mut out);
            }
        }
        out.sort_for_emission();
        out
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
    pub(crate) fn attach(&mut self, request: &WatchRequest, out: &mut StepOutput) {
        let anchor = self.tree.ensure_path(request.target.path());
        let id = self.register(Watch::requested(anchor, request), out);
        out.descents.insert(id);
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
        out: &mut StepOutput,
    ) {
        let path = self.anchor_path(terminus);
        let witness = match entry {
            MintEntry::Enumerated => DescentWitness::Unobserved,
            MintEntry::Appeared => DescentWitness::Appeared,
        };
        // Taken while the dynamic watch is at hand, as the path is: the pass's line follows the
        // match's filing, which takes the engine whole.
        let Some((watch, reference)) = self.watches.get(template).and_then(|dynamic| {
            Watch::minted(template, dynamic, terminus, &path, witness)
                .map(|watch| (watch, dynamic.reference(template)))
        }) else {
            // A missed mint costs one pass: the pass is idempotent, and the next one mints it.
            debug_assert!(
                false,
                "mint: the pass hands over a live dynamic watch (template = {template:?})",
            );
            return;
        };
        // An event at the terminus is routed by its slot's kind, and the pass meets slots no graft
        // kinded: one a reap took and the pass made anew.
        self.tree.set_kind(terminus, kind);
        let id = self.register(watch, out);
        self.claim_anchor(id, out);
        out.diagnostics.push(Diagnostic::DiscoveryMinted {
            watch: reference,
            path: path.into(),
            kind,
            entry,
        });
    }

    /// File `watch` and narrate [`Diagnostic::WatchAttached`] — the one point a watch enters the
    /// registry, for either entry, and the line's sole emitter.
    fn register(&mut self, watch: Watch, out: &mut StepOutput) -> WatchId {
        let id = self.watches.insert(&mut self.tree, watch);
        let watch = self.watches.get(id).expect("a watch is held from its filing");
        out.diagnostics.push(Diagnostic::WatchAttached { watch: watch.reference(id) });
        id
    }

    /// The path of an anchor slot — a live watch's, or the terminus a mint is about to anchor: the
    /// event path an appearance carries into a Seed's trigger, a match's name, and the line a reaped
    /// one leaves. The slot is held — by the watch's back-reference, or by the pass that just
    /// resolved the terminus — so the path resolves; a miss is a state-machine breach, loud in debug,
    /// and degrades to the empty path in release rather than dropping the appearance (a trigger at
    /// the empty path still opens the window).
    pub(crate) fn anchor_path(&self, anchor: ResourceId) -> Arc<Path> {
        self.tree.path_of(anchor).unwrap_or_else(|| {
            debug_assert!(false, "a held anchor slot resolves a path (resource = {anchor:?})");
            empty_path()
        })
    }

    /// What `id`'s bursts are timed by ([`Watches::settle_spec`]): a match's is its dynamic watch's.
    /// Read where a timer or a window is armed, so a rebind moves the next one and leaves an armed
    /// one as it is. `None` for a number the registry lacks.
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
    /// Its caller rests what the removal no longer holds once its removals are done
    /// ([`Self::sweep_draining`]): a watch that drained for this one, or through it.
    ///
    /// **A dynamic watch's matches leave first**, whatever `reason` removed it: each is detached,
    /// under [`DetachReason::TemplateDetached`], while the dynamic watch it reads through stands.
    /// No other watch leaves, so a caller may collect the watches it detaches before the first.
    pub(crate) fn detach(&mut self, id: WatchId, reason: DetachReason, out: &mut StepOutput) {
        let Some(watch) = self.watches.get(id) else {
            debug_assert!(false, "a detach is handed a watch the registry holds (watch = {id:?})");
            return;
        };
        // Said first: `sort_for_emission` leaves diagnostics in insertion order, so each match's
        // lines read as what its detach caused.
        out.diagnostics.push(Diagnostic::WatchDetached {
            watch: watch.reference(id),
            reason,
            running: watch.state().outstanding(),
        });
        let (anchor, prefix) = (watch.anchor(), watch.prefix());
        // Collected before the first detach, which writes the set it is read from.
        let matches: SmallVec<[WatchId; 4]> =
            self.watches.minted(id).map(|(_, watch)| watch).collect();
        for minted in matches {
            self.detach(minted, DetachReason::TemplateDetached, out);
        }
        // A read in flight panics where its state is dropped.
        self.cancel_owner_probe(id, out);
        #[cfg(debug_assertions)]
        self.dispatch_ledger.forget(id);
        // While the registry holds the watch, whose view names the claims under it. No detach runs
        // inside a step's round, so the claim above its anchor is on its prefix, or there is none.
        release_view(id, &mut self.tree, &mut self.watches, out);
        release_watch(&mut self.tree, anchor, ClaimKey::Anchor(id), out);
        if let Some(prefix) = prefix {
            release_watch(&mut self.tree, prefix, ClaimKey::Prefix(id), out);
        }
        // The registry keeps a dynamic watch that still holds a match, which only a cascade above
        // that left one hands it: in a release build it then stands with its claims let go, inert.
        self.watches.remove(&mut self.tree, id);
    }

    /// The earliest deadline of a timer a burst holds, `None` where no burst holds one: the driver's
    /// next wake. A timer no burst holds is no reason to wake, and is dropped on the way.
    #[must_use]
    pub fn next_deadline(&mut self) -> Option<Instant> {
        self.live_top().map(|top| top.deadline)
    }

    /// Pop the earliest timer a burst holds, where it is due at `now`, the timers no burst holds
    /// dropped on the way. The returned [`TimerEntry`] carries the owning watch, kind, and id
    /// together — the bin forwards it to [`Input::TimerExpired`] without any rediscovery.
    pub fn pop_expired(&mut self, now: Instant) -> Option<TimerEntry> {
        self.live_top().filter(|top| top.deadline <= now)?;
        self.timers.pop_top()
    }

    /// The heap's earliest timer a burst holds, the stale heads before it dropped, due or not: a
    /// timer no burst holds stays so, as a burst takes only a timer the step that takes it scheduled.
    fn live_top(&mut self) -> Option<TimerEntry> {
        loop {
            let top = *self.timers.peek_top()?;
            if is_timer_referenced(&self.watches, top.watch, top.kind, top.id) {
                return Some(top);
            }
            let _ = self.timers.pop_top();
        }
    }
}

/// Whether `id` is the live timer for `watch`'s `kind` slot — the heap's reads use this to drop stale
/// heads ([`Engine::live_top`]), and `on_timer_expired` re-runs it as defense-in-depth for a timer
/// stepped by hand (a test's, a fuzzer's).
///
/// Implemented as a thin lookup-and-compare against [`crate::model::WatchState::timer_token`]: every
/// `(state, kind)` pair routes to whichever burst-side type carries the field, with the
/// type-impossible pairs (e.g., `Settle` on `PostFire`) folding to `None` at the leaf without an
/// explicit fallthrough arm. Returns `false` for stale `watch` ids and for any state that doesn't
/// own a `kind` timer right now.
///
/// Free function rather than a method on [`Engine`]: the projection is purely a query over
/// [`Watches`] and doesn't reach into the engine's other fields, so a free function keeps the
/// call-site shape (`is_timer_referenced(&self.watches, …)`) honest about the dependency.
pub(crate) fn is_timer_referenced(
    watches: &Watches, watch: WatchId, kind: TimerKind, id: TimerId,
) -> bool {
    watches.get(watch).and_then(|w| w.state().timer_token(kind)).is_some_and(|live| live == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::Input;
    use crate::model::TimerKind;
    use crate::testkit::{DEFAULT_EVENTS, Harness, MAX_SETTLE, SETTLE, anchor_request, watches};
    use specter_core::{
        ClassSet, FsEvent, ProbeCorrelation, ProbeOutcome, ProbeResponse, ResourceId, WatchId,
        WatchRequest,
    };
    use std::time::Instant;

    // Compile-time `Send + Sync` check on `Engine`. The bin loop parks `Engine` on its own thread;
    // `Send + Sync` is load-bearing for that.
    const _: fn() = || {
        const fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Engine>();
    };

    #[test]
    fn dispatch_fs_event_for_unwatched_resource_diagnoses() {
        let mut engine = Engine::new();
        let out = engine.dispatch(
            Input::FsEvent {
                resource: ResourceId::default(),
                event: FsEvent::Changed(ClassSet::CONTENT),
            },
            Instant::now(),
        );
        let has_diagnostic = out
            .diagnostics
            .iter()
            .any(|d| matches!(d, specter_core::Diagnostic::EventOnUnwatchedResource { .. }));
        assert!(has_diagnostic);
        assert!(out.asks.is_empty());
        assert!(out.probe_ops().is_empty());
        assert!(out.effects().is_empty());
    }

    #[test]
    fn dispatch_probe_response_unknown_watch_diagnoses() {
        let mut engine = Engine::new();
        let response = ProbeResponse {
            owner: WatchId::default(),
            correlation: ProbeCorrelation::from(0),
            outcome: ProbeOutcome::Vanished,
        };
        let out = engine.dispatch(Input::ProbeResponse(response), Instant::now());
        let has_diagnostic = out
            .diagnostics
            .iter()
            .any(|d| matches!(d, specter_core::Diagnostic::StaleProbeResponse { .. }));
        assert!(has_diagnostic);
    }

    #[test]
    fn an_empty_set_over_an_empty_engine_says_and_asks_nothing() {
        let mut engine = Engine::new();
        let out = engine.dispatch(watches([]), Instant::now());
        assert!(out.asks.is_empty());
        assert!(out.probe_ops().is_empty());
        assert!(out.effects().is_empty());
        assert!(out.diagnostics.is_empty());
    }

    /// A timer no burst holds is no deadline and never pops, early or due: the heap's reads drop it
    /// and stop at the first timer a burst holds, which pops once it is due. Here the Seed's timers,
    /// no burst's once its first read concludes it, lie before the deadline of the burst a write
    /// opens a settle later, whose closing read is in flight.
    #[test]
    fn the_heap_is_read_past_the_timers_no_burst_holds() {
        let mut harness = Harness::new(["/w/a"]);
        harness.attach(WatchRequest { events: DEFAULT_EVENTS, ..anchor_request("w", "/w") });
        let stale = harness.now() + MAX_SETTLE;
        harness.read("w");
        harness.advance(SETTLE);
        harness.disk_mut().write("/w/a", 1);
        harness.inject("/w/a", FsEvent::Changed(ClassSet::CONTENT));
        let held = harness.now() + MAX_SETTLE;
        harness.advance_to_read("w");
        let watch = harness.watch("w").id();
        let mut engine = harness.into_engine();

        assert_eq!(engine.pop_expired(stale), None, "the Seed's deadline, due, never pops");
        assert_eq!(engine.next_deadline(), Some(held));
        let due = engine.pop_expired(held).expect("the deadline pops once due");
        assert_eq!((due.watch, due.kind), (watch, TimerKind::BurstDeadline));
        let _ = engine.cancel_all_probes();
    }
}
