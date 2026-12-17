//! `Engine` and its step: one input at a time, every watch the step asks for answered, and every
//! look it owes taken, through the watcher it is lent before the step hands anything on.

use crate::counter::MonotonicCounter;
use crate::graft::release_view;
use crate::input::Input;
use crate::model::{
    BurstFinish, ContribKey, DetachLifecycle, MintSpec, Profile, ProfileIdentity, ProfileMap, Sub,
    SubRegistry, TimerKind, Tree,
};
use crate::output::StepOutput;
use crate::path::empty_path;
use crate::timer::{TimerEntry, TimerHeap};
use crate::watch::release_watch;
use compact_str::format_compact;
use smallvec::SmallVec;
use specter_core::{
    CorrelationId, DescentWitness, DetachReason, Diagnostic, MintEntry, ProbeCorrelation,
    ProfileId, ReapTrigger, ResourceId, ResourceKind, ScanPath, SubAttachRequest, SubAttachTarget,
    SubId, SubRef, TimerId, Watcher,
};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// `pub(crate)` field visibility lets sibling modules read/write engine state directly. External
/// consumers go through the public methods.
#[derive(Debug, Default)]
pub struct Engine {
    pub(crate) tree: Tree,
    pub(crate) profiles: ProfileMap,
    pub(crate) subs: SubRegistry,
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
            Input::TimerExpired { profile, kind, id } => {
                self.on_timer_expired(profile, kind, id, now, &mut out);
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
            Input::ArmAbsorb { sub, duration } => {
                self.on_arm_absorb(sub, duration, now, &mut out);
            }
        }
        out.sort_for_emission();
        out
    }

    /// Attach a Sub where its [`SubAttachTarget`] says: at the anchor its path names, or, for a
    /// pattern, a template at the pattern's prefix. It founds its Profile, which holds no anchor
    /// and looks down its path for it in the step's round ([`Self::descend`]). Nothing but intent
    /// stands behind a request, so the Profile it founds has seen nothing of its path: an anchor
    /// its first look finds may have been there all along, and its Seed pins cold.
    ///
    /// The target decides what the request's knobs are. At an anchor they are the identity of the
    /// Profile the Sub fires on ([`ProfileIdentity::new`]) and the parameters it runs. For a pattern
    /// they are sealed into the template's [`MintSpec`], what it stamps onto each Sub it mints, while
    /// its own Profile takes the chain's identity ([`ProfileIdentity::discovery`]).
    ///
    /// The request is borrowed, a set keeping it: what the Sub keeps is cloned — its name, its
    /// parameters, and the scan into its Profile's identity. A Sub a template mints enters through
    /// [`Self::mint_sub`] instead.
    ///
    /// No path is refused: the target's is one the Tree holds, by its type
    /// ([`specter_core::AttachPath`]), and each slot on it is made where the Tree holds none. No
    /// slot's kind starts or shortens the look down it.
    pub(crate) fn attach_sub(&mut self, request: &SubAttachRequest, out: &mut StepOutput) {
        let SubAttachRequest { name, target, scan, max_settle, events, parameters } = request;
        let anchor = self.tree.ensure_path(target.path());
        let profile = match target {
            SubAttachTarget::Path(_) => {
                let identity = ProfileIdentity::new(scan.clone(), *max_settle, *events);
                let profile = self.profiles.attach(
                    &mut self.tree,
                    Profile::new(anchor, identity, DescentWitness::Unobserved),
                );
                self.register_sub(Sub::declared(profile, name.clone(), parameters.clone()), out);
                profile
            }
            SubAttachTarget::Pattern(pattern) => {
                let identity = ProfileIdentity::discovery(Arc::clone(&pattern.chain));
                let profile = self.profiles.attach(
                    &mut self.tree,
                    Profile::new(anchor, identity, DescentWitness::Unobserved),
                );
                let spec = MintSpec::new(scan.clone(), *max_settle, *events, parameters.clone());
                self.register_sub(Sub::template(profile, name.clone(), spec), out);
                profile
            }
        };
        out.descents.insert(profile);
    }

    /// Seat the Sub `template` mints at `terminus`, entering its match set as `entry` — the one way
    /// a minted Sub comes to be. `terminus` is a live slot the pass has resolved, its snapshot lists
    /// it as `kind`, and it holds no Sub of `template`'s (the pass's dedup); nothing is resolved or
    /// parsed here.
    ///
    /// The Sub founds its Profile at `terminus` under the spec's minted identity. The Profile takes
    /// its listing's word for its anchor and no look: it claims the terminus ([`Self::claim_anchor`])
    /// and is held at that claim's answer, having seen of its path what the entry says — an
    /// enumeration pins cold, an appearance is measured against absence and runs.
    ///
    /// Narrates [`Diagnostic::DiscoveryMinted`] last, after the Sub's own `SubAttached`.
    pub(crate) fn mint_sub(
        &mut self, template: SubId, terminus: ResourceId, kind: ResourceKind, entry: MintEntry,
        out: &mut StepOutput,
    ) {
        let path = self.anchor_path(terminus);
        // `<template>@<path>`: config validation reserves `@`, so no operator name collides with a
        // minted one in `by_name`, and the first `@` splits prefix from path — no two mints
        // synthesise one name.
        let Some((name, spec)) = self.subs.get(template).and_then(|template_sub| {
            let spec = template_sub.mint_spec()?;
            Some((format_compact!("{}@{}", template_sub.name, path.display()), spec))
        }) else {
            // A missed mint costs one pass: the pass is idempotent, and the next one mints it.
            debug_assert!(
                false,
                "mint_sub: the pass hands over a live template (template = {template:?})",
            );
            return;
        };
        // An event at the terminus is routed by its slot's kind, and the pass meets slots no graft
        // kinded: one a reap took and the pass made anew.
        self.tree.set_kind(terminus, kind);
        let witness = match entry {
            MintEntry::Enumerated => DescentWitness::Unobserved,
            MintEntry::Appeared => DescentWitness::Appeared,
        };
        let profile = self
            .profiles
            .attach(&mut self.tree, Profile::new(terminus, spec.identity().clone(), witness));
        self.register_sub(Sub::minted(profile, name, template, spec), out);
        self.claim_anchor(profile, out);
        out.diagnostics.push(Diagnostic::DiscoveryMinted {
            template,
            path: path.into(),
            kind,
            entry,
        });
    }

    /// File `sub` and narrate [`Diagnostic::SubAttached`] — the one point a `SubId` enters the
    /// registry, for either entry, and the line's sole emitter.
    fn register_sub(&mut self, sub: Sub, out: &mut StepOutput) {
        let (profile, name, minted_by) = (sub.profile(), sub.name.clone(), sub.minted_by());
        let id = self.subs.insert(sub);
        out.diagnostics
            .push(Diagnostic::SubAttached { sub: SubRef { id, name, minted_by }, profile });
    }

    /// The path of an anchor slot — a live Profile's, or the terminus a mint is about to anchor:
    /// the event path an appearance carries into a Seed's trigger, a minted Sub's name, and the line
    /// a reaped one leaves. The slot is held — by the Profile's back-reference, or by the pass that
    /// just resolved the terminus — so the path resolves; a miss is a state-machine breach, loud in
    /// debug, and degrades to the empty path in release rather than dropping the appearance (a
    /// trigger at the empty path still opens the window).
    pub(crate) fn anchor_path(&self, anchor: ResourceId) -> Arc<Path> {
        self.tree.path_of(anchor).unwrap_or_else(|| {
            debug_assert!(false, "a held anchor slot resolves a path (resource = {anchor:?})");
            empty_path()
        })
    }

    /// The settle `id`'s windows open for: the least of its Subs' ([`SubRegistry::settle_floor`]),
    /// or, its last Sub gone mid-burst, that Sub's ([`BurstFinish::Reap`]). Read where a timer or a
    /// window is armed, so a Sub that leaves or is rebound moves the next one and leaves an armed
    /// one as it is. `None` for a stale id; a live Profile with neither is a breach of the attach
    /// and detach edges, loud in debug.
    #[must_use]
    pub(crate) fn settle_floor(&self, id: ProfileId) -> Option<Duration> {
        let profile = self.profiles.get(id)?;
        if let Some(BurstFinish::Reap { settle }) = profile.state().burst_finish() {
            return Some(settle);
        }
        let floor = self.subs.settle_floor(id);
        debug_assert!(
            floor.is_some(),
            "a live Profile holds a Sub, or its burst outlives the last (profile = {id:?})",
        );
        floor
    }

    /// Detach `sub`, a Sub the registry holds. The last Sub to leave a Profile reaps it, at once or
    /// at burst end ([`DetachLifecycle`]); `reason` rides its [`Diagnostic::SubDetached`]. A number
    /// the registry does not hold is a breach, loud in a debug build, and detaches nothing.
    ///
    /// Takes no `now`: nothing here schedules a timer or moves a burst, and a burst on a detached
    /// Profile runs on under its own schedule.
    ///
    /// **A template's minted set follows it**, whatever `reason` removed the template:
    /// [`SubRegistry::remove`] hands back what it minted and [`Self::reap_orphans`] detaches each.
    /// No other Sub leaves, so a caller may collect the Subs it detaches before the first.
    pub(crate) fn detach_sub(&mut self, sub: SubId, reason: DetachReason, out: &mut StepOutput) {
        let Some(removed) = self.subs.remove(sub) else {
            debug_assert!(false, "a detach is handed a Sub the registry holds (sub = {sub:?})");
            return;
        };
        let profile = removed.sub.profile();
        // Narrated before the cascade and the reap below: `sort_for_emission` leaves diagnostics in
        // insertion order, so emitting in causal order is what makes a reaped Profile read as the
        // consequence of its Sub's detach.
        out.diagnostics.push(Diagnostic::SubDetached {
            sub: SubRef {
                id: sub,
                name: removed.sub.name.clone(),
                minted_by: removed.sub.minted_by(),
            },
            profile,
            reason,
        });

        // A template's orphans detach before its own Profile bookkeeping: each minted Sub's detach
        // fully resolves (its Profile reaps) while causally downstream of the template's
        // `SubDetached` above. Each minted Sub lives on the Profile its mint founded, never on the
        // discovery Profile, so the cascade cannot perturb the Sub count read below.
        self.reap_orphans(removed.orphans, out);

        // The Subs that remain hold the Profile as it stands: they share its identity, mask included,
        // and a window reads its floor from them where it is armed.
        if !self.subs.at(profile).is_empty() {
            return;
        }

        match self.profiles.get(profile).map(|p| p.state().detach_lifecycle()) {
            Some(DetachLifecycle::ReapNow) => {
                self.reap_profile(profile, ReapTrigger::Immediate, out);
            }
            Some(DetachLifecycle::DeferToBurstEnd) => {
                // The burst runs on with no Sub to fold a floor from: it keeps the one this Sub set,
                // the last of the Profile's.
                let settle = removed.sub.settle();
                let marked =
                    self.profiles.get_mut(profile).is_some_and(|p| p.mark_deferred_reap(settle));
                debug_assert!(
                    marked,
                    "detach_sub: DetachLifecycle::DeferToBurstEnd requires \
                     ProfileState::Active(_, _) (profile = {profile:?})",
                );
            }
            // A live Sub's Profile is live by the attach invariant.
            None => {}
        }
    }

    /// Reap a Profile: the read it has in flight is cancelled, every claim it holds is let go by
    /// its key, and it leaves the map, its anchor's slot reaped where nothing else holds it
    /// ([`Tree::try_reap`], which climbs its path). The claims are its view's, its anchor's, and
    /// the one above its anchor on every directory of its path: that reaches a claim that awaits an
    /// answer, which only a reap inside the round can meet — at a burst's end an answer brought
    /// about, on a Profile whose last Sub had left. No state is written on the way out.
    ///
    /// `via` says when, for [`Diagnostic::ProfileReaped`], said last: the caller knows it, at a
    /// detach that found no burst ([`Self::detach_sub`]) or at the end of the burst one found in
    /// flight ([`Self::finish_burst_to_idle`]).
    ///
    /// The claims go while the map holds the Profile, whose view names those under it, and the
    /// Profile before its anchor's slot is reaped: a slot a Profile is anchored at stands.
    pub(crate) fn reap_profile(&mut self, id: ProfileId, via: ReapTrigger, out: &mut StepOutput) {
        let Some(anchor) = self.profiles.get(id).map(Profile::resource) else {
            return;
        };
        // A burst never reaches its end with a read in flight, so only a caller that reaps mid-read
        // would send a cancel here; none does.
        self.cancel_owner_probe(id, out);

        // Reap is the only "done with this owner forever" edge; drop its `DispatchLedger` high-water
        // so the debug-only `BTreeMap` doesn't grow with the cumulative count of ever-attached
        // Profiles. Correctness-preserving (the next attach at the same SlotMap slot bumps the
        // generation, producing a distinct `ProfileId`); release-only the call compiles out.
        #[cfg(debug_assertions)]
        self.dispatch_ledger.forget(id);

        release_view(id, &mut self.tree, &mut self.profiles, out);
        release_watch(&mut self.tree, anchor, ContribKey::Anchor(id), out);
        let dirs: SmallVec<[ResourceId; 8]> = self.tree.ancestors(anchor).collect();
        for dir in dirs {
            release_watch(&mut self.tree, dir, ContribKey::Prefix(id), out);
        }

        let _detached = self.profiles.detach(&mut self.tree, id);
        self.tree.try_reap(anchor);

        out.diagnostics.push(Diagnostic::ProfileReaped { profile: id, via });
    }

    /// The earliest deadline of a timer a burst holds, `None` where no burst holds one: the driver's
    /// next wake. A timer no burst holds is no reason to wake, and is dropped on the way.
    #[must_use]
    pub fn next_deadline(&mut self) -> Option<Instant> {
        self.live_top().map(|top| top.deadline)
    }

    /// Pop the earliest timer a burst holds, where it is due at `now`, the timers no burst holds
    /// dropped on the way. The returned [`TimerEntry`] carries the owning profile, kind, and id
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
            if is_timer_referenced(&self.profiles, top.profile, top.kind, top.id) {
                return Some(top);
            }
            let _ = self.timers.pop_top();
        }
    }
}

/// Whether `id` is the live timer for `profile`'s `kind` slot — the heap's reads use this to drop
/// stale heads ([`Engine::live_top`]), and `on_timer_expired` re-runs it as defense-in-depth for a
/// timer stepped by hand (a test's, a fuzzer's).
///
/// Implemented as a thin lookup-and-compare against [`crate::model::ProfileState::timer_token`]:
/// every `(state, kind)` pair routes to whichever burst-side type carries the field, with the
/// type-impossible pairs (e.g., `Settle` on `PostFire`) folding to `None` at the leaf without an
/// explicit fallthrough arm. Returns `false` for stale `profile` ids and for any state that doesn't
/// own a `kind` timer right now.
///
/// Free function rather than a method on [`Engine`]: the projection is purely a query over
/// [`ProfileMap`] and doesn't reach into the engine's other fields, so a free function keeps the
/// call-site shape (`is_timer_referenced(&self.profiles, …)`) honest about the dependency.
pub(crate) fn is_timer_referenced(
    profiles: &ProfileMap, profile: ProfileId, kind: TimerKind, id: TimerId,
) -> bool {
    profiles.get(profile).and_then(|p| p.state().timer_token(kind)).is_some_and(|live| live == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::Input;
    use crate::model::TimerKind;
    use crate::testkit::{DEFAULT_EVENTS, Harness, MAX_SETTLE, SETTLE, anchor_request, watches};
    use specter_core::{
        ClassSet, FsEvent, ProbeCorrelation, ProbeOutcome, ProbeResponse, ProfileId, ResourceId,
        SubAttachRequest,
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
    fn dispatch_probe_response_unknown_profile_diagnoses() {
        let mut engine = Engine::new();
        let response = ProbeResponse {
            owner: ProfileId::default(),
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
        harness.attach(SubAttachRequest { events: DEFAULT_EVENTS, ..anchor_request("w", "/w") });
        let stale = harness.now() + MAX_SETTLE;
        harness.read("w");
        harness.advance(SETTLE);
        harness.disk_mut().write("/w/a", 1);
        harness.inject("/w/a", FsEvent::Changed(ClassSet::CONTENT));
        let held = harness.now() + MAX_SETTLE;
        harness.advance_to_read("w");
        let profile = harness.watch("w").profile();
        let mut engine = harness.into_engine();

        assert_eq!(engine.pop_expired(stale), None, "the Seed's deadline, due, never pops");
        assert_eq!(engine.next_deadline(), Some(held));
        let due = engine.pop_expired(held).expect("the deadline pops once due");
        assert_eq!((due.profile, due.kind), (profile, TimerKind::BurstDeadline));
        let _ = engine.cancel_all_probes();
    }
}
