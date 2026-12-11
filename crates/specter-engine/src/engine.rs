//! `Engine` — pure, deterministic, total.
//!
//! The engine owns the data model (`Tree`, `ProfileMap`, `SubRegistry`), the timer wheel, and the
//! stability index; `step` consumes one [`Input`] at a time and emits a sorted [`StepOutput`].
//!
//! `step` is the single dispatch point; each `Input` variant routes to the corresponding `on_*`
//! handler — Sub attachment and detachment enter as `Input::AttachSub` / `Input::DetachSub` through
//! `step`, not as standalone methods (`attach_sub` / `detach_sub` are `pub(crate)` internals).

use crate::counter::MonotonicCounter;
use crate::descent::MaterializeResult;
use crate::input::Input;
use crate::output::StepOutput;
use crate::path::empty_path;
use crate::timer::{TimerEntry, TimerHeap};
use crate::transitions::{DriveOutcome, NoteOrigin, ParkNarration};
use compact_str::{CompactString, format_compact};
use specter_core::{
    AnchorClaim, BurstFinish, ClassSet, CorrelationId, DescentEntry, DescentState, DescentWitness,
    DetachLifecycle, DetachReason, Diagnostic, EntryNote, FsEvent, MintEntry, MintSpec,
    ProbeCorrelation, Profile, ProfileId, ProfileIdentity, ProfileMap, ProfileState, ReapTrigger,
    ResourceId, ResourceKind, ScanPath, Sub, SubAttachAnchor, SubAttachRequest, SubAttachTarget,
    SubId, SubParameters, SubRef, SubRegistry, TimerId, TimerKind, Tree, TreePath,
};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// `pub(crate)` field visibility lets sibling modules read/write engine state directly. External
/// consumers go through the public methods.
///
/// Per-Profile descent state lives inline on the Profile's state enum
/// (`ProfileState::Pending(DescentState)`), read through `Engine::descent_state`; per-event fan-out
/// lives next to its sole consumer (`Engine::classify_event_carriers` in `transitions.rs`).
#[derive(Debug, Default)]
pub struct Engine {
    pub(crate) tree: Tree,
    pub(crate) profiles: ProfileMap,
    pub(crate) subs: SubRegistry,
    pub(crate) timers: TimerHeap,
    /// The engine-wide [`ProbeCorrelation`] monotone floor — the one engine-resident probe datum:
    /// every other probe-bearing fact homes on its owner's state slot ([`crate::probe`]). A launch
    /// mints in the expression that arms its slot, so no correlation is held outside one:
    /// [`specter_core::ProbeSlot`]'s arm-once assert and `Drop` tripwire guard it only from there.
    /// Phantom-typed distinct from `effect_correlations`: the two id spaces stay structurally
    /// separate at the type level.
    pub(crate) correlations: MonotonicCounter<ProbeCorrelation>,
    /// Monotonic counter for [`CorrelationId`] minting: each emitted `Effect` takes the next id, so
    /// one fire's Effects take consecutive ones — the [`specter_core::Run`] its burst awaits.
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
    /// a `dispatch_*` arm twice. The structural laws (core slot arm-once,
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

    /// Descent-state accessor. Returns the `DescentState` payload of the Profile's
    /// `ProfileState::Pending` variant; `None` for Profiles not currently descending, stale ids, or
    /// any other state.
    ///
    /// Sole reader API for the descent-state payload outside the routing match sites in
    /// `on_*_probe_response`; the state-type projection ([`ProfileState::descent_state`]) owns the
    /// in-variant payload match, so the dispatcher here stays a thin route.
    #[must_use]
    pub(crate) fn descent_state(&self, owner: ProfileId) -> Option<&DescentState> {
        self.profiles.get(owner)?.state().descent_state()
    }

    /// Pure, deterministic, total. Consumes one [`Input`], emits a sorted [`StepOutput`]. Each
    /// variant routes to the corresponding `on_*` handler (`transitions.rs`) or registration entry
    /// (`attach_sub` / `detach_sub`). Exhaustive — adding a variant to [`Input`] is a compile error
    /// here until a handler lands.
    ///
    /// Lifecycle inputs ([`Input::AttachSub`], [`Input::DetachSub`]) take effect on the engine's
    /// registries and narrate the outcome via `out.diagnostics` ([`Diagnostic::SubAttached`]), not
    /// via a synchronous return. Identity (`name → SubId`) is resolved engine-side through the
    /// registry's `by_name` index, so the dispatcher's uniform shape (one input, one [`StepOutput`])
    /// holds across every variant.
    ///
    /// **MUST NOT be wrapped in `catch_unwind`.** [`specter_core::ProbeSlot`]'s in-unwind silence
    /// depends on a mid-`step` panic being fatal — *and* on the engine thread being the only thread
    /// that mutates `ProbeSlot`s, so an unwind on any other thread never reaches an armed slot. The
    /// driver's `tick` / `run` carry the matching contract; this is the engine-side mirror, the seam
    /// any library or test consumer of the engine crate that bypasses the driver first encounters.
    pub fn step(&mut self, input: Input, now: Instant) -> StepOutput {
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
            Input::WatchResponse { resource, asker, outcome } => {
                self.on_watch_response(resource, asker, outcome, now, &mut out);
            }
            Input::ConfigDiff(diff) => {
                self.on_config_diff(diff, now, &mut out);
            }
            Input::SensorOverflow => {
                self.on_sensor_overflow(now, &mut out);
            }
            Input::AttachSub(request) => self.attach_sub(request, now, &mut out),
            Input::DetachSub(sub) => {
                // [`Input::DetachSub`] is the engine's public detach surface. Its sole external
                // producer is the bin's IPC `disable` handler. Hardcode the canonical reason here
                // so the engine's public input shape stays a single-arg `SubId` rather than widening
                // with a caller-supplied reason that has exactly one valid value. Internal call sites
                // (`on_config_diff`, the discovery cascade) call `detach_sub` directly with their
                // own reason.
                self.detach_sub(sub, DetachReason::IpcDisabled, &mut out);
            }
            Input::ArmAbsorb { sub, duration } => {
                self.on_arm_absorb(sub, duration, now, &mut out);
            }
        }
        out.sort_for_emission();
        out
    }

    /// Attach a Sub where its [`SubAttachTarget`] says: at an anchor — a caller-supplied `Resource`
    /// slot or a `Path` the engine materialises — or, for a pattern, a template at the pattern's
    /// literal prefix. Reuses an existing Profile when `(anchor, config_hash)` matches
    /// ([`Self::join_profile`]); otherwise creates a fresh Profile and seeds it at its anchor
    /// ([`Self::seed_at_anchor`]: the anchor's and its parent's claims, then a Seed burst whose
    /// `Stable` verdict pins the baseline) — at once when the anchor is on disk, or at the terminus
    /// of the pending descent it enters when it is not. Nothing but intent stands behind a request,
    /// so its fresh anchor seeds cold and its descent enters unwitnessed.
    ///
    /// The target decides what the request's knobs are. At an anchor they are the identity of the
    /// Profile the Sub fires on ([`ProfileIdentity::new`]) and the parameters it runs. For a pattern
    /// they are sealed into the template's [`MintSpec`], what it stamps onto each Sub it mints, while
    /// its own Profile takes the pattern's identity ([`ProfileIdentity::discovery`]) and is founded
    /// at the discovery debounce.
    ///
    /// Sole public entry is [`Input::AttachSub`] via [`Self::step`]; `pub(crate)` so
    /// [`Self::on_config_diff`] can compose detaches and attaches into one [`StepOutput`]. A Sub a
    /// template mints enters through [`Self::mint_sub`] instead.
    ///
    /// Total: a target the gate refuses ([`Self::admit_attach_target`]) attaches nothing, and the
    /// gate's line says why.
    ///
    /// # Production invariants (the path an attach resolves)
    ///
    /// 1. **Absolute paths only.** [`Tree::parse_attach_path`] is the gate's parse, of an anchor's
    ///    own path or a pattern's literal prefix. Config lowering hands the engine only paths it
    ///    admits (`canonicalize_lenient`); the gate keeps the engine total for any other producer
    ///    of an [`Input`].
    /// 2. **Single FS-root.** Every validated [`specter_core::TreePath`] lies under
    ///    [`specter_core::FS_ROOT_SEGMENT`]; `materialize_path` lazily bootstraps a synthetic `/`
    ///    slot (role `ResourceRole::DescentScaffold`) before the pre-existence walk so every
    ///    Profile's rewind chain terminates at this shared slot. The FS-root invariant is documented
    ///    here rather than enforced at the Tree type level — unit tests for lower-level Tree
    ///    functions (`coverage`, `watch`) still construct multi-root trees outside of the attach
    ///    pipeline.
    /// 3. **`Tree::path_of` gives absolute paths.** The FS-root's slot holds `/` as its path and
    ///    each slot below it its parent's with its segment pushed, so the Sensor's `WatchOp::Watch
    ///    { path }` always carries an absolute path for any Profile registered through this pipeline.
    ///
    /// # Pipeline
    ///
    /// 1. **The anchor.** The gate admits the target; a path then materialises, or scaffolds for
    ///    its descent ([`MaterializeResult`]). `find_or_create_profile` classifies the `(anchor,
    ///    config_hash)` lookup into a [`ProfileOrigin`].
    /// 2. **Sub registration** ([`Self::register_sub`]).
    /// 3. **Per-origin bookkeeping.** A Profile that already stood takes the join; a fresh one seeds
    ///    at its anchor ([`Self::seed_at_anchor`]) when it is live, else only enters the descent
    ///    ([`Self::enter_descent`]), whose terminus runs the same tail when the anchor appears.
    pub(crate) fn attach_sub(
        &mut self, request: SubAttachRequest, now: Instant, out: &mut StepOutput,
    ) {
        let SubAttachRequest { name, target, scan, max_settle, events, parameters } = request;
        let Some(resolved) = self.resolve_attach_target(&target, out) else {
            return;
        };
        let anchor = resolved.anchor();
        let (profile, origin) = match target {
            SubAttachTarget::At(_) => {
                let (profile, origin) = find_or_create_profile(
                    &mut self.profiles,
                    &mut self.tree,
                    anchor,
                    &ProfileIdentity::new(scan, max_settle, events),
                );
                self.register_sub(Sub::declared(profile, name, parameters), out);
                (profile, origin)
            }
            SubAttachTarget::Pattern(pattern) => {
                let (profile, origin) = find_or_create_profile(
                    &mut self.profiles,
                    &mut self.tree,
                    anchor,
                    &ProfileIdentity::discovery(pattern),
                );
                let spec = MintSpec::new(scan, max_settle, events, parameters);
                self.register_sub(Sub::template(profile, name, spec), out);
                (profile, origin)
            }
        };
        match origin {
            ProfileOrigin::Fresh => match resolved {
                MaterializeResult::Materialized(_) => {
                    self.seed_at_anchor(profile, SeedWitness::Cold, now, out);
                }
                MaterializeResult::Pending { prefix, remaining, .. } => {
                    // A terminus whose segments were all present on first observation pins silently
                    // (attach-over-existing must not fire), while an appearance after the attach is
                    // witnessed by the probes themselves — an absence, then a presence.
                    self.enter_descent(profile, prefix, remaining, DescentEntry::Attach, out);
                }
            },
            ProfileOrigin::Existing(join) => self.join_profile(profile, join, now, out),
        }
    }

    /// Seat the Sub `template` mints at `terminus`, entering its match set as `entry` — the one way
    /// a minted Sub comes to be. `terminus` is a live slot the pass has resolved, its snapshot lists
    /// it as `kind`, and it holds no Sub of `template`'s (the pass's dedup); nothing is resolved or
    /// parsed here.
    ///
    /// The Profile is found or created at `terminus` under the spec's minted identity. A fresh one
    /// seeds at its anchor with the entry's witness: an enumeration pins cold, an appearance is
    /// measured against absence and runs. One that already stood takes the join, and an appearance
    /// is noted into whatever burst it runs as what it is at the anchor — a directory's listing
    /// moved, a file changed — which concludes against the Profile's baseline: the minted Sub runs
    /// where its match differs from what the Profile's last run left, so one minted onto a tree that
    /// Profile already ran on runs at the next change; a Pending or Parked Profile drops the note,
    /// its descent keeping its own witness.
    ///
    /// Narrates [`Diagnostic::DiscoveryMinted`] last, after the Sub's own `SubAttached`.
    pub(crate) fn mint_sub(
        &mut self, template: SubId, terminus: ResourceId, kind: ResourceKind, entry: MintEntry,
        now: Instant, out: &mut StepOutput,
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
        // A Profile takes its anchor's kind from the slot when it is founded, and the pass meets
        // slots the graft never kinded: one a reap took and the pass made anew.
        self.tree.set_kind(terminus, kind);
        let (profile, origin) =
            find_or_create_profile(&mut self.profiles, &mut self.tree, terminus, spec.identity());
        self.register_sub(Sub::minted(profile, name, template, spec), out);
        match origin {
            ProfileOrigin::Fresh => self.seed_at_anchor(profile, entry.into(), now, out),
            ProfileOrigin::Existing(join) => {
                self.join_profile(profile, join, now, out);
                if entry == MintEntry::Appeared {
                    let event = appearance(kind);
                    let note = EntryNote::new(Arc::clone(&path), event);
                    if self.drive_burst(profile, &note, NoteOrigin::Event, now, out)
                        == DriveOutcome::Absorbed
                    {
                        out.diagnostics.push(Diagnostic::EventAbsorbedByRun {
                            profile,
                            resource: terminus,
                            event,
                        });
                    }
                }
            }
        }
        out.diagnostics.push(Diagnostic::DiscoveryMinted {
            template,
            path: path.into(),
            kind,
            entry,
        });
    }

    /// The one fallible boundary of an attach: what `target` names, admitted, or refused with its
    /// line — [`Diagnostic::AttachResourceStale`] for a slot no longer live (a request crosses a
    /// channel and holds no Tree borrow), [`Diagnostic::AttachPathInvalid`] for a path the Tree
    /// cannot hold, an anchor's own or a pattern's literal prefix ([`admit_path`]).
    ///
    /// Reads only, so [`Self::on_config_diff`] asks it before the detach a refused attach would make
    /// for nothing. The attach asks again after: that detach can reap the very slot a request names,
    /// so nothing admitted is carried across it.
    pub(crate) fn admit_attach_target(
        &self, target: &SubAttachTarget, out: &mut StepOutput,
    ) -> Option<AttachSite> {
        match target {
            SubAttachTarget::At(SubAttachAnchor::Resource(resource)) => {
                if self.tree.get(*resource).is_some() {
                    Some(AttachSite::Slot(*resource))
                } else {
                    out.diagnostics.push(Diagnostic::AttachResourceStale { resource: *resource });
                    None
                }
            }
            SubAttachTarget::At(SubAttachAnchor::Path(path)) => admit_path(path, out),
            SubAttachTarget::Pattern(pattern) => admit_path(&pattern.literal_prefix_path(), out),
        }
    }

    /// The anchor an attach stands on: its target admitted ([`Self::admit_attach_target`]), then a
    /// held slot as it stands, and a path materialised or left pending its descent.
    fn resolve_attach_target(
        &mut self, target: &SubAttachTarget, out: &mut StepOutput,
    ) -> Option<MaterializeResult> {
        Some(match self.admit_attach_target(target, out)? {
            AttachSite::Slot(resource) => MaterializeResult::Materialized(resource),
            AttachSite::Path(path) => self.materialize_path(&path),
        })
    }

    /// File `sub` and narrate [`Diagnostic::SubAttached`] — the one point a `SubId` enters the
    /// registry, for either entry, and the line's sole emitter.
    fn register_sub(&mut self, sub: Sub, out: &mut StepOutput) {
        let (profile, name, minted_by) = (sub.profile(), sub.name.clone(), sub.minted_by());
        let id = self.subs.insert(sub);
        out.diagnostics
            .push(Diagnostic::SubAttached { sub: SubRef { id, name, minted_by }, profile });
    }

    /// A Sub joins a Profile that already stood ([`Join`]): a zombie's deferred reap is cancelled,
    /// its in-flight burst running on under the new Sub set; a parked Profile re-arms its recovery
    /// descent — a join is the in-band equivalent of the operator restart a park waits for, and a
    /// re-rejected watch re-parks, bounded by the attach rate. No watch moves: the events mask folds
    /// into the identity hash, so the joiner shares the Profile's mask.
    ///
    /// **An Idle discovery Profile reseeds**, cold. Only a template joins a chain Profile, and it
    /// arrives with no tree event: without one fresh certified walk it would starve until external
    /// churn. The walk's pass mints for the joiner cold, its enumeration still open — a join over
    /// an existing tree is attach-over-existing. Every other state already converges: a descent's
    /// terminus seeds, an Active pass reads its templates off the live registry, and a zombie's
    /// revived burst runs its pass. The Idle test is this arm's own: `start_seed_burst`'s guard
    /// narrates a contract violation.
    fn join_profile(&mut self, id: ProfileId, join: Join, now: Instant, out: &mut StepOutput) {
        match join {
            Join::Zombie => self.revive_zombie(id, out),
            Join::Parked => self.retry_anchor(id, out),
            Join::Live => {
                if self.profiles.get(id).is_some_and(|profile| {
                    profile.config().match_chain().is_some()
                        && matches!(profile.state(), ProfileState::Idle)
                }) {
                    self.start_seed_burst(id, None, now, out);
                }
            }
        }
    }

    /// The zombie arm of [`Self::join_profile`]: the deferred-reap detach flipped the Active burst's
    /// finish directive to [`BurstFinish::Reap`], and the join flips it back
    /// ([`ProfileState::clear_deferred_reap`] — `true` by construction of [`Join::Zombie`], which
    /// the `debug_assert!` pins against a routing breach), narrating
    /// [`Diagnostic::ReapPendingCancelled`]. A second join in the same step finds it live.
    fn revive_zombie(&mut self, profile: ProfileId, out: &mut StepOutput) {
        let cleared =
            self.profiles.get_mut(profile).is_some_and(specter_core::Profile::clear_deferred_reap);
        debug_assert!(
            cleared,
            "revive_zombie: Join::Zombie must clear an active Reap directive \
             (profile = {profile:?})",
        );
        out.diagnostics.push(Diagnostic::ReapPendingCancelled { profile });
    }

    /// The anchor is live: install its claim and its parent's, then start the Seed — the one tail
    /// of every anchor that goes live, whether an attach or a mint founded its Profile on it or a
    /// descent's terminus just found it (`materialize_profile_anchor`).
    ///
    /// Sequence:
    /// 1. Promote the anchor slot to `User` — a no-op where a real role stands, so a co-resident
    ///    peer's `WatchRootParent` / `User` is never clobbered (the tag is metadata).
    /// 2. Install the anchor claim ([`Self::install_anchor_claim`]) and the watch-root parent claim
    ///    ([`Self::install_watch_root_parent_claim`] — a recovery descent's outlived the loss, so
    ///    that install adds nothing).
    /// 3. Start the Seed burst, which reads the anchor whole at its birth
    ///    ([`Self::start_seed_burst`]). `Appeared` is drained into its two readers, one per kind of
    ///    reaction: every template on the Profile closes its enumeration
    ///    ([`Self::close_enumerations`]), the appearance makes a baseline never set absence
    ///    ([`specter_core::Profile::note_appeared`]), and it is the Seed's trigger, noted as what
    ///    it is at the anchor — a directory's listing moved, a file changed — so its window opens.
    ///    `Cold` tells the Seed nothing.
    ///
    /// Touches no descent state: the descent terminus finishes its own — the flip, its prefix claim
    /// — around this call.
    pub(crate) fn seed_at_anchor(
        &mut self, id: ProfileId, witness: SeedWitness, now: Instant, out: &mut StepOutput,
    ) {
        let Some((anchor, kind)) = self.profiles.get(id).map(|p| (p.resource(), p.kind())) else {
            return;
        };
        self.tree.promote_scaffold(anchor, specter_core::ResourceRole::User);
        self.install_anchor_claim(id, out);
        self.install_watch_root_parent_claim(id, out);
        let trigger = match witness {
            SeedWitness::Cold => None,
            SeedWitness::Appeared => {
                self.close_enumerations(id);
                if let Some(profile) = self.profiles.get_mut(id) {
                    profile.note_appeared();
                }
                Some(EntryNote::new(self.anchor_path(anchor), appearance(kind.unwrap_or_default())))
            }
        };
        self.start_seed_burst(id, trigger, now, out);
    }

    /// The path of an anchor slot — a live Profile's, or the terminus a mint is about to anchor:
    /// the event path an observed appearance carries into a Seed's trigger or what an existing burst
    /// is told, a minted Sub's name, and the line a reaped one leaves. The slot is held — by the
    /// Profile's back-reference, or by the pass that just resolved the terminus — so the path
    /// resolves; a miss is a state-machine breach, loud in debug, and degrades to the empty path in
    /// release rather than dropping the appearance (a trigger at the empty path still opens the
    /// window).
    pub(crate) fn anchor_path(&self, anchor: ResourceId) -> Arc<Path> {
        self.tree.path_of(anchor).unwrap_or_else(|| {
            debug_assert!(false, "a held anchor slot resolves a path (resource = {anchor:?})");
            empty_path()
        })
    }

    /// The settle `id`'s windows open for: the least of its Subs' ([`SubRegistry::settle_floor`]),
    /// or, its last Sub gone mid-burst, that Sub's ([`BurstFinish::Reap`]). Read where a timer or a
    /// window is armed, so a Sub that joins, leaves or is rebound moves the next one and leaves an
    /// armed one as it is. `None` for a stale id; a live Profile with neither is a breach of the
    /// attach and detach edges, loud in debug.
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

    /// Detach a Sub by id. The last Sub to leave a Profile reaps it, at once or at burst end
    /// ([`DetachLifecycle`]). A stale id narrates [`Diagnostic::DetachUnknownSub`] and changes
    /// nothing; `reason` rides the [`Diagnostic::SubDetached`] of a Sub that left.
    ///
    /// Takes no `now`: nothing here schedules a timer or moves a burst, and a burst on a detached
    /// Profile runs on under its own schedule.
    ///
    /// **A template's minted set follows it**, whatever `reason` removed the template (IPC disable,
    /// config removal, identity change): [`SubRegistry::remove`] hands back what it minted and
    /// [`Self::reap_orphans`] detaches each.
    pub(crate) fn detach_sub(&mut self, sub: SubId, reason: DetachReason, out: &mut StepOutput) {
        let Some(removed) = self.subs.remove(sub) else {
            out.diagnostics.push(Diagnostic::DetachUnknownSub { sub });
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
        // `SubDetached` above. Minted Subs live on terminus Profiles, never on the discovery Profile
        // (termini sit at depth ≥ 1 and chain configs hash-fork from non-chain), so the cascade
        // cannot perturb the Sub count read below.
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

    /// In-place rebind — the `modified_parameters` arm of [`Self::on_config_diff`]: `sub` runs
    /// `parameters`, and so, for a template, does every Sub it minted ([`SubRegistry::rebind`]);
    /// ids, Profiles, names and fire histories stand.
    ///
    /// Touches no Tree slot and no kernel watch: the silent biggest win over the `modified_identity`
    /// detach+attach path is that every anchor's `watch_demand` stays installed throughout the rebind
    /// — there is no brief "no watcher" window.
    ///
    /// An armed settle timer keeps its deadline; the next window each Profile the watch fires on
    /// opens uses the new floor ([`Engine::settle_floor`]).
    ///
    /// On a stale [`SubId`] (the dispatcher just resolved it through `find_by_name`, so this is
    /// structurally unexpected), emits [`Diagnostic::RebindUnknownSub`] and changes nothing.
    pub(crate) fn rebind_sub(
        &mut self, sub: SubId, parameters: SubParameters, out: &mut StepOutput,
    ) {
        let Some(rebound) = self.subs.rebind(sub, parameters) else {
            out.diagnostics.push(Diagnostic::RebindUnknownSub { sub });
            return;
        };
        out.diagnostics.push(Diagnostic::SubRebound {
            sub: SubRef { id: sub, name: rebound.name.clone(), minted_by: rebound.minted_by() },
        });
    }

    /// Reap a Profile: release every contribution it holds (anchor watch, watch-root parent watch,
    /// descent prefix watch, per-descendant watches), detach from `ProfileMap`, try-reap the anchor
    /// Resource, and emit a [`Diagnostic::ProfileReaped`] carrying the [`ReapTrigger`] that drove
    /// this reap. The trigger is supplied by the caller (not derived from state) because the two
    /// paths reach `reap_profile` with structurally distinct preconditions: `Immediate` from
    /// `detach_sub` on Idle/Pending (no burst), and `DeferredFromBurst` from `finish_burst_to_idle`
    /// honouring a prior [`BurstFinish::Reap`] (the burst's drain has just run).
    ///
    /// **Quartet.** A Profile may hold up to four kinds of contribution to per-Resource
    /// `watch_demand`:
    ///
    ///   - **Anchor** (1-to-1): `Profile.resource.watch_demand` carries `+1` from this Profile while
    ///     `Profile.anchor_claim == AnchorClaim::Held`.
    ///   - **Watch-root parent** (1-to-1): `Profile.watch_root_parent`'s resource carries `+1`
    ///     `STRUCTURE` for anchor-reappearance detection.
    ///   - **Descent prefix** (1-to-1): the deepest existing prefix on a Pending Profile's path
    ///     carries `+1` `STRUCTURE`.
    ///   - **Per-descendant** (1-to-N): every covered Tree slot in `Profile::view` carries `+1` (Dir
    ///     always; Leaf under `has_per_file_fds`). The 1-to-N source-of-truth is the snapshot itself,
    ///     not a per-Profile flag.
    ///
    /// **Trichotomy invariant** (preserved from prior shape, now within the quartet). Anchor and
    /// descent-prefix are mutually exclusive at any moment: either the Profile is `Pending` (descent
    /// prefix only) or materialized (anchor + descendants + watch-root parent). The clamp recovery
    /// path (a refused watch op) leaves the Profile with no contributions; the purge fan-out cleans
    /// up the bookkeeping.
    ///
    /// # Partial order
    ///
    /// `reap_profile`'s steps partition into five strictly-ordered groups where group N must complete
    /// before group N+1 begins. Within groups (1) and (4) members are unordered — any permutation
    /// produces an equivalent [`StepOutput`]:
    ///
    /// 1. **Probe disarm.** [`Engine::cancel_owner_probe`] emits a `ProbeOp::Cancel` and disarms
    ///    the owner's slot for any in-flight probe (a Pending Profile's descent probe; an Active
    ///    burst never reaches this entry with an armed slot — every path that drives a deferred reap
    ///    from Active disarms first, *before* `finish_burst_to_idle`: response dispatch via
    ///    `take_owner_probe`, an anchor's loss via `cancel_owner_probe`). Must precede (2) because
    ///    [`Engine::release_descent_prefix_claim`]'s `transition_state(Idle)` *drops* the prior
    ///    `Pending(DescentState)`: an armed descent slot reaching that discard trips `ProbeSlot`'s
    ///    Drop tripwire (the cancel-first contract, now structurally enforced; see the helper's
    ///    rustdoc).
    ///
    /// 2. **Release quartet** — `release_descent_prefix_claim`, `release_descendant_claim`,
    ///    `release_anchor_claim`, `release_watch_root_parent_claim`. Each is idempotent and
    ///    counter-aware. None reads or mutates state another might also touch:
    ///    - `release_descendant_claim` `take()`s `Profile::view`; the other three never read it.
    ///    - `release_anchor_claim` removes `ContribKey::Anchor(id)` from the anchor's contributions;
    ///      the other three never read the anchor's contribution map.
    ///    - `release_watch_root_parent_claim` gives the parent's claim back and reaps nothing; the
    ///      anchor's `try_reap` in (4) cascades upward and reaps the parent then.
    ///    - `release_descent_prefix_claim` releases the descent-prefix contribution and parks the
    ///      Profile; mutually exclusive with anchor by the trichotomy invariant.
    ///
    ///    Cardinality order chosen for readability: 1-to-1 prefixed claims first, the 1-to-N
    ///    descendant walk, then the remaining 1-to-1 claims. Any of 4! = 24 permutations is correct.
    ///
    /// 3. **`ProfileMap::detach`.** Must follow (2) — the release helpers read `&Profile` (anchor,
    ///    `watch_root_parent`, snapshot). Must precede (4) — `Tree::try_reap` only reaps the anchor
    ///    slot once this Profile no longer occupies it.
    ///
    /// 4. **Anchor try-reap.** `Tree::try_reap(anchor)` cascades upward through any now-orphaned
    ///    ancestors (the watch-root parent slot is freed in this step if the anchor was its sole
    ///    remaining child). No parent-edge recompute accompanies it: what releases a `Draining` burst
    ///    is a fresh `coverage` query, so a reaped Profile leaves no cached ancestor edge for
    ///    dependents to have rewritten — they re-derive on their next query against the post-detach
    ///    topology.
    ///
    /// 5. **`Diagnostic::ProfileReaped` emit.** Last by convention so the diagnostic ordering across
    ///    a step (which is sorted by emission site rather than by the
    ///    [`StepOutput::sort_for_emission`] pass) reads "do the work, then announce it."
    ///
    /// **Note on `discard_anchor_state` overlap.** This helper performs `release_descendant_claim`
    /// and `release_anchor_claim` inline rather than via [`Engine::discard_anchor_state`]. The two
    /// helpers differ in purpose:
    ///
    /// - `discard_anchor_state` exists for the "anchor lost, Profile lives" case — reached solely
    ///   through the `lose_anchor` coordinator (the funnel for every observed-loss route, including
    ///   the six probe vanished/failed dispatches). Its `kind = None` and `baseline = None` writes
    ///   prepare the Profile for the next Seed burst's probe-shape dispatch, and it deliberately
    ///   preserves `watch_root_parent` (the recovery channel).
    /// - `reap_profile` is "Profile dies entirely." There is no next Seed burst — the Profile
    ///   detaches in group (3) — so the `kind` and `baseline` writes that `discard_anchor_state`
    ///   would perform are wasted on a struct about to drop. Reap also releases `watch_root_parent`,
    ///   which `discard_anchor_state` deliberately preserves.
    ///
    /// The structural overlap (both call `release_descendant_claim + release_anchor_claim`) is
    /// intentional; the field clears and `watch_root_parent` release are deliberately partitioned
    /// across the two helpers.
    ///
    /// Sole call sites: `detach_sub` (Idle / Pending Profile, immediate reap; `via = Immediate`)
    /// and `finish_burst_to_idle` (deferred reap when [`BurstFinish::Reap`] was set mid-burst; `via =
    /// DeferredFromBurst`).
    pub(crate) fn reap_profile(&mut self, id: ProfileId, via: ReapTrigger, out: &mut StepOutput) {
        let Some(profile) = self.profiles.get(id) else {
            return;
        };
        let anchor = profile.resource();

        // Trichotomy invariant: Pending and AnchorClaim::Held are mutually exclusive. The descent's
        // terminus flips Pending → Idle before the tail installs the claim, in the same step.
        debug_assert!(
            !matches!(
                (profile.state(), profile.anchor_claim()),
                (ProfileState::Pending(_), AnchorClaim::Held)
            ),
            "reap_profile: Pending + AnchorClaim::Held must be mutually exclusive",
        );

        // Consume any in-flight probe BEFORE the descent-prefix helper transitions the Profile to
        // Idle. Idempotent: emits Cancel iff a probe was in flight (Pending with a descent probe in
        // flight for this call path; an Active burst never reaches `reap_profile`'s entry armed —
        // `finish_burst_to_idle` runs `reap_profile` only after the slot was consumed, by the burst
        // response or by an anchor's loss). Mirrors `refuse`'s descent-purge pattern. A missed disarm
        // is not silently tolerated: the armed slot would reach `release_descent_prefix_claim`'s
        // state discard (or `profiles.detach`) and trip `ProbeSlot`'s Drop tripwire in every build
        // — the discard *is* the enforcement.
        self.cancel_owner_probe(id, out);

        // Reap is the only "done with this owner forever" edge; drop its `DispatchLedger` high-water
        // so the debug-only `BTreeMap` doesn't grow with the cumulative count of ever-attached
        // Profiles. Correctness-preserving (the next attach at the same SlotMap slot bumps the
        // generation, producing a distinct `ProfileId`); release-only the call compiles out.
        #[cfg(debug_assertions)]
        self.dispatch_ledger.forget(id);

        // Release quartet — group (2) of the partial order (see rustdoc). Members are mutually
        // independent; the four helpers touch disjoint state. Code order chosen for readability
        // (1-to-1 prefixed claims first, then the 1-to-N descendant walk, then the remaining 1-to-1
        // claims); any permutation is equally correct.
        self.release_descent_prefix_claim(id, ParkNarration::Teardown, out);
        self.release_descendant_claim(id, out);
        self.release_anchor_claim(id, out);
        self.release_watch_root_parent_claim(id, out);

        // Detach the Profile from the registry. No parent-edge cache to clean: the `Draining →
        // Verifying` reconfirm is a fresh query (`coverage::nearest_covering_ancestor`), so a
        // dependent resolving its covering ancestor re-derives against the post-detach topology on
        // its next query — there is no stored edge to rewrite, hence no post-detach fixup pass. The
        // returned `Option<Profile>` carries the detached payload for diagnostic use only at the
        // inline site; `_detached` names the discard so a reader doesn't have to chase whether a
        // field was needed.
        let _detached = self.profiles.detach(&mut self.tree, id);

        // Try to reap the anchor's slot. No-op if it still has children (a descendant Profile /
        // scaffold survives here), other Profiles attached at the same slot, or any co-resident
        // contribution. On success, [`Tree::try_reap`] cascades upward through any now-orphaned
        // ancestors — the watch-root parent slot whose only remaining claim was *this* Profile's
        // anchor as its sole child is freed in the same step.
        self.tree.try_reap(anchor);

        out.diagnostics.push(Diagnostic::ProfileReaped { profile: id, via });
    }

    /// The Tree, for a test to read; an answer reads a watch through [`Self::watch`].
    #[must_use]
    pub const fn tree(&self) -> &Tree {
        &self.tree
    }

    /// The Tree, for a test to place slots in by hand. Use the dedicated refcount helpers to modify
    /// `watch_demand` — direct mutation breaks the 0↔non-empty contributions-edge invariant.
    pub const fn tree_mut(&mut self) -> &mut Tree {
        &mut self.tree
    }

    /// The Profiles, for a test to read; an answer reads a watch through [`Self::watch`].
    #[must_use]
    pub const fn profiles(&self) -> &ProfileMap {
        &self.profiles
    }

    /// The Subs, for a test to read; an answer reads a watch through [`Self::watch`].
    #[must_use]
    pub const fn subs(&self) -> &SubRegistry {
        &self.subs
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
/// stale heads ([`Engine::live_top`]), and `on_timer_expired` re-runs it as defense-in-depth for
/// direct `step(Input::TimerExpired)` callers (tests, fuzzers).
///
/// Implemented as a thin lookup-and-compare against [`ProfileState::timer_token`]: every `(state,
/// kind)` pair routes to whichever burst-side type carries the field, with the type-impossible pairs
/// (e.g., `Settle` on `PostFire`) folding to `None` at the leaf without an explicit fallthrough arm.
/// Returns `false` for stale `profile` ids and for any state that doesn't own a `kind` timer right
/// now.
///
/// Free function rather than a method on [`Engine`]: the projection is purely a query over
/// [`ProfileMap`] and doesn't reach into the engine's other fields, so a free function keeps the
/// call-site shape (`is_timer_referenced(&self.profiles, …)`) honest about the dependency.
pub(crate) fn is_timer_referenced(
    profiles: &ProfileMap, profile: ProfileId, kind: TimerKind, id: TimerId,
) -> bool {
    profiles.get(profile).and_then(|p| p.state().timer_token(kind)).is_some_and(|live| live == id)
}

/// The gate's one parse ([`Engine::admit_attach_target`]): `path` as a site the Tree can hold, or
/// refused with [`Diagnostic::AttachPathInvalid`].
fn admit_path(path: &Path, out: &mut StepOutput) -> Option<AttachSite> {
    match Tree::parse_attach_path(path) {
        Ok(parsed) => Some(AttachSite::Path(parsed)),
        Err(error) => {
            out.diagnostics.push(Diagnostic::AttachPathInvalid {
                path: path.into(),
                hint: CompactString::const_new(error.hint()),
            });
            None
        }
    }
}

/// Find the Profile at `(anchor, identity.config_hash())`, classifying how a Sub joins it, or found
/// one.
///
/// A function of the two registries it writes, borrowing its identity, so a mint holds its template's
/// spec across it — the Sub registry is left free — and the identity is cloned only into a Profile
/// founded here. The anchor's classified kind is read from the Tree slot and threaded through the
/// constructor: `None` for a `DescentScaffold` anchor (descent materialisation classifies it) or a
/// freshly-`ensure`d-but-unprobed slot (the first Seed-Ok classifies it). `profiles.attach` registers
/// only Profile-side indices on the slot, never its `kind`, so the read before construction is the
/// read after.
fn find_or_create_profile(
    profiles: &mut ProfileMap, tree: &mut Tree, anchor: ResourceId, identity: &ProfileIdentity,
) -> (ProfileId, ProfileOrigin) {
    if let Some(existing) = tree.find_profile(anchor, identity.config_hash()) {
        let join = match profiles.get(existing).map(Profile::state) {
            Some(ProfileState::Active(_, BurstFinish::Reap { .. })) => Join::Zombie,
            Some(ProfileState::Parked) => Join::Parked,
            _ => Join::Live,
        };
        return (existing, ProfileOrigin::Existing(join));
    }
    let anchor_kind = tree.get(anchor).and_then(specter_core::Resource::kind);
    let profile = Profile::new(anchor, identity.clone(), anchor_kind);
    (profiles.attach(tree, profile), ProfileOrigin::Fresh)
}

/// Whether an attach or a mint found its Profile or founded it — read once, so no arm re-derives
/// "which Profile is this?" from state, where "no live Subs" cannot tell a first Sub from one
/// reviving a zombie and "no anchor claim" cannot tell a fresh Profile from a Pending one.
enum ProfileOrigin {
    /// Brand-new: it seeds at its anchor ([`Engine::seed_at_anchor`]), or descends to it first.
    Fresh,
    /// It already stood; the Sub joins it ([`Engine::join_profile`]).
    Existing(Join),
}

/// How a Profile that already stood takes a joining Sub ([`Engine::join_profile`]).
#[derive(Clone, Copy)]
enum Join {
    /// Its burst, descent or Idle baseline runs on.
    Live,
    /// [`ProfileState::Parked`] — anchorless, awaiting recovery: without a re-armed descent the new
    /// Sub would inherit the park and never fire, with a clean attach log.
    Parked,
    /// [`ProfileState::Active`] with [`BurstFinish::Reap`]: its last Sub left mid-burst, and the
    /// reap waits for the burst's end.
    Zombie,
}

/// Whether a live observation of the anchor's *own appearance* stands behind the anchor going live
/// — the parameter of the anchor-materialisation tail ([`Engine::seed_at_anchor`]). An attach never
/// has one (`Cold`); a mint reads it off its [`MintEntry`]; a descent's terminus off its
/// [`DescentWitness`].
///
/// Deliberately engine-internal, **not** a [`SubAttachRequest`] field: the request crosses channels
/// (config load, hot reload, IPC), and a fire-owing witness must not be claimable from the wire.
/// Payload-less: the witness names the anchor's own appearance, so the trigger derives from the
/// anchor and a witness disagreeing with its anchor is unrepresentable.
#[derive(Clone, Copy, Debug)]
pub(crate) enum SeedWitness {
    Cold,
    Appeared,
}

impl From<MintEntry> for SeedWitness {
    /// A minted Profile's anchor was seen appearing exactly when its match appeared under watch.
    fn from(entry: MintEntry) -> Self {
        match entry {
            MintEntry::Enumerated => Self::Cold,
            MintEntry::Appeared => Self::Appeared,
        }
    }
}

impl From<DescentWitness> for SeedWitness {
    /// A descent saw its anchor appear only if it saw it absent first; an absence the terminus never
    /// followed with a presence is no appearance.
    fn from(witness: DescentWitness) -> Self {
        match witness {
            DescentWitness::Appeared => Self::Appeared,
            DescentWitness::Unobserved | DescentWitness::Absent => Self::Cold,
        }
    }
}

/// The event an appearance at an anchor of `kind` stands for: the change a watch already there would
/// have reported — a file's bytes, `content`; any other's listing, `structure`.
const fn appearance(kind: ResourceKind) -> FsEvent {
    FsEvent::Changed(if matches!(kind, ResourceKind::File) {
        ClassSet::CONTENT
    } else {
        ClassSet::STRUCTURE
    })
}

/// What a target names once the attach's gate has admitted it ([`Engine::admit_attach_target`]).
pub(crate) enum AttachSite {
    /// A slot the caller holds, found live.
    Slot(ResourceId),
    /// A path the Tree can hold: an anchor's own, or a pattern's literal prefix.
    Path(TreePath),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::Input;
    use crate::output::StepOutput;
    use crate::testkit::{
        DEFAULT_EVENTS, Harness, PRESSURE, anchor_request, first_attached_sub, refused,
    };
    use crate::watch::WatchOp;
    use specter_core::testkit::{dir_snapshot, proven, single_exec_program};
    use specter_core::{
        ClassSet, EffectCompletion, EffectKey, EffectOutcome, EffectScope, FsEvent,
        ProbeCorrelation, ProbeOutcome, ProbeResponse, ProfileId, ResourceId, SpawnSpec,
        SubAttachAnchor, SubAttachRequest, SubId, SubRegistryDiff, SubtreeScan, TimerId, TimerKind,
    };
    use std::num::NonZeroU32;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    // Compile-time `Send + Sync` check on `Engine`. The bin loop parks `Engine` on its own thread;
    // `Send + Sync` is load-bearing for that.
    const _: fn() = || {
        const fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Engine>();
    };

    #[test]
    fn step_fs_event_for_unwatched_resource_diagnoses() {
        let mut engine = Engine::new();
        let out = engine.step(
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
        assert!(out.watch_ops.is_empty());
        assert!(out.probe_ops().is_empty());
        assert!(out.effects().is_empty());
    }

    #[test]
    fn step_probe_response_unknown_profile_diagnoses() {
        let mut engine = Engine::new();
        let response = ProbeResponse {
            owner: ProfileId::default(),
            correlation: ProbeCorrelation::from(0),
            outcome: ProbeOutcome::Vanished,
        };
        let out = engine.step(Input::ProbeResponse(response), Instant::now());
        let has_diagnostic = out
            .diagnostics
            .iter()
            .any(|d| matches!(d, specter_core::Diagnostic::StaleProbeResponse { .. }));
        assert!(has_diagnostic);
    }

    #[test]
    fn step_timer_expired_stale_id_diagnoses() {
        let mut engine = Engine::new();
        let out = engine.step(
            Input::TimerExpired {
                profile: ProfileId::default(),
                kind: TimerKind::Settle,
                id: TimerId::default(),
            },
            Instant::now(),
        );
        let has_diagnostic = out
            .diagnostics
            .iter()
            .any(|d| matches!(d, specter_core::Diagnostic::StaleTimer { .. }));
        assert!(has_diagnostic);
    }

    #[test]
    fn step_effect_complete_unknown_sub_diagnoses() {
        let mut engine = Engine::new();
        let out = engine.step(
            Input::EffectComplete(EffectCompletion {
                key: EffectKey::Subtree { sub: SubId::default(), profile: ProfileId::default() },
                correlation: CorrelationId::default(),
                outcome: EffectOutcome::Ok,
            }),
            Instant::now(),
        );
        let has_diagnostic = out
            .diagnostics
            .iter()
            .any(|d| matches!(d, specter_core::Diagnostic::EffectCompleteForUnknownSub { .. }));
        assert!(has_diagnostic);
    }

    #[test]
    fn step_watch_op_rejected_emits_diagnostic_for_stale_resource() {
        // Stale ResourceId or already-Unwatched resource yields a Diagnostic + no other ops.
        let mut engine = Engine::new();
        let out = engine.step(refused(ResourceId::default(), PRESSURE), Instant::now());
        assert!(out.watch_ops.is_empty());
        assert!(out.probe_ops().is_empty());
        assert!(out.effects().is_empty());
        let has_diagnostic = out.diagnostics.iter().any(|diagnostic| {
            matches!(
                diagnostic,
                specter_core::Diagnostic::WatchOpRejected { failure: PRESSURE, .. }
            )
        });
        assert!(has_diagnostic);
    }

    #[test]
    fn step_config_diff_with_empty_diff_is_noop() {
        let mut engine = Engine::new();
        let out = engine.step(Input::ConfigDiff(SubRegistryDiff::default()), Instant::now());
        assert!(out.watch_ops.is_empty());
        assert!(out.probe_ops().is_empty());
        assert!(out.effects().is_empty());
        assert!(out.diagnostics.is_empty());
    }

    /// A step's output is sealed for replay: the watches a read's commit asks for are in slot order,
    /// whatever order the commit made them in. The outer watch's read lists `a`, then `b`, whose
    /// slot the inner watch's attach made before `a`'s, and widens `b`'s watch to its own mask.
    #[test]
    fn step_output_is_sorted() {
        let mut harness = Harness::new(["/root/a/", "/root/b/"]);
        let anchor = |path: &str| SubAttachAnchor::Path(PathBuf::from(path));
        harness.attach(anchor_request("inner", anchor("/root/b")));
        harness.read("inner");
        harness.attach(SubAttachRequest {
            events: DEFAULT_EVENTS,
            ..anchor_request("outer", anchor("/root"))
        });
        let seed = harness.request("outer").clone();
        let outcome = harness.disk().probe(&seed);
        let now = harness.now();
        let mut engine = harness.into_engine();

        let response =
            ProbeResponse { owner: seed.owner(), correlation: seed.correlation(), outcome };
        let out = engine.step(Input::ProbeResponse(response), now);

        let asked: Vec<(ResourceId, Arc<Path>)> = out
            .watch_ops
            .iter()
            .map(|op| (op.resource(), engine.tree.path_of(op.resource()).expect("a live slot")))
            .collect();
        assert!(asked.is_sorted_by_key(|(resource, _)| *resource), "{asked:?}");
        let paths: Vec<&Path> = asked.iter().map(|(_, path)| path.as_ref()).collect();
        assert_eq!(paths, [Path::new("/root/b"), Path::new("/root/a")], "b's slot is the older");
    }

    #[test]
    fn next_deadline_is_none_when_no_timers() {
        let mut engine = Engine::new();
        assert!(engine.next_deadline().is_none());
    }

    /// A timer no burst holds is no deadline and never pops, early or due: the heap's reads drop it
    /// and stop at the first timer a burst holds, which pops once it is due.
    #[test]
    fn the_heap_is_read_past_the_timers_no_burst_holds() {
        let mut engine = Engine::new();
        let now = Instant::now();
        let anchor = crate::testkit::anchor_dir(&mut engine, "w");
        let (_, profile) = crate::testkit::attach(
            &mut engine,
            "w",
            specter_core::SubAttachAnchor::Resource(anchor),
            specter_core::SubtreeScan::builder().build(),
            crate::testkit::DEFAULT_EVENTS,
            crate::testkit::MAX_SETTLE,
            now,
        );
        let held = engine.next_deadline().expect("the Seed holds its deadline");
        let past = now
            .checked_sub(Duration::from_millis(1))
            .expect("test clock has room for sub-millisecond rewind");
        for at in [past, now, held] {
            let _ = engine.timers.schedule(at, ProfileId::default(), TimerKind::Settle);
        }

        assert_eq!(engine.next_deadline(), Some(held));
        assert_eq!(engine.pop_expired(now), None);
        let due = engine.pop_expired(held).expect("the deadline pops once due");
        assert_eq!((due.profile, due.kind), (profile, TimerKind::BurstDeadline));
        assert_eq!(engine.next_deadline(), None, "the stale timer at its instant dropped too");
        let _ = engine.cancel_all_probes();
    }

    #[test]
    fn pop_expired_drains_stale_entries_silently() {
        // Schedule timers for null/unknown Profiles (no Active state holds them). The validating
        // drain consumes every stale entry, but returns None — there's nothing live to fire.
        let mut engine = Engine::new();
        let now = Instant::now();
        let past = now
            .checked_sub(Duration::from_millis(1))
            .expect("test clock has room for sub-millisecond rewind");
        let _ = engine.timers.schedule(past, ProfileId::default(), TimerKind::Settle);
        let _ = engine.timers.schedule(past, ProfileId::default(), TimerKind::Settle);
        let _ = engine.timers.schedule(past, ProfileId::default(), TimerKind::Settle);

        assert_eq!(engine.pop_expired(now), None);
        assert!(engine.timers.peek_top().is_none(), "stale heads were drained");
    }

    #[test]
    fn engine_default_constructible_has_empty_state() {
        let mut engine = Engine::new();
        assert!(engine.tree.is_empty());
        assert!(engine.profiles.is_empty());
        assert!(engine.subs.is_empty());
        assert!(engine.timers.peek_top().is_none());
        assert!(engine.next_deadline().is_none());
        assert_eq!(engine.correlations.upcoming(), ProbeCorrelation::from(1));
        assert_eq!(engine.effect_correlations.upcoming(), CorrelationId::from(1));
    }

    // ===== Engine-level attach-rejection contract =====
    //
    #[test]
    fn attach_path_invalid_carries_offending_path() {
        let mut engine = Engine::new();
        let bad = std::path::PathBuf::from("./relative/with/dot");
        let request = crate::testkit::anchor_request("bad", SubAttachAnchor::Path(bad.clone()));
        let out = engine.step(Input::AttachSub(request), Instant::now());

        let saw = out.diagnostics.iter().any(|diagnostic| {
            matches!(
                diagnostic,
                specter_core::Diagnostic::AttachPathInvalid { path, .. } if &**path == bad.as_path(),
            )
        });
        assert!(saw, "AttachPathInvalid must carry the offending path");
    }

    /// End-to-end gate enforcement: a relative-path attach request rolls up no `SubId`, no Tree
    /// slots, and no Profile — only the diagnostic surfaces. Pins the contract that `attach_sub`'s
    /// `Tree::parse_attach_path` short-circuit is total: rejection produces `None` plus zero
    /// side-effects on engine state.
    #[test]
    fn attach_with_relative_path_emits_diagnostic_and_no_state() {
        let mut engine = Engine::new();
        let pre_tree_len = engine.tree.len();
        let pre_profile_count = engine.profiles.len();

        let bad = std::path::PathBuf::from("relative/path");
        let request = crate::testkit::anchor_request("rel", SubAttachAnchor::Path(bad.clone()));
        let out = engine.step(Input::AttachSub(request), Instant::now());
        let sub = first_attached_sub(&out);

        assert!(sub.is_none(), "rejected attach mints no SubId");
        assert_eq!(engine.tree.len(), pre_tree_len, "no Tree slots created");
        assert_eq!(engine.profiles.len(), pre_profile_count, "no Profile attached");
        assert!(engine.subs.is_empty(), "no Sub recorded in registry");
        assert!(out.watch_ops.is_empty(), "no watch ops emitted");
        assert!(out.probe_ops().is_empty(), "no probe ops emitted");
        assert!(out.effects().is_empty(), "no effects emitted");
        assert!(out.diagnostics.iter().any(|d| matches!(
            d,
            specter_core::Diagnostic::AttachPathInvalid { path, hint }
                if &**path == bad.as_path() && hint.contains("absolute"),
        )));
    }

    /// End-to-end counterpart for non-UTF-8 paths. The test fabricates a path with a non-UTF-8
    /// segment via `OsStr::from_bytes` and confirms the same total-rejection contract: no `SubId`,
    /// no Tree slots, no Profile.
    #[test]
    fn attach_with_non_utf8_path_emits_diagnostic_and_no_state() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::path::PathBuf;

        let bad_segment = OsStr::from_bytes(&[0xFF, 0xFE]);
        let mut path = PathBuf::from("/foo");
        path.push(bad_segment);

        let mut engine = Engine::new();
        let pre_tree_len = engine.tree.len();
        let pre_profile_count = engine.profiles.len();

        let request = crate::testkit::anchor_request("bad", SubAttachAnchor::Path(path.clone()));
        let out = engine.step(Input::AttachSub(request), Instant::now());
        let sub = first_attached_sub(&out);

        assert!(sub.is_none(), "rejected attach mints no SubId");
        assert_eq!(engine.tree.len(), pre_tree_len, "no Tree slots created");
        assert_eq!(engine.profiles.len(), pre_profile_count, "no Profile attached");
        assert!(engine.subs.is_empty(), "no Sub recorded in registry");
        assert!(out.watch_ops.is_empty(), "no watch ops emitted");
        assert!(out.probe_ops().is_empty(), "no probe ops emitted");
        assert!(out.effects().is_empty(), "no effects emitted");
        assert!(out.diagnostics.iter().any(|d| matches!(
            d,
            specter_core::Diagnostic::AttachPathInvalid { path: p, hint }
                if &**p == path.as_path() && hint.contains("non-UTF-8"),
        )));
    }

    /// A `Resource` anchor naming a dead slot is re-gated at the boundary — graceful
    /// `AttachResourceStale` + `None`, no panic, zero engine-state mutation. Symmetric with the
    /// `Path`-arm total-rejection tests above.
    #[test]
    fn attach_with_stale_resource_emits_diagnostic_and_no_state() {
        let mut engine = Engine::new();
        let pre_tree_len = engine.tree.len();
        let pre_profile_count = engine.profiles.len();

        // `slotmap::new_key_type!` never mints the default key, so `ResourceId::default()` is
        // permanently stale.
        let stale = ResourceId::default();
        let request = crate::testkit::anchor_request("stale", SubAttachAnchor::Resource(stale));
        let out = engine.step(Input::AttachSub(request), Instant::now());
        let sub = first_attached_sub(&out);

        assert!(sub.is_none(), "rejected attach mints no SubId");
        assert_eq!(engine.tree.len(), pre_tree_len, "no Tree slots created");
        assert_eq!(engine.profiles.len(), pre_profile_count, "no Profile attached");
        assert!(engine.subs.is_empty(), "no Sub recorded in registry");
        assert!(out.watch_ops.is_empty(), "no watch ops emitted");
        assert!(out.probe_ops().is_empty(), "no probe ops emitted");
        assert!(out.effects().is_empty(), "no effects emitted");

        let stale_count = out
            .diagnostics
            .iter()
            .filter(|diagnostic| {
                matches!(
                    diagnostic,
                    specter_core::Diagnostic::AttachResourceStale { resource }
                        if *resource == stale,
                )
            })
            .count();
        assert_eq!(
            stale_count, 1,
            "exactly one AttachResourceStale carrying the offending id; got {:?}",
            out.diagnostics,
        );
    }

    #[test]
    fn detach_unknown_sub_emits_dedicated_diagnostic() {
        let mut engine = Engine::new();
        let bogus = SubId::default();
        let out = engine.step(Input::DetachSub(bogus), Instant::now());

        let saw_dedicated = out.diagnostics.iter().any(|diagnostic| {
            matches!(
                diagnostic,
                specter_core::Diagnostic::DetachUnknownSub { sub } if *sub == bogus,
            )
        });
        let saw_wrong = out
            .diagnostics
            .iter()
            .any(|d| matches!(d, specter_core::Diagnostic::EffectCompleteForUnknownSub { .. }));
        assert!(saw_dedicated, "detach miss must emit DetachUnknownSub");
        assert!(!saw_wrong, "detach miss must NOT emit EffectCompleteForUnknownSub");
    }

    // ===== Zombie revival =====

    fn revival_attach_request(
        anchor: ResourceId, name: &str, settle: Duration,
    ) -> SubAttachRequest {
        SubAttachRequest {
            scan: SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
            events: ClassSet::DEFAULT_SUBTREE_ROOT,
            parameters: SubParameters {
                settle,
                spawn: SpawnSpec::new(
                    single_exec_program(std::iter::empty(), Duration::MAX),
                    EffectScope::SubtreeRoot,
                ),
            },
            ..crate::testkit::anchor_request(name, SubAttachAnchor::Resource(anchor))
        }
    }

    #[test]
    fn attach_revives_reap_pending_profile() {
        // Detach A's Sub mid-Active to flip the Active burst's directive to [`BurstFinish::Reap`],
        // then re-attach B at the same `(anchor, config_hash)`. The revival path must:
        //   - reuse A's Profile (same ProfileId),
        //   - leave the anchor's watch_demand at 1 (no double-bump),
        //   - emit no spurious Watch op for the anchor,
        //   - flip the directive back to `BurstFinish::ReturnToIdle` via `clear_deferred_reap`,
        //   - keep `anchor_claim` Held,
        //   - emit `Diagnostic::ReapPendingCancelled`,
        //   - open the burst's next window for B's settle, not the floor A left the zombie.
        let mut engine = Engine::new();
        let resource = engine.tree.ensure_root("anchor", specter_core::ResourceRole::User);
        engine.tree.set_kind(resource, specter_core::ResourceKind::Dir);
        let now = Instant::now();

        let (sub_a, profile, _) = crate::testkit::attach_request(
            &mut engine,
            revival_attach_request(resource, "A", Duration::from_millis(50)),
            now,
        );
        let watch_demand_after_attach = engine.tree.get(resource).unwrap().watch_demand();
        assert_eq!(watch_demand_after_attach, 1, "anchor watch_demand from A");

        // Detach A. Profile is Active → directive flips to `BurstFinish::Reap`; anchor watch
        // unchanged.
        let _ = engine.step(Input::DetachSub(sub_a), Instant::now());
        assert!(matches!(
            engine.profiles().get(profile).unwrap().state().burst_finish(),
            Some(BurstFinish::Reap { .. }),
        ));
        assert_eq!(engine.tree.get(resource).unwrap().watch_demand(), 1);

        // Revive with B (settle=200ms; deliberately apart from the 50ms A left the zombie).
        let (_, profile_b, attach_out) = crate::testkit::attach_request(
            &mut engine,
            revival_attach_request(resource, "B", Duration::from_millis(200)),
            now,
        );

        assert_eq!(profile_b, profile, "B reuses A's Profile");
        assert_eq!(
            engine.tree.get(resource).unwrap().watch_demand(),
            1,
            "anchor watch_demand unchanged on revival (no double-bump)",
        );
        let live = engine.profiles().get(profile).unwrap();
        assert!(
            !matches!(live.state().burst_finish(), Some(BurstFinish::Reap { .. })),
            "BurstFinish flipped back to ReturnToIdle",
        );
        assert_eq!(live.anchor_claim(), AnchorClaim::Held, "anchor_claim stays Held");
        let anchor_watch_ops: Vec<_> = attach_out
            .watch_ops
            .iter()
            .filter(|op| matches!(op, WatchOp::Watch { resource: r, .. } if *r == resource))
            .collect();
        assert!(
            anchor_watch_ops.is_empty(),
            "no spurious Watch op for the anchor on revival; got {anchor_watch_ops:?}",
        );
        assert!(
            attach_out.diagnostics.iter().any(|d| matches!(
                d,
                Diagnostic::ReapPendingCancelled { profile: p } if *p == profile,
            )),
            "ReapPendingCancelled emitted on revival",
        );
        let at = Instant::now();
        let _ = engine
            .step(Input::FsEvent { resource, event: FsEvent::Changed(ClassSet::STRUCTURE) }, at);
        let _ = crate::testkit::answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), at);
        crate::testkit::drain_due(&mut engine, at);
        let _ = crate::testkit::answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), at);
        assert_eq!(
            engine.next_deadline(),
            Some(at + Duration::from_millis(200)),
            "the revived burst's window opens for B's settle",
        );
        let _ = engine.cancel_all_probes();
    }

    #[test]
    fn finish_burst_to_idle_does_not_reap_revived_profile() {
        // After revival, the in-flight burst's lifecycle continues under the new Sub set. When the
        // probe responds and the burst ends, `finish_burst_to_idle` must NOT call `reap_profile`
        // (the revival cleared `reap_pending`).
        let mut engine = Engine::new();
        let resource = engine.tree.ensure_root("anchor", specter_core::ResourceRole::User);
        engine.tree.set_kind(resource, specter_core::ResourceKind::Dir);
        let now = Instant::now();

        let (sub_a, profile, _) = crate::testkit::attach_request(
            &mut engine,
            revival_attach_request(resource, "A", Duration::from_millis(50)),
            now,
        );
        // The Seed's read, in flight from its birth, is answered after the revival below.
        let seed_correlation =
            engine.pending_probe_for(profile).expect("a Seed's read in flight from its birth");

        let _ = engine.step(Input::DetachSub(sub_a), Instant::now());
        let (sub_b, _, _) = crate::testkit::attach_request(
            &mut engine,
            revival_attach_request(resource, "B", Duration::from_millis(50)),
            now,
        );

        // Drive the in-flight Seed-Verifying burst to a terminal Vanished.
        // `dispatch_pre_fire_vanished → lose_anchor → finish_burst_to_idle` would reap if
        // `reap_pending` were still set; the revival cleared it, so the Profile transitions to Idle
        // (anchor lost) and stays.
        let out = engine.step(
            Input::ProbeResponse(ProbeResponse {
                owner: profile,
                correlation: seed_correlation,
                outcome: ProbeOutcome::Vanished,
            }),
            now,
        );

        assert!(
            engine.profiles().get(profile).is_some(),
            "Profile alive (revival pre-empted reap)"
        );
        assert!(engine.subs().get(sub_b).is_some(), "B still attached");
        assert!(
            !out.diagnostics.iter().any(|d| matches!(
                d,
                Diagnostic::ProfileReaped { profile: p, via: _ } if *p == profile,
            )),
            "ProfileReaped must NOT emit for a revived Profile",
        );
    }

    // ===== reap_profile release-quartet permutation =====

    /// Snapshot of "claim state" after running a permutation of the release quartet. The fields are
    /// exactly the bookkeeping the four release helpers clear (per-Profile flags + per-Resource
    /// `watch_demand` counters); two runs that produce the same snapshot have produced equivalent
    /// observable effects on engine state. `StepOutput.watch_ops` is also compared by the caller
    /// because the helpers emit `Unwatch` operations whose order is part of the
    /// post-`sort_for_emission` contract.
    #[derive(Debug, Eq, PartialEq)]
    struct QuartetFinalState {
        anchor_claim: AnchorClaim,
        watch_root_parent: Option<ResourceId>,
        current_is_none: bool,
        anchor_watch_demand: u32,
        parent_watch_demand: u32,
    }

    /// Build a "materialised" Profile carrying three of the four quartet claims (anchor,
    /// `watch_root_parent`, descendants — the descent-prefix claim is mutually exclusive with anchor
    /// per the trichotomy invariant). Returns the IDs the test body needs to inspect the post-release
    /// state.
    ///
    /// The fixture uses `attach_sub` to bootstrap so every per-Resource contribution lands through
    /// the canonical `claim_watch` path rather than a hand-rolled mutation that would not exercise
    /// refcount discipline. The Dir snapshot installed onto `Profile::view` after attach gives
    /// `release_descendant_claim` something to release.
    fn build_materialised_profile_for_permutation() -> (Engine, ProfileId, ResourceId, ResourceId) {
        use compact_str::CompactString;
        use specter_core::{
            ChildEntry, DirMetadata, DirSnapshot, FsIdentity, LeafEntry, ResourceKind, ResourceRole,
        };
        use std::collections::BTreeMap;
        use std::sync::Arc;
        use std::time::UNIX_EPOCH;

        let mut engine = Engine::new();
        let parent = engine.tree.ensure_root("parent", ResourceRole::User);
        let anchor = engine
            .tree
            .ensure_child(parent, "anchor", ResourceRole::User)
            .expect("test live parent");
        engine.tree.set_kind(parent, ResourceKind::Dir);
        engine.tree.set_kind(anchor, ResourceKind::Dir);

        let request = SubAttachRequest {
            scan: SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
            parameters: SubParameters {
                settle: Duration::from_millis(50),
                spawn: SpawnSpec::new(
                    single_exec_program(std::iter::empty(), Duration::MAX),
                    EffectScope::SubtreeRoot,
                ),
            },
            ..crate::testkit::anchor_request("permtest", SubAttachAnchor::Resource(anchor))
        };
        let now = Instant::now();
        let (_, profile, out) = crate::testkit::attach_request(&mut engine, request, now);

        // Install a Dir snapshot on Profile::view so the descendant release has a snapshot to take,
        // as a walk's commit would. One child leaf gives `release_descendant_claim` a non-trivial
        // diff to apply.
        let child = engine
            .tree
            .ensure_child(anchor, "child", ResourceRole::User)
            .expect("test live parent");
        engine.tree.set_kind(child, ResourceKind::File);
        let mut entries: BTreeMap<CompactString, ChildEntry> = BTreeMap::new();
        entries.insert(
            CompactString::from("child"),
            ChildEntry::Leaf(LeafEntry::synthetic(
                specter_core::EntryKind::File,
                0,
                UNIX_EPOCH,
                FsIdentity::synthetic(0, 0),
            )),
        );
        let dir = DirSnapshot::new(
            DirMetadata::synthetic(UNIX_EPOCH, FsIdentity::synthetic(0, 0)),
            entries,
        );
        engine.profiles.get_mut(profile).expect("Profile alive").install_view_dir(Arc::new(dir));

        // Drop the auto-emitted Watch operations from attach — the permutation test only cares about
        // deltas across release calls.
        let _ = out;

        (engine, profile, anchor, parent)
    }

    /// Run the release quartet in a given index permutation and capture the post-release state.
    fn run_quartet_permutation(perm: [usize; 4]) -> QuartetFinalState {
        let (mut engine, profile, anchor, parent) = build_materialised_profile_for_permutation();
        let releases: [fn(&mut Engine, ProfileId, &mut StepOutput); 4] = [
            // The reap-shaped quartet: the descent release rides the teardown narration exactly as
            // `reap_profile` invokes it.
            |e, profile, out| e.release_descent_prefix_claim(profile, ParkNarration::Teardown, out),
            Engine::release_descendant_claim,
            Engine::release_anchor_claim,
            Engine::release_watch_root_parent_claim,
        ];
        let mut out = StepOutput::default();
        for &index in &perm {
            releases[index](&mut engine, profile, &mut out);
        }

        let final_state = QuartetFinalState {
            anchor_claim: engine
                .profiles
                .get(profile)
                .map_or(AnchorClaim::None, specter_core::Profile::anchor_claim),
            watch_root_parent: engine
                .profiles
                .get(profile)
                .and_then(specter_core::Profile::watch_root_parent),
            current_is_none: engine.profiles.get(profile).is_none_or(|p| p.view().is_none()),
            anchor_watch_demand: engine
                .tree
                .get(anchor)
                .map_or(0, specter_core::Resource::watch_demand),
            parent_watch_demand: engine
                .tree
                .get(parent)
                .map_or(0, specter_core::Resource::watch_demand),
        };
        // The attach-time Seed-Verifying probe is still armed; the release quartet never consumes
        // it. Drain before `engine` drops.
        let _ = engine.cancel_all_probes();
        final_state
    }

    /// Enumerate every permutation of `[0, 1, 2, 3]` via Heap's algorithm. 24 results.
    fn all_quartet_permutations() -> Vec<[usize; 4]> {
        fn heaps(permutation: &mut [usize; 4], count: usize, out: &mut Vec<[usize; 4]>) {
            if count == 1 {
                out.push(*permutation);
                return;
            }
            for index in 0..count {
                heaps(permutation, count - 1, out);
                if count.is_multiple_of(2) {
                    permutation.swap(index, count - 1);
                } else {
                    permutation.swap(0, count - 1);
                }
            }
        }
        let mut buf = [0_usize, 1, 2, 3];
        let mut out = Vec::with_capacity(24);
        heaps(&mut buf, 4, &mut out);
        out
    }

    /// Pin the partial-order claim in `reap_profile`'s rustdoc: every permutation of the four release
    /// helpers yields the same observable claim state. The fixture exercises three live claims
    /// (anchor + `watch_root_parent` + descendants); the fourth helper
    /// (`release_descent_prefix_claim`) no-ops on the non-Pending Profile but still occupies a
    /// position in the permutation.
    #[test]
    fn release_quartet_is_permutation_invariant() {
        let permutations = all_quartet_permutations();
        assert_eq!(permutations.len(), 24, "Heap's algorithm enumerates 4! = 24");

        let canonical = run_quartet_permutation([0, 1, 2, 3]);
        // Final state pins the helpers actually did their work: anchor released, watch_root_parent
        // released, snapshot taken, both resource watch_demand counters at zero.
        assert_eq!(canonical.anchor_claim, AnchorClaim::None);
        assert_eq!(canonical.watch_root_parent, None);
        assert!(canonical.current_is_none);
        assert_eq!(canonical.anchor_watch_demand, 0);
        assert_eq!(canonical.parent_watch_demand, 0);

        for perm in permutations {
            let observed = run_quartet_permutation(perm);
            assert_eq!(
                observed, canonical,
                "permutation {perm:?} produced state diverging from canonical [0,1,2,3]",
            );
        }
    }
}
