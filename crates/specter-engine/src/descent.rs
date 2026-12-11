//! Pending-path descent.
//!
//! Pending descent runs **outside** the Burst lifecycle. A Profile whose anchor doesn't yet exist
//! on the filesystem lives in `ProfileState::Pending(DescentState)`. The descent emits its own probes
//! correlated by the `ProbeSlot` on `DescentState` (armed at every mint, disarmed when the response
//! is consumed), advances one path component per probe response, and ends by materializing the anchor
//! — at which point the Profile transitions Pending → Idle and immediately Idle → Active(Seed) to
//! establish its baseline.
//!
//! **Why a parallel state machine?** Burst semantics don't fit:
//! - Probe target ≠ `Profile.resource` during descent (probes go to the deepest existing prefix,
//!   not the anchor).
//! - There's no Effect to fire — the Profile has no baseline yet.
//! - The window's timer (carried inside `PreFirePhase::Batching`) and the deadline are stability
//!   concerns; descent is event-driven (a `structure` change at the prefix triggers a fresh probe
//!   with no settle wait).
//! - At most one probe per Profile is outstanding: `Pending` and `Active` are mutually exclusive
//!   `ProfileState` variants (the compiler proves it); within `Pending`, an in-flight probe is
//!   exactly an armed `DescentState.probe` slot — one slot per descent, so two simultaneous descent
//!   probes are unconstructable.
//!
//! **Three entries, one machine** ([`specter_core::DescentEntry`]). Descent is entered from:
//! - **Attach time** (`materialize_path` → Pending): the requested path has scaffold segments — the
//!   anchor doesn't exist yet. Unwitnessed: no kernel signal stands behind the entry, so an anchor
//!   the entry probe finds pins silently (restart-safe doctrine).
//! - **Observed anchor loss** (`Engine::lose_anchor_to_descent`): the anchor-terminal event, a
//!   probe-`Vanished` dispatch, or a kind-mismatched response re-enters descent at
//!   `watch_root_parent` *inside the loss step itself* — "anchor lost" and "anchor doesn't yet exist"
//!   are the same state. Witnessed: the loss signal is the absence half of the appearance witness,
//!   so the terminus Seed owes a fire.
//! - **Park recovery** (`Engine::retry_anchor`): a `Parked` Profile — a probe-`Failed` terminal or
//!   a watch-rejection purge — re-enters on a parent / anchor-slot event, a sensor overflow, or an
//!   operator re-attach. Unwitnessed: the trigger can be sibling churn out of the Sub's scope (or
//!   carries no observation at all).
//!
//! **Lifecycle.**
//! 1. One of the three entries above flips the Profile to `Pending`. The deepest existing ancestor
//!    is `current_prefix`; the remaining path components await materialization (a recovery entry is
//!    the one-segment special case: prefix = the anchor's parent).
//! 2. The engine bumps `current_prefix.watch_demand` and emits a `ProbeOp::Probe` at the prefix —
//!    the wire names the awaited head segment, and the walker answers with one
//!    `lstat(prefix/segment)`.
//! 3. `dispatch_descent_probe` consumes the response. The responses also carry the descent's
//!    **appearance witness**: a probe observing the awaited segment absent (or the prefix vanished)
//!    records a standing absence observation, and a later probe finding the segment present completes
//!    the absence→presence pair: the descent witnessed the appearance
//!    ([`specter_core::DescentWitness::Appeared`]). An event writes it only as the prefix's own
//!    departure, which is that vanished prefix: an entry's event at the prefix names no segment on
//!    either backend, so sibling churn at a shared prefix can never masquerade as the anchor
//!    appearing.
//!    - `SegmentObserved { kind: Some(_) }`, a file or a directory at the anchor: materialize — set
//!      its kind, transition Pending → Idle, run the tail every anchor that goes live runs (promote
//!      to `User`, the anchor's and parent's claims, a Seed burst told the appearance when the
//!      descent's witnessed-appearance latch is set), then drop the prefix's claim. A directory short
//!      of it: advance descent one segment.
//!    - Any other `SegmentObserved` — the segment absent, a symlink or a special file, or short of
//!      the anchor anything but a directory: the prefix is healthy and the segment not there yet —
//!      record the absence observation and park awaiting the next event (an anchor's name holding a
//!      symlink or a special file says so, `PendingPathUnwatchable`; any other witnessed park
//!      narrates via `PendingPathAwaitingSegment` — the delete-then-write recovery shape).
//!    - `Vanished`: the prefix itself is gone — an absence observation for the whole remaining chain.
//!      Release the prefix's claim; rewind to the next-existing ancestor, claiming its watch; emit
//!      a fresh probe.
//!    - `Failed { errno }`: retain Pending state; emit Diagnostic; await next event.
//! 4. `on_descent_event` triggers a fresh probe (no settle) on a `structure` change at
//!    `current_prefix` — pure mechanism, no witness write. At most one descent probe is in flight,
//!    so a signal racing an outstanding probe latches a re-probe-owed debt rather than being dropped
//!    (the in-flight walk may predate the signal and so cannot witness it); the response dispatch
//!    repays the debt with a probe that postdates the signal. The prefix's own departure skips the
//!    probe whose answer it already is: `on_descent_departure` rewinds at once.

use crate::engine::SeedWitness;
use crate::output::StepOutput;
use crate::probe::DescentOutcome;
use crate::transitions::ParkNarration;
use crate::watch::{claim_watch, release_watch};
use compact_str::CompactString;
use specter_core::{
    ClassSet, ContribKey, DescentEntry, DescentRemaining, DescentState, DescentWitness, Diagnostic,
    EntryKind, FS_ROOT_SEGMENT, ProbeFailure, ProbeSlot, Profile, ProfileId, ProfileState,
    Resource, ResourceId, ResourceKind, ResourceRole, TreePath,
};
use std::time::Instant;

/// Retry ceiling for a *signal-bearing* descent probe (one emitted by
/// [`crate::Engine::try_emit_descent_probe`] — a prefix-event / overflow re-trigger or a raced-signal
/// repay). When such a probe fails for want of a resource ([`ProbeFailure::Pressure`]), the descent
/// re-latches a fresh postdating probe up to this many times before giving up loudly
/// ([`Diagnostic::PendingPathRetriesExhausted`]) and parking for a future event. The bound closes
/// the micro-blip wedge (a one-shot EMFILE losing the awaited segment's creation) without letting a
/// persistently-failing prefix spin a tight re-probe loop; sustained kernel-resource pressure is a
/// walk-policy concern, not the engine's. See [`specter_core::DescentState::signal_retries`].
const SIGNAL_PROBE_RETRY_BUDGET: u8 = 3;

/// Result of `Engine::materialize_path`, and what an attach resolves its anchor to. Either the anchor
/// is live (proceed with the normal immediate Seed-burst flow) or the deepest disk-observed prefix
/// is an ancestor (descent registers; remaining components are tracked).
pub(crate) enum MaterializeResult {
    /// The anchor is live: every segment of its path is disk-observed and the leaf `User`-rooted,
    /// or it is a slot the caller holds ([`specter_core::SubAttachAnchor::Resource`]).
    Materialized(ResourceId),
    /// Descent is needed: `anchor` is the path's leaf slot, `prefix` the deepest disk-observed
    /// ancestor, and `remaining` the segments below it; the engine registers `DescentState` keyed
    /// by the Profile's id once it's been minted.
    Pending { anchor: ResourceId, prefix: ResourceId, remaining: DescentRemaining },
}

impl MaterializeResult {
    /// The anchor's slot, materialised or scaffolded.
    pub(crate) const fn anchor(&self) -> ResourceId {
        match self {
            Self::Materialized(anchor) | Self::Pending { anchor, .. } => *anchor,
        }
    }
}

impl crate::Engine {
    /// Walk a validated [`TreePath`] into the Tree. The leaf is created with `ResourceRole::User`;
    /// non-leaf components are `ResourceRole::DescentScaffold` if freshly created (the existing
    /// `ensure_root` / `ensure_child` preserve existing roles, so an already-User parent stays User).
    ///
    /// Returns `Materialized` iff every segment is **disk-observed** (the whole path is live on
    /// disk). Otherwise returns `Pending` with the deepest disk-observed ancestor as `prefix` and
    /// the remaining components as the descent path.
    ///
    /// "Deepest disk-observed ancestor" is the end of the run of slots from the FS-root down that
    /// each report [`Resource::is_disk_observed`] — classified by a real observation, or watched by
    /// a live claimant. **Tree-side existence is not enough**: `ensure_path` (below, and at every
    /// prior attach) eagerly mints the whole path, anchor included, and a parked Profile's leftover
    /// chain is a run of such never-observed slots that exist in the Tree without existing on disk.
    /// Counting those as pre-existing would short-circuit the descent and emit kernel `Watch`es for
    /// disk-absent paths plus a doomed cold Seed; the disk-honest predicate descends instead. The
    /// FS-root is observed by axiom — the kernel always `lstat`s `/` — so every absolute attach has
    /// a prefix. Role plays no part in this decision: a `User` peer anchor or a `WatchRootParent`
    /// counts only when it carries a real observation or watch; a never-observed scaffold never does.
    pub(crate) fn materialize_path(&mut self, path: &TreePath) -> MaterializeResult {
        // FS-root bootstrap. Unconditional: `ensure_root` is idempotent (returns the existing slot
        // if a root at `/` already exists). The role is `DescentScaffold` on first creation; if a
        // prior `User` attach at `/` already promoted the slot, the preserve-existing-role contract
        // leaves it alone. Bootstrapping unconditionally guarantees every Profile's rewind chain
        // terminates at this `/` slot — the kernel always `lstat`s `/` successfully on Unix, so a
        // `Vanished` response from a `/` probe is impossible, making cascading parent destruction
        // (`rm -rf /a/b/c/d`) recoverable: the descent stays Pending at `/` waiting for the cascade's
        // bottom segment to reappear.
        let mut prefix = self.tree.ensure_root(FS_ROOT_SEGMENT, ResourceRole::DescentScaffold);

        // The prefix stops at the first segment not observed, whatever lies below it: observation
        // flows strictly downward through a chain, but a mid-chain slot whose kind was cleared since
        // (a symlink or a special file took its name) can leave a deeper observed slot stranded
        // behind it — re-descending through the gap re-observes it, which is the disk-honest choice.
        let mut below = path.segments();
        while let [segment, rest @ ..] = below
            && let Some(child) = self.tree.find(Some(prefix), segment)
            && self.tree.get(child).is_some_and(Resource::is_disk_observed)
        {
            (prefix, below) = (child, rest);
        }

        let anchor = self.tree.ensure_path(path, ResourceRole::User);
        match DescentRemaining::from_vec(below.to_vec()) {
            None => MaterializeResult::Materialized(anchor),
            Some(remaining) => MaterializeResult::Pending { anchor, prefix, remaining },
        }
    }

    /// Enter `ProfileState::Pending` against `prefix` with `remaining` path components
    /// (single-component segments, anchor last). Flips the Profile to `Pending`, its probe slot armed
    /// with a fresh correlation, bumps the prefix's `STRUCTURE` `watch_demand` contribution, and
    /// emits the descent probe — the Idle → Pending entry sequence as a single helper.
    ///
    /// `entry` is why it begins, which sets the witness latch's birth value ([`DescentState::new`]).
    /// After entry the latch moves only on the descent's own probe observations
    /// ([`DescentState::note_observed_absent`] / [`DescentState::note_observed_present`]) and its
    /// prefix's departure, which is one ([`Self::on_descent_departure`]).
    ///
    /// **Ordering: state-flip → `claim_watch` → emit.** The `Pending` state is constructed with its
    /// probe slot armed by the correlation minted for it — phase-without-correlation cannot exist —
    /// and the emission runs last because the choke reads the correlation back off that slot. The
    /// claim's place between them is free: the contribution is attributed by its explicit
    /// [`ContribKey`], not by the Profile's state.
    ///
    /// **Pre-conditions.** Profile must be `Parked` for a park's descent and `Idle` for any other
    /// (an attach's, or a loss's once finalized), and must not hold the anchor claim — a claim-Held
    /// Profile entering descent would breach the reap trichotomy and `materialize_anchor`'s
    /// precondition at the terminus (the recovery arms select on `Parked`, whose coherence assert
    /// pins `AnchorClaim::None`, so the claim assert below is the tripwire for a future mis-routed
    /// caller). The debug assertions catch both. ("No in-flight probe" is implied, not separately
    /// asserted: neither `Idle` nor `Parked` carries a `DescentState`, so the Profile structurally
    /// has no probe slot.)
    ///
    /// **Recovery-overlap invariant.** When called from `retry_anchor`, the Profile already holds a
    /// `+1 STRUCTURE` contribution on the parent via `Profile.watch_root_parent` (set at the original
    /// anchor materialization, never cleared on anchor loss). This helper bumps `+1 STRUCTURE` again
    /// on the same resource, giving `+2`. At re-materialization the descent contribution is subbed
    /// and the `watch_root_parent` contribution persists — [`Self::install_watch_root_parent_claim`]
    /// is idempotent on the recovery path (it short-circuits when the cache already names the
    /// parent).
    pub(crate) fn enter_descent(
        &mut self, id: ProfileId, prefix: ResourceId, remaining: DescentRemaining,
        entry: DescentEntry, out: &mut StepOutput,
    ) {
        debug_assert!(
            self.profiles.get(id).is_some_and(|profile| matches!(
                (entry, profile.state()),
                (DescentEntry::Park, ProfileState::Parked)
                    | (DescentEntry::Attach | DescentEntry::Loss, ProfileState::Idle)
            )),
            "enter_descent: a park's descent begins Parked, any other Idle \
             (entry = {entry:?}, profile = {id:?})",
        );
        debug_assert!(
            self.profiles.get(id).is_some_and(|profile| matches!(
                profile.anchor_claim(),
                specter_core::AnchorClaim::None
            )),
            "enter_descent: a claim-Held Profile must never enter \
             descent — Pending ∧ Held breaches the reap trichotomy and the \
             terminus' materialize_anchor precondition (profile = {id:?})",
        );

        // State-flip Idle/Parked → Pending, constructed armed.
        //
        // Liveness needs no separate guard. The entry `debug_assert` carries the precondition in
        // dev/CI; in release the construct-armed slot enforces liveness structurally — on the
        // (synchronously unreachable) stale id `transition_state` no-ops and drops the constructed
        // `Pending`, whose armed `ProbeSlot` trips its `Drop` guard loudly in every build, naming
        // the orphaned correlation. The discard *is* the enforcement.
        self.profiles.transition_state(
            id,
            ProfileState::Pending(DescentState::new(
                prefix,
                remaining,
                ProbeSlot::armed(self.correlations.next()),
                entry,
            )),
        );

        claim_watch(
            &mut self.tree,
            prefix,
            ContribKey::DescentPrefix(id),
            ClassSet::STRUCTURE,
            out,
        );

        // The choke reads the correlation back off the Pending descent slot and resolves the prefix
        // target off state.
        self.emit_owner_probe(id, out);
    }

    /// Fan a typed descent response out to its terminal helper — symmetric with
    /// [`Self::dispatch_pre_fire`], total over the three [`DescentOutcome`] variants. The illegal
    /// `AnchorOk` / `SubtreeProven` shapes were already rejected by the `DescentOutcome::try_from`
    /// parse at the demux seam, so they never reach here. The prefix's departure dispatches its
    /// `Vanished` here too ([`Self::on_descent_departure`]).
    ///
    /// **Re-probe-owed repay.** After the arm runs, this is the single point that repays any debt
    /// owed — whether latched by a signal that raced the just-consumed probe (a prefix event or
    /// overflow — see [`Self::on_descent_event`]) or re-latched by the failure arm's bounded retry
    /// (a signal-bearing probe that failed for want of a resource — see
    /// [`Self::dispatch_descent_failed`]). The arm has one of three shapes, and the repay reads
    /// correctly against all of them:
    /// - **re-armed inline** (advance / rewind): a fresh probe is already in flight and postdates
    ///   the latched signal, so `try_emit_descent_probe` declines on the in-flight gate — debt
    ///   consumed, no second probe.
    /// - **parked / retained** (segment absent / `Failed`): no probe in flight, so the repay emits
    ///   the owed postdating probe. A `Failed` arm may have re-latched the debt itself (the bounded
    ///   signal-bearing retry), in which case the emitted probe carries the retry forward.
    /// - **terminal / abandoned** (materialized anchor / root-prefix `Vanished`): the descent is
    ///   gone, and the debt died with the state (the Seed's `WholeSubtree` probe postdates
    ///   everything; an abandoned descent must not re-probe).
    ///
    /// The walker-contract-violation arm (`dispatch_descent_violation`) bypasses this hook by
    /// construction — it is dispatched directly from `on_probe_response`, never through here, so a
    /// buggy walker is never auto-re-probed into a tight loop.
    pub(crate) fn dispatch_descent(
        &mut self, owner: ProfileId, outcome: DescentOutcome, now: Instant, out: &mut StepOutput,
    ) {
        match outcome {
            DescentOutcome::SegmentObserved { kind } => {
                self.dispatch_descent_ok(owner, kind, now, out);
            }
            DescentOutcome::Vanished => self.dispatch_descent_vanished(owner, out),
            DescentOutcome::Failed(failure) => self.dispatch_descent_failed(owner, failure, out),
        }

        // Repay the epoch debt. `take_reprobe_owed` clears it unconditionally (a re-armed arm drops
        // the debt without a redundant probe); `try_emit_descent_probe` then emits only when no probe
        // is in flight, and never re-latches, so the repay converges in one probe per latched window.
        // A gone descent (terminal / abandoned) yields `None` here and owes nothing.
        if let Some(descent) = self.profiles.get_mut(owner).and_then(Profile::descent_state_mut)
            && descent.take_reprobe_owed()
        {
            self.try_emit_descent_probe(owner, out);
        }
    }

    /// Recover a descent from a walker-contract violation — a `Descent` probe whose payload resolved
    /// to an `AnchorOk` / `SubtreeProven` proof the route cannot accept (descent never queries an
    /// anchor's `lstat` shape or a subtree proof). The typed [`DescentOutcome`] parse rejected the
    /// payload at the demux seam; this **abandons** the descent prefix.
    ///
    /// `debug_assert!` in dev/CI (a production walker never emits this shape), then in release emits
    /// [`Diagnostic::WalkerContractViolated`] and routes through
    /// [`Self::release_descent_prefix_claim`] — the abandon terminal (the same release path the
    /// root-prefix `dispatch_descent_vanished` branch uses), **not** `dispatch_descent_vanished`
    /// itself: that rewinds to the parent and re-arms a fresh probe, which against a
    /// persistently-buggy walker is a tight re-probe loop. Abandoning parks the Profile loudly
    /// (recovery via the park's own doors — overflow, re-attach — and self-healing on a fresh
    /// descent). The probe slot was disarmed by `take_owner_probe` before dispatch and the descent
    /// state is unflipped at entry, so the release helper's preconditions hold.
    pub(crate) fn dispatch_descent_violation(&mut self, owner: ProfileId, out: &mut StepOutput) {
        debug_assert!(
            false,
            "walker contract violated: a Descent probe received a non-enumeration \
             outcome (AnchorOk | SubtreeProven) — descent never queries an anchor \
             shape (owner = {owner:?})",
        );
        out.diagnostics.push(Diagnostic::WalkerContractViolated { owner });
        self.release_descent_prefix_claim(owner, ParkNarration::Operational, out);
    }

    /// Dispatch a successful descent response. The walker honoured the `Descent` request shape and
    /// answered the structural question about the awaited head segment with one
    /// `lstat(prefix/segment)`; this routine either advances descent one level, materializes the
    /// anchor, or awaits the next event.
    ///
    /// **The answer is always about the current head.** The wire carried the head segment at
    /// emission, and the head is frozen for the armed slot's lifetime — every head mutation (advance
    /// / rewind) re-arms with a freshly minted correlation, so a response that passed the correlation
    /// gate in `on_probe_response` cannot be an answer about a different segment. `DescentRemaining`
    /// is non-empty by type invariant, so there is no defensive empty-arm recovery path and no
    /// corresponding `Diagnostic` variants.
    ///
    /// **Caller (`on_probe_response`).** The descent probe slot was disarmed (consume-once) before
    /// dispatch; the advance / rewind branches re-arm it with a freshly-minted correlation.
    pub(crate) fn dispatch_descent_ok(
        &mut self, owner: ProfileId, observed: Option<EntryKind>, now: Instant,
        out: &mut StepOutput,
    ) {
        // Loud entry: the probe gate proved `Pending` and the consume-once disarm leaves the variant
        // intact, so a `None` is a state-machine breach — a silent skip would drop the response's
        // advance / materialize / park and wedge the descent.
        let Some(descent) = self.profiles.get_mut(owner).and_then(Profile::descent_state_mut)
        else {
            unreachable!(
                "dispatch_descent_ok: owner {owner:?} not in descent at \
                 dispatch entry — on_probe_response's probe gate proved Pending"
            );
        };
        // A successful observation is a terminal fate for any outstanding signal-bearing probe —
        // the signal's effect is now seen (present, still-absent, or, on the rewind path, the prefix
        // moved). Release the bounded-retry budget so a later signal earns a fresh one; the forward
        // advance / rewind probes emitted below are non-signal-bearing and must not inherit a marker.
        descent.clear_signal_probe();
        let prefix = descent.current_prefix();
        let is_terminal = descent.remaining_segments().is_terminal();

        // A descent ends only on what a watch is put on, and goes on only through a directory: any
        // other segment is one not there yet. Advanced onto, it would rewind at its next walk; a
        // symlink or a special file taken for the anchor would read as gone at its first.
        let kind = match observed.map(ResourceKind::try_from) {
            Some(Ok(kind)) if is_terminal || kind == ResourceKind::Dir => kind,
            found => {
                // Not there yet under a healthy prefix: record the absence observation — the standing
                // half of the appearance witness a later found-response completes — with what holds
                // the anchor's own name where no watch is put on it, then await the next event. That
                // holder says so (`PendingPathUnwatchable`); otherwise a witnessed descent narrates
                // the park: post-loss recovery flows through here when the replacement hasn't landed
                // yet (delete-then-write saves), and a silent park would read as the recovery
                // vanishing in a debug tail. Unwitnessed descents skip the narration — parking is
                // their steady state.
                let unwatchable = match found {
                    Some(Err(kind)) if is_terminal => Some(kind),
                    _ => None,
                };
                descent.note_observed_absent(unwatchable);
                let segment = descent.remaining_segments().head();
                match unwatchable {
                    Some(kind) => {
                        out.diagnostics.push(Diagnostic::PendingPathUnwatchable {
                            profile: owner,
                            prefix,
                            segment: segment.clone(),
                            kind,
                        });
                    }
                    None if descent.witness() == DescentWitness::Appeared => {
                        out.diagnostics.push(Diagnostic::PendingPathAwaitingSegment {
                            profile: owner,
                            prefix,
                            segment: segment.clone(),
                        });
                    }
                    None => {}
                }
                return;
            }
        };

        // The awaited segment is present. Under a standing absence observation this completes the
        // absence→presence appearance witness — latched here, before the terminal arm reads it for
        // the cold/triggered Seed split (the intermediate arm carries it forward unchanged).
        descent.note_observed_present();

        // The next segment's slot: the one the Tree holds, its role as it stands, or a fresh
        // `DescentScaffold` (the terminal arm may promote it to `User` via `promote_scaffold`).
        let segment = descent.remaining_segments().head();
        let child = self
            .tree
            .ensure_child(prefix, segment, ResourceRole::DescentScaffold)
            .expect("descent prefix held alive by the DescentPrefix contribution");
        self.tree.set_kind(child, kind);

        if is_terminal {
            // Terminal: materialise the anchor. The helper flips the Profile out of `Pending`, seeds
            // it through the tail an immediate attach runs (the anchor's and parent's claims, then
            // the Seed), and releases the prefix's descent claim last.
            self.materialize_profile_anchor(owner, prefix, child, kind, now, out);
            return;
        }

        // Advance one segment: the descent stands on `child` and awaits the next, its head consumed
        // and its slot — disarmed before the response was routed here — armed again; the prefix's
        // claim moves with it.
        descent.advance_to(child);
        descent.remaining_segments_mut().advance();
        descent.arm_probe(self.correlations.next());

        let key = ContribKey::DescentPrefix(owner);
        release_watch(&mut self.tree, prefix, key, out);
        claim_watch(&mut self.tree, child, key, ClassSet::STRUCTURE, out);

        // The choke reads the correlation back off the descent slot and resolves the (just-advanced)
        // prefix target off state.
        self.emit_owner_probe(owner, out);
    }

    /// The descent's terminus: the awaited anchor is on disk, so the Profile leaves `Pending` and
    /// seeds at it. Sole call site is [`Self::dispatch_descent_ok`]'s terminal arm — the descent
    /// has just resolved its last remaining segment as `anchor`.
    ///
    /// Sequence:
    /// 1. Read the descent's entry and its witness latch — before step 2's `Pending → Idle` flip
    ///    destroys the [`DescentState`] carrying them (the descent's probe slot is already disarmed
    ///    at this depth, so the drop is tripwire-safe). The latch is the tail's [`SeedWitness`]: a
    ///    witnessed descent owes its terminus Seed the appearance; an unwitnessed one (every segment
    ///    found on first observation — no absence half was ever observed) stays cold:
    ///    attach-over-existing pins silently, the restart-safe doctrine.
    /// 2. Transition the Profile via [`specter_core::Profile::materialize_anchor`] — atomic `Pending
    ///    → Idle`, kind pin.
    /// 3. Narrate [`Diagnostic::PendingPathMaterialized`] before the Seed, so the stream says the
    ///    anchor live before its baseline.
    /// 4. Seed at the anchor ([`Self::seed_at_anchor`]): its claim and its parent's, then the Seed
    ///    — the tail an immediate attach runs too.
    /// 5. Release the descent's prefix claim, last. At the terminus the prefix is the anchor's
    ///    parent, so the parent claim the tail just installed takes the slot over before the descent
    ///    lets go — make before break: the slot's contributions go `{descent} → {descent, parent} →
    ///    {parent}`, and its kernel watch is neither closed and reopened nor narrowed and widened.
    ///    The release reads no Profile state (a contribution is attributed by its explicit
    ///    [`ContribKey`]), so its place after the Seed has started is free.
    fn materialize_profile_anchor(
        &mut self, id: ProfileId, prefix: ResourceId, anchor: ResourceId, kind: ResourceKind,
        now: Instant, out: &mut StepOutput,
    ) {
        // Loud read: `dispatch_descent_ok`'s found-segment latch just proved the owner in descent
        // and only Tree writes intervened, so a `None` is a state-machine breach — a silent
        // unwitnessed degrade here would turn an owed first fire into a quiet pin, the worst failure
        // shape this terminus can produce. Same discipline as the dispatch family's entry
        // resolutions.
        let Some(descent) = self.descent_state(id) else {
            unreachable!(
                "materialize_profile_anchor: owner {id:?} not in descent \
                 at the terminus — dispatch_descent_ok proved it"
            );
        };
        let (entry, witness) = (descent.entry(), descent.witness());

        // Through the ProfileMap chokepoint: the bundled `Pending → (Idle, classified)` write is a
        // carrier-count edge (`Pending` counted, `Idle` not) the wrapper reconciles.
        self.profiles.materialize_anchor(id, kind);

        // Profile.resource was assigned to the anchor's slot at attach time; the materialised slot's
        // id should match by construction.
        debug_assert!(
            self.profiles.get(id).is_some_and(|profile| profile.resource() == anchor),
            "descent anchor materialization: Profile.resource diverges from descent anchor",
        );

        out.diagnostics.push(Diagnostic::PendingPathMaterialized {
            profile: id,
            anchor,
            entry,
            witness,
        });

        self.seed_at_anchor(id, SeedWitness::from(witness), now, out);

        release_watch(&mut self.tree, prefix, ContribKey::DescentPrefix(id), out);
    }

    /// **Rewind chain depth.** A `Vanished` response on a rewound prefix triggers a further rewind
    /// via the same path. The chain depth is bounded by the tree-distance from the original prefix
    /// to its ultimate ancestor — at most one rewind cycle per ancestor level. Each rewind step
    /// **adds** a `+1 STRUCTURE` `watch_demand` on the new prefix; in production the chain
    /// auto-extends watches up the ancestor chain until it reaches a still-present ancestor, whose
    /// probe returns `Ok` and routes to `dispatch_descent_ok`'s "next segment not yet present; await
    /// next event" branch.
    ///
    /// **Branch reachability post-bootstrap.** With the unconditional FS-root bootstrap in
    /// [`Self::materialize_path`], every descent's rewind chain terminates at the FS-root slot `/`.
    /// The kernel always `lstat`s `/` successfully on Unix, so a `Vanished` response from a `/` probe
    /// is impossible — meaning the abandon below is structurally unreachable in production. A cascade
    /// like `rm -rf /a/b/c/d` with anchor at `/d` rewinds through `/c`, `/b`, `/a`, `/` and
    /// terminates on `/`'s `Ok` rather than reaching it; the descent stays Pending at `/` waiting
    /// for the cascade's bottom segment to reappear, which makes cascading parent destruction
    /// auto-recoverable. The abandon is retained as defense-in-depth against kernel anomalies (e.g.,
    /// a chrooted environment where `/` is somehow inaccessible) and to keep the recursion
    /// well-typed; tests must construct the state directly to exercise it.
    ///
    /// For an `N`-level cascade with a Profile anchored at the leaf, the engine emits up to `N`
    /// rewind cycles per Pending Profile (one Watch + one descent probe per cycle), an accepted cost.
    /// Rewinds descent to the next-existing ancestor of `prefix`.
    pub(crate) fn dispatch_descent_vanished(&mut self, owner: ProfileId, out: &mut StepOutput) {
        // Loud entry: the probe gate proved `Pending` and the consume-once disarm leaves the variant
        // intact, so a `None` is a state-machine breach — a silent skip would drop the rewind and
        // wedge the descent.
        let Some(descent) = self.profiles.get_mut(owner).and_then(Profile::descent_state_mut)
        else {
            unreachable!(
                "dispatch_descent_vanished: owner {owner:?} not in descent at \
                 dispatch entry — its caller proved it Pending: the probe gate, or a departure's carriers"
            );
        };
        // The prefix itself is gone, so a fortiori the anchor's path is incomplete — a first-hand
        // absence observation (a path cannot complete through a vanished directory). Recording it
        // here makes the eventual re-completion a witnessed appearance: an ancestor deleted and
        // recreated under a parked attach is a genuine delete-then-recreate of the anchor's path,
        // not an attach-over-existing. Moot on the root-prefix arm below (the release helper tears
        // the descent down), so the uniform entry write costs nothing there.
        descent.note_observed_absent(None);
        // Observing the prefix vanished is a terminal fate for any outstanding signal-bearing probe:
        // the signal's effect is seen and the descent rewinds. Release the bounded-retry budget so
        // the rewind probe (non-signal-bearing) starts unmarked and a later signal re-budgets.
        descent.clear_signal_probe();
        let prefix = descent.current_prefix();

        out.diagnostics.push(Diagnostic::PendingPathProbeVanished { profile: owner, prefix });

        let Some((parent, name)) = self.tree.parent(prefix).zip(self.tree.name(prefix)) else {
            // Root prefix vanished — no rewind target. Delegate to the release helper (the park,
            // then the prefix claim's release). Its preconditions hold here: the descent probe slot
            // was disarmed by `on_probe_response` before dispatch (cancel-first contract) and descent
            // state is unflipped at entry.
            //
            // The Profile parks loudly without a usable descent path — recovery via the park's own
            // doors (overflow, re-attach) or operator action.
            self.release_descent_prefix_claim(owner, ParkNarration::Operational, out);
            return;
        };

        // Rewind: the descent stands on `parent` and awaits the vanished prefix's own segment again,
        // prepended onto what it still awaits below it.
        descent.advance_to(parent);
        descent.remaining_segments_mut().prepend(CompactString::from(name));
        descent.arm_probe(self.correlations.next());

        let key = ContribKey::DescentPrefix(owner);
        release_watch(&mut self.tree, prefix, key, out);
        claim_watch(&mut self.tree, parent, key, ClassSet::STRUCTURE, out);

        // The choke reads the correlation back off the descent slot and resolves the (rewound) parent
        // target off state.
        self.emit_owner_probe(owner, out);
    }

    /// Failed response handler. The descent always retains in-descent state; the fork is over the
    /// failure class crossed with whether the failed probe was *signal-bearing* (the marker on
    /// [`DescentState`], read here after the consume-once disarm left the variant intact):
    ///
    /// - **[`ProbeFailure::Pressure`] of a signal-bearing probe, budget remaining** — re-latch
    ///   `reprobe_owed` and spend one unit. The repay hook in [`Self::dispatch_descent`] then emits
    ///   a fresh postdating probe. This is the bounded re-latch that keeps a one-shot EMFILE blip
    ///   from permanently dropping the awaited segment's own creation event.
    /// - **[`ProbeFailure::Pressure`] of a signal-bearing probe, budget spent** — give up loudly
    ///   ([`Diagnostic::PendingPathRetriesExhausted`]) and clear the marker so a *future* prefix
    ///   event / overflow earns a fresh budget. The descent stays Pending, recovering on the next
    ///   event rather than spinning.
    /// - **Everything else** — a [`ProbeFailure::Denied`] (path-fatal `EACCES`-class — descent cannot
    ///   fix it), or a [`ProbeFailure::Pressure`] of a *non*-signal-bearing probe (the descent-entry
    ///   / forward-advance / rewind probes re-trigger through their own channels). Narrate
    ///   [`Diagnostic::PendingPathProbeFailed`] and await the next event, the long-standing posture.
    ///   A signal-bearing probe that hit a path-fatal `Denied` fate also clears its marker (it will
    ///   not retry) so a later event re-budgets.
    pub(crate) fn dispatch_descent_failed(
        &mut self, owner: ProfileId, failure: ProbeFailure, out: &mut StepOutput,
    ) {
        // Loud entry: the probe gate proved `Pending` and the consume-once disarm leaves the variant
        // intact, so a `None` is a state-machine breach — a silent skip would swallow the failure
        // diagnostic.
        let Some(descent) = self.profiles.get_mut(owner).and_then(Profile::descent_state_mut)
        else {
            unreachable!(
                "dispatch_descent_failed: owner {owner:?} not in descent at \
                 dispatch entry — on_probe_response's probe gate proved Pending"
            );
        };
        let prefix = descent.current_prefix();

        match (failure, descent.signal_retries()) {
            (ProbeFailure::Pressure { .. }, Some(spent)) if spent < SIGNAL_PROBE_RETRY_BUDGET => {
                // Signal-bearing, with budget left: re-latch the postdating probe (emitted by the
                // repay hook) and spend one unit. Silent — a self-healing blip should not log; the
                // terminal arm narrates only when the chain actually gives up.
                descent.note_reprobe_owed();
                descent.bump_signal_retry();
            }
            (ProbeFailure::Pressure { errno }, Some(spent)) => {
                // Budget spent: the signal-driven observation could not be made across the bounded
                // retries. Give up loudly and clear the marker so a future event starts fresh.
                descent.clear_signal_probe();
                out.diagnostics.push(Diagnostic::PendingPathRetriesExhausted {
                    profile: owner,
                    prefix,
                    retries: spent,
                    errno,
                });
            }
            _ => {
                // Denied (path-fatal), or Pressure on a probe that bears no signal: retain Pending,
                // narrate, await the next event. A signal-bearing probe's marker clears at this fate,
                // which it will not retry, so a later signal re-budgets.
                descent.clear_signal_probe();
                out.diagnostics.push(Diagnostic::PendingPathProbeFailed {
                    profile: owner,
                    prefix,
                    failure,
                });
            }
        }
    }

    /// Emit a fresh descent probe at the current prefix iff the descent is live and idle — the
    /// descent's probe-launch mechanism, shared by the event handler ([`Self::on_descent_event`])
    /// and the re-probe-owed repay ([`Self::dispatch_descent`]'s hook). Returns `true` iff it
    /// minted + armed + emitted, `false` when it declined: the Profile is no longer descending
    /// (liveness gate), or a probe is already in flight (at most one descent probe per owner). No
    /// settle wait — descent is event-driven.
    ///
    /// **Marks the emitted probe signal-bearing.** This is the single choke for the two probes that
    /// are the sole observer of a structural signal which will not re-arrive — the prefix-event /
    /// overflow re-trigger and the raced-signal repay — so a successful emission flags the descent's
    /// signal-bearing retry budget ([`DescentState::mark_signal_probe`]). The probe's failure for
    /// want of a resource then re-latches a bounded retry rather than wedging the descent on a lost
    /// one-shot signal (see [`Self::dispatch_descent_failed`]). Marking is idempotent on the budget:
    /// a repay re-emission mid-chain preserves the count.
    ///
    /// **No `reprobe_owed` side effect.** It neither sets nor consumes the `reprobe_owed` debt. That
    /// keeps the repay hook safe to call after a dispatch arm already re-armed inline (advance /
    /// rewind): `try_emit` simply declines on the in-flight gate without re-latching against that
    /// arm's own postdating probe (and so never marks it signal-bearing — an advance / rewind probe
    /// re-triggers through its own channel), so the debt the hook just consumed cannot resurrect
    /// into a spurious extra probe. Latching lives solely in `on_descent_event`'s miss branch.
    fn try_emit_descent_probe(&mut self, owner: ProfileId, out: &mut StepOutput) -> bool {
        // In-flight gate: one probe per owner. A probe already out covers the current prefix; the
        // caller decides what to do with the decline — `on_descent_event` latches the debt, the repay
        // hook leaves it to that probe (which postdates the signal).
        if self.pending_probe_for(owner).is_some() {
            return false;
        }
        // Liveness gate: an owner no longer descending has nothing to probe (a benign post-transition
        // race on the event path; a materialized / abandoned descent on the repay path).
        let Some(descent) = self.profiles.get_mut(owner).and_then(Profile::descent_state_mut)
        else {
            return false;
        };
        descent.arm_probe(self.correlations.next());
        // The probe this choke emits is the only observer of an unrepeatable signal; flag it so a
        // failure for want of a resource re-latches a bounded retry instead of dropping the signal.
        descent.mark_signal_probe();
        // The choke reads the correlation back off the descent slot and resolves the prefix target
        // off state.
        self.emit_owner_probe(owner, out);
        true
    }

    /// Handler for a signal reaching a descent's `current_prefix`: a `structure` change at the prefix
    /// (routed from `on_fs_event`) or a sensor overflow (`on_sensor_overflow`'s Pending arm calls
    /// this directly). Tries to emit a fresh probe; if one is already in flight, latches the
    /// re-probe-owed debt instead of dropping the signal.
    ///
    /// **Why latch, not drop.** "In flight" at the engine means only that the response is unprocessed
    /// — the walk behind it may have completed *before* this signal, so its response cannot witness
    /// this signal's change. Dropping the signal there wedges the descent: a stale pre-signal
    /// response parks it, and the signal (often the awaited segment's own creation, or an edge the
    /// kernel lost to the overflow window) never re-arrives. The latch defers the re-probe to the
    /// response dispatch ([`Self::dispatch_descent`]'s repay hook), which emits a probe that
    /// postdates the signal. See [`specter_core::DescentState`]'s `reprobe_owed` field doc.
    ///
    /// **Pure mechanism — no witness write.** A directory event at the prefix names no segment on
    /// either backend, so it cannot distinguish the awaited segment appearing from sibling churn
    /// entirely outside the Sub's scope — a daemon whose attach path crosses a busy directory
    /// (`/tmp`, `/var/log`, a shared tempdir) sees such churn constantly. The appearance witness
    /// lives in the probe observations themselves ([`Self::dispatch_descent_ok`] /
    /// [`Self::dispatch_descent_vanished`]): an absent-then-present pair witnesses the appearance;
    /// a response that finds every segment on first observation leaves the terminus cold. The probe
    /// this handler triggers is how an appearance gets observed at all — the event's only role. An
    /// overflow likewise proves events were dropped, not that the awaited segment appeared; the
    /// re-probe reads the post-overflow tree and its observations carry whatever witness is due.
    pub(crate) fn on_descent_event(&mut self, owner: ProfileId, out: &mut StepOutput) {
        if self.try_emit_descent_probe(owner, out) {
            return;
        }
        // The probe didn't launch. The liveness gate is one decline cause; the other — the only one
        // possible while the descent is still live — is an in-flight probe whose walk may predate
        // this signal. Latch the debt there; a gone descent (terminal / abandoned) owes nothing.
        if let Some(descent) = self.profiles.get_mut(owner).and_then(Profile::descent_state_mut) {
            descent.note_reprobe_owed();
        }
    }

    /// Handler for the departure of a descent's prefix: the object at `current_prefix` left its name.
    /// That is the answer the descent's next probe would bring, so the descent takes it now, as it
    /// takes its probe's `Vanished` — the absence half of the appearance witness, and a rewind —
    /// with the probe in flight cancelled first: whatever it reads is of a prefix that is gone.
    pub(crate) fn on_descent_departure(
        &mut self, owner: ProfileId, now: Instant, out: &mut StepOutput,
    ) {
        self.cancel_owner_probe(owner, out);
        self.dispatch_descent(owner, DescentOutcome::Vanished, now, out);
    }
}

#[cfg(test)]
mod tests {
    //! The descent's own reads: what its terminus caches of the anchor it finds, and its state read
    //! for a number no Profile holds.

    use crate::Engine;
    use crate::input::Input;
    use crate::testkit::{Harness, anchor_request};
    use specter_core::{Profile, ProfileId, Resource, ResourceKind, SubAttachAnchor};
    use std::path::PathBuf;

    /// The terminus caches the anchor's kind from the entry its look found, on the anchor's slot
    /// and on the Profile, whose next read's shape it decides: a file found is stat'ed, never walked.
    #[test]
    fn descent_materialization_caches_profile_kind() {
        let mut harness = Harness::new(["/foo/bar"]);
        let anchor = SubAttachAnchor::Path(PathBuf::from("/foo/bar"));
        harness.step(Input::AttachSub(anchor_request("guard", anchor)));
        // `/` lists `foo`: the descent's look at `/foo` in flight.
        harness.read("guard");
        let profile = harness.watch("guard").profile();
        let kind =
            |harness: &Harness| harness.engine().profiles.get(profile).and_then(Profile::kind);
        assert_eq!(kind(&harness), None, "a descent has observed no anchor");

        harness.read("guard");

        assert_eq!(kind(&harness), Some(ResourceKind::File), "on the Profile");
        let engine = harness.engine();
        let anchor = engine.profiles.get(profile).expect("found").resource();
        assert_eq!(
            engine.tree.get(anchor).and_then(Resource::kind),
            Some(ResourceKind::File),
            "on its slot",
        );
    }

    /// `Engine::descent_state` returns `None` for an unknown `ProfileId`. No panic; defensive read.
    #[test]
    fn descent_state_helper_handles_unknown_profile() {
        let engine = Engine::new();
        let bogus = ProfileId::default();
        assert!(engine.descent_state(bogus).is_none());
    }
}
