//! The writers of a burst's phase and variant, and the rule a pre-fire walk's root is chosen by.

use crate::Engine;
use smallvec::SmallVec;
use specter_core::{
    ActiveBurst, BurstFinish, BurstHelper, BurstIntent, CeilingState, ContribKey, Deadline,
    Diagnostic, DirSnapshot, Named, NonEmptyPathSet, Noted, Opened, Owed, PathSet, PostFirePhase,
    PreFireBurst, PreFirePhase, ProbeSlot, Profile, ProfileId, ProfileState, ProofObligation,
    Reach, ReapTrigger, Reopened, ResourceId, Run, StepOutput, TimerId, TimerKind, Tree, Unsettled,
};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// How many times what a look cost the burst rests before its next look. A rest of `k` times the
/// last look's cost holds a burst's looks to `1 / (1 + k)` of one worker whatever a look costs; a
/// ceiling on the rest would shorten it exactly where a look is long against `settle`, which is where
/// that share would then be lost.
const LOOK_REST: u32 = 20;

impl Engine {
    /// Precondition gate for the Active(PreFire(_)) burst helpers. Returns `true` iff `profile_id`
    /// is live AND in `Active(PreFire(_))`; on a state mismatch emits
    /// [`Diagnostic::InvalidBurstTransition`] and returns `false`. A stale `ProfileId` (no live slot)
    /// is a benign post-detach race and returns `false` silently — the diagnostic is reserved for
    /// genuine state-machine routing breaches.
    ///
    /// **Why a single gate rather than ad-hoc match-and-return.** A `let ... else { return; }`
    /// projection would silently drop a misrouted call. Routing the precondition through this gate
    /// keeps the silent-return semantics on stale ids (the engine already handles slot reaping at
    /// the dispatch level) while surfacing routing breaches as a typed diagnostic — operators see
    /// the helper name + observed state and can map straight back to the caller.
    ///
    /// **Pairs with [`Self::require_active_post_fire`] / [`Self::require_idle`]** — these three cover
    /// every phase writer with a typed entry precondition. `finish_burst_to_idle` is intentionally
    /// idempotent (handles Idle / Pending as silent no-op) and bypasses the gate, as do the
    /// single-field writers [`Self::reach_deadline`], [`Self::walked`] and [`Self::unwalked`]: their
    /// callers — a referenced timer's expiry, a probe response the gate routed — already proved the
    /// state, so a routing diagnostic there would be spurious; they silently no-op instead.
    fn require_active_pre_fire(
        &self, profile_id: ProfileId, helper: BurstHelper, out: &mut StepOutput,
    ) -> bool {
        let Some(p) = self.profiles.get(profile_id) else {
            return false;
        };
        if matches!(p.state(), ProfileState::Active(ActiveBurst::PreFire(_), _)) {
            return true;
        }
        out.diagnostics.push(Diagnostic::InvalidBurstTransition {
            profile: profile_id,
            helper,
            observed: p.state().discriminant(),
        });
        false
    }

    /// Precondition gate for the Active(PostFire(_)) burst helpers. Mirrors
    /// [`Self::require_active_pre_fire`] on the post-fire side of the type split.
    ///
    /// Gates `arm_rebase_loop_ceiling` (from `Awaiting`), `reach_rebase_loop_ceiling` (from
    /// `Awaiting` / `Settling` / `Rebasing` — via `handle_rebase_ceiling` and
    /// `handle_gate_deadline`'s non-zombie arm), `transition_to_settling` (entered from `Rebasing`
    /// by `dispatch_rebase_unread`, a rebase that could not read), `transition_to_rebasing` (entered
    /// from `Awaiting` via `on_effect_complete::LastReached` natural or `handle_gate_deadline`'s
    /// non-zombie skip forced, or from `Settling` via `handle_post_fire_settle_expired` /
    /// `handle_rebase_ceiling`'s drive-now arm), and `absorb_event_into_fire_tail`. Callers further
    /// narrow to a specific `PostFirePhase` before invoking, but the gate stops at the variant level
    /// — narrower phase-level preconditions would duplicate the caller-side check without surfacing
    /// additional routing breaches (a phase-level mismatch within PostFire is caught by the helper's
    /// inner phase match instead).
    fn require_active_post_fire(
        &self, profile_id: ProfileId, helper: BurstHelper, out: &mut StepOutput,
    ) -> bool {
        let Some(p) = self.profiles.get(profile_id) else {
            return false;
        };
        if matches!(p.state(), ProfileState::Active(ActiveBurst::PostFire(_), _)) {
            return true;
        }
        out.diagnostics.push(Diagnostic::InvalidBurstTransition {
            profile: profile_id,
            helper,
            observed: p.state().discriminant(),
        });
        false
    }

    /// Precondition gate for the burst-construction helpers (`start_seed_burst`,
    /// `start_standard_burst`). Both transition Idle → `Active(PreFire(_))`; calling either on a
    /// non-Idle Profile is a routing breach. Stale ids return false silently — same policy as the
    /// Active gates above.
    ///
    /// A non-Idle Profile here emits a diagnostic rather than asserting: the diagnostic is visible
    /// in both dev/CI and release builds and survives via the usual `StepOutput.diagnostics`
    /// plumbing, where a `debug_assert!` would panic in dev/CI and silently misroute in release.
    fn require_idle(
        &self, profile_id: ProfileId, helper: BurstHelper, out: &mut StepOutput,
    ) -> bool {
        let Some(p) = self.profiles.get(profile_id) else {
            return false;
        };
        if matches!(p.state(), ProfileState::Idle) {
            return true;
        }
        out.diagnostics.push(Diagnostic::InvalidBurstTransition {
            profile: profile_id,
            helper,
            observed: p.state().discriminant(),
        });
        false
    }

    /// Start a Seed burst: a burst born over a view its reads may not stand on — none yet (an attach,
    /// a recovery) or one an overflow or a template's join has put in doubt — so it owes every
    /// closing read the whole subtree ([`Owed::Whole`]), whatever its trigger. Its window is opened
    /// at its birth where something asked it for quiet: a trigger, or evidence an earlier burst
    /// parked. It is born resting by the rule every burst is ([`PreFireBurst::new`]).
    ///
    /// The `trigger` discriminator is **load-bearing for the first read**: the cold path (`trigger =
    /// None`) reads at once; the triggered path (`trigger = Some(_)`) rests as a
    /// [`Self::start_standard_burst`] does — a look at once where its trigger is a listing's, and a
    /// look over no view reads the whole subtree ([`pre_fire_walk`]); its window's close otherwise.
    ///
    /// - **`None` ⇔ cold** (no witnessed kernel activity). The Seed was decided by the engine — a
    ///   fresh attach, an *unwitnessed* descent terminus, or an overflow re-seed — with no kernel
    ///   signal vouching for a change. Nothing asked the burst for quiet unless an earlier burst
    ///   parked evidence, so on a fresh Profile `seed_owes_first_fire` projects to `false` ⇒ the
    ///   first fully read answer pins the baseline silently, and a `settle` spent before that read
    ///   would amortise nothing: the cold path sends its closing read at once, over its first rest,
    ///   as a reached deadline does.
    /// - **`Some(noted)` ⇔ triggered re-Seed.** Witnessed kernel activity stands behind this Seed:
    ///   a driving `FsEvent` reached an `Idle + !baseline_is_some()` Profile (the post-recovery
    ///   isolated change reached via the `Abandon` ceiling terminal), or an anchor went live under
    ///   an observed appearance of its own — a discovery mint classified as one, or a descent whose
    ///   witnessed-activity latch was set (`seed_at_anchor` notes the appearance at the anchor).
    ///   The trigger is named, and its window, opened, owes `seed_owes_first_fire` the fire it
    ///   witnesses.
    ///
    /// **The deadline arms in both arms**: it bounds a triggered Seed's window and a cold walk that
    /// runs past `max_settle` (slow disk, NFS) alike — reached while that walk is in flight, its
    /// answer is the burst's last.
    ///
    /// **An event during the cold walk** is noted ([`Self::note`]): the walk is kept, and its answer
    /// meets the window the event opened, so the burst rests until that window closes and reads
    /// again.
    ///
    /// **Callers.** Three unconditionally-cold sites, one witness-selected site, one
    /// unconditionally-triggered site:
    /// - `on_sensor_overflow` Idle path — reseed every Profile in the overflow scope (cold).
    /// - `on_sensor_overflow` Active path — after `finish_burst_to_idle` flushes the in-flight burst
    ///   (cold).
    /// - `attach_sub_inner`'s template join-reseed — a discovery template joining an Idle discovery
    ///   Profile drives one fresh certified walk (cold; the joiner's mints enter by its own miss,
    ///   never by this burst's intent).
    /// - [`Self::seed_at_anchor`] — the tail every anchor that goes live runs (a fresh attach whose
    ///   anchor is on disk, a descent's terminus), selected by its [`crate::engine::SeedWitness`]:
    ///   an observed appearance of the anchor — a discovery mint classified as one, a descent whose
    ///   latch is set — is the trigger; every other anchor seeds cold.
    /// - `drive_burst`'s Idle + `!baseline_is_some()` branch — unconditionally triggered.
    ///
    /// `EffectComplete::Ok` does NOT call this helper; post-Effect rebase routes through
    /// `transition_to_rebasing`.
    pub(crate) fn start_seed_burst(
        &mut self, profile_id: ProfileId, trigger: Option<Noted>, now: Instant,
        out: &mut StepOutput,
    ) {
        if !self.require_idle(profile_id, BurstHelper::StartSeedBurst, out) {
            return;
        }
        // Every legitimate Idle entry holds the anchor claim: `seed_at_anchor` installs it before
        // seeding, and a burst-end Idle never released it. An anchorless Profile is `Parked` (which
        // `require_idle` rejected above), so a claim-less Profile here is a consumer that re-derived
        // "which Idle?" wrongly — the next forgotten consumer trips in CI instead of fabricating a
        // baseline.
        debug_assert!(
            self.profiles
                .get(profile_id)
                .is_some_and(|p| matches!(p.anchor_claim(), specter_core::AnchorClaim::Held)),
            "start_seed_burst: Idle entry without the anchor claim (profile = {profile_id:?})",
        );
        // Re-borrow for captures; the precondition has already confirmed the Profile is live + Idle.
        let (Some(p), Some(settle)) =
            (self.profiles.get(profile_id), self.settle_floor(profile_id))
        else {
            return;
        };
        let max_settle = p.max_settle();
        // Birth consult, on the borrow already in hand: a Seed burst born under a live `absorb`
        // window freezes the fold latch. A would-be first-fire / recovery-drift fire then folds; a
        // redundant Cold-Seed stays `SilentPin` (non-firing), leaving the window unconsumed for the
        // first genuinely fireable burst.
        let fold_latched = p.absorb_window_live(now);
        let deadline = self.timers.schedule(now + max_settle, profile_id, TimerKind::BurstDeadline);

        // Every pre-fire burst birth begins from the drained standing obligation — a semantic feature
        // on the Seed path, not defensive padding: what was parked testifies to witnessed-but-unfired
        // activity, so it asks this Seed for quiet, and a never-fired one owes its first fire
        // (`seed_owes_first_fire`) — preserving the testimony across an Abandon → anchor-loss →
        // recovery chain. The whole subtree it owes holds whatever was parked. A genuinely cold
        // attach has nothing parked (fresh Profile), so the restart-safe `SilentPin` is untouched.
        let parked = self
            .profiles
            .get_mut(profile_id)
            .map_or_else(Owed::default, Profile::take_standing_obligation);
        let opened = (trigger.is_some() || !parked.is_empty())
            .then_some(Opened { at: now, by: Unsettled::Event });
        let cold = trigger.is_none();
        let mut named = Named::default();
        if let Some(trigger) = trigger {
            named.note(trigger);
        }

        self.profiles.transition_state(
            profile_id,
            ProfileState::Active(
                ActiveBurst::PreFire(Box::new(PreFireBurst::new(
                    deadline,
                    BurstIntent::Seed,
                    named,
                    Owed::Whole,
                    opened,
                    now,
                    fold_latched,
                    settle,
                    |at| self.timers.schedule(at, profile_id, TimerKind::Settle),
                ))),
                // Fresh burst — directive starts at `ReturnToIdle`. Flips to `Reap` only on mid-burst
                // `mark_active_for_reap`.
                BurstFinish::ReturnToIdle,
            ),
        );

        // A cold Seed's closing read goes at once, over the rest it was born to, whose timer drops
        // unread.
        if cold {
            self.transition_to_verifying(profile_id, Reach::Close, now, out);
        }
    }

    /// Start a Standard burst: its window opened at `now` by what `trigger` says, which it is told,
    /// its deadline, and its first rest ([`PreFireBurst::new`]): a look at once where the trigger
    /// is a listing's or a departure, its window's close otherwise. No walk is sent here: a look
    /// starts by its timer, popped after the drain that named it, so it covers every listing that
    /// drain named. No ancestor bookkeeping: what releases a `Draining` ancestor is a fresh query
    /// ([`crate::coverage::has_active_standard_descendant`]) over the live tree, so a burst start
    /// contributes nothing to maintain.
    pub(crate) fn start_standard_burst(
        &mut self, profile_id: ProfileId, trigger: Noted, now: Instant, out: &mut StepOutput,
    ) {
        if !self.require_idle(profile_id, BurstHelper::StartStandardBurst, out) {
            return;
        }
        // Re-borrow for captures; the precondition has already confirmed the Profile is live + Idle.
        let (Some(p), Some(settle)) =
            (self.profiles.get(profile_id), self.settle_floor(profile_id))
        else {
            return;
        };
        let max_settle = p.max_settle();
        // Birth consult, on the borrow already in hand: a Standard burst born under a live `absorb`
        // window freezes the fold latch, so its eventual fire folds into the baseline instead.
        let fold_latched = p.absorb_window_live(now);
        let deadline = self.timers.schedule(now + max_settle, profile_id, TimerKind::BurstDeadline);

        // Every pre-fire burst birth begins from the drained standing obligation: what a prior
        // terminal that read nothing parked is owed every closing read of this burst, so the region
        // it named cannot mtime-skip against the stale baseline.
        let owed = self
            .profiles
            .get_mut(profile_id)
            .map_or_else(Owed::default, Profile::take_standing_obligation);
        let mut named = Named::default();
        named.note(trigger);

        self.profiles.transition_state(
            profile_id,
            ProfileState::Active(
                ActiveBurst::PreFire(Box::new(PreFireBurst::new(
                    deadline,
                    BurstIntent::Standard,
                    named,
                    owed,
                    Some(Opened { at: now, by: Unsettled::Event }),
                    now,
                    fold_latched,
                    settle,
                    |at| self.timers.schedule(at, profile_id, TimerKind::Settle),
                ))),
                // Fresh burst — directive starts at `ReturnToIdle`. Flips to `Reap` only on mid-burst
                // `mark_active_for_reap`.
                BurstFinish::ReturnToIdle,
            ),
        );
    }

    /// `noted` was said in a pre-fire burst — by an event, a bind's finding, or a walk that found
    /// its root gone. The burst is told it, and the window opens at `now`, by an event, which breaks
    /// the surprise streak: the kernel spoke. A walk in flight is kept, and its answer meets the
    /// window open. A burst resting for its close rests again where a look now comes first, and one
    /// in `Draining` rests again ([`Self::transition_to_batching`]); otherwise a resting burst keeps
    /// its timer, which re-arms at its pop where the window's close moved.
    pub(crate) fn note(
        &mut self, profile_id: ProfileId, noted: &Noted, now: Instant, out: &mut StepOutput,
    ) {
        if !self.require_active_pre_fire(profile_id, BurstHelper::Note, out) {
            return;
        }
        let Some(settle) = self.settle_floor(profile_id) else {
            return;
        };
        let Some(pre) = self.profiles.get_mut(profile_id).and_then(Profile::pre_fire_burst_mut)
        else {
            return;
        };
        pre.named.note(noted.clone());
        pre.opened = Some(Opened { at: now, by: Unsettled::Event });
        pre.surprised = 0;
        let rests_again = match pre.phase {
            PreFirePhase::Batching { reach: Reach::Close, .. } => pre.rest(settle).0 == Reach::Look,
            PreFirePhase::Draining => true,
            PreFirePhase::Batching { reach: Reach::Look, .. } | PreFirePhase::Verifying { .. } => {
                false
            }
        };
        if rests_again {
            self.transition_to_batching(profile_id, out);
        }
    }

    /// The burst holds no walk: it rests for the read it takes next, on a `Settle` timer armed where
    /// that read is due ([`PreFireBurst::rest`]) — a look, its pace allowing, where one is owed
    /// before the window's close; the closing read at the close otherwise. The one writer of
    /// `Batching` after a burst's birth, which rests by the same rule ([`PreFireBurst::new`]), so a
    /// resting burst's timer is always armed at an instant the burst holds; one armed at an instant
    /// already past pops in the tick that armed it or the next, and nothing here reads the clock.
    ///
    /// No walk is in flight when it is called: a `Verifying` slot reaching the phase overwrite armed
    /// would orphan its correlation.
    pub(crate) fn transition_to_batching(&mut self, profile_id: ProfileId, out: &mut StepOutput) {
        if !self.require_active_pre_fire(profile_id, BurstHelper::TransitionToBatching, out) {
            return;
        }
        debug_assert!(
            self.pending_probe_for(profile_id).is_none(),
            "transition_to_batching with a probe in flight (profile = {profile_id:?})",
        );
        let Some(settle) = self.settle_floor(profile_id) else {
            return;
        };
        let Some((reach, at)) = self
            .profiles
            .get(profile_id)
            .and_then(Profile::pre_fire_burst)
            .map(|pre| pre.rest(settle))
        else {
            return;
        };
        let timer = self.timers.schedule(at, profile_id, TimerKind::Settle);
        if let Some(pre) = self.profiles.get_mut(profile_id).and_then(Profile::pre_fire_burst_mut) {
            pre.phase = PreFirePhase::Batching { reach, timer };
        }
    }

    /// The walk in flight read: its answer is the view, or its root is gone. What it covered is owed
    /// every later closing read, with what its commit showed that no event announced; the window
    /// reopens at `now` where the commit asked, by `reopened` — a surprise counts toward the streak.
    /// A look holds the burst's next read [`LOOK_REST`] times what it cost, from its answer; a
    /// closing read clears `unread`, so a directory that closes again is named again.
    pub(crate) fn walked(
        &mut self, profile_id: ProfileId, reopened: Option<Reopened>, now: Instant,
    ) {
        let Some(pre) = self.profiles.get_mut(profile_id).and_then(Profile::pre_fire_burst_mut)
        else {
            return;
        };
        if let PreFirePhase::Verifying { reach, covers, sent, .. } = &mut pre.phase {
            pre.owed.owe(std::mem::take(covers).chains());
            match reach {
                // The engine's own measure of what the look cost, emission to answer: under a busy
                // pool it counts the wait for a worker too.
                Reach::Look => {
                    pre.next_read =
                        now + now.saturating_duration_since(*sent).saturating_mul(LOOK_REST);
                }
                // A closing read was sent for every directory the burst could not read: they are
                // its own chains, which an unread walk gave back to `named`.
                Reach::Close => pre.unread = PathSet::new(),
            }
        }
        if let Some(Reopened { by, owed }) = reopened {
            pre.owed.owe(owed);
            pre.opened = Some(Opened { at: now, by });
            if matches!(by, Unsettled::Surprise) {
                pre.surprised = pre.surprised.saturating_add(1);
            }
        }
    }

    /// The walk in flight could not read what it was sent for: what it covered is named again, each
    /// directory of `unread` that the burst's own did not hold joins it and is named
    /// ([`Diagnostic::QuiescenceUnreadable`]), and the next read waits a `settle`. A read that could
    /// not be taken asks for a read, not for quiet: the window stays as it was.
    pub(crate) fn unwalked<'a>(
        &mut self, profile_id: ProfileId, unread: impl IntoIterator<Item = &'a Arc<Path>>,
        now: Instant, out: &mut StepOutput,
    ) {
        let Some(settle) = self.settle_floor(profile_id) else {
            return;
        };
        let Some(pre) = self.profiles.get_mut(profile_id).and_then(Profile::pre_fire_burst_mut)
        else {
            return;
        };
        if let PreFirePhase::Verifying { covers, .. } = &mut pre.phase {
            pre.named.union(std::mem::take(covers));
        }
        for directory in unread {
            if pre.unread.insert(Arc::clone(directory)) {
                out.diagnostics.push(Diagnostic::QuiescenceUnreadable {
                    profile: profile_id,
                    unread: Arc::clone(directory),
                    intent: pre.intent,
                });
            }
        }
        pre.next_read = now + settle;
    }

    /// The burst's deadline is reached: its next closing read's answer that read is its last. Field
    /// write only — the caller decides whether to read now.
    pub(crate) fn reach_deadline(&mut self, profile_id: ProfileId) {
        if let Some(pre) = self.profiles.get_mut(profile_id).and_then(Profile::pre_fire_burst_mut) {
            pre.deadline = Deadline::Reached;
        }
    }

    /// Phase: `Batching` (or `Draining`) → `Verifying`, a walk of `reach` sent at `now`. Mints a
    /// fresh correlation; emits `ProbeOp::Probe`.
    ///
    /// **The resting timer.** The `Batching → Verifying` arm runs once its timer popped where the
    /// read is due, consumed by `pop_expired` upstream. A closing read sent at once — the deadline's
    /// from `Batching` or `Draining`, a cold Seed's over its first rest — leaves the resting timer
    /// in the heap, where it lazy-drops.
    ///
    /// **What it reads.** A look, the listings it takes of what the burst was told and those that
    /// held what left ([`PreFireBurst::look`]); a closing read, everything the burst was told since
    /// its last walk, all it owes, and what no watch speaks for ([`PreFireBurst::closing_read`],
    /// [`Self::unwatched`]): one value, built once, from which the walk's root and its obligation
    /// follow ([`pre_fire_walk`]). The walk covers what it takes of `named`
    /// ([`specter_core::Named::take`]), and what is noted while it runs is named again
    /// ([`Self::note`]).
    pub(crate) fn transition_to_verifying(
        &mut self, profile_id: ProfileId, reach: Reach, now: Instant, out: &mut StepOutput,
    ) {
        if !self.require_active_pre_fire(profile_id, BurstHelper::TransitionToVerifying, out) {
            return;
        }
        // I5: no probe may already be in flight — the construct-armed slot below would orphan its
        // correlation. Holds by representability (the gated prior phase, `Batching` / `Draining`,
        // carries no slot); the assert is the loud dev/CI backstop.
        debug_assert!(
            self.pending_probe_for(profile_id).is_none(),
            "I5: transition_to_verifying with a probe already in flight \
             (the construct-armed slot would orphan the prior correlation, \
             profile = {profile_id:?})",
        );

        // The read is *loud*: `require_active_pre_fire` proved `Active(PreFire)` and nothing mutates
        // profile state between the gate and here, so a `None` is a broken state machine, not a
        // silent no-probe wedge.
        let tree = &self.tree;
        let Some((target, obligation)) = self.profiles.get(profile_id).and_then(|p| {
            let pre = p.pre_fire_burst()?;
            let read = match reach {
                Reach::Look => pre.look(),
                Reach::Close => pre.closing_read(|| self.unwatched(profile_id)),
            };
            Some(pre_fire_walk(p, read, tree))
        }) else {
            unreachable!(
                "transition_to_verifying: Profile {profile_id:?} not \
                 Active(PreFire) after require_active_pre_fire proved it"
            );
        };

        let correlation = self.mint_probe_correlation();

        // Re-resolve mutably to arm — the same loud contract as the read above and
        // `transition_to_rebasing`'s single arm. Both loud resolutions and the choke's correlation
        // read-back are co-required: read-back stops an orphaned wire, the loud resolutions stop a
        // silent no-probe wedge — neither subsumes the others.
        let Some(pre) = self.profiles.get_mut(profile_id).and_then(Profile::pre_fire_burst_mut)
        else {
            unreachable!(
                "transition_to_verifying: Profile {profile_id:?} not \
                 Active(PreFire) after require_active_pre_fire proved it"
            );
        };
        // One write: the read it is, the armed slot, what the walk covers and reads, and its send
        // instant ship as a single variant payload, so a half-written `Verifying` is unconstructable.
        pre.phase = PreFirePhase::Verifying {
            reach,
            slot: ProbeSlot::armed(correlation),
            target,
            covers: pre.named.take(reach),
            obligation,
            sent: now,
        };

        self.emit_owner_probe(profile_id, out);
    }

    /// What `profile_id`'s view holds that no watch speaks for: the whole subtree where its mask
    /// leaves a class of its shape's proof unannounced ([`Profile::events_witness_quiescence`]) —
    /// every leaf, without `content`; every listing, without `structure` — and otherwise its entries
    /// on the slots the Tree holds unbound, a watch the sensor refused or that left with its object.
    /// Every closing read reads it, so an entry no event can name is quiet on two reads that bracket
    /// the window: the view before it, and the closing read at its end.
    fn unwatched(&self, profile_id: ProfileId) -> Owed {
        let Some(p) = self.profiles.get(profile_id) else {
            return Owed::default();
        };
        if !p.events_witness_quiescence() {
            return Owed::Whole;
        }
        let key = ContribKey::ProfileDescendant(profile_id);
        Owed::Paths(
            self.tree
                .unbound()
                .filter(|&r| {
                    self.tree.get(r).is_some_and(|slot| slot.contributions().contains_key(&key))
                })
                .filter_map(|r| self.tree.path_of(r))
                .collect(),
        )
    }

    /// Phase: `Verifying` → `Draining`. Phase swap only — the `finish_burst_to_idle` sweep rests
    /// the burst ([`Self::transition_to_batching`]) once this Profile's fresh
    /// `has_active_standard_descendant` query has gone false (no covered descendant remains in an
    /// Active Standard burst), and its timer, already due, takes the reconfirm read.
    ///
    /// `Draining` is a unit variant: the stable snapshot lives on `Profile.current`, where the
    /// concluding answer was committed when it arrived, so no `Arc<TreeSnapshot>` is duplicated on
    /// the phase variant.
    ///
    /// The sole caller (`gated_fire`, on the deferred fire branch) is reached only from the Verifying
    /// probe response (slot disarmed before dispatch), so the prior phase is always `Verifying`.
    /// The unit `Draining` has no `ProbeSlot::Drop` tripwire like its slot-bearing peers; the
    /// `debug_assert!` is the symmetric backstop.
    pub(crate) fn transition_to_draining(&mut self, profile_id: ProfileId, out: &mut StepOutput) {
        if !self.require_active_pre_fire(profile_id, BurstHelper::TransitionToDraining, out) {
            return;
        }
        if let Some(pre) = self.profiles.get_mut(profile_id).and_then(Profile::pre_fire_burst_mut) {
            debug_assert!(
                matches!(pre.phase, PreFirePhase::Verifying { .. }),
                "transition_to_draining off a non-Verifying phase (profile = {profile_id:?})",
            );
            pre.phase = PreFirePhase::Draining;
        }
    }

    /// Phase: `Verifying` → `Awaiting`. The single source of the post-fire transition:
    /// `fire_and_settle` calls this with the run `emit_effects` emitted — every fireable
    /// Seed/Standard consequence funnels through that one helper.
    ///
    /// `run` is the fire's Effects, at least one. `Awaiting` holds it until each has completed; the
    /// last advances to `Rebasing` (or, when the burst carries [`BurstFinish::Reap`], finishes the
    /// burst).
    ///
    /// **Gate timer.** Schedules an `AwaitGateDeadline` at `now + max_settle * 4` as a recovery hatch
    /// for actuator hangs. The multiplier (v1 default) gives a generous budget — the timer is not
    /// meant to cap normal command runs, only to keep the engine from wedging if the actuator never
    /// reports back. Operator-tunable knobs are out of scope for v1.
    ///
    /// **The deadline's hand-off.** An armed pre-fire `BurstDeadline` timer stays in the heap, held
    /// by no post-fire field — `is_timer_referenced` filters it out of the post-fire phases, so a
    /// late expiry is dropped silently by `pop_expired`. We do not cancel it eagerly: lazy
    /// invalidation is the cheaper path and `BurstDeadline` carries no payload that would leak.
    ///
    /// **Scheduling order vs the fire move.** The gate timer is scheduled after the entry gate and
    /// a live-id `max_settle` read but before the `map_state` fire move — so a stale id early-returns
    /// *before* scheduling and never orphans a timer. The fire move is then infallible for a live
    /// id (`map_state` always installs the closure's result; there is no "swap to Idle then fail to
    /// install" two-step), so an orphaned gate timer is structurally impossible here. A stray one
    /// would lazy-drop via `is_timer_referenced` regardless.
    pub(crate) fn transition_to_awaiting(
        &mut self, profile_id: ProfileId, run: Run, now: Instant, out: &mut StepOutput,
    ) {
        if !self.require_active_pre_fire(profile_id, BurstHelper::TransitionToAwaiting, out) {
            return;
        }
        // `max_settle` is identity (folds into `config_hash`), so it is variant-independent — the
        // entry gate already proved `Active(PreFire(_))`, and no shape re-check guards this read.
        // The stale-id arm is dead after the gate (single-threaded step, nothing reaps between);
        // kept as the cheap early-out that also avoids scheduling an orphan gate timer for a vanished
        // id.
        let Some(max_settle) = self.profiles.get(profile_id).map(Profile::max_settle) else {
            return;
        };

        // v1 default: 4× max_settle. Saturating multiplication keeps the arithmetic total —
        // `Duration::saturating_mul` clamps at `Duration::MAX`, leaving the deadline well beyond
        // any reasonable wall-clock horizon.
        let gate_deadline = self.timers.schedule(
            now + max_settle.saturating_mul(4),
            profile_id,
            TimerKind::AwaitGateDeadline,
        );

        // Typed fire move PreFire → PostFire. `into_post_fire` consumes the pre-fire burst by value,
        // so the transform primitive `map_state` extracts the prior and installs the post-fire result
        // in one reconcile — no swap-to-Idle-then-reinstall dance. `finish` rides across the fire
        // boundary unchanged (a Reap set mid-batching survives the fire, honoured by
        // `finish_burst_to_idle` at PostFire end). The non-PreFire arm is post-gate-impossible: it
        // `debug_assert`s loudly and degrades by reinstalling the prior unchanged, never panicking
        // a release daemon — the same should-never discipline as the timer handlers.
        self.profiles.map_state(profile_id, |prior| match prior {
            ProfileState::Active(ActiveBurst::PreFire(pre), finish) => (
                ProfileState::Active(
                    ActiveBurst::PostFire(Box::new(pre.into_post_fire(run, gate_deadline))),
                    finish,
                ),
                (),
            ),
            other => {
                debug_assert!(
                    false,
                    "transition_to_awaiting: entry gate proved \
                     Active(PreFire(_)); map_state saw {:?}",
                    other.discriminant(),
                );
                (other, ())
            }
        });
        // `map_state`'s `Option<()>` is dropped: `None` is a stale id, dead after the entry gate.
    }

    /// Arm the post-fire rebase-loop ceiling at the natural `Awaiting → Rebasing` entry — the rebase
    /// loop's bound, scheduled once per loop.
    ///
    /// Schedules a [`TimerKind::RebaseCeiling`] timer at `now + max_settle` and writes
    /// `PostFireBurst.ceiling = CeilingState::Armed(timer)` inline — the sole
    /// [`CeilingState::NotStarted`] → [`CeilingState::Armed`] edge; the [`CeilingState::Armed`] /
    /// [`CeilingState::NotStarted`] → [`CeilingState::Reached`] writes live on
    /// [`Self::reach_rebase_loop_ceiling`]. The grep `self\.ceiling = ` lands exactly two production
    /// writers plus the burst-fresh default in `PostFireBurst::new`.
    ///
    /// **Sole caller.** [`Engine::on_effect_complete`]'s `LastReached + ReturnToIdle` arm (the
    /// natural `Awaiting → Rebasing` entry, `outstanding` just hit zero). Invoked **before** calling
    /// [`Self::transition_to_rebasing`], so the ceiling is armed at the loop's *start* — its scope
    /// covers the whole `Rebasing ⇄ Settling` loop, not each read.
    ///
    /// `handle_gate_deadline`'s non-zombie arm does NOT call this helper — gate-deadline-recovery
    /// has already waited 4× max_settle and the [`CeilingState::Reached`] latch guarantees the next
    /// response commits unconditionally, so no loop bound is needed. It calls
    /// [`Self::reach_rebase_loop_ceiling`] + [`Self::transition_to_rebasing`] directly (skip
    /// ceiling + Settling), as pre-fire's `handle_burst_deadline` reaches the deadline and reads at
    /// once.
    ///
    /// **Gate-free by design.** The call site has verified `Active(PostFire(Awaiting))` before
    /// reaching the helper; the `if let` is the stale-id tolerance, as on [`Self::reach_deadline`].
    /// The `debug_assert!` pins the arm-once contract: an [`CeilingState::Armed`] /
    /// [`CeilingState::Reached`] find here is a future caller misroute (the sole caller runs once
    /// per loop, at the natural entry), not a runtime race.
    pub(crate) fn arm_rebase_loop_ceiling(&mut self, profile_id: ProfileId, now: Instant) {
        let Some(max_settle) = self.profiles.get(profile_id).map(Profile::max_settle) else {
            return;
        };
        let timer = self.timers.schedule(now + max_settle, profile_id, TimerKind::RebaseCeiling);
        if let Some(post) = self.profiles.get_mut(profile_id).and_then(Profile::post_fire_burst_mut)
        {
            debug_assert!(
                matches!(post.ceiling, CeilingState::NotStarted),
                "arm_rebase_loop_ceiling: ceiling already armed/reached \
                 (profile = {profile_id:?}, state = {:?})",
                post.ceiling,
            );
            post.ceiling = CeilingState::Armed(timer);
        }
    }

    /// Latch the rebase-loop terminal — writes `post.ceiling = CeilingState::Reached`, the post-fire
    /// twin of [`Self::reach_deadline`]; the single-source [`CeilingState::Armed`] /
    /// [`CeilingState::NotStarted`] → [`CeilingState::Reached`] writer. Once latched, the rebase in
    /// flight answers `forced` (`dispatch_rebase_read`, `dispatch_rebase_unread`): it is the loop's
    /// last, read or not.
    ///
    /// One write covers both the natural ceiling-expiry path (the timer reference, already consumed
    /// by `pop_expired`, is dropped at the same write) and the gate-deadline-recovery path (no
    /// in-heap ceiling timer was ever armed — the [`CeilingState::NotStarted`] →
    /// [`CeilingState::Reached`] direct edge).
    ///
    /// **Field write only — the phase decision stays with the caller.**
    /// [`Engine::handle_rebase_ceiling`] re-reads the phase after this call to decide whether to
    /// drive a Rebasing verify *now* (Settling — no probe in flight) or wait (Rebasing — a probe is
    /// already in flight and will dispatch with the latched ceiling observed).
    /// [`Engine::handle_gate_deadline`]'s non-zombie arm always drives `transition_to_rebasing` after
    /// this call (the Settling path is skipped — we already waited 4× max_settle).
    ///
    /// **Gate-free by design.** Same rationale as [`Self::reach_deadline`]: the callers are reached
    /// only through `is_timer_referenced`, which returns false for `RebaseCeiling` in non-`PostFire`
    /// phases (and the gate-deadline-recovery caller has its own `Active(PostFire(Awaiting))`
    /// precondition), so only post-fire phases arrive. The non-post-fire arm silently no-ops.
    pub(crate) fn reach_rebase_loop_ceiling(&mut self, profile_id: ProfileId) {
        if let Some(post) = self.profiles.get_mut(profile_id).and_then(Profile::post_fire_burst_mut)
        {
            post.ceiling = CeilingState::Reached;
        }
    }

    /// The post-fire baseline-capture probe's emission edge — single-purpose: mint correlation, clear
    /// residual, write phase, emit probe. This helper **never arms the ceiling** (that is
    /// [`Self::arm_rebase_loop_ceiling`], at the loop's start); it is reached by four paths over
    /// two prior phases:
    ///
    /// - `Awaiting → Rebasing`, **natural / unforced** — [`Engine::on_effect_complete`]'s
    ///   `LastReached + ReturnToIdle` arm. The command's effects just drained, so go probe-first
    ///   (no driving FS event — the Cold-Seed mirror). The caller armed the loop ceiling immediately
    ///   before (`Armed`, not `Reached`), so a response that could not read waits and reads again.
    /// - `Awaiting → Rebasing`, **gate-deadline / forced** — [`Engine::handle_gate_deadline`]'s
    ///   non-zombie arm. The actuator hung 4× max_settle; the caller latched
    ///   [`CeilingState::Reached`] via [`Self::reach_rebase_loop_ceiling`] first, so this response
    ///   commits in one walk (no loop bound needed).
    /// - `Settling → Rebasing`, **settle-expiry** — [`Engine::handle_post_fire_settle_expired`],
    ///   the next read after one that could not read (ceiling still `Armed`).
    /// - `Settling → Rebasing`, **ceiling-driven** — [`Engine::handle_rebase_ceiling`]'s drive-now
    ///   arm (the ceiling just latched `Reached`; this response is the loop's last).
    ///
    /// The shared `Awaiting → Rebasing` edge is taken **unforced** by the natural completion and
    /// **forced** by the gate-deadline recovery — same edge, different `CeilingState`; the `forced`
    /// bit is read off the ceiling at the response, not threaded through this helper.
    ///
    /// **Probe slot.** A fresh correlation is minted and the `Rebasing` phase is written already
    /// armed with it, in one move — the slot *is* the phase. I5 holds by representability: the prior
    /// phase is `Settling` or `Awaiting`, neither of which holds a probe slot (`Settling`'s
    /// correlation token is its `settle_timer`; `Awaiting`'s is its `gate_deadline`). The probe the
    /// loop's previous Rebasing entry emitted was disarmed at its response's
    /// `on_profile_probe_response`, before the loop-back routed through `transition_to_settling`.
    /// `emit_owner_probe` resolves the target (the anchor — the post-fire side carries no probe
    /// target on its variant) and reads the correlation back off the slot.
    ///
    /// **`baseline_subtree` is shipped but not skip-trusted.** The probe ships `Profile.current` as
    /// `baseline_subtree`, but its obligation is `WholeSubtree` (the command just mutated the tree
    /// — no trustworthy prior), so the walker re-reads the whole anchor subtree regardless of mtime
    /// and the response certifies the *post-command* tree. An idempotent command still pays the walk;
    /// that cost is the price of soundness (an in-place descendant edit need not bump an ancestor
    /// mtime, so a chains/mtime skip would re-clone a stale subtree and certify a false quiet).
    ///
    /// **Fire-tail residual reset, every entry.** `final_window_residual` (the events
    /// `absorb_event_into_fire_tail` captured) is cleared at *every* entry. Under `WholeSubtree` it
    /// is not an obligation source — the walk observes the tree regardless — only the final-window
    /// restart seed: clearing per entry means a concluding rebase sees only events from the *final*
    /// probe round-trip and restarts solely for that genuine race, not for every tree-touching
    /// command. Earlier-round absorbs are not lost; the next `WholeSubtree` read reads them.
    ///
    /// **Non-Active early return.** Every caller has verified `Active(PostFire)` (phase `Awaiting`
    /// for the natural completion and the gate-deadline-recovery skip, `Settling` for the
    /// settle-expiry and ceiling-driven loop advances) before reaching here. Defensively
    /// early-returning on non-Active matches `transition_to_verifying`'s strict policy and avoids
    /// the latent bug where a stray call mints a correlation and emits a Probe op while failing to
    /// write the phase — orphaning the correlation, whose late response would stale-detect against
    /// an unarmed state.
    pub(crate) fn transition_to_rebasing(&mut self, profile_id: ProfileId, out: &mut StepOutput) {
        if !self.require_active_post_fire(profile_id, BurstHelper::TransitionToRebasing, out) {
            return;
        }
        debug_assert!(
            self.pending_probe_for(profile_id).is_none(),
            "I5: transition_to_rebasing with a probe already in flight \
             (the construct-armed slot would orphan the prior correlation, \
             profile = {profile_id:?})",
        );

        let correlation = self.mint_probe_correlation();

        // Loud arm. `require_active_post_fire` proved `Active(PostFire)`, so `post_fire_burst_mut`
        // resolving `None` means the state machine broke between the gate and the arm — loud crash,
        // not a silent no-probe wedge (co-required with the choke's read-back).
        let Some(post) = self.profiles.get_mut(profile_id).and_then(Profile::post_fire_burst_mut)
        else {
            unreachable!(
                "transition_to_rebasing: Profile {profile_id:?} not \
                 Active(PostFire) after require_active_post_fire proved it"
            );
        };
        // Reset the fire-tail residual at every Rebasing entry: under `WholeSubtree` it is only the
        // final-window restart seed, not an obligation source, so clearing here keeps a concluding
        // rebase from spuriously restarting on every tree-touching command. Earlier-round absorbs
        // are not lost — the `WholeSubtree` walk observes them regardless.
        post.reset_residual();
        post.phase = PostFirePhase::Rebasing(ProbeSlot::armed(correlation));

        // The choke reads the correlation back off the `Rebasing` slot, targets the anchor, and ships
        // the `WholeSubtree` obligation — no accumulator drain.
        self.emit_owner_probe(profile_id, out);
    }

    /// `Rebasing → Settling`: a rebase that could not read — a walk that could not read a directory
    /// it had cause to, or one that failed for want of a resource, the ceiling not yet reached —
    /// waits a `settle` before the next `WholeSubtree` read. The natural rebase entry is probe-first
    /// (`Awaiting → Rebasing`), so this is the *only* post-fire `Settling` entry — the wait half of
    /// the bounded `Rebasing ⇄ Settling` loop, not a debounce of the fire's own events.
    ///
    /// **Two callers.** `dispatch_rebase_unread` (the walker's refusal) and the post-fire
    /// [`specter_core::ProbeFailure::Transient`] arm in `dispatch_rebase_failed`. Both run with the
    /// rebase slot already disarmed at the top of `on_profile_probe_response`. The loop ceiling was
    /// armed once at the `Awaiting → Rebasing` entry ([`Self::arm_rebase_loop_ceiling`]); no re-arm
    /// here.
    ///
    /// Writes `phase = Settling { settle_timer }`, pins `last_event_time = Some(now)` (the
    /// unfavorable-response instant), and arms a fresh [`TimerKind::PostFireSettle`] timer. Ceiling
    /// arming is not this helper's job — it is single-purpose.
    ///
    /// **Prior phase carries no probe slot.** `Rebasing`'s slot was disarmed by `take_owner_probe`
    /// at the `on_profile_probe_response` entry, before `dispatch_rebase_unread` ran, so the phase
    /// overwrite below drops an *empty* `ProbeSlot` — no linearity tripwire. The `debug_assert!`
    /// pins the sole accepted prior phase.
    ///
    /// **`last_event_time` pinned to `Some(now)`.** It removes the `Instant` monotonicity dependency
    /// from [`Engine::handle_post_fire_settle_expired`]'s reschedule check. The freshly-scheduled
    /// `settle_timer` fires at `now + settle`, and the expiry handler sees `expiry_now − now ≥
    /// settle` (true by construction) and transitions cleanly — independent of any clock skew between
    /// this call and any prior `last_event_time`.
    pub(crate) fn transition_to_settling(
        &mut self, profile_id: ProfileId, now: Instant, out: &mut StepOutput,
    ) {
        if !self.require_active_post_fire(profile_id, BurstHelper::TransitionToSettling, out) {
            return;
        }
        let Some(settle) = self.settle_floor(profile_id) else {
            return;
        };
        let settle_timer =
            self.timers.schedule(now + settle, profile_id, TimerKind::PostFireSettle);

        if let Some(post) = self.profiles.get_mut(profile_id).and_then(Profile::post_fire_burst_mut)
        {
            debug_assert!(
                matches!(post.phase, PostFirePhase::Rebasing(_)),
                "transition_to_settling off a non-Rebasing phase \
                 (profile = {profile_id:?})",
            );
            post.phase = PostFirePhase::Settling { settle_timer };
            post.last_event_time = Some(now);
        }
    }

    /// `Settling → Settling` settle-timer re-point. The single-source `PostFireBurst.phase` mutator
    /// for the settle-expiry reschedule.
    ///
    /// When an `FsEvent` was absorbed by [`Self::absorb_event_into_fire_tail`] after the live
    /// `settle_timer` was scheduled but before it fires, `handle_post_fire_settle_expired` schedules
    /// a fresh `PostFireSettle` timer at `last_event_time + settle` and routes the resulting
    /// `TimerId` here. The phase *class* is unchanged — only the timer correlation moves.
    ///
    /// **Not `transition_to_settling` minus the schedule.** That helper enters Settling from
    /// `Rebasing` (the loop-back of a rebase that did not settle) and pins `last_event_time = now`.
    /// This path is *already* `Settling` and must **not** touch `last_event_time`: pinning it would
    /// push the very deadline the caller's just-made quiet-window decision is rescheduling toward,
    /// defeating the check that chose to reschedule.
    ///
    /// **Timer math stays with the caller.** `handle_post_fire_settle_expired` owns the `now −
    /// last_event_time < settle` quiet-window decision and the `TimerHeap::schedule` call; this
    /// helper owns only the phase write, a pure single-field mutator.
    ///
    /// **Gate-free by design.** This helper carries no `require_active_post_fire` precondition: its
    /// sole caller has already validated `Active(PostFire(Settling))` via `is_timer_referenced` plus
    /// its own defensive phase check, so the non-post-fire arm is structurally unreachable and a
    /// routing diagnostic there would be spurious. The `debug_assert!` is the loud dev/CI backstop
    /// that the contract held.
    pub(crate) fn reschedule_settling(&mut self, profile_id: ProfileId, settle_timer: TimerId) {
        if let Some(post) = self.profiles.get_mut(profile_id).and_then(Profile::post_fire_burst_mut)
        {
            debug_assert!(
                matches!(post.phase, PostFirePhase::Settling { .. }),
                "reschedule_settling off a non-Settling phase (profile = {profile_id:?})",
            );
            post.phase = PostFirePhase::Settling { settle_timer };
        }
    }

    /// Active → Idle. The active burst's timers are not explicitly cancelled — lazy invalidation in
    /// `pop_expired` drops them when they fire. Idempotent: silent no-op on already-Idle Profiles.
    ///
    /// **Cancel-first entry precondition.** No caller may reach here with `Profile(profile_id)`'s
    /// `ProbeSlot` still armed — the burst-end `map_state` consumes the prior burst (its Active arm
    /// discards the burst payload), and an armed Verifying/Rebasing slot reaching that drop trips
    /// `ProbeSlot`'s linearity tripwire. Debug-asserted at entry; the proof that all callers satisfy
    /// it lives at the assert.
    ///
    /// **Draining-exit driver.** After the focal Profile is Idle, sweep *every* currently-`Draining`
    /// Profile and re-evaluate the pure query [`crate::coverage::has_active_standard_descendant`];
    /// rest each whose query is now false ([`Self::transition_to_batching`]): its window has closed,
    /// so its timer is due, and the reconfirm read is taken where it pops, in this tick or the next
    /// — this helper reads no clock. The reconfirm condition can only flip false at *some*
    /// descendant's burst finish, so re-checking all Draining Profiles at every finish is sufficient
    /// — and, unlike walking the finishing Profile's covering chain, it cannot strand a Draining
    /// ancestor that a mid-burst topology move took off that chain. The exit is then bounded-latency
    /// (it waits for the gating descendant's own guaranteed, deadline-bounded finish), never a
    /// permanent strand. The reconfirm read's answer is folded on its own, so the verdict does not
    /// depend on the splice-mutated `Profile.current`.
    ///
    /// **Burst-finish directive.** If the prior state's [`BurstFinish`] is [`BurstFinish::Reap`]
    /// (the last Sub was detached mid-burst), `Engine::reap_profile` runs in the same step after
    /// the Draining sweep — `via = DeferredFromBurst` distinguishes this path from the immediate
    /// reap in `detach_sub_inner`. Otherwise the Profile rests at [`ProfileState::Idle`].
    pub(crate) fn finish_burst_to_idle(&mut self, profile_id: ProfileId, out: &mut StepOutput) {
        // Cancel-first entry precondition (debug). The `map_state` below consumes the prior burst;
        // an armed Verifying/Rebasing slot reaching that drop trips ProbeSlot's linearity tripwire.
        // Every production caller consumes the slot first by structural category — the categories
        // are mutually exclusive and each call site satisfies exactly one:
        //  - Response-path dispatchers (every dispatch arm reached through `on_probe_response`:
        //    dispatch_{seed,standard, rebase}_{ok,vanished,failed}, plus the ceiling-forced /
        //    ceiling-unreadable / walker-contract-violated arms) run only after the typed demux
        //    disarmed via take_owner_probe; nothing between that disarm and the call re-arms.
        //  - Awaiting-phase callers (on_effect_complete reap, handle_gate_deadline zombie) are
        //    guarded to Active(PostFire(Awaiting)) — Awaiting holds no slot.
        //  - Pure-teardown callers (finalize_anchor_lost, detach_sub_inner's last-Sub Active arm,
        //    on_sensor_overflow's Active arm) disarm first: cancel_owner_probe on teardown /
        //    overflow-reap paths, take_owner_probe on the overflow-reseed path. Named at this
        //    boundary, not left solely to the far-end ProbeSlot::drop tripwire — that fires frames
        //    downstream and is structurally bypassed by every test that pre-consumes the slot. The
        //    tripwire stays the release fail-stop; this makes the omission fail in unit tests on
        //    the dev (kqueue) platform too. Deliberately the strong form: pending_probe_for also
        //    covers a Pending Profile's descent slot, so this additionally forbids reaching here
        //    mid-descent armed — vacuous in v1 (no caller does) but free extra defense at the same
        //    boundary; narrowing to Active-only would add a phase branch for an unreachable case.
        //    Borrow-clean: the &self projection ends before the &mut get_mut, and a stale id yields
        //    None so the assert holds trivially ahead of the get_mut early-return.
        debug_assert!(
            self.pending_probe_for(profile_id).is_none(),
            "finish_burst_to_idle: probe slot still armed — the caller \
             must consume it first (cancel_owner_probe on a teardown or \
             overflow-reap path; take_owner_probe on the response or \
             overflow-reseed path); profile = {profile_id:?}",
        );
        // Consume the prior burst via `map_state` and read its `BurstFinish` directive out. `intent`
        // is not read here — the Draining sweep below is intent-agnostic.
        //
        // The Active arm installs `Idle` *inside* the transform, so the focal Profile is `Idle` for
        // the rest of the helper — the load-bearing exclusion from its own
        // `has_active_standard_descendant` query (it is no longer in an Active Standard burst) now
        // holds structurally, not by post-swap sequencing. `finish` is captured here, not re-read
        // after the swap, so the reap decision is locked in at burst-end entry; the consumed burst
        // (whose `ProbeSlot` the cancel-first precondition guarantees disarmed) drops as the
        // closure's `_` discards it. The Idle / Pending arm reinstalls the prior unchanged in the
        // same single reconcile — no Idle-swap-then-restore — yielding `None`; the outer `None` is
        // a stale id. Either flattens to "nothing to drain or reap" → return.
        let Some(finish) = self
            .profiles
            .map_state(profile_id, |prior| match prior {
                ProfileState::Active(
                    ActiveBurst::PreFire(_) | ActiveBurst::PostFire(_),
                    finish,
                ) => (ProfileState::Idle, Some(finish)),
                other => (other, None),
            })
            .flatten()
        else {
            return;
        };

        // Intent-agnostic Draining sweep. The reconfirm condition `has_active_standard_descendant(A)`
        // can only flip false at *some* descendant's burst finish; rather than walk the finishing
        // Profile's (possibly topology-moved) covering chain, re-evaluate the pure query for *every*
        // currently-Draining Profile. The focal Profile is already Idle (above), so it is correctly
        // excluded from its own predicate. Pass 1 is pure reads (`&Tree` + `&ProfileMap`, all shared
        // — borrow-clean against the inner `&self.profiles` re-borrow); Draining is a rare, tiny
        // phase (typically 0–1 Profiles). Pass 2 takes `&mut self` to rest each released burst; its
        // due timer takes the reconfirm read.
        let reconfirm: SmallVec<[ProfileId; 4]> = self
            .profiles
            .iter()
            .filter_map(|(id, a)| {
                (a.state().is_draining()
                    && !crate::coverage::has_active_standard_descendant(
                        &self.tree,
                        &self.profiles,
                        id,
                        &mut self.coverage_scratch,
                    ))
                .then_some(id)
            })
            .collect();
        for ancestor in reconfirm {
            self.transition_to_batching(ancestor, out);
        }

        // Honour the burst-finish directive captured from the prior state. `Reap` is set by
        // `detach_sub_inner` (last Sub detached mid-burst); we defer the reap to here so the
        // Profile's burst doesn't fire Effects against a Sub registry that no longer holds the
        // reference. `ReturnToIdle` leaves the Profile resting at Idle (the `map_state` Active arm
        // above installed it as part of the same single reconcile).
        if matches!(finish, BurstFinish::Reap { .. }) {
            self.reap_profile(profile_id, ReapTrigger::DeferredFromBurst, out);
        }
    }

    /// Absorb a post-fire FsEvent — the self-trigger guard. The post-fire phases (`Awaiting |
    /// Rebasing | Settling`) must not start a fresh burst: the command the burst just fired writes
    /// to the watched tree, and every such write would otherwise drive its own burst (the
    /// self-trigger loop). The event is deferred into `PostFireBurst.final_window_residual` (the
    /// restart seed) and the absorb timestamp is recorded on `PostFireBurst.last_event_time`.
    ///
    /// The rebase loop's soundness does **not** depend on the residual set: the rebase probe walks
    /// `WholeSubtree`, so every absorbed event is re-observed by the next read whether or not it is
    /// recorded here. The residual survives only as the final-window restart seed (reset at every
    /// `Rebasing` entry by `transition_to_rebasing`); it is the POSIX content-edit hole's closure
    /// for the *restart* decision, not the walk.
    ///
    /// **`last_event_time` is the settle-debounce deadline source of truth.** The post-fire
    /// `Settling` window's quiet-check reckons from this field: `handle_post_fire_settle_expired`
    /// reads it on expiry to decide reschedule (events arrived since the timer was scheduled) vs
    /// transition to `Rebasing` (quiet for ≥ settle).
    ///
    /// What it absorbs is what was said while the command runs — by an event, or by a bind that found
    /// its entry not as read; its caller narrates which.
    pub(crate) fn absorb_event_into_fire_tail(
        &mut self, profile_id: ProfileId, noted: &Noted, now: Instant, out: &mut StepOutput,
    ) {
        if !self.require_active_post_fire(profile_id, BurstHelper::AbsorbEventIntoFireTail, out) {
            return;
        }
        if let Some(post) = self.profiles.get_mut(profile_id).and_then(Profile::post_fire_burst_mut)
        {
            post.final_window_residual.note(noted.clone());
            post.last_event_time = Some(now);
        }
    }

    /// Restart a fresh Standard `Batching` burst from the fire-tail residual — the consumer for
    /// events `absorb_event_into_fire_tail` accumulated after the rebase probe was already in flight.
    /// Single source of `Active(PostFire)` → `Active(PreFire(Batching))` typed move (via
    /// [`specter_core::PostFireBurst::into_pre_fire_residual`]); the inverse of
    /// `transition_to_awaiting`'s fire move.
    ///
    /// **Caller.** The verdict-terminal router (`finish_verdict_terminal`, `Restart` disposition)
    /// only — reached from `dispatch_rebase_read` where a rebase settles (natural or at its ceiling),
    /// after `rebase_baseline`, and only once the router has established the residual is non-empty
    /// and the burst is [`BurstFinish::ReturnToIdle`]. Origin-agnostic — a Seed-origin residual
    /// restarts too; `into_pre_fire_residual` sets `intent: Standard` because a restarted debounce
    /// burst *is* Standard by definition.
    ///
    /// **No refcount edges.** The typed `PostFire → PreFire` move preserves the watched anchor: it
    /// neither installs nor releases a contribution, so the restarted burst keeps the original
    /// burst's kernel-watch state without a finish/start round-trip. (There is no ancestor counter
    /// to balance either — the reconfirm is a fresh query.)
    ///
    /// **Slot-consumed precondition.** The `map_state` below consumes the post-fire burst (its
    /// closure discards the burst payload); an armed `Rebasing` slot reaching that drop trips
    /// `ProbeSlot`'s linearity tripwire. The sole caller runs only after `on_profile_probe_response`
    /// disarmed via `take_owner_probe` — the same precondition `finish_burst_to_idle` carries on
    /// the path this replaces. Debug-asserted at entry.
    ///
    /// The restart re-enters `Batching` (not an immediate re-probe), so it is settle-debounced and
    /// burst-deadline-bounded exactly like a fresh `start_standard_burst` — it self-heals at the
    /// external change rate and cannot livelock.
    pub(crate) fn restart_burst_from_fire_tail_residual(
        &mut self, profile_id: ProfileId, now: Instant, out: &mut StepOutput,
    ) {
        if !self.require_active_post_fire(
            profile_id,
            BurstHelper::RestartBurstFromFireTailResidual,
            out,
        ) {
            return;
        }
        // Slot-consumed precondition (debug). Borrow-clean: the &self projection ends before the
        // &mut get below, and a stale id yields None so the assert holds trivially ahead of the
        // early-return.
        debug_assert!(
            self.pending_probe_for(profile_id).is_none(),
            "restart_burst_from_fire_tail_residual: probe slot still armed \
             — the caller must consume it first (take_owner_probe on the \
             rebase response path); profile = {profile_id:?}",
        );

        // `settle` / `max_settle` / `fold_latched` captured on a live-id read; the entry gate already
        // proved `Active(PostFire(_))`, so no shape re-check guards them. `fold_latched` is the
        // restart's birth consult — the restart IS the next pre-fire burst's birth, so an `absorb`
        // window armed during post-fire (still live at `now`) folds the residual-carried events too.
        let (Some(p), Some(settle)) =
            (self.profiles.get(profile_id), self.settle_floor(profile_id))
        else {
            return;
        };
        let (max_settle, fold_latched) = (p.max_settle(), p.absorb_window_live(now));
        // The restart is a pre-fire burst birth, so it begins from the drained standing obligation
        // like the other two constructors — the restarted burst owes it. Parks pair with burst
        // finishes, so it is empty here in every current sequence; the uniform drain keeps the birth
        // rule one rule and a future park edge cannot strand evidence.
        let parked = self
            .profiles
            .get_mut(profile_id)
            .map_or_else(Owed::default, Profile::take_standing_obligation);

        // Its deadline, and its first rest, which it is born to as a fresh `start_standard_burst` is.
        let deadline = self.timers.schedule(now + max_settle, profile_id, TimerKind::BurstDeadline);

        // Typed restart move PostFire → PreFire — the inverse of `transition_to_awaiting`'s fire
        // move. `into_pre_fire_residual` consumes the post-fire burst by value, so the transform
        // primitive `map_state` extracts the prior and installs the fresh resting pre-fire result
        // in one reconcile — no swap-to-Idle-then-reinstall dance. `finish` (ReturnToIdle by the
        // caller's gate) rides across unchanged, preserving a mid-tail `mark_active_for_reap`. The
        // non-PostFire arm is post-gate-impossible: it `debug_assert`s loudly and degrades by
        // reinstalling the prior, never panicking a release daemon.
        self.profiles.map_state(profile_id, |prior| match prior {
            ProfileState::Active(ActiveBurst::PostFire(post), finish) => (
                ProfileState::Active(
                    ActiveBurst::PreFire(Box::new(post.into_pre_fire_residual(
                        parked,
                        deadline,
                        now,
                        fold_latched,
                        settle,
                        |at| self.timers.schedule(at, profile_id, TimerKind::Settle),
                    ))),
                    finish,
                ),
                (),
            ),
            other => {
                debug_assert!(
                    false,
                    "restart_burst_from_fire_tail_residual: entry gate \
                     proved Active(PostFire(_)); map_state saw {:?}",
                    other.discriminant(),
                );
                (other, ())
            }
        });
        // `map_state`'s `Option<()>` is dropped: `None` is a stale id, dead after the entry gate.
    }
}

/// Descend `listing` and the `Tree` together from `anchor` along `path`, and return the slot where
/// the descent stops: at the first component `listing` does not hold as a directory it read, or the
/// Tree holds no slot for. A walk rooted there has its prior in `listing`, and its answer grafts —
/// the splice resolves the same names through the same listings.
///
/// A leaf, a boundary, an unlisted name and a reaped slot each stop the descent one level up, so
/// every stop moves the root only *up*: the result is an ancestor-or-equal of `path`. A `path` not
/// under the anchor never starts the descent.
fn listed_ancestor(
    anchor: ResourceId, listing: &Arc<DirSnapshot>, path: &Path, tree: &Tree,
) -> ResourceId {
    let Some(rel) = tree.get(anchor).and_then(|a| path.strip_prefix(a.path()).ok()) else {
        return anchor;
    };
    let (mut slot, mut frame) = (anchor, listing);
    for component in rel.components() {
        // A non-UTF-8 component names nothing a listing can hold.
        let Some(segment) = component.as_os_str().to_str() else {
            break;
        };
        let Some(next_frame) = frame.lookup_covered_dir(segment) else {
            break;
        };
        let Some(next_slot) = tree.lookup(Some(slot), segment) else {
            break;
        };
        (slot, frame) = (next_slot, next_frame);
    }
    slot
}

/// Where a pre-fire walk sent to read `read` roots, and what it must read afresh there — one value,
/// so the two cannot diverge:
///
/// - The whole subtree owed, or no listing to stand on → the anchor, `WholeSubtree`. A file anchor's
///   view is a leaf: kqueue per-file FDs surface events at the file directly, and the walker's
///   [`specter_core::ProbeRequest::AnchorFile`] arm lstat's it, the whole of what the anchor is. A
///   walk sent over no view — a Seed's, before its first fully read answer — has nothing to root at
///   or to skip against, so it reads the whole subtree, and says so.
/// - Paths → their chains, rooted at the deepest directory on the way to their component-LCA that
///   the Profile's `current` lists as read ([`listed_ancestor`]). Graftability is read where it is
///   defined: the response splices into `current` at the root, which takes a read listing at every
///   hop, and the emission ships the root's own listing as the walk's prior. The LCA is of *paths*,
///   so a slot reaped mid-burst cannot collapse the scope below where something was named; the
///   descent moves the root only up from it, so no chain is clipped.
///
/// One should-never, `debug_assert!`ed: an empty read — a burst names something at its birth or owes
/// the whole subtree, and what it owes only grows — degrades to the whole subtree.
pub(crate) fn pre_fire_walk(p: &Profile, read: Owed, tree: &Tree) -> (ResourceId, ProofObligation) {
    let anchor = p.resource();
    let (Owed::Paths(paths), Some(listing)) = (read, p.current_dir()) else {
        return (anchor, ProofObligation::WholeSubtree);
    };
    let root = paths.lca().map_or(anchor, |lca| listed_ancestor(anchor, listing, &lca, tree));
    match NonEmptyPathSet::new(paths.into()) {
        Some(chains) => (root, ProofObligation::Chains(chains)),
        None => {
            debug_assert!(
                false,
                "pre_fire_walk: nothing to read for anchor {anchor:?} — a burst names something at \
                 its birth or owes the whole subtree; degrading to the whole subtree",
            );
            (anchor, ProofObligation::WholeSubtree)
        }
    }
}

#[cfg(test)]
mod tests {
    // Tests prioritize readability over the workspace's pedantic style budget.
    #![allow(
        clippy::manual_let_else,
        clippy::match_wildcard_for_single_variants,
        clippy::missing_const_for_fn,
        clippy::needless_pass_by_value,
        clippy::too_many_lines
    )]

    use super::LOOK_REST;
    use crate::Engine;
    use specter_core::testkit::{
        covered, denied, dir_snap, dir_snap_nested, empty_program, proven,
    };
    use specter_core::{
        ActiveBurst, BurstIntent, ChildEntry, ClassSet, Deadline, DirSnapshot, EffectScope,
        EntryKind, FsIdentity, Input, LeafEntry, Noted, Opened, PreFirePhase, ProbeFailure,
        ProbeOp, ProbeOutcome, ProbeRequest, Profile, ProfileIdentity, ProfileState,
        ProofAuthority, ProofObligation, Reach, Reopened, ResourceKind, ResourceRole, SpawnSpec,
        StepOutput, Sub, SubParams, SubtreeScan, TimerKind, Unsettled,
    };
    use std::collections::BTreeSet;
    use std::time::{Duration, Instant, UNIX_EPOCH};

    const SETTLE: Duration = Duration::from_millis(100);
    const MAX_SETTLE: Duration = Duration::from_secs(6);
    const NO_EVENTS: ClassSet = ClassSet::EMPTY;
    /// A mask that announces both classes of a subtree's proof, so a closing read reads the chains
    /// of what the burst was told and owes, rooted at their listed ancestor — the shape the root
    /// and chains pins below lock. A mask that misses a class opts into [`NO_EVENTS`] explicitly.
    const EVENTS_COMPLETE: ClassSet = ClassSet::SUBTREE_CHANGES;

    /// Attach `profile` with the Sub every production Profile holds, debouncing at [`SETTLE`]: a
    /// burst reads its floor from the registry where it arms a window.
    fn attach_with_sub(e: &mut Engine, profile: Profile) -> specter_core::ProfileId {
        let pid = e.profiles.attach(&mut e.tree, profile);
        let spawn = SpawnSpec::new(empty_program(), EffectScope::SubtreeRoot);
        e.subs.insert(Sub::declared(pid, "w".into(), SubParams { settle: SETTLE, spawn }));
        pid
    }

    /// Build an Engine with a single Profile anchored at `/anchor`, listing an empty directory.
    /// Returns the Engine + the `ProfileId`. The anchor claim's flag is set, without the Tree
    /// contribution no pin here reads, because the burst helpers' Idle entries assert it (an
    /// anchorless rest is `Parked`, never a burst entry).
    fn engine_with_profile() -> (Engine, specter_core::ProfileId) {
        let mut e = Engine::new();
        let r = e.tree.ensure_root("/anchor", ResourceRole::User);
        e.tree.set_kind(r, ResourceKind::Dir);
        let pid = attach_with_sub(
            &mut e,
            Profile::new(
                r,
                ProfileIdentity::new(SubtreeScan::builder().build(), MAX_SETTLE, EVENTS_COMPLETE),
                None,
            ),
        );
        list(&mut e, pid, dir_snap(&[]));
        e.profiles.get_mut(pid).expect("freshly attached").install_anchor_claim_held();
        (e, pid)
    }

    /// Install `listing` as the Profile's `current` — the read snapshot a Standard target descends.
    /// A Standard burst opens only over a settled baseline, so a pin that computes a Standard target
    /// gives its Profile the listing production would hold.
    fn list(e: &mut Engine, pid: specter_core::ProfileId, listing: Arc<DirSnapshot>) {
        e.profiles.get_mut(pid).expect("live Profile").install_dir_current(listing);
    }

    /// The live resource's materialised path — the chain a change at it is noted by, and what
    /// anchor-rooted resolution re-descends. Panics on a stale id (a fixture bug).
    fn rpath(e: &Engine, id: ResourceId) -> Arc<Path> {
        Arc::clone(e.tree.get(id).expect("live resource").path())
    }

    /// The kind of every timer in `e`'s heap, earliest first, each taken off it.
    fn take_timers(e: &mut Engine) -> Vec<TimerKind> {
        std::iter::from_fn(|| e.timers.pop_top()).map(|timer| timer.kind).collect()
    }

    #[test]
    fn start_seed_burst_cold_arm_verifying_and_emits_probe() {
        let (mut e, pid) = engine_with_profile();
        let mut out = StepOutput::default();
        let now = Instant::now();
        e.start_seed_burst(pid, None, now, &mut out);

        // Cold-arm contract: Verifying at construction, ProbeSlot armed. Told nothing, owing the
        // whole subtree, and no window: nothing asked the burst for quiet.
        let p = e.profiles.get(pid).unwrap();
        let burst = match p.state() {
            ProfileState::Active(ActiveBurst::PreFire(b), _) => b,
            _ => panic!("expected Active"),
        };
        assert_eq!(burst.intent, BurstIntent::Seed);
        assert!(matches!(burst.phase, PreFirePhase::Verifying { .. }));
        assert!(burst.named.is_empty(), "nothing was said to a cold Seed");
        assert!(matches!(burst.owed, Owed::Whole), "a Seed owes the whole subtree");
        assert_eq!(burst.opened, None, "nothing asked a cold Seed for quiet");

        // Its deadline is the one timer it holds: the rest it was born to drops unread.
        assert_eq!(e.next_deadline(), Some(now + MAX_SETTLE));

        // Probe emitted at construction.
        assert_eq!(out.probe_ops().len(), 1);
        let _ = e.cancel_all_in_flight_probes();
    }

    #[test]
    fn start_standard_burst_schedules_two_timers_no_probe() {
        let (mut e, pid) = engine_with_profile();
        let mut out = StepOutput::default();
        let r = e.profiles.get(pid).unwrap().resource();
        let rp = rpath(&e, r);
        e.start_standard_burst(pid, Noted::Listing(Arc::clone(&rp)), Instant::now(), &mut out);

        let p = e.profiles.get(pid).unwrap();
        let burst = match p.state() {
            ProfileState::Active(ActiveBurst::PreFire(b), _) => b,
            _ => panic!("expected Active"),
        };
        assert_eq!(burst.intent, BurstIntent::Standard);
        assert!(matches!(burst.phase, PreFirePhase::Batching { reach: Reach::Look, .. }));

        assert_eq!(take_timers(&mut e), [TimerKind::Settle, TimerKind::BurstDeadline]);

        // No probe yet: the look starts by its timer, after the drain that named it.
        assert!(out.probe_ops().is_empty());
    }

    #[test]
    fn transition_to_verifying_mints_correlation_and_emits_probe() {
        let (mut e, pid) = engine_with_profile();
        let mut out = StepOutput::default();
        let r = e.profiles.get(pid).unwrap().resource();
        let rp = rpath(&e, r);
        e.start_standard_burst(pid, Noted::Listing(Arc::clone(&rp)), Instant::now(), &mut out);
        let mut out = StepOutput::default();

        e.transition_to_verifying(pid, Reach::Close, Instant::now(), &mut out);

        match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(b), _) => {
                assert!(matches!(b.phase, PreFirePhase::Verifying { .. }));
            }
            _ => panic!("expected Active(PreFire)"),
        }
        let correlation =
            e.pending_probe_for(pid).expect("Verifying probe in flight on the state slot");

        // Output: one Probe whose correlation matches.
        let probe_correlation = out.probe_ops().iter().find_map(|op| match op {
            ProbeOp::Probe { request } => Some(request.correlation()),
            _ => None,
        });
        assert_eq!(probe_correlation, Some(correlation));
        let _ = e.cancel_all_in_flight_probes();
    }

    /// Central invariant: a Verifying burst's probe correlation lives on the state-resident
    /// `ProbeSlot` (there is no probe side table). Assert `pending_probe_for`'s projection equals
    /// the correlation read directly off the `Verifying` slot.
    #[test]
    fn verify_probe_correlation_is_state_resident() {
        let (mut e, pid) = engine_with_profile();
        let mut out = StepOutput::default();
        let r = e.profiles.get(pid).unwrap().resource();
        let rp = rpath(&e, r);
        e.start_standard_burst(pid, Noted::Listing(Arc::clone(&rp)), Instant::now(), &mut out);
        e.transition_to_verifying(pid, Reach::Close, Instant::now(), &mut out);

        let projected = e.pending_probe_for(pid).expect("a verify probe is in flight");

        // Identity is on the Verifying slot itself.
        let slot_correlation = match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(b), _) => match &b.phase {
                PreFirePhase::Verifying { slot, .. } => slot.correlation(),
                other => panic!("expected Verifying, got {other:?}"),
            },
            other => panic!("expected Active(PreFire), got {other:?}"),
        };
        assert_eq!(
            slot_correlation,
            Some(projected),
            "the Verifying slot carries the in-flight correlation",
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    /// A walk that could not read rests a `settle` from its answer, though its window closed earlier:
    /// no read follows it at once.
    #[test]
    fn an_unread_walk_rests_a_settle_though_its_window_closed() {
        let (mut e, pid) = engine_with_profile();
        let mut out = StepOutput::default();
        let r = e.profiles.get(pid).unwrap().resource();
        let (rp, t0) = (rpath(&e, r), Instant::now());
        e.start_standard_burst(pid, Noted::Listing(Arc::clone(&rp)), t0, &mut out);
        let sent = t0 + SETTLE;
        e.transition_to_verifying(pid, Reach::Close, sent, &mut out);
        // The response path disarms the slot before it takes the answer.
        let _ = e.take_owner_probe(pid);
        let _ = take_timers(&mut e);

        let answered = sent + SETTLE;
        e.unwalked(pid, [&rp], answered, &mut out);
        e.transition_to_batching(pid, &mut out);

        assert_eq!(
            e.timers.peek_top().map(|timer| (timer.kind, timer.deadline)),
            Some((TimerKind::Settle, answered + SETTLE)),
            "the rest waits a settle from the answer, not the window's close at {:?}",
            t0 + SETTLE,
        );
    }

    /// One look takes the listings and the departures its drain named, leaving the files to the
    /// closing read: what is noted while the burst rests for it arms nothing more. Its answer rests
    /// the burst [`LOOK_REST`] times what the look cost, counted from the answer.
    #[test]
    fn a_look_takes_its_drains_listings_and_rests_twenty_times_its_cost() {
        let (mut e, pid, root, a, b) = engine_with_two_children();
        let (rp, ap, bp) = (rpath(&e, root), rpath(&e, a), rpath(&e, b));
        let (t0, mut out) = (Instant::now(), StepOutput::default());
        e.start_standard_burst(pid, Noted::Listing(Arc::clone(&ap)), t0, &mut out);
        e.note(pid, &Noted::File(Arc::from(rp.join("f"))), t0, &mut out);
        e.note(pid, &Noted::Gone(Arc::from(bp.join("x"))), t0, &mut out);
        assert_eq!(take_timers(&mut e), [TimerKind::Settle, TimerKind::BurstDeadline]);

        let look = crate::testkit::batching_settle_id(&e, pid);
        let out =
            e.step(Input::TimerExpired { profile: pid, kind: TimerKind::Settle, id: look }, t0);
        match probe_request(&out) {
            ProbeRequest::Subtree { obligation: ProofObligation::Chains(chains), .. } => {
                let read: Vec<&Path> = chains.iter().map(AsRef::as_ref).collect();
                assert_eq!(read, [&*ap, &*bp], "the listing, and the one that held what left");
            }
            other => panic!("a look reads chains; got {other:?}"),
        }

        let cost = Duration::from_millis(2);
        let view = dir_snap_nested(&[("a", covered(dir_snap(&[]))), ("b", covered(dir_snap(&[])))]);
        let _ = crate::testkit::answer_walk(&mut e, pid, proven(view), t0 + cost);
        let mut out = StepOutput::default();
        e.note(pid, &Noted::Listing(Arc::clone(&ap)), t0 + cost, &mut out);
        assert_eq!(e.next_deadline(), Some(t0 + cost + cost * LOOK_REST), "its rest, then a look");
        let _ = e.cancel_all_in_flight_probes();
    }

    /// A look leaves the files to the closing read, which is still told them: a write heard in `a`,
    /// then a listing's event in `b`, takes a look at `b`, and the closing read that shows the write
    /// finds it announced and concludes.
    #[test]
    fn a_closing_read_after_a_look_is_still_told_the_files() {
        let file = |size| {
            let leaf = LeafEntry::synthetic(
                EntryKind::File,
                size,
                UNIX_EPOCH,
                FsIdentity::synthetic(1, 0),
            );
            dir_snap_nested(&[("f", ChildEntry::Leaf(leaf))])
        };
        let view =
            |size| dir_snap_nested(&[("a", covered(file(size))), ("b", covered(dir_snap(&[])))]);
        let (mut e, pid, root, _) =
            engine_listing(SubtreeScan::builder().build(), view(0), &["a", "b"]);
        let rp = rpath(&e, root);
        let (t0, mut out) = (Instant::now(), StepOutput::default());
        e.start_standard_burst(pid, Noted::File(Arc::from(rp.join("a/f"))), t0, &mut out);
        e.note(pid, &Noted::Listing(Arc::from(rp.join("b"))), t0, &mut out);
        let look = crate::testkit::batching_settle_id(&e, pid);
        let _ = e.step(Input::TimerExpired { profile: pid, kind: TimerKind::Settle, id: look }, t0);
        let _ = crate::testkit::answer_walk(&mut e, pid, proven(dir_snap(&[])), t0);

        crate::testkit::drain_due(&mut e, t0 + SETTLE);
        let out = crate::testkit::answer_walk(&mut e, pid, proven(view(5)), t0 + SETTLE);

        assert_eq!(out.effects().len(), 1, "the write the burst was told is no surprise");
        let _ = e.cancel_all_in_flight_probes();
    }

    /// A look is never the burst's last: one answered past the deadline, showing an entry for the
    /// first time, fires nothing, and the closing read the reached deadline owes goes at once.
    #[test]
    fn a_look_answered_at_a_reached_deadline_is_followed_by_the_closing_read() {
        let (mut e, pid, _root, a, _b) = engine_with_two_children();
        let (t0, mut out) = (Instant::now(), StepOutput::default());
        e.start_standard_burst(pid, Noted::Listing(rpath(&e, a)), t0, &mut out);
        let look = crate::testkit::batching_settle_id(&e, pid);
        let _ = e.step(Input::TimerExpired { profile: pid, kind: TimerKind::Settle, id: look }, t0);
        let reached = t0 + MAX_SETTLE;
        let deadline = crate::testkit::burst_deadline_id(&e, pid);
        let _ = e.step(
            Input::TimerExpired { profile: pid, kind: TimerKind::BurstDeadline, id: deadline },
            reached,
        );

        let shown = dir_snap(&[("new", EntryKind::File, 1)]);
        let out = crate::testkit::answer_walk(&mut e, pid, proven(shown), reached);

        assert!(out.effects().is_empty(), "a look's answer concludes nothing");
        assert!(
            matches!(
                e.profiles.get(pid).and_then(Profile::pre_fire_burst).map(|pre| &pre.phase),
                Some(PreFirePhase::Verifying { reach: Reach::Close, .. })
            ),
            "the deadline's closing read follows at once",
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    /// Nor is a look that could not read: answered unread, or failed for want of a resource, past
    /// the deadline, it is followed by the closing read at once.
    #[test]
    fn a_look_that_could_not_read_at_a_reached_deadline_is_followed_by_the_closing_read() {
        let denied = BTreeSet::from([Arc::from(Path::new("/root/a/x"))]);
        let unread = ProbeOutcome::SubtreeProven {
            snapshot: dir_snap(&[]),
            authority: ProofAuthority::certify(denied),
        };
        let wanting = ProbeOutcome::Failed(ProbeFailure::Transient { errno: 24 });
        for answer in [unread, wanting] {
            let (mut e, pid, _root, a, _b) = engine_with_two_children();
            let (t0, mut out) = (Instant::now(), StepOutput::default());
            e.start_standard_burst(pid, Noted::Listing(rpath(&e, a)), t0, &mut out);
            let look = crate::testkit::batching_settle_id(&e, pid);
            let _ =
                e.step(Input::TimerExpired { profile: pid, kind: TimerKind::Settle, id: look }, t0);
            let deadline = crate::testkit::burst_deadline_id(&e, pid);
            let reached = t0 + MAX_SETTLE;
            let _ = e.step(
                Input::TimerExpired { profile: pid, kind: TimerKind::BurstDeadline, id: deadline },
                reached,
            );

            let _ = crate::testkit::answer_walk(&mut e, pid, answer, reached);

            assert!(
                matches!(
                    e.profiles.get(pid).and_then(Profile::pre_fire_burst).map(|pre| &pre.phase),
                    Some(PreFirePhase::Verifying { reach: Reach::Close, .. })
                ),
                "the deadline's closing read follows at once",
            );
            let _ = e.cancel_all_in_flight_probes();
        }
    }

    /// A look leaves what the burst could not read as it is — it was not sent for it — and a closing
    /// read that reads all it was sent for clears it, so a directory that closes again is named
    /// again.
    #[test]
    fn only_a_closing_read_clears_what_the_burst_could_not_read() {
        let (mut e, pid, root, _a, b) = engine_with_two_children();
        let (rp, bp) = (rpath(&e, root), rpath(&e, b));
        let (now, mut out) = (Instant::now(), StepOutput::default());
        let unread = |e: &Engine| {
            let pre = e.profiles.get(pid).and_then(Profile::pre_fire_burst).expect("a burst");
            pre.unread.iter().map(Arc::clone).collect::<Vec<_>>()
        };
        e.start_standard_burst(pid, Noted::Listing(rp), now, &mut out);
        e.transition_to_verifying(pid, Reach::Close, now, &mut out);
        let _ = e.take_owner_probe(pid);
        e.unwalked(pid, [&bp], now, &mut out);
        e.transition_to_batching(pid, &mut out);

        e.transition_to_verifying(pid, Reach::Look, now, &mut out);
        let _ = e.take_owner_probe(pid);
        e.walked(pid, None, now);
        assert_eq!(unread(&e), [Arc::clone(&bp)], "a look leaves it");

        e.transition_to_batching(pid, &mut out);
        e.transition_to_verifying(pid, Reach::Close, now, &mut out);
        let _ = e.take_owner_probe(pid);
        e.walked(pid, None, now);
        assert!(unread(&e).is_empty(), "a closing read that read clears it");
    }

    /// C2 backstop: `finish_burst_to_idle` debug-asserts the owner's `ProbeSlot` is already disarmed
    /// at function entry. Reaching it with a *genuinely armed* `Active(PreFire(Verifying))` (the
    /// slot in flight, NOT pre-consumed) must trip the assert loudly rather than silently dropping
    /// the armed slot and orphaning its correlation. `#[should_panic]` on a `debug_assert!` only
    /// triggers under debug assertions; nextest runs the debug profile by default, so this is
    /// exercised.
    #[test]
    #[should_panic(expected = "finish_burst_to_idle: probe slot still armed")]
    fn finish_burst_to_idle_armed_slot_trips_debug_assert() {
        let (mut e, pid) = engine_with_profile();
        let mut out = StepOutput::default();
        let r = e.profiles.get(pid).unwrap().resource();
        let rp = rpath(&e, r);
        e.start_standard_burst(pid, Noted::Listing(Arc::clone(&rp)), Instant::now(), &mut out);
        e.transition_to_verifying(pid, Reach::Close, Instant::now(), &mut out);
        // Genuinely armed: NO `take_owner_probe` pre-consume. This is the whole point — the slot
        // reaches finish_burst_to_idle armed.
        assert!(
            e.pending_probe_for(pid).is_some(),
            "fixture: Verifying slot genuinely armed (NOT pre-consumed)",
        );

        // Trips the C2 debug_assert at function entry. The slot is never disarmed, so no
        // `cancel_all_in_flight_probes` teardown is reachable (and unwinding through it would itself
        // trip the ProbeSlot Drop tripwire) — `#[should_panic]` is the contract.
        e.finish_burst_to_idle(pid, &mut out);
    }

    /// C2 positive: the legitimate caller path — a probe response that already disarmed the slot
    /// via `take_owner_probe` — does NOT trip the assert. `finish_burst_to_idle` returns normally
    /// and the Profile lands in `Idle`. Pins the assert as a precondition witness, not a blanket
    /// ban on the function.
    #[test]
    fn finish_burst_to_idle_after_disarm_returns_to_idle() {
        let (mut e, pid) = engine_with_profile();
        let mut out = StepOutput::default();
        let r = e.profiles.get(pid).unwrap().resource();
        let rp = rpath(&e, r);
        e.start_standard_burst(pid, Noted::Listing(Arc::clone(&rp)), Instant::now(), &mut out);
        e.transition_to_verifying(pid, Reach::Close, Instant::now(), &mut out);
        // Mirror the real response path: the Verifying slot is disarmed via `take_owner_probe` before
        // burst-end.
        let _ = e.take_owner_probe(pid);
        assert!(e.pending_probe_for(pid).is_none(), "slot consumed, mirroring on_probe_response");

        e.finish_burst_to_idle(pid, &mut out);

        assert!(
            matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Idle),
            "legitimate disarmed caller path returns the Profile to Idle",
        );
    }

    #[test]
    fn event_storm_during_batching_does_not_amplify_settle() {
        // A storm of a file's notes during Batching inserts no timer: each moves the window alone,
        // and the timer's pop re-arms where the window's close moved, otherwise reads. The heap's
        // inserts are bounded by reads, not by events.
        let (mut e, pid) = engine_with_profile();
        let mut out = StepOutput::default();
        let r = e.profiles.get(pid).unwrap().resource();
        let file: Arc<Path> = Arc::from(rpath(&e, r).join("f"));
        let t0 = Instant::now();
        e.start_standard_burst(pid, Noted::File(Arc::clone(&file)), t0, &mut out);

        // Ten notes at 50 ms intervals during the Standard burst.
        let mut last_event = t0;
        for k in 1..=10 {
            last_event = t0 + Duration::from_millis(50 * k);
            let mut out = StepOutput::default();
            e.note(pid, &Noted::File(Arc::clone(&file)), last_event, &mut out);
        }

        // ── Invariant 1: the window opened at the latest note.
        let burst = match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(b), _) => b,
            _ => panic!("expected Active"),
        };
        assert_eq!(
            burst.opened,
            Some(Opened { at: last_event, by: Unsettled::Event }),
            "the window opened at the most recent note",
        );
        let initial_settle_timer = match burst.phase {
            PreFirePhase::Batching { timer, .. } => timer,
            _ => panic!("expected Batching"),
        };

        // ── Invariant 2: the storm inserted no timer. The heap holds what `start_standard_burst`
        // armed, one settle timer and the deadline, taken off it here so that what the reschedule
        // below arms is all it holds.
        assert_eq!(
            take_timers(&mut e),
            [TimerKind::Settle, TimerKind::BurstDeadline],
            "exactly one settle timer per burst (no per-event reinsert)",
        );

        // ── Invariant 3: the initial timer pops before the window's close moved to `last_event +
        // settle`: `on_settle_expired` re-arms a fresh timer there, and the phase stays Batching.
        let expiry_now = t0 + SETTLE; // initial timer's deadline
        let _ = e.step(
            Input::TimerExpired { profile: pid, kind: TimerKind::Settle, id: initial_settle_timer },
            expiry_now,
        );

        let phase = match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(pre), _) => &pre.phase,
            _ => panic!("expected Active(PreFire) after reschedule"),
        };
        let rescheduled_timer = match phase {
            PreFirePhase::Batching { timer, .. } => *timer,
            PreFirePhase::Verifying { .. } | PreFirePhase::Draining => {
                panic!("expected Batching after reschedule, got {phase:?}")
            }
        };
        assert_ne!(
            rescheduled_timer, initial_settle_timer,
            "the re-arm mints a fresh TimerId; the initial id is no longer referenced",
        );

        // ── Invariant 4: the re-armed timer is at the window's close, `last_event + settle`.
        assert_eq!(
            e.next_deadline(),
            Some(last_event + SETTLE),
            "the re-armed timer is at last_event + settle",
        );

        // ── Invariant 5: when the re-armed timer expires and no further notes have come in, the
        // window has closed and on_settle_expired reads.
        let final_expiry = last_event + SETTLE;
        let _ = e.step(
            Input::TimerExpired { profile: pid, kind: TimerKind::Settle, id: rescheduled_timer },
            final_expiry,
        );
        let final_phase = match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(pre), _) => &pre.phase,
            other => panic!("expected Active(PreFire), got {other:?}"),
        };
        assert!(
            matches!(final_phase, PreFirePhase::Verifying { .. }),
            "after quiet ≥ settle, on_settle_expired reads; got {final_phase:?}",
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    #[test]
    fn finish_burst_to_idle_returns_profile_to_idle() {
        let (mut e, pid) = engine_with_profile();
        let mut out = StepOutput::default();
        e.start_seed_burst(pid, None, Instant::now(), &mut out);
        out.watch_ops.clear();
        // Production reaches `finish_burst_to_idle` from a probe-response / effect-complete path
        // that has already disarmed the in-flight slot via `take_owner_probe`. Mirror that consume.
        let _ = e.take_owner_probe(pid);

        e.finish_burst_to_idle(pid, &mut out);

        assert!(matches!(e.profiles.get(pid).unwrap().state(), ProfileState::Idle));
    }

    #[test]
    fn finish_burst_to_idle_on_idle_is_noop() {
        let (mut e, pid) = engine_with_profile();
        let mut out = StepOutput::default();
        e.finish_burst_to_idle(pid, &mut out);
        assert!(out.watch_ops.is_empty());
        assert!(out.probe_ops().is_empty());
    }

    #[test]
    fn burst_deadline_unchanged_across_phase_transitions() {
        let (mut e, pid) = engine_with_profile();
        let mut out = StepOutput::default();
        e.start_seed_burst(pid, None, Instant::now(), &mut out);
        let deadline = |e: &Engine| match e.profiles.get(pid).unwrap().state() {
            ProfileState::Active(ActiveBurst::PreFire(pre), _) => pre.deadline,
            _ => panic!("expected Active(PreFire)"),
        };
        let armed = deadline(&e);
        assert!(matches!(armed, Deadline::Armed(_)), "a burst arms its deadline at its birth");
        let r = e.profiles.get(pid).unwrap().resource();
        let rp = rpath(&e, r);

        e.note(pid, &Noted::Listing(rp), Instant::now(), &mut out);
        let _ = e.take_owner_probe(pid);
        e.transition_to_batching(pid, &mut out);
        assert_eq!(armed, deadline(&e), "no note and no rest arms the deadline again");
    }

    #[test]
    fn transition_to_draining_swaps_phase_only() {
        let (mut e, pid) = engine_with_profile();
        let mut out = StepOutput::default();
        e.start_seed_burst(pid, None, Instant::now(), &mut out);
        // Cold-arm: Verifying-at-construction. Production reaches `transition_to_draining` only from
        // a Verifying probe response, which has already disarmed the slot via `take_owner_probe`.
        // Mirror that consume here.
        let _ = e.take_owner_probe(pid);

        e.transition_to_draining(pid, &mut out);

        let p = e.profiles.get(pid).unwrap();
        let burst = match p.state() {
            ProfileState::Active(ActiveBurst::PreFire(b), _) => b,
            _ => panic!(),
        };
        assert!(matches!(burst.phase, PreFirePhase::Draining));
        assert_eq!(burst.intent, BurstIntent::Seed, "intent preserved");
    }

    // ---------------------------------------------------------------------------
    // Precondition diagnostics
    //
    // The precondition gates upgrade silent-return on state mismatch to a typed diagnostic
    // (`InvalidBurstTransition`). The tests below pin each gate variant by invoking a helper on a
    // deliberately wrong state.
    // ---------------------------------------------------------------------------

    #[test]
    fn precondition_diagnoses_active_helper_called_on_idle() {
        // `transition_to_verifying` requires `Active(PreFire(_))`. Calling it on a fresh Idle Profile
        // triggers the precondition: the helper bails without minting a correlation, without emitting
        // a Probe, and surfaces `InvalidBurstTransition` tagged with `observed: Idle`.
        let (mut e, pid) = engine_with_profile();
        let mut out = StepOutput::default();

        e.transition_to_verifying(pid, Reach::Close, Instant::now(), &mut out);

        assert!(out.probe_ops().is_empty(), "helper bails before any probe-side side effects");
        let saw = out.diagnostics.iter().any(|d| {
            matches!(
                d,
                specter_core::Diagnostic::InvalidBurstTransition {
                    profile,
                    helper: specter_core::BurstHelper::TransitionToVerifying,
                    observed: specter_core::ProfileStateDiscriminant::Idle,
                } if *profile == pid,
            )
        });
        assert!(
            saw,
            "InvalidBurstTransition emitted with helper + observed tags; got {:?}",
            out.diagnostics,
        );
    }

    #[test]
    fn precondition_diagnoses_idle_helper_called_on_active() {
        // `start_seed_burst` requires `Idle`. Calling it on an already-Active Profile triggers the
        // precondition: the helper bails before re-scheduling timers or re-minting a probe, and
        // surfaces `InvalidBurstTransition` with `observed: ActivePreFire` in both dev/CI and release
        // builds.
        let (mut e, pid) = engine_with_profile();
        let mut out = StepOutput::default();
        e.start_seed_burst(pid, None, Instant::now(), &mut out);
        // Drop the first burst's emissions; only the second call is under test.
        let mut out = StepOutput::default();

        e.start_seed_burst(pid, None, Instant::now(), &mut out);

        assert!(
            out.probe_ops().is_empty(),
            "second start_seed_burst emits no Probe (precondition bails)",
        );
        let saw = out.diagnostics.iter().any(|d| {
            matches!(
                d,
                specter_core::Diagnostic::InvalidBurstTransition {
                    profile,
                    helper: specter_core::BurstHelper::StartSeedBurst,
                    observed: specter_core::ProfileStateDiscriminant::ActivePreFire,
                } if *profile == pid,
            )
        });
        assert!(
            saw,
            "InvalidBurstTransition emitted with helper=StartSeedBurst, \
             observed=ActivePreFire; got {:?}",
            out.diagnostics,
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    #[test]
    fn precondition_on_stale_profile_is_silent() {
        // Stale `ProfileId` is a benign post-detach race — no diagnostic. The precondition
        // discriminates "live but wrong state" (loud) from "no longer exists" (silent).
        let (mut e, pid) = engine_with_profile();
        e.profiles.detach(&mut e.tree, pid);
        let mut out = StepOutput::default();

        e.transition_to_verifying(pid, Reach::Close, Instant::now(), &mut out);

        assert!(
            out.diagnostics.is_empty(),
            "stale ProfileId triggers no diagnostic; got {:?}",
            out.diagnostics,
        );
    }

    // ---------------------------------------------------------------------------
    // pre_fire_walk — where a walk over what a closing read reads roots, and what it reads there.
    //
    // Paths root at the deepest directory on the way to their component-LCA — of the paths, not of
    // surviving slot ids — that the Profile's `current` lists, descended from the always-live anchor
    // together with the Tree, and are read as chains; a file anchor, or the whole subtree owed, roots
    // at the anchor and reads it whole.
    // ---------------------------------------------------------------------------

    use crate::burst::pre_fire_walk;
    use specter_core::testkit::path_set;
    use specter_core::{ContribKey, Owed, PathSet, ResourceId};
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::sync::Arc;

    /// Build a tree-shaped Engine: anchor `/root`, two children `a` and `b` the Profile lists as
    /// read directories, the Profile's mask chosen by the caller — [`EVENTS_COMPLETE`] for the root
    /// and chains pins, [`NO_EVENTS`] for a mask that leaves the whole subtree to every close.
    fn engine_with_two_children_masked(
        mask: ClassSet,
    ) -> (
        Engine,
        specter_core::ProfileId,
        specter_core::ResourceId,
        specter_core::ResourceId,
        specter_core::ResourceId,
    ) {
        let mut e = Engine::new();
        let root = e.tree.ensure_root("/root", ResourceRole::User);
        e.tree.set_kind(root, ResourceKind::Dir);
        let a = e.tree.ensure_child(root, "a", ResourceRole::User).expect("test live parent");
        e.tree.set_kind(a, ResourceKind::Dir);
        let b = e.tree.ensure_child(root, "b", ResourceRole::User).expect("test live parent");
        e.tree.set_kind(b, ResourceKind::Dir);
        let pid = attach_with_sub(
            &mut e,
            Profile::new(
                root,
                ProfileIdentity::new(SubtreeScan::builder().build(), MAX_SETTLE, mask),
                None,
            ),
        );
        list(
            &mut e,
            pid,
            dir_snap_nested(&[("a", covered(dir_snap(&[]))), ("b", covered(dir_snap(&[])))]),
        );
        (e, pid, root, a, b)
    }

    /// [`engine_with_two_children_masked`] with the mask that hears both classes — the common case.
    fn engine_with_two_children() -> (
        Engine,
        specter_core::ProfileId,
        specter_core::ResourceId,
        specter_core::ResourceId,
        specter_core::ResourceId,
    ) {
        engine_with_two_children_masked(EVENTS_COMPLETE)
    }

    /// An Engine whose Profile, of the mask that hears both classes, is anchored at `/root` under
    /// `config` and lists `listing`, with a Tree slot at each anchor-relative path of `slots`
    /// (returned in order). The slots only name what an event can land on: the root is read off the
    /// listing alone.
    fn engine_listing(
        config: SubtreeScan, listing: Arc<DirSnapshot>, slots: &[&str],
    ) -> (Engine, specter_core::ProfileId, ResourceId, Vec<ResourceId>) {
        let mut e = Engine::new();
        let root = e.tree.ensure_root("/root", ResourceRole::User);
        e.tree.set_kind(root, ResourceKind::Dir);
        let slots = slots
            .iter()
            .map(|rel| {
                rel.split('/').fold(root, |parent, segment| {
                    e.tree
                        .ensure_child(parent, segment, ResourceRole::User)
                        .expect("test live parent")
                })
            })
            .collect();
        let pid = attach_with_sub(
            &mut e,
            Profile::new(root, ProfileIdentity::new(config, MAX_SETTLE, EVENTS_COMPLETE), None),
        );
        list(&mut e, pid, listing);
        (e, pid, root, slots)
    }

    /// Where a walk over `paths` roots for `pid`.
    fn root_of(e: &Engine, pid: specter_core::ProfileId, paths: PathSet) -> ResourceId {
        pre_fire_walk(e.profiles.get(pid).unwrap(), Owed::Paths(paths), &e.tree).0
    }

    /// The probe `out` carries — its one `Probe` op.
    fn probe_request(out: &StepOutput) -> &ProbeRequest {
        out.probe_ops()
            .iter()
            .find_map(|op| match op {
                ProbeOp::Probe { request } => Some(request),
                ProbeOp::Cancel { .. } => None,
            })
            .expect("a probe emitted")
    }

    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "nothing to read")]
    fn pre_fire_walk_over_no_paths_panics_in_debug() {
        // No path to read: a should-never — a burst names something at its birth or owes the whole
        // subtree, and what it owes only grows. `pre_fire_walk` debug-asserts it and in release
        // degrades to the whole subtree at the anchor.
        let (e, pid, _root, _a, _b) = engine_with_two_children();
        let _ = root_of(&e, pid, PathSet::new());
    }

    #[test]
    fn pre_fire_walk_one_path_at_the_anchor_roots_at_the_anchor() {
        // One path equal to the anchor: the lone-path LCA is the anchor itself, and the descent never
        // leaves it.
        let (e, pid, root, _a, _b) = engine_with_two_children();
        assert_eq!(root_of(&e, pid, path_set(&["/root"])), root);
    }

    #[test]
    fn pre_fire_walk_one_deep_path_roots_at_itself() {
        // One path at a deeper directory the listing holds as read: the lone-path LCA is that path,
        // and the descent reaches its slot.
        let (e, pid, _root, a, _b) = engine_with_two_children();
        assert_eq!(root_of(&e, pid, path_set(&["/root/a"])), a);
    }

    #[test]
    fn pre_fire_walk_a_lone_file_roots_at_its_parent_dir() {
        // The dominant single-file-edit case: the lone path is a File leaf, so its component-LCA is
        // the file itself. The listing holds it as a leaf, not as a directory it read, so the descent
        // stops at the directory that lists it. A walk reads directories — a File-rooted walk is
        // misread downstream as the anchor's removal.
        let (e, pid, root, _slots) = engine_listing(
            SubtreeScan::builder().build(),
            dir_snap(&[("f", EntryKind::File, 1)]),
            &["f"],
        );
        assert_eq!(
            root_of(&e, pid, path_set(&["/root/f"])),
            root,
            "a lone File leaf roots the walk at the directory that lists it, not the File slot",
        );
    }

    #[test]
    fn pre_fire_walk_two_siblings_root_at_their_parent() {
        // Two sibling paths: their component-LCA is the parent (`/root` here), the anchor.
        let (e, pid, root, _a, _b) = engine_with_two_children();
        assert_eq!(root_of(&e, pid, path_set(&["/root/a", "/root/b"])), root);
    }

    #[test]
    fn pre_fire_walk_roots_at_a_shared_intermediate_ancestor() {
        // Two leaves under disjoint depth-3 branches share a depth-2 ancestor (`l2`). The
        // component-LCA of their paths is `/root/l1/l2`, a directory the listing holds as read; the
        // descent reaches it — not collapsing to the anchor and not returning either leaf.
        let (e, pid, _root, slots) = engine_listing(
            SubtreeScan::builder().build(),
            dir_snap_nested(&[(
                "l1",
                covered(dir_snap_nested(&[(
                    "l2",
                    covered(dir_snap_nested(&[
                        ("a", covered(dir_snap(&[("x", EntryKind::File, 1)]))),
                        ("b", covered(dir_snap(&[("y", EntryKind::File, 2)]))),
                    ])),
                )])),
            )]),
            &["l1/l2", "l1/l2/a/x", "l1/l2/b/y"],
        );
        assert_eq!(
            root_of(&e, pid, path_set(&["/root/l1/l2/a/x", "/root/l1/l2/b/y"])),
            slots[0],
            "component-LCA of leaves under a and b is l2",
        );
    }

    #[test]
    fn pre_fire_walk_a_boundary_roots_at_its_parent_dir() {
        // max_depth = 2: the walker admits the depth-2 Dir `l2` but does not descend into it, so
        // the listing holds it as a boundary (`Uncovered`); an exempt identity event (`rm` of the
        // dir, observed through co-located demand) can still name it. The descent stops above it,
        // at `l1`, whose read observes the boundary's identity. Rooted at `l2` the commit's splice
        // — unable to look `l2` up as a read directory — would refuse.
        let (e, pid, _root, slots) = engine_listing(
            SubtreeScan::builder().max_depth(NonZeroU32::new(2)).build(),
            dir_snap_nested(&[("l1", covered(dir_snap(&[("l2", EntryKind::Dir, 2)])))]),
            &["l1", "l1/l2"],
        );
        assert_eq!(
            root_of(&e, pid, path_set(&["/root/l1/l2"])),
            slots[0],
            "a boundary Dir roots the walk at the directory that lists it",
        );
    }

    #[test]
    fn pre_fire_walk_recursive_false_roots_at_the_anchor() {
        // recursive=false: every depth-1 Dir is a boundary the listing holds by identity alone, so
        // the descent never leaves the anchor — the wholesale-replace arm that always grafts.
        let (e, pid, root, _slots) = engine_listing(
            SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
            dir_snap(&[("a", EntryKind::Dir, 1)]),
            &["a"],
        );
        assert_eq!(root_of(&e, pid, path_set(&["/root/a"])), root);
    }

    #[test]
    fn pre_fire_walk_a_mount_root_roots_at_its_parent_dir() {
        // A mount inside a recursive subtree watch. The shape descends into `mnt` (no depth bound)
        // and the engine, whose Tree slots carry no device, watches it, so the mount's own churn
        // names it; but the walker stopped at the device boundary and listed it `Uncovered`. The
        // descent reads the listing, not the shape: it stops at the anchor, which lists `mnt`. A
        // walk rooted at `mnt` would carry no prior and could not graft.
        let (e, pid, root, _slots) = engine_listing(
            SubtreeScan::builder().build(),
            dir_snap(&[("mnt", EntryKind::Dir, 1)]),
            &["mnt"],
        );
        assert_eq!(
            root_of(&e, pid, path_set(&["/root/mnt"])),
            root,
            "a mount root roots the walk at the directory that lists it",
        );
    }

    #[test]
    fn pre_fire_walk_an_unlisted_slot_roots_at_the_nearest_listed_dir() {
        // The Tree holds `a/c`, a slot this Profile's listing does not hold — another Profile
        // anchored inside the subtree keeps it alive, and an event there reaches this Profile by
        // scope. The descent stops at `a`, the deepest directory the listing holds on the way: rooted
        // at `c` the walk would carry no prior, and the splice could not find `c` in the listing it
        // splices into.
        let (e, pid, _root, slots) = engine_listing(
            SubtreeScan::builder().build(),
            dir_snap_nested(&[("a", covered(dir_snap(&[])))]),
            &["a", "a/c"],
        );
        assert_eq!(
            root_of(&e, pid, path_set(&["/root/a/c"])),
            slots[0],
            "an unlisted slot roots the walk at the nearest directory the listing holds",
        );
    }

    #[test]
    fn pre_fire_walk_a_denied_dir_roots_at_its_parent_dir() {
        // The listing holds `a` denied — the walk could not read it — while another Profile anchored
        // beneath it keeps the slots alive and an event there reaches this Profile by scope. The
        // descent stops at the anchor, which lists `a`: a walk rooted at `a` would have no prior to
        // stand on.
        let (e, pid, root, _slots) = engine_listing(
            SubtreeScan::builder().build(),
            dir_snap_nested(&[("a", denied(1))]),
            &["a", "a/x"],
        );
        assert_eq!(
            root_of(&e, pid, path_set(&["/root/a/x"])),
            root,
            "a denied directory roots the walk at the directory that lists it",
        );
    }

    #[test]
    fn pre_fire_walk_a_reaped_slot_roots_one_level_up() {
        // The listing still holds `a/gone`, but its slot was reaped, so the Tree names nothing there:
        // the descent stops one level up, at `a` — not at the anchor. The path stays the basis and
        // the stop moves the root only up; silently (no diagnostic — delete-recreate churn would
        // flood logs).
        let (mut e, pid, _root, slots) = engine_listing(
            SubtreeScan::builder().build(),
            dir_snap_nested(&[(
                "a",
                covered(dir_snap_nested(&[
                    ("gone", covered(dir_snap(&[]))),
                    ("kept", covered(dir_snap(&[]))),
                ])),
            )]),
            &["a", "a/gone", "a/kept"],
        );
        let (a, gone) = (slots[0], slots[1]);
        assert!(e.tree.try_reap(gone));
        assert!(
            e.tree.get(a).is_some(),
            "fixture: the sibling slot keeps `a` live across the reap's upward cascade",
        );
        assert_eq!(
            root_of(&e, pid, path_set(&["/root/a/gone"])),
            a,
            "a reaped slot stops the descent one level up, not at the anchor",
        );
    }

    #[test]
    fn pre_fire_walk_the_whole_subtree_or_no_listing_reads_the_anchor_whole() {
        // A file anchor is the whole of what it reads: kqueue per-file FDs surface events at the
        // file directly, and rooting past it would route the probe outside the Profile's coverage.
        // The whole subtree owed reads the anchor whole, whatever paths a directory anchor names,
        // and so does a walk over no view, which has nothing to root at or skip against.
        let (e, pid, _parent, file_anchor) = engine_with_file_anchor();
        let file = e.profiles.get(pid).unwrap();
        for read in [Owed::Paths(path_set(&["/parentdir/main.rs"])), Owed::Whole] {
            let walk = pre_fire_walk(file, read, &e.tree);
            assert!(matches!(walk, (r, ProofObligation::WholeSubtree) if r == file_anchor));
        }

        let (mut e, pid, root, _a, _b) = engine_with_two_children();
        let walk = pre_fire_walk(e.profiles.get(pid).unwrap(), Owed::Whole, &e.tree);
        assert!(matches!(walk, (r, ProofObligation::WholeSubtree) if r == root));
        let _ = e.profiles.get_mut(pid).unwrap().take_current();
        let paths = Owed::Paths(path_set(&["/root/a"]));
        let walk = pre_fire_walk(e.profiles.get(pid).unwrap(), paths, &e.tree);
        assert!(matches!(walk, (r, ProofObligation::WholeSubtree) if r == root), "over no view");
    }

    /// Build an Engine with a File-anchored Profile under a parent dir. `parent/main.rs` (file) is
    /// the anchor; the parent dir exists but is outside the Profile's coverage. Mirrors the
    /// production `attach_sub` flow's anchor-classification step by stamping `Profile.kind =
    /// Some(File)` post-attach — without it the typed dispatch in `transition_to_verifying` defaults
    /// to Subtree.
    fn engine_with_file_anchor()
    -> (Engine, specter_core::ProfileId, specter_core::ResourceId, specter_core::ResourceId) {
        let mut e = Engine::new();
        let parent = e.tree.ensure_root("/parentdir", ResourceRole::User);
        e.tree.set_kind(parent, ResourceKind::Dir);
        let file_anchor =
            e.tree.ensure_child(parent, "main.rs", ResourceRole::User).expect("test live parent");
        e.tree.set_kind(file_anchor, ResourceKind::File);
        let pid = attach_with_sub(
            &mut e,
            Profile::new(
                file_anchor,
                ProfileIdentity::new(
                    SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
                    MAX_SETTLE,
                    EVENTS_COMPLETE,
                ),
                Some(ResourceKind::File),
            ),
        );
        (e, pid, parent, file_anchor)
    }

    #[test]
    fn transition_to_verifying_on_file_anchor_targets_anchor() {
        // File-anchored Profile: a Standard burst's walk roots at the anchor itself, not the parent
        // dir. `pre_fire_walk` short-circuits a File-kind anchor before any path-LCA resolution.
        // This test pins that through the emission path — rooting past the anchor would route the
        // probe outside the Profile's coverage and (downstream) wholesale-replace `Profile.current`
        // with a Dir snapshot at the parent.
        let (mut e, pid, _parent, file_anchor) = engine_with_file_anchor();
        let mut start_out = StepOutput::default();
        let (fp, now) = (rpath(&e, file_anchor), Instant::now());
        e.start_standard_burst(pid, Noted::File(fp), now, &mut start_out);

        let mut probe_out = StepOutput::default();
        e.transition_to_verifying(pid, Reach::Close, now, &mut probe_out);

        let req = probe_out
            .probe_ops()
            .iter()
            .find_map(|op| match op {
                ProbeOp::Probe { request } => Some(request),
                ProbeOp::Cancel { .. } => None,
            })
            .expect("Standard probe emitted");
        let anchor_path = e.tree.path_of(file_anchor).expect("anchor path resolves");
        assert!(
            matches!(
                req,
                ProbeRequest::AnchorFile { target_path, .. } if *target_path == anchor_path,
            ),
            "Standard burst on a File-anchored Profile must emit ProbeRequest::AnchorFile \
             at the anchor's path",
        );
        let _ = e.cancel_all_in_flight_probes();
    }

    #[test]
    fn a_closing_read_reads_the_chain_of_everything_it_was_told() {
        // The closing read reads the chain of *every* path the burst was told, with no
        // subtree-of-root filter (the root is an ancestor-or-equal of every chain by construction).
        // A listing named at an ancestor (`/root`) and one at a sibling (`/root/b`) both stay beside
        // `/root/a` — none is dropped.
        let (mut e, pid, root, a, b) = engine_with_two_children();
        let (rp, ap, bp) = (rpath(&e, root), rpath(&e, a), rpath(&e, b));
        let now = Instant::now();
        let mut out = StepOutput::default();
        e.start_standard_burst(pid, Noted::Listing(Arc::clone(&ap)), now, &mut out);
        e.note(pid, &Noted::Listing(Arc::clone(&rp)), now, &mut out);
        e.note(pid, &Noted::Listing(Arc::clone(&bp)), now, &mut out);

        let mut probe_out = StepOutput::default();
        e.transition_to_verifying(pid, Reach::Close, now, &mut probe_out);

        match probe_request(&probe_out) {
            ProbeRequest::Subtree { obligation: ProofObligation::Chains(chains), .. } => {
                let has = |want: &Path| chains.iter().any(|p| p.as_ref() == want);
                assert!(has(&ap), "the trigger is a chain");
                assert!(has(&bp), "a sibling chain is not filtered");
                assert!(has(&rp), "an ancestor's chain is not filtered out");
                assert_eq!(chains.len(), 3, "exactly what it was told, no more");
            }
            other => panic!("a Standard burst's closing read reads chains; got {other:?}"),
        }
        let _ = e.cancel_all_in_flight_probes();
    }

    /// Begin a Standard burst at `pid` told `trigger`, take its closing read, and finish the burst:
    /// where the read rooted and the chains it read.
    fn closing_read(
        e: &mut Engine, pid: specter_core::ProfileId, trigger: Noted,
    ) -> (Arc<Path>, Vec<Arc<Path>>) {
        let (now, mut out) = (Instant::now(), StepOutput::default());
        e.start_standard_burst(pid, trigger, now, &mut out);
        let mut probe_out = StepOutput::default();
        e.transition_to_verifying(pid, Reach::Close, now, &mut probe_out);
        let read = match probe_request(&probe_out) {
            ProbeRequest::Subtree {
                target_path,
                obligation: ProofObligation::Chains(chains),
                ..
            } => (Arc::clone(target_path), chains.iter().map(Arc::clone).collect()),
            other => panic!("a closing read over chains; got {other:?}"),
        };
        let _ = e.cancel_all_in_flight_probes();
        e.finish_burst_to_idle(pid, &mut out);
        read
    }

    /// What a walk covered, and what its commit showed that no event announced, are owed every later
    /// closing read: a burst told `a`, whose closing read read it and found the root's listing moved
    /// unannounced, and then told `b`, reads all three at its next close, rooted at the common
    /// ancestor of all it owes — not at `b` alone.
    #[test]
    fn a_closing_read_reads_again_all_the_burst_owes() {
        let (mut e, pid, root, a, b) = engine_with_two_children();
        let (rp, ap, bp) = (rpath(&e, root), rpath(&e, a), rpath(&e, b));
        let now = Instant::now();
        let mut out = StepOutput::default();
        e.start_standard_burst(pid, Noted::Listing(Arc::clone(&ap)), now, &mut out);
        e.transition_to_verifying(pid, Reach::Close, now, &mut out);
        let _ = e.take_owner_probe(pid);
        let surprise =
            Reopened { by: Unsettled::Surprise, owed: std::iter::once(Arc::clone(&rp)).collect() };
        e.walked(pid, Some(surprise), now);
        e.note(pid, &Noted::Listing(Arc::clone(&bp)), now, &mut out);
        e.transition_to_batching(pid, &mut out);

        let mut probe_out = StepOutput::default();
        e.transition_to_verifying(pid, Reach::Close, now, &mut probe_out);
        match probe_request(&probe_out) {
            ProbeRequest::Subtree {
                target_path,
                obligation: ProofObligation::Chains(chains),
                ..
            } => {
                assert_eq!(*target_path, rp, "rooted where a and b meet");
                let read: Vec<&Path> = chains.iter().map(AsRef::as_ref).collect();
                assert_eq!(
                    read,
                    [rp.as_ref(), ap.as_ref(), bp.as_ref()],
                    "the root, which the read found moved unannounced, and a, which it covered, too"
                );
            }
            other => panic!("a closing read over chains; got {other:?}"),
        }
        let _ = e.cancel_all_in_flight_probes();
    }

    /// An entry on a slot the Tree holds unbound — a watch the sensor refused, or one that left with
    /// its object — has no watch to speak for it, so every closing read reads it; one whose watch
    /// is bound is left to the watch.
    #[test]
    fn a_closing_read_reads_every_unbound_slot_of_its_view() {
        let (mut e, pid, root, a, b) = engine_with_two_children();
        let (ap, bp) = (rpath(&e, a), rpath(&e, b));
        let _ = e.tree.claim(b, ContribKey::ProfileDescendant(pid), EVENTS_COMPLETE);
        assert_eq!(
            closing_read(&mut e, pid, Noted::Listing(Arc::clone(&ap))),
            (Arc::clone(&ap), vec![Arc::clone(&ap)]),
            "b's watch speaks for it",
        );

        e.tree.refuse(b);
        assert_eq!(
            closing_read(&mut e, pid, Noted::Listing(Arc::clone(&ap))),
            (rpath(&e, root), vec![ap, bp]),
            "b's watch was refused: the close reads it beside what it was told",
        );
    }

    #[test]
    fn transition_to_verifying_standard_uses_lca() {
        let (mut e, pid, root, a, b) = engine_with_two_children();
        let (ap, bp) = (rpath(&e, a), rpath(&e, b));
        let now = Instant::now();
        // Standard burst told two siblings → component-LCA of `/root/a` + `/root/b` is `/root`,
        // resolving to the anchor.
        let mut out = StepOutput::default();
        e.start_standard_burst(pid, Noted::Listing(Arc::clone(&ap)), now, &mut out);
        e.note(pid, &Noted::Listing(Arc::clone(&bp)), now, &mut out);

        let mut probe_out = StepOutput::default();
        e.transition_to_verifying(pid, Reach::Close, now, &mut probe_out);

        let req = probe_out
            .probe_ops()
            .iter()
            .find_map(|op| match op {
                ProbeOp::Probe { request } => Some(request),
                ProbeOp::Cancel { .. } => None,
            })
            .expect("Standard probe emitted");
        // Subtree variant carries `target_path` and the proof `obligation`; a Standard burst on a
        // Dir-anchored Profile produces `Chains`.
        let anchor_path = e.tree.path_of(root).expect("anchor path resolves");
        match req {
            ProbeRequest::Subtree { target_path, obligation, .. } => {
                assert_eq!(
                    *target_path, anchor_path,
                    "sibling component-LCA resolves to the anchor",
                );
                match obligation {
                    ProofObligation::Chains(chains) => assert_eq!(chains.len(), 2),
                    other => panic!("Standard burst obligation must be Chains; got {other:?}"),
                }
            }
            other => panic!(
                "Standard burst on Dir-anchored Profile must emit ProbeRequest::Subtree; \
                 got {other:?}",
            ),
        }
        let _ = e.cancel_all_in_flight_probes();
    }

    #[test]
    fn a_closing_read_on_a_mask_missing_a_class_reads_the_whole_subtree() {
        // A mask that misses a class of the subtree's proof leaves no watch to speak for the whole
        // subtree: every closing read roots at the anchor and reads it whole, though the burst was
        // told of one deep child. Both halves are needed — `Chains` alone takes every off-chain frame
        // whose mtime held from the view unread, and a root below the anchor leaves what lies outside
        // it unread. (The control that hears both classes reads chains:
        // `transition_to_verifying_standard_uses_lca`.)
        let (mut e, pid, root, a, _b) = engine_with_two_children_masked(NO_EVENTS);
        let ap = rpath(&e, a);
        let now = Instant::now();
        let mut out = StepOutput::default();
        e.start_standard_burst(pid, Noted::Listing(Arc::clone(&ap)), now, &mut out);

        let mut probe_out = StepOutput::default();
        e.transition_to_verifying(pid, Reach::Close, now, &mut probe_out);

        let req = probe_out
            .probe_ops()
            .iter()
            .find_map(|op| match op {
                ProbeOp::Probe { request } => Some(request),
                ProbeOp::Cancel { .. } => None,
            })
            .expect("Standard probe emitted");
        let anchor_path = e.tree.path_of(root).expect("anchor path resolves");
        match req {
            ProbeRequest::Subtree { target_path, obligation, .. } => {
                assert_eq!(*target_path, anchor_path, "rooted at the anchor, not at what was told");
                assert!(
                    matches!(obligation, ProofObligation::WholeSubtree),
                    "the whole subtree, no frame taken from the view unread; got {obligation:?}",
                );
            }
            other => panic!("expected ProbeRequest::Subtree; got {other:?}"),
        }
        let _ = e.cancel_all_in_flight_probes();
    }

    #[test]
    fn transition_to_verifying_ships_anchor_basis_for_sub_anchor_lca() {
        // Two grandchildren /root/sub/{a,b} told → component-LCA /root/sub, strictly below the anchor
        // /root. The emitted Subtree probe ships target_path = /root/sub (recursion root) AND
        // anchor_path = /root (scope basis). Measuring the walker's `rel` from target_path would
        // desync exclude/pattern/depth from the engine's `covers` for any burst whose LCA sits below
        // the anchor. (transition_to_verifying_standard_uses_lca covers only the sibling-LCA==anchor
        // case; this pins the genuine split.)
        let mut e = Engine::new();
        let root = e.tree.ensure_root("/root", ResourceRole::User);
        e.tree.set_kind(root, ResourceKind::Dir);
        let sub = e.tree.ensure_child(root, "sub", ResourceRole::User).expect("live parent");
        e.tree.set_kind(sub, ResourceKind::Dir);
        let a = e.tree.ensure_child(sub, "a", ResourceRole::User).expect("live parent");
        e.tree.set_kind(a, ResourceKind::Dir);
        let b = e.tree.ensure_child(sub, "b", ResourceRole::User).expect("live parent");
        e.tree.set_kind(b, ResourceKind::Dir);
        let pid = attach_with_sub(
            &mut e,
            Profile::new(
                root,
                ProfileIdentity::new(SubtreeScan::builder().build(), MAX_SETTLE, EVENTS_COMPLETE),
                None,
            ),
        );
        list(
            &mut e,
            pid,
            dir_snap_nested(&[(
                "sub",
                covered(dir_snap_nested(&[
                    ("a", covered(dir_snap(&[]))),
                    ("b", covered(dir_snap(&[]))),
                ])),
            )]),
        );
        let (ap, bp) = (rpath(&e, a), rpath(&e, b));
        let now = Instant::now();
        let mut out = StepOutput::default();
        e.start_standard_burst(pid, Noted::Listing(Arc::clone(&ap)), now, &mut out);
        e.note(pid, &Noted::Listing(Arc::clone(&bp)), now, &mut out);

        let mut probe_out = StepOutput::default();
        e.transition_to_verifying(pid, Reach::Close, now, &mut probe_out);

        let req = probe_out
            .probe_ops()
            .iter()
            .find_map(|op| match op {
                ProbeOp::Probe { request } => Some(request),
                ProbeOp::Cancel { .. } => None,
            })
            .expect("Standard probe emitted");
        let sub_path = e.tree.path_of(sub).expect("sub path resolves");
        let root_path = e.tree.path_of(root).expect("anchor path resolves");
        match req {
            ProbeRequest::Subtree { target_path, anchor_path, .. } => {
                assert_eq!(*target_path, sub_path, "recursion root is the grandchildren's LCA");
                assert_eq!(
                    *anchor_path, root_path,
                    "scope basis is the Profile anchor, not the LCA",
                );
                assert_ne!(
                    target_path, anchor_path,
                    "the split is real: the LCA is strictly below the anchor",
                );
            }
            other => panic!("Standard burst must emit ProbeRequest::Subtree; got {other:?}"),
        }
        let _ = e.cancel_all_in_flight_probes();
    }

    #[test]
    fn transition_to_verifying_reuses_target_arc_as_anchor_when_lca_is_anchor() {
        // Sibling-LCA resolves to the anchor (target == anchor), so the producer takes the
        // `Arc::clone(&target_path)` fast path: the emitted anchor_path is byte-equal to target_path
        // AND the same allocation — a refcount bump, not a second `path_of` walk.
        let (mut e, pid, root, a, b) = engine_with_two_children();
        let (ap, bp) = (rpath(&e, a), rpath(&e, b));
        let now = Instant::now();
        let mut out = StepOutput::default();
        e.start_standard_burst(pid, Noted::Listing(Arc::clone(&ap)), now, &mut out);
        e.note(pid, &Noted::Listing(Arc::clone(&bp)), now, &mut out);

        let mut probe_out = StepOutput::default();
        e.transition_to_verifying(pid, Reach::Close, now, &mut probe_out);

        let req = probe_out
            .probe_ops()
            .iter()
            .find_map(|op| match op {
                ProbeOp::Probe { request } => Some(request),
                ProbeOp::Cancel { .. } => None,
            })
            .expect("Standard probe emitted");
        let anchor_path = e.tree.path_of(root).expect("anchor path resolves");
        match req {
            ProbeRequest::Subtree { target_path, anchor_path: emitted_anchor, .. } => {
                assert_eq!(*target_path, anchor_path, "sibling-LCA resolves to the anchor");
                assert_eq!(*emitted_anchor, anchor_path, "anchor_path field carries the anchor");
                assert!(
                    Arc::ptr_eq(target_path, emitted_anchor),
                    "target == anchor takes the Arc::clone fast path (one allocation)",
                );
            }
            other => panic!("Standard burst must emit ProbeRequest::Subtree; got {other:?}"),
        }
        let _ = e.cancel_all_in_flight_probes();
    }
}
