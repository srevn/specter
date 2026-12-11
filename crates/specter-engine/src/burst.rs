//! The writers of a burst's phase and variant, and the rule a walk's root is chosen by.

use crate::Engine;
use crate::output::StepOutput;
use crate::transitions::{DriveOutcome, NoteOrigin};
use smallvec::SmallVec;
use specter_core::{
    ActiveBurst, BurstFinish, BurstHelper, ClassSet, ContribKey, Deadline, Diagnostic, DirSnapshot,
    EntryNote, EntryNotes, NonEmptyPathSet, PathScope, PathSet, PostFirePhase, PreFireBurst,
    PreFirePhase, ProbeSlot, Profile, ProfileId, ProfileState, ProfileStateDiscriminant,
    ProofObligation, Reach, ReapTrigger, ResourceId, Run, StableReason, TimerKind, Tree,
    WindowOpening, WindowReopening, WindowTrigger,
};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// What a Profile's view holds that no kernel watch speaks for ([`Engine::unwatched_entries`]): the
/// classes no watch speaks for at any entry, and the entries whose own watch the Tree holds unbound.
#[derive(Debug)]
pub(crate) struct UnwatchedEntries<I> {
    /// The classes of the shape's proof the mask leaves unannounced ([`Profile::unannounced`]).
    pub(crate) unannounced: ClassSet,
    /// The paths of the view's entries on slots the Tree holds unbound — a watch the sensor refused,
    /// or one that left with its object — scanned as they are read: every unbound slot of the Tree,
    /// another Profile's among them, is tested for this Profile's claim.
    pub(crate) entries: I,
}

impl<'a, I: Iterator<Item = &'a Arc<Path>>> UnwatchedEntries<I> {
    /// What a read takes of it: the whole subtree where the mask leaves a class unannounced, which
    /// holds every entry, so the entries are never scanned there; each entry's path otherwise.
    pub(crate) fn into_scope(self) -> PathScope {
        if self.unannounced.is_empty() {
            PathScope::Paths(self.entries.cloned().collect())
        } else {
            PathScope::Whole
        }
    }
}

/// How many times what a look cost the burst rests before its next look. A rest of `k` times the
/// last look's cost holds a burst's looks to `1 / (1 + k)` of one worker whatever a look costs; a
/// ceiling on the rest would shorten it exactly where a look is long against `settle`, which is where
/// that share would then be lost.
const LOOK_REST: u32 = 20;

impl Engine {
    /// Precondition gate for the phase writers. Returns `true` iff `id` is live and in a state
    /// `helper` may be called in ([`admits`]); on a state mismatch emits
    /// [`Diagnostic::InvalidBurstTransition`] and returns `false`. A stale `ProfileId` (no live slot)
    /// is a benign post-detach race and returns `false` silently — the diagnostic is reserved for
    /// genuine state-machine routing breaches.
    ///
    /// **Why a gate rather than ad-hoc match-and-return.** A `let ... else { return; }` projection
    /// would silently drop a misrouted call. Routing the precondition through this gate keeps the
    /// silent-return semantics on stale ids (the engine already handles slot reaping at the dispatch
    /// level) while surfacing routing breaches as a typed diagnostic — operators see the helper
    /// name + observed state and can map straight back to the caller. A diagnostic rather than an
    /// assert: it is visible in dev/CI and release builds alike, where a `debug_assert!` would panic
    /// in dev/CI and silently misroute in release.
    ///
    /// A gate stops at the burst's side of the fire: a phase-level mismatch within it is caught by
    /// the helper's inner phase match. `finish_burst_to_idle` and [`Self::restart_or_finish`] are
    /// intentionally idempotent (a Profile with no burst finishes nothing) and bypass the gate, as
    /// do the single-field writers [`Self::reach_deadline`], [`Self::owe_whole_subtree`],
    /// [`Self::discharge`], [`Self::note_walk_read`] and [`Self::note_walk_unread`]: their callers
    /// — a referenced timer's expiry, an overflow's snapshot, a probe response the gate routed, a
    /// conclusion — already proved the state, so a routing diagnostic there would be spurious; they
    /// silently no-op instead.
    fn require(&self, id: ProfileId, helper: BurstHelper, out: &mut StepOutput) -> bool {
        let Some(profile) = self.profiles.get(id) else {
            return false;
        };
        let observed = profile.state().discriminant();
        if admits(helper, observed) {
            return true;
        }
        out.diagnostics.push(Diagnostic::InvalidBurstTransition { profile: id, helper, observed });
        false
    }

    /// Start a Seed burst: a burst born over a view its reads may not stand on — none yet (an attach,
    /// a recovery) or one an overflow or a template's join has put in doubt — so it owes every
    /// closing read the whole subtree ([`PathScope::Whole`]), and takes the first at its birth:
    /// silence before that read proves nothing, so a `settle` spent waiting for it is a wait no
    /// reader needs. It is born resting by the rule every burst is ([`PreFireBurst::new`]), and the
    /// read goes over that rest, as a reached deadline's does. Its window opens at its birth where
    /// something asked it for quiet — a trigger, at its entry, or evidence an earlier burst parked,
    /// at no one entry — and nothing about its reads forks on that.
    ///
    /// - **`None`** — the engine decided the Seed, with no kernel signal behind it. Nothing asks it
    ///   for quiet unless an earlier burst parked evidence, so its first fully read answer meets
    ///   the window closed, and the burst concludes on it.
    /// - **`Some(noted)`** — kernel activity stands behind it: an event reached a Profile at rest
    ///   with no view, or its anchor was seen appearing ([`Self::seed_at_anchor`]). The first read
    ///   covers the trigger, so what it shows under it is announced; the window, open from the birth,
    ///   holds the conclusion for a closing read a `settle` on.
    ///
    /// Its deadline bounds that window and a first read that runs past `max_settle` (slow disk, NFS)
    /// alike: reached while the first read is in flight, its answer is the burst's last, and a run
    /// it forces inside the window a trigger opened is narrated as the event's, not as a change the
    /// mask could not see.
    ///
    /// An event during a read is noted ([`Self::note`]): the read is kept, and its answer meets the
    /// window the event opened, so the burst rests until that window closes and reads again.
    pub(crate) fn start_seed_burst(
        &mut self, id: ProfileId, trigger: Option<EntryNote>, now: Instant, out: &mut StepOutput,
    ) {
        if !self.require(id, BurstHelper::StartSeedBurst, out) {
            return;
        }
        // `require` proved the Profile live and Idle; a Profile with no Sub has no floor.
        let (Some(settle), Some(profile)) = (self.settle_floor(id), self.profiles.get_mut(id))
        else {
            return;
        };
        // Every legitimate Idle entry holds the anchor claim: `seed_at_anchor` installs it before
        // seeding, and a burst-end Idle never released it. An anchorless Profile is `Parked` (which
        // `require` rejected above), so a claim-less Profile here is a consumer that re-derived
        // "which Idle?" wrongly — the next forgotten consumer trips in CI instead of fabricating a
        // baseline.
        debug_assert!(
            matches!(profile.anchor_claim(), specter_core::AnchorClaim::Held),
            "start_seed_burst: Idle entry without the anchor claim (profile = {id:?})",
        );
        // Birth consult: a Seed burst born under a live `absorb` window freezes the fold latch, so
        // a conclusion that would have run folds instead.
        let (max_settle, fold_latched) = (profile.max_settle(), profile.is_absorb_window_live(now));
        // Every pre-fire burst birth begins from the drained standing obligation — a semantic feature
        // on the Seed path, not defensive padding: what was parked testifies to activity no run
        // answered, so it asks this Seed for quiet — preserving the testimony across an Abandon →
        // anchor-loss → recovery chain. The whole subtree it owes holds whatever was parked. A
        // genuinely cold attach has nothing parked (fresh Profile).
        let parked = profile.take_standing_obligation();
        let deadline = self.timers.schedule(now + max_settle, id, TimerKind::BurstDeadline);
        let path = trigger.as_ref().map(|trigger| Arc::clone(trigger.path()));
        let opened = (path.is_some() || !parked.is_empty()).then_some(WindowOpening {
            at: now,
            by: WindowTrigger::Event,
            path,
        });
        let mut named = EntryNotes::default();
        if let Some(trigger) = trigger {
            named.note(trigger);
        }

        self.profiles.transition_state(
            id,
            ProfileState::Active(
                ActiveBurst::PreFire(Box::new(PreFireBurst::new(
                    deadline,
                    named,
                    PathScope::Whole,
                    opened,
                    now,
                    fold_latched,
                    settle,
                    |at| self.timers.schedule(at, id, TimerKind::Settle),
                ))),
                // Fresh burst — directive starts at `ReturnToIdle`. Flips to `Reap` only on mid-burst
                // `mark_deferred_reap`.
                BurstFinish::ReturnToIdle,
            ),
        );

        // Its closing read goes at once, over the rest it was born to, whose timer drops unread.
        self.transition_to_verifying(id, Reach::Close, now, out);
    }

    /// Start a Standard burst: its window opened at `now` by what `trigger` says, at its entry, which
    /// it is told, its deadline, and its first rest ([`PreFireBurst::new`]): a look at once where
    /// the trigger is a listing's or a departure, its window's close otherwise. No walk is sent here:
    /// a look starts by its timer, popped after the drain that named it, so it covers every listing
    /// that drain named. No ancestor bookkeeping: what releases a `Draining` ancestor is a fresh
    /// query ([`crate::coverage::has_holding_descendant`]) over the live tree, so a burst start
    /// contributes nothing to maintain.
    pub(crate) fn start_standard_burst(
        &mut self, id: ProfileId, trigger: EntryNote, now: Instant, out: &mut StepOutput,
    ) {
        if !self.require(id, BurstHelper::StartStandardBurst, out) {
            return;
        }
        // `require` proved the Profile live and Idle; a Profile with no Sub has no floor.
        let (Some(settle), Some(profile)) = (self.settle_floor(id), self.profiles.get_mut(id))
        else {
            return;
        };
        // Birth consult: a Standard burst born under a live `absorb` window freezes the fold latch,
        // so its eventual fire folds into the baseline instead.
        let (max_settle, fold_latched) = (profile.max_settle(), profile.is_absorb_window_live(now));
        // Every pre-fire burst birth begins from the drained standing obligation: what a prior
        // terminal that read nothing parked is owed every closing read of this burst, so the region
        // it named cannot mtime-skip against the stale baseline.
        let parked = profile.take_standing_obligation();
        let deadline = self.timers.schedule(now + max_settle, id, TimerKind::BurstDeadline);
        let opened = WindowOpening {
            at: now,
            by: WindowTrigger::Event,
            path: Some(Arc::clone(trigger.path())),
        };
        let mut named = EntryNotes::default();
        named.note(trigger);

        self.profiles.transition_state(
            id,
            ProfileState::Active(
                ActiveBurst::PreFire(Box::new(PreFireBurst::new(
                    deadline,
                    named,
                    parked,
                    Some(opened),
                    now,
                    fold_latched,
                    settle,
                    |at| self.timers.schedule(at, id, TimerKind::Settle),
                ))),
                // Fresh burst — directive starts at `ReturnToIdle`. Flips to `Reap` only on mid-burst
                // `mark_deferred_reap`.
                BurstFinish::ReturnToIdle,
            ),
        );
    }

    /// `note` was said, from `origin`, while `profile`'s burst is in flight.
    ///
    /// Before its fire the burst is told it, however it was said, and the window opens at `now`, by
    /// an event, at its entry. A walk in flight is kept, and its answer meets the window open. A
    /// burst resting for its close rests again where a look now comes first, and one in `Draining`
    /// rests again ([`Self::transition_to_batching`]); otherwise a resting burst keeps its timer,
    /// which re-arms at its pop where the window's close moved.
    ///
    /// Past its fire what the command may have written is the run's, which absorbs it
    /// ([`specter_core::PostFireBurst::absorb`]) for its rebase to read: an event while the command
    /// runs, and anything another claim's bind found against the fire-time view, until the rebase
    /// answers. What the fire's own binds found was answered before the command spawned, so the burst
    /// it restarts is told it, no window opening: no window crosses a run. Once the run is over
    /// nothing is the command's, so what an event says is that burst's too, its window opening at
    /// `now`.
    pub(crate) fn note(
        &mut self, profile: ProfileId, note: &EntryNote, origin: NoteOrigin, now: Instant,
        out: &mut StepOutput,
    ) -> DriveOutcome {
        if !self.require(profile, BurstHelper::Note, out) {
            return DriveOutcome::Dropped;
        }
        if let Some(burst) = self.profiles.get_mut(profile).and_then(Profile::post_fire_burst_mut) {
            return match (origin, &burst.phase) {
                (NoteOrigin::Event, PostFirePhase::Awaiting(_)) | (NoteOrigin::Other, _) => {
                    burst.absorb(note);
                    DriveOutcome::Absorbed
                }
                (NoteOrigin::Own, _) => {
                    burst.residual.named.note(note.clone());
                    DriveOutcome::Joined
                }
                (NoteOrigin::Event, PostFirePhase::Rebasing { .. }) => {
                    burst.residual.named.note(note.clone());
                    burst.residual.opened = Some(WindowOpening {
                        at: now,
                        by: WindowTrigger::Event,
                        path: Some(Arc::clone(note.path())),
                    });
                    DriveOutcome::Joined
                }
            };
        }
        let Some(settle) = self.settle_floor(profile) else {
            return DriveOutcome::Dropped;
        };
        let Some(burst) = self.profiles.get_mut(profile).and_then(Profile::pre_fire_burst_mut)
        else {
            unreachable!("note: Profile {profile:?} not Active after require proved it");
        };
        burst.named.note(note.clone());
        burst.opened = Some(WindowOpening {
            at: now,
            by: WindowTrigger::Event,
            path: Some(Arc::clone(note.path())),
        });
        let rests_again = match burst.phase {
            PreFirePhase::Batching { reach: Reach::Close, .. } => {
                burst.rest(settle).0 == Reach::Look
            }
            PreFirePhase::Draining => true,
            PreFirePhase::Batching { reach: Reach::Look, .. } | PreFirePhase::Verifying { .. } => {
                false
            }
        };
        if rests_again {
            self.transition_to_batching(profile, out);
        }
        DriveOutcome::Joined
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
    pub(crate) fn transition_to_batching(&mut self, profile: ProfileId, out: &mut StepOutput) {
        if !self.require(profile, BurstHelper::TransitionToBatching, out) {
            return;
        }
        debug_assert!(
            self.pending_probe_for(profile).is_none(),
            "transition_to_batching with a probe in flight (profile = {profile:?})",
        );
        let Some(settle) = self.settle_floor(profile) else {
            return;
        };
        let Some(burst) = self.profiles.get_mut(profile).and_then(Profile::pre_fire_burst_mut)
        else {
            return;
        };
        let (reach, at) = burst.rest(settle);
        let timer = self.timers.schedule(at, profile, TimerKind::Settle);
        burst.phase = PreFirePhase::Batching { reach, timer };
    }

    /// The walk in flight read: its answer is the view, or its root is gone. What it covered is owed
    /// every later closing read, with what its commit showed that no event announced; the window
    /// reopens at `now` where the commit asked, by what `reopening` says and at its entry. A look
    /// holds the burst's next read [`LOOK_REST`] times what it cost, from its answer; a closing read
    /// clears `unread`, so a directory that closes again is named again.
    pub(crate) fn note_walk_read(
        &mut self, profile: ProfileId, reopening: Option<WindowReopening>, now: Instant,
    ) {
        let Some(burst) = self.profiles.get_mut(profile).and_then(Profile::pre_fire_burst_mut)
        else {
            return;
        };
        if let PreFirePhase::Verifying { reach, covers, sent, .. } = &mut burst.phase {
            burst.owed.extend(std::mem::take(covers).chains());
            match reach {
                // The engine's own measure of what the look cost, emission to answer: under a busy
                // pool it counts the wait for a worker too.
                Reach::Look => {
                    burst.next_read =
                        now + now.saturating_duration_since(*sent).saturating_mul(LOOK_REST);
                }
                // A closing read was sent for every directory the burst could not read: they are
                // its own chains, which an unread walk gave back to `named`.
                Reach::Close => burst.unread = PathSet::new(),
            }
        }
        if let Some(WindowReopening { by, owed, path }) = reopening {
            burst.owed.extend(owed);
            burst.opened = Some(WindowOpening { at: now, by, path });
        }
    }

    /// The walk in flight could not read what it was sent for: what it covered is named again, each
    /// directory of `unread` that the burst's own did not hold joins it and is named
    /// ([`Diagnostic::QuiescenceUnreadable`]), and the next read waits a `settle`. A read that could
    /// not be taken asks for a read, not for quiet: the window stays as it was.
    pub(crate) fn note_walk_unread<'a>(
        &mut self, profile: ProfileId, unread: impl IntoIterator<Item = &'a Arc<Path>>,
        now: Instant, out: &mut StepOutput,
    ) {
        let Some(settle) = self.settle_floor(profile) else {
            return;
        };
        let Some(burst) = self.profiles.get_mut(profile).and_then(Profile::pre_fire_burst_mut)
        else {
            return;
        };
        if let PreFirePhase::Verifying { covers, .. } = &mut burst.phase {
            burst.named.union(std::mem::take(covers));
        }
        for dir in unread {
            if burst.unread.insert(Arc::clone(dir)) {
                out.diagnostics.push(Diagnostic::QuiescenceUnreadable {
                    profile,
                    unread: Arc::clone(dir).into(),
                });
            }
        }
        burst.next_read = now + settle;
    }

    /// The burst's deadline is reached: its next closing read's answer that read is its last. Field
    /// write only — the caller decides whether to read now.
    pub(crate) fn reach_deadline(&mut self, profile: ProfileId) {
        if let Some(burst) = self.profiles.get_mut(profile).and_then(Profile::pre_fire_burst_mut) {
            burst.deadline = Deadline::Reached;
        }
    }

    /// The burst may no longer stand on what it read: before its fire every later closing read of
    /// it reads the whole subtree ([`PathScope::Whole`]); past it, a run awaited has absorbed the
    /// whole subtree, which its rebase reads, and where the rebase is in flight, a walk that may
    /// have read before the loss, the burst it restarts owes it. Field write only — the caller
    /// decides when that read is taken.
    pub(crate) fn owe_whole_subtree(&mut self, id: ProfileId) {
        let Some(profile) = self.profiles.get_mut(id) else {
            return;
        };
        if let Some(burst) = profile.pre_fire_burst_mut() {
            burst.owed = PathScope::Whole;
        } else if let Some(burst) = profile.post_fire_burst_mut() {
            match burst.phase {
                PostFirePhase::Awaiting(_) => burst.absorbed = PathScope::Whole,
                PostFirePhase::Rebasing { .. } => burst.residual.owed = PathScope::Whole,
            }
        }
    }

    /// The burst, still proving its quiet, may no longer stand on what it read: it owes the whole
    /// subtree and reads it at once, as a Seed reads at its birth ([`Self::start_seed_burst`]). A
    /// walk in flight may have read before the loss, so its slot is disarmed and what it covered is
    /// told again; no wire `Cancel` goes, for the read sent here supersedes it at the prober, which
    /// holds one expectation per owner. What the burst was told, its window and its deadline stand:
    /// a loss hides what changed, never when the burst was last asked for quiet.
    pub(crate) fn reseed_burst(&mut self, profile: ProfileId, now: Instant, out: &mut StepOutput) {
        if !self.require(profile, BurstHelper::ReseedBurst, out) {
            return;
        }
        let _ = self.take_owner_probe(profile);
        if let Some(burst) = self.profiles.get_mut(profile).and_then(Profile::pre_fire_burst_mut) {
            if let PreFirePhase::Verifying { covers, .. } = &mut burst.phase {
                burst.named.union(std::mem::take(covers));
            }
            burst.owed = PathScope::Whole;
        }
        self.transition_to_verifying(profile, Reach::Close, now, out);
    }

    /// The burst concluded by `reason`, and ends: what its closing read proved, it owes no more
    /// ([`specter_core::PreFireBurst::discharge`]). Field write only — the caller fires or ends the
    /// burst, either of which carries what is left.
    pub(crate) fn discharge(&mut self, profile: ProfileId, reason: StableReason) {
        if let Some(burst) = self.profiles.get_mut(profile).and_then(Profile::pre_fire_burst_mut) {
            burst.discharge(reason);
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
    /// [`Self::unwatched_entries`]): one value, built once, from which the walk's root and its
    /// obligation follow ([`walk`]). The walk covers what it takes of `named`
    /// ([`specter_core::EntryNotes::take`]), and what is noted while it runs is named again
    /// ([`Self::note`]).
    pub(crate) fn transition_to_verifying(
        &mut self, id: ProfileId, reach: Reach, now: Instant, out: &mut StepOutput,
    ) {
        if !self.require(id, BurstHelper::TransitionToVerifying, out) {
            return;
        }
        // No probe may already be in flight — the construct-armed slot below would orphan its
        // correlation. Holds by representability (the gated prior phase, `Batching` / `Draining`,
        // carries no slot); the assert is the loud dev/CI backstop.
        debug_assert!(
            self.pending_probe_for(id).is_none(),
            "transition_to_verifying with a probe already in flight \
             (the construct-armed slot would orphan the prior correlation, \
             profile = {id:?})",
        );

        // The read is *loud*: `require` proved `Active(PreFire)` and nothing mutates profile state
        // between the gate and here, so a `None` is a broken state machine, not a silent no-probe
        // wedge.
        let tree = &self.tree;
        let Some((target, obligation)) = self.profiles.get(id).and_then(|profile| {
            let burst = profile.pre_fire_burst()?;
            let read = match reach {
                Reach::Look => burst.look(),
                Reach::Close => burst.closing_read(|| self.unwatched_entries(id).into_scope()),
            };
            // A burst names something at its birth or owes the whole subtree, and what it owes only
            // grows: a read of nothing is a should-never, which degrades to the whole subtree.
            Some(walk(profile, read, tree).unwrap_or_else(|| {
                debug_assert!(
                    false,
                    "transition_to_verifying: nothing to read for Profile {id:?}; \
                     degrading to the whole subtree",
                );
                (profile.resource(), ProofObligation::WholeSubtree)
            }))
        }) else {
            unreachable!(
                "transition_to_verifying: Profile {id:?} not \
                 Active(PreFire) after require proved it"
            );
        };

        // Re-resolve mutably to arm — the same loud contract as the read above and
        // `transition_to_rebasing`'s single arm. Both loud resolutions and the choke's correlation
        // read-back are co-required: read-back stops an orphaned wire, the loud resolutions stop a
        // silent no-probe wedge — neither subsumes the others.
        let Some(burst) = self.profiles.get_mut(id).and_then(Profile::pre_fire_burst_mut) else {
            unreachable!(
                "transition_to_verifying: Profile {id:?} not \
                 Active(PreFire) after require proved it"
            );
        };
        // One write: the read it is, the armed slot, what the walk covers and reads, and its send
        // instant ship as a single variant payload, so a half-written `Verifying` is unconstructable.
        burst.phase = PreFirePhase::Verifying {
            reach,
            slot: ProbeSlot::armed(self.correlations.next()),
            target,
            covers: burst.named.take(reach),
            obligation,
            sent: now,
        };

        self.emit_owner_probe(id, out);
    }

    /// What `profile`'s view holds that no kernel watch speaks for. Every closing read reads it, so
    /// an entry no event can name is quiet on two reads that bracket the window: the view before
    /// it, and the closing read at its end. A rebase reads it too: no event names what such an entry
    /// did while the command ran.
    #[must_use]
    pub(crate) fn unwatched_entries(
        &self, profile: ProfileId,
    ) -> UnwatchedEntries<impl Iterator<Item = &Arc<Path>> + '_> {
        let key = ContribKey::Descendant(profile);
        UnwatchedEntries {
            unannounced: self.profiles.get(profile).map_or(ClassSet::EMPTY, Profile::unannounced),
            entries: self.tree.unbound().filter_map(move |id| {
                let resource = self.tree.get(id)?;
                resource.contributions().contains_key(&key).then_some(resource.path())
            }),
        }
    }

    /// The walk Profile `id`'s rebase, sent now, takes: what the run left to read
    /// ([`specter_core::PostFireBurst::rebase`]), rooted as a closing read is ([`walk`]) — at the
    /// anchor, a run that wrote one file at depth would list every level above it at each exit;
    /// `None` where it left nothing. Asked at the run's last completion, where the Profile is past
    /// its fire: a miss there is a broken state machine, never a run that left nothing to read.
    #[must_use]
    pub(crate) fn rebase_walk(&self, id: ProfileId) -> Option<(ResourceId, ProofObligation)> {
        let Some((profile, burst)) =
            self.profiles.get(id).and_then(|p| Some((p, p.post_fire_burst()?)))
        else {
            unreachable!(
                "rebase_walk: Profile {id:?} not Active(PostFire) at its run's last completion"
            );
        };
        walk(profile, burst.rebase(|| self.unwatched_entries(id).into_scope()), &self.tree)
    }

    /// Phase: `Verifying` → `Draining`. Phase swap only — the `finish_burst_to_idle` sweep rests
    /// the burst ([`Self::transition_to_batching`]) once this Profile's fresh
    /// `has_holding_descendant` query has gone false (no covered descendant holds it), and its timer,
    /// already due, takes the reconfirm read.
    ///
    /// `Draining` is a unit variant: the stable snapshot lives on `Profile::view`, where the
    /// concluding answer was committed when it arrived, so no `Arc<TreeSnapshot>` is duplicated on
    /// the phase variant.
    ///
    /// The sole caller (`Engine::conclude`, on the deferred fire branch) is reached only from the
    /// Verifying probe response (slot disarmed before dispatch), so the prior phase is always
    /// `Verifying`. The unit `Draining` has no `ProbeSlot::Drop` tripwire like its slot-bearing
    /// peers; the `debug_assert!` is the symmetric backstop.
    pub(crate) fn transition_to_draining(&mut self, profile: ProfileId, out: &mut StepOutput) {
        if !self.require(profile, BurstHelper::TransitionToDraining, out) {
            return;
        }
        if let Some(burst) = self.profiles.get_mut(profile).and_then(Profile::pre_fire_burst_mut) {
            debug_assert!(
                matches!(burst.phase, PreFirePhase::Verifying { .. }),
                "transition_to_draining off a non-Verifying phase (profile = {profile:?})",
            );
            burst.phase = PreFirePhase::Draining;
        }
    }

    /// Phase: `Verifying` → `Awaiting`. The single source of the post-fire transition:
    /// `Engine::conclude` calls this with the run `Engine::emit` emitted.
    ///
    /// `run` is the fire's Effects, at least one. `Awaiting` holds it until each has completed, and
    /// the last routes on ([`Self::on_effect_complete`]). The engine arms no timer here: each command
    /// is bounded by its own deadline, where it runs, and a run ends at its last completion alone.
    ///
    /// **The deadline's hand-off.** An armed pre-fire `BurstDeadline` timer stays in the heap, held
    /// by no post-fire field — `is_timer_referenced` filters it out of the post-fire phases, so a
    /// late expiry is dropped silently by `pop_expired`. We do not cancel it eagerly: lazy
    /// invalidation is the cheaper path and `BurstDeadline` carries no payload that would leak.
    pub(crate) fn transition_to_awaiting(
        &mut self, profile: ProfileId, run: Run, out: &mut StepOutput,
    ) {
        if !self.require(profile, BurstHelper::TransitionToAwaiting, out) {
            return;
        }
        // Typed fire move PreFire → PostFire. `into_post_fire` consumes the pre-fire burst by value,
        // so the transform primitive `map_state` extracts the prior and installs the post-fire result
        // in one reconcile — no swap-to-Idle-then-reinstall dance. `finish` rides across the fire
        // boundary unchanged (a Reap set mid-batching survives the fire, honoured by
        // `finish_burst_to_idle` at PostFire end). The non-PreFire arm is post-gate-impossible: it
        // `debug_assert`s loudly and degrades by reinstalling the prior unchanged, never panicking
        // a release daemon — the same should-never discipline as the timer handlers.
        self.profiles.map_state(profile, |prior| match prior {
            ProfileState::Active(ActiveBurst::PreFire(burst), finish) => (
                ProfileState::Active(
                    ActiveBurst::PostFire(Box::new(burst.into_post_fire(run))),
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

    /// Phase: `Awaiting → Rebasing` — the run is over, at its last completion, and its one read is
    /// sent at `now`: the walk rooted at `target`, to read `obligation` ([`Self::rebase_walk`]). A
    /// fresh correlation is minted and the `Rebasing` phase is written armed with it, in one move:
    /// the slot *is* the phase, so one probe per Profile holds by representability (`Awaiting` holds
    /// no slot). [`Self::emit_owner_probe`] reads the walk back off the phase.
    ///
    /// **Non-Active early return.** Every caller has verified `Active(PostFire(Awaiting))` before
    /// reaching here. Defensively early-returning on non-Active matches `transition_to_verifying`'s
    /// strict policy and avoids the latent bug where a stray call mints a correlation and emits a
    /// Probe op while failing to write the phase — orphaning the correlation, whose late response
    /// would stale-detect against an unarmed state.
    pub(crate) fn transition_to_rebasing(
        &mut self, profile: ProfileId, target: ResourceId, obligation: ProofObligation,
        now: Instant, out: &mut StepOutput,
    ) {
        if !self.require(profile, BurstHelper::TransitionToRebasing, out) {
            return;
        }
        debug_assert!(
            self.pending_probe_for(profile).is_none(),
            "transition_to_rebasing with a probe already in flight \
             (the construct-armed slot would orphan the prior correlation, \
             profile = {profile:?})",
        );

        // Loud arm. `require` proved `Active(PostFire)`, so `post_fire_burst_mut` resolving `None`
        // means the state machine broke between the gate and the arm — loud crash, not a silent
        // no-probe wedge (co-required with the choke's read-back).
        let Some(burst) = self.profiles.get_mut(profile).and_then(Profile::post_fire_burst_mut)
        else {
            unreachable!(
                "transition_to_rebasing: Profile {profile:?} not \
                 Active(PostFire) after require proved it"
            );
        };
        // One write: the armed slot, the walk's root, what it reads and when it was sent ship as a
        // single variant payload, as `Verifying`'s do.
        burst.phase = PostFirePhase::Rebasing {
            slot: ProbeSlot::armed(self.correlations.next()),
            target,
            obligation,
            sent: now,
        };

        // The choke reads the correlation, the root and the obligation back off the `Rebasing` phase.
        self.emit_owner_probe(profile, out);
    }

    /// Active → Idle. The active burst's timers are not explicitly cancelled — lazy invalidation in
    /// `pop_expired` drops them when they fire. Idempotent: silent no-op on already-Idle Profiles.
    ///
    /// **Cancel-first entry precondition.** No caller may reach here with `profile`'s `ProbeSlot`
    /// still armed — the burst-end `map_state` consumes the prior burst (its Active arm discards
    /// the burst payload), and an armed Verifying/Rebasing slot reaching that drop trips
    /// `ProbeSlot`'s linearity tripwire. Debug-asserted at entry; the proof that all callers satisfy
    /// it lives at the assert.
    ///
    /// **Draining-exit driver.** After the focal Profile is Idle, sweep *every* currently-`Draining`
    /// Profile and re-evaluate the pure query [`crate::coverage::has_holding_descendant`]; rest each
    /// whose query is now false ([`Self::transition_to_batching`]): its window has closed, so its
    /// timer is due, and the reconfirm read is taken where it pops, in this tick or the next — this
    /// helper reads no clock. A hold drops where its burst finishes, so re-checking all Draining
    /// Profiles at every finish releases each — and, unlike walking the finishing Profile's covering
    /// chain, it cannot strand a Draining ancestor that a mid-burst topology move took off that
    /// chain; a hold that drops earlier waits for its burst's finish ([`Profile::holds_ancestors`]).
    /// The exit is then bounded-latency (it waits for the gating descendant's own guaranteed,
    /// deadline-bounded finish), never a permanent strand. The reconfirm read's answer is folded on
    /// its own, so the verdict does not depend on the splice-mutated `Profile::view`.
    ///
    /// **Burst-finish directive.** If the prior state's [`BurstFinish`] is [`BurstFinish::Reap`]
    /// (the last Sub was detached mid-burst), `Engine::reap_profile` runs in the same step after
    /// the Draining sweep — `via = DeferredFromBurst` distinguishes this path from the immediate
    /// reap in `detach_sub`. Otherwise the Profile rests at [`ProfileState::Idle`].
    pub(crate) fn finish_burst_to_idle(&mut self, profile: ProfileId, out: &mut StepOutput) {
        // Cancel-first entry precondition (debug). The `map_state` below consumes the prior burst;
        // an armed Verifying/Rebasing slot reaching that drop trips ProbeSlot's linearity tripwire.
        // Every production caller consumes the slot first by structural category — the categories
        // are mutually exclusive and each call site satisfies exactly one:
        //  - Response-path dispatchers (every arm reached through `on_probe_response`, the
        //    walker-contract-violated one included) run only after the typed demux disarmed via
        //    take_owner_probe; nothing between that disarm and the call re-arms.
        //  - The Awaiting-phase caller (on_effect_complete, at a zombie's last completion and,
        //    through restart_or_finish, at one of a run that left nothing to read) is guarded to
        //    Active(PostFire(Awaiting)) — Awaiting holds no slot.
        //  - The anchor's loss (lose_anchor) disarms first, by cancel_owner_probe. Named at this
        //    boundary, not left solely to the far-end ProbeSlot::drop tripwire — that fires frames
        //    downstream and is structurally bypassed by every test that pre-consumes the slot. The
        //    tripwire stays the release fail-stop; this makes the omission fail in unit tests on
        //    the dev (kqueue) platform too. Deliberately the strong form: pending_probe_for also
        //    covers a Pending Profile's descent slot, so this additionally forbids reaching here
        //    mid-descent armed — vacuous (no caller does) but free extra defense at the same
        //    boundary; narrowing to Active-only would add a phase branch for an unreachable case.
        //    Borrow-clean: the &self projection ends before the &mut get_mut, and a stale id yields
        //    None so the assert holds trivially ahead of the get_mut early-return.
        debug_assert!(
            self.pending_probe_for(profile).is_none(),
            "finish_burst_to_idle: probe slot still armed — the caller \
             must consume it first (cancel_owner_probe on an anchor's loss; \
             take_owner_probe on a response path); profile = {profile:?}",
        );
        // Consume the prior burst via `map_state` and read its `BurstFinish` directive out.
        //
        // The Active arm installs `Idle` *inside* the transform, so the focal Profile is `Idle` for
        // the rest of the helper — the load-bearing exclusion from its own `has_holding_descendant`
        // query (an Idle Profile holds no one) now holds structurally, not by post-swap sequencing.
        // `finish` is captured here, not re-read after the swap, so the reap decision is locked in
        // at burst-end entry; the consumed burst (whose `ProbeSlot` the cancel-first precondition
        // guarantees disarmed) drops as the closure's `_` discards it. The Idle / Pending arm
        // reinstalls the prior unchanged in the same single reconcile — no Idle-swap-then-restore —
        // yielding `None`; the outer `None` is a stale id. Either flattens to "nothing to drain or
        // reap" → return.
        let Some(finish) = self
            .profiles
            .map_state(profile, |prior| match prior {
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

        // Draining sweep. Rather than walk the finishing Profile's (possibly topology-moved) covering
        // chain, re-evaluate the pure query `has_holding_descendant(A)` for *every*
        // currently-Draining Profile. The focal Profile is already Idle (above), so it is correctly
        // excluded from its own predicate. Pass 1 is pure reads (`&Tree` + `&ProfileMap`, all shared
        // — borrow-clean against the inner `&self.profiles` re-borrow); Draining is a rare, tiny
        // phase (typically 0–1 Profiles). Pass 2 takes `&mut self` to rest each released burst; its
        // due timer takes the reconfirm read.
        let reconfirm: SmallVec<[ProfileId; 4]> = self
            .profiles
            .iter()
            .filter_map(|(id, candidate)| {
                (candidate.state().is_draining()
                    && !crate::coverage::has_holding_descendant(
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
        // `detach_sub` (last Sub detached mid-burst); we defer the reap to here so the Profile's
        // burst doesn't fire Effects against a Sub registry that no longer holds the reference.
        // `ReturnToIdle` leaves the Profile resting at Idle (the `map_state` Active arm above
        // installed it as part of the same single reconcile).
        if matches!(finish, BurstFinish::Reap { .. }) {
            self.reap_profile(profile, ReapTrigger::DeferredFromBurst, out);
        }
    }

    /// The burst ends where a walk's answer, a conclusion that started no run, or a run that left
    /// nothing to read ended it — never a teardown, whose world changed under it. What it leaves
    /// the next ([`Profile::take_burst_residual`]) restarts a burst in place, where it holds anything
    /// and the burst is no zombie; otherwise the burst finishes ([`Self::finish_burst_to_idle`]),
    /// and a zombie's reap takes what was parked with its Profile.
    ///
    /// The restart is born as every pre-fire burst is, from the drained standing obligation, which
    /// it owes ([`specter_core::Residual::into_pre_fire`]): a rebase that could not read has just
    /// parked what its run absorbed. The move is in place — the burst, on either side of the fire,
    /// replaced by a pre-fire one, its [`BurstFinish`] riding across — so no claim is released or
    /// installed, and no `finish_burst_to_idle` sweep releases a draining ancestor the burst holds.
    /// The restart rests for its first read, settle-debounced and deadline-bounded as any burst, so
    /// it cannot livelock.
    ///
    /// Idempotent as [`Self::finish_burst_to_idle`] is: a Profile with no burst leaves nothing and
    /// finishes nothing. A walk's slot is consumed first, as that helper asks.
    pub(crate) fn restart_or_finish(&mut self, id: ProfileId, now: Instant, out: &mut StepOutput) {
        debug_assert!(
            self.pending_probe_for(id).is_none(),
            "restart_or_finish: probe slot still armed — the caller must consume it first \
             (take_owner_probe on a response path); profile = {id:?}",
        );
        let Some(profile) = self.profiles.get_mut(id) else {
            return;
        };
        let residual = profile.take_burst_residual();
        if residual.is_empty()
            || !matches!(profile.state().burst_finish(), Some(BurstFinish::ReturnToIdle))
        {
            self.finish_burst_to_idle(id, out);
            return;
        }
        // A Profile with no Sub has no floor to rest a restart on, which `settle_floor` asserts
        // unreachable: the burst finishes.
        let (Some(settle), Some(profile)) = (self.settle_floor(id), self.profiles.get_mut(id))
        else {
            self.finish_burst_to_idle(id, out);
            return;
        };
        // The restart's birth consult: an `absorb` window armed while the burst ran, and still live,
        // folds the burst it restarts.
        let (max_settle, fold_latched) = (profile.max_settle(), profile.is_absorb_window_live(now));
        let parked = profile.take_standing_obligation();
        let deadline = self.timers.schedule(now + max_settle, id, TimerKind::BurstDeadline);
        // `map_state` extracts the prior and installs the restart in one reconcile. The non-Active
        // arm is impossible past the test above: it `debug_assert`s and reinstalls the prior, never
        // panicking a release daemon.
        self.profiles.map_state(id, |prior| match prior {
            ProfileState::Active(_, finish) => (
                ProfileState::Active(
                    ActiveBurst::PreFire(Box::new(residual.into_pre_fire(
                        parked,
                        deadline,
                        now,
                        fold_latched,
                        settle,
                        |at| self.timers.schedule(at, id, TimerKind::Settle),
                    ))),
                    finish,
                ),
                (),
            ),
            other => {
                debug_assert!(
                    false,
                    "restart_or_finish: a burst that leaves something is Active; map_state saw {:?}",
                    other.discriminant(),
                );
                (other, ())
            }
        });
    }

    /// The burst ends over a walk that read nothing into the view: what it owes a read is parked,
    /// for the next burst to re-prove ([`Profile::park_burst_evidence`]), and it restarts or finishes
    /// ([`Self::restart_or_finish`]), whose contract on the walk's slot is this one's.
    pub(crate) fn abandon_burst(&mut self, id: ProfileId, now: Instant, out: &mut StepOutput) {
        if let Some(profile) = self.profiles.get_mut(id) {
            profile.park_burst_evidence();
        }
        self.restart_or_finish(id, now, out);
    }
}

/// Whether `helper` may be called on a Profile whose state is `observed`: a burst is born of a
/// Profile at rest, noted on either side of its fire, written before it by every pre-fire writer,
/// and rebased past it. Total over [`BurstHelper`], so a writer has its precondition from the commit
/// that adds it.
const fn admits(helper: BurstHelper, observed: ProfileStateDiscriminant) -> bool {
    match helper {
        BurstHelper::StartSeedBurst | BurstHelper::StartStandardBurst => {
            matches!(observed, ProfileStateDiscriminant::Idle)
        }
        BurstHelper::Note => matches!(
            observed,
            ProfileStateDiscriminant::ActivePreFire | ProfileStateDiscriminant::ActivePostFire
        ),
        BurstHelper::ReseedBurst
        | BurstHelper::TransitionToBatching
        | BurstHelper::TransitionToVerifying
        | BurstHelper::TransitionToDraining
        | BurstHelper::TransitionToAwaiting => {
            matches!(observed, ProfileStateDiscriminant::ActivePreFire)
        }
        BurstHelper::TransitionToRebasing => {
            matches!(observed, ProfileStateDiscriminant::ActivePostFire)
        }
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
    let Some(relative) = tree.get(anchor).and_then(|a| path.strip_prefix(a.path()).ok()) else {
        return anchor;
    };
    let (mut resource, mut frame) = (anchor, listing);
    for component in relative.components() {
        // A non-UTF-8 component names nothing a listing can hold.
        let Some(segment) = component.as_os_str().to_str() else {
            break;
        };
        let Some(next_frame) = frame.find_covered_dir(segment) else {
            break;
        };
        let Some(next_resource) = tree.find(Some(resource), segment) else {
            break;
        };
        (resource, frame) = (next_resource, next_frame);
    }
    resource
}

/// Where a walk sent to read `read` roots, and what it must read afresh there — one value, so the
/// two cannot diverge — on either side of the fire; `None` where `read` holds nothing:
///
/// - The whole subtree owed → the anchor, `WholeSubtree`.
/// - Nothing to read → `None`, before any listing is asked for: a file anchor's empty read is no
///   read.
/// - No listing to stand on → the anchor, `WholeSubtree`. A file anchor's view is a leaf: kqueue
///   per-file FDs surface events at the file directly, and the walker's
///   [`specter_core::ProbeRequest::AnchorFile`] arm lstat's it, the whole of what the anchor is. A
///   walk sent over no view — a Seed's, before its first fully read answer — has nothing to root at
///   or to skip against, so it reads the whole subtree, and says so.
/// - Paths → their chains, rooted at the deepest directory on the way to their component-LCA that
///   the Profile's view lists as read ([`listed_ancestor`]). Graftability is read where it is
///   defined: the response splices into the view at the root, which takes a read listing at every
///   hop, and the emission ships the root's own listing as the walk's prior. The LCA is of *paths*,
///   so a slot reaped mid-burst cannot collapse the scope below where something was named; the
///   descent moves the root only up from it, so no chain is clipped.
pub(crate) fn walk(
    profile: &Profile, read: PathScope, tree: &Tree,
) -> Option<(ResourceId, ProofObligation)> {
    let anchor = profile.resource();
    let PathScope::Paths(paths) = read else {
        return Some((anchor, ProofObligation::WholeSubtree));
    };
    let chains = NonEmptyPathSet::new(paths.into())?;
    Some(match profile.view_dir() {
        Some(listing) => (
            listed_ancestor(anchor, listing, chains.lowest_common_ancestor(), tree),
            ProofObligation::Chains(chains),
        ),
        None => (anchor, ProofObligation::WholeSubtree),
    })
}

#[cfg(test)]
mod tests {
    use super::LOOK_REST;
    use crate::Engine;
    use crate::input::Input;
    use crate::output::StepOutput;
    use crate::testkit::{MAX_SETTLE, NO_EVENTS, SETTLE, first_probe_correlation, probe_requests};
    use crate::transitions::NoteOrigin;
    use specter_core::testkit::{
        covered, denied, dir_snapshot, dir_snapshot_nested, empty_program, proven,
    };
    use specter_core::{
        ChildEntry, ClassSet, Deadline, DirSnapshot, EffectScope, EntryKind, EntryNote, FsIdentity,
        LeafEntry, PreFirePhase, ProbeFailure, ProbeOutcome, ProbeRequest, Profile,
        ProfileIdentity, ProfileState, ProofAuthority, ProofObligation, Reach, ResourceKind,
        ResourceRole, SpawnSpec, Sub, SubParameters, SubtreeScan, TimerKind, WindowOpening,
        WindowReopening, WindowTrigger,
    };
    use std::collections::BTreeSet;
    use std::time::{Duration, Instant, UNIX_EPOCH};

    /// A mask that announces both classes of a subtree's proof, so a closing read reads the chains
    /// of what the burst was told and owes, rooted at their listed ancestor — the shape the root
    /// and chains pins below lock. A mask that misses a class opts into [`NO_EVENTS`] explicitly.
    const EVENTS_COMPLETE: ClassSet = ClassSet::SUBTREE_CHANGES;

    /// Attach `profile` with the Sub every production Profile holds, debouncing at [`SETTLE`]: a
    /// burst reads its floor from the registry where it arms a window.
    fn attach_with_sub(engine: &mut Engine, profile: Profile) -> specter_core::ProfileId {
        let id = engine.profiles.attach(&mut engine.tree, profile);
        let spawn = SpawnSpec::new(empty_program(), EffectScope::SubtreeRoot);
        engine.subs.insert(Sub::declared(id, "w".into(), SubParameters { settle: SETTLE, spawn }));
        id
    }

    /// Build an Engine with a single Profile anchored at `/anchor`, listing an empty directory.
    /// Returns the Engine + the `ProfileId`. The anchor claim's flag is set, without the Tree
    /// contribution no pin here reads, because the burst helpers' Idle entries assert it (an
    /// anchorless rest is `Parked`, never a burst entry).
    fn engine_with_profile() -> (Engine, specter_core::ProfileId) {
        let mut engine = Engine::new();
        let resource = engine.tree.ensure_root("/anchor", ResourceRole::User);
        engine.tree.set_kind(resource, ResourceKind::Dir);
        let profile = attach_with_sub(
            &mut engine,
            Profile::new(
                resource,
                ProfileIdentity::new(SubtreeScan::builder().build(), MAX_SETTLE, EVENTS_COMPLETE),
                None,
            ),
        );
        list(&mut engine, profile, dir_snapshot(&[]));
        engine.profiles.get_mut(profile).expect("freshly attached").install_anchor_claim_held();
        (engine, profile)
    }

    /// Install `snapshot` as the Profile's view, which a Standard target descends. A Standard burst
    /// opens only over a settled baseline, so a pin that computes a Standard target gives its Profile
    /// the view production would hold.
    fn list(engine: &mut Engine, profile: specter_core::ProfileId, snapshot: Arc<DirSnapshot>) {
        engine.profiles.get_mut(profile).expect("live Profile").install_view_dir(snapshot);
    }

    /// The live resource's materialised path — the chain a change at it is noted by, and what
    /// anchor-rooted resolution re-descends. Panics on a stale id (a fixture bug).
    fn rpath(engine: &Engine, resource: ResourceId) -> Arc<Path> {
        Arc::clone(engine.tree.get(resource).expect("live resource").path())
    }

    /// The kind of every timer in `engine`'s heap, earliest first, each taken off it.
    fn take_timers(engine: &mut Engine) -> Vec<TimerKind> {
        std::iter::from_fn(|| engine.timers.pop_top()).map(|timer| timer.kind).collect()
    }

    #[test]
    fn start_seed_burst_cold_reads_at_birth_and_emits_probe() {
        let (mut engine, profile) = engine_with_profile();
        let mut out = StepOutput::default();
        let now = Instant::now();
        engine.start_seed_burst(profile, None, now, &mut out);

        // A Seed reads at its birth: Verifying at construction, ProbeSlot armed. Told nothing, owing
        // the whole subtree, and no window: nothing asked the burst for quiet.
        let burst =
            engine.profiles.get(profile).and_then(Profile::pre_fire_burst).expect("a burst");
        assert!(matches!(burst.phase, PreFirePhase::Verifying { .. }));
        assert!(burst.named.is_empty(), "nothing was said to a cold Seed");
        assert!(matches!(burst.owed, PathScope::Whole), "a Seed owes the whole subtree");
        assert_eq!(burst.opened, None, "nothing asked a cold Seed for quiet");

        // Its deadline is the one timer it holds: the rest it was born to drops unread.
        assert_eq!(engine.next_deadline(), Some(now + MAX_SETTLE));

        // Probe emitted at construction.
        assert_eq!(out.probe_ops().len(), 1);
        let _ = engine.cancel_all_probes();
    }

    #[test]
    fn start_standard_burst_schedules_two_timers_no_probe() {
        let (mut engine, profile) = engine_with_profile();
        let mut out = StepOutput::default();
        let resource = engine.profiles.get(profile).unwrap().resource();
        let resource_path = rpath(&engine, resource);
        engine.start_standard_burst(
            profile,
            EntryNote::Listing(Arc::clone(&resource_path)),
            Instant::now(),
            &mut out,
        );

        let burst =
            engine.profiles.get(profile).and_then(Profile::pre_fire_burst).expect("a burst");
        assert!(matches!(burst.phase, PreFirePhase::Batching { reach: Reach::Look, .. }));

        assert_eq!(take_timers(&mut engine), [TimerKind::Settle, TimerKind::BurstDeadline]);

        // No probe yet: the look starts by its timer, after the drain that named it.
        assert!(out.probe_ops().is_empty());
    }

    #[test]
    fn transition_to_verifying_mints_correlation_and_emits_probe() {
        let (mut engine, profile) = engine_with_profile();
        let mut out = StepOutput::default();
        let resource = engine.profiles.get(profile).unwrap().resource();
        let resource_path = rpath(&engine, resource);
        engine.start_standard_burst(
            profile,
            EntryNote::Listing(Arc::clone(&resource_path)),
            Instant::now(),
            &mut out,
        );
        let mut out = StepOutput::default();

        engine.transition_to_verifying(profile, Reach::Close, Instant::now(), &mut out);

        assert!(matches!(
            engine
                .profiles
                .get(profile)
                .and_then(Profile::pre_fire_burst)
                .map(|burst| &burst.phase),
            Some(PreFirePhase::Verifying { .. })
        ));
        let correlation =
            engine.pending_probe_for(profile).expect("Verifying probe in flight on the state slot");

        // Output: one Probe whose correlation matches.
        assert_eq!(first_probe_correlation(&out), Some(correlation));
        let _ = engine.cancel_all_probes();
    }

    /// Central invariant: a Verifying burst's probe correlation lives on the state-resident
    /// `ProbeSlot` (there is no probe side table). Assert `pending_probe_for`'s projection equals
    /// the correlation read directly off the `Verifying` slot.
    #[test]
    fn verify_probe_correlation_is_state_resident() {
        let (mut engine, profile) = engine_with_profile();
        let mut out = StepOutput::default();
        let resource = engine.profiles.get(profile).unwrap().resource();
        let resource_path = rpath(&engine, resource);
        engine.start_standard_burst(
            profile,
            EntryNote::Listing(Arc::clone(&resource_path)),
            Instant::now(),
            &mut out,
        );
        engine.transition_to_verifying(profile, Reach::Close, Instant::now(), &mut out);

        let projected = engine.pending_probe_for(profile).expect("a verify probe is in flight");

        // Identity is on the Verifying slot itself.
        let burst =
            engine.profiles.get(profile).and_then(Profile::pre_fire_burst).expect("a burst");
        let PreFirePhase::Verifying { slot, .. } = &burst.phase else {
            panic!("expected Verifying, got {:?}", burst.phase);
        };
        let slot_correlation = slot.correlation();
        assert_eq!(
            slot_correlation,
            Some(projected),
            "the Verifying slot carries the in-flight correlation",
        );
        let _ = engine.cancel_all_probes();
    }

    /// A walk that could not read rests a `settle` from its answer, though its window closed earlier:
    /// no read follows it at once.
    #[test]
    fn an_unread_walk_rests_a_settle_though_its_window_closed() {
        let (mut engine, profile) = engine_with_profile();
        let mut out = StepOutput::default();
        let resource = engine.profiles.get(profile).unwrap().resource();
        let (resource_path, t0) = (rpath(&engine, resource), Instant::now());
        engine.start_standard_burst(
            profile,
            EntryNote::Listing(Arc::clone(&resource_path)),
            t0,
            &mut out,
        );
        let sent = t0 + SETTLE;
        engine.transition_to_verifying(profile, Reach::Close, sent, &mut out);
        // The response path disarms the slot before it takes the answer.
        let _ = engine.take_owner_probe(profile);
        let _ = take_timers(&mut engine);

        let answered = sent + SETTLE;
        engine.note_walk_unread(profile, [&resource_path], answered, &mut out);
        engine.transition_to_batching(profile, &mut out);

        assert_eq!(
            engine.timers.peek_top().map(|timer| (timer.kind, timer.deadline)),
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
        let (mut engine, profile, root, a, b) = engine_with_two_children();
        let (root_path, path_a, path_b) =
            (rpath(&engine, root), rpath(&engine, a), rpath(&engine, b));
        let (t0, mut out) = (Instant::now(), StepOutput::default());
        engine.start_standard_burst(profile, EntryNote::Listing(Arc::clone(&path_a)), t0, &mut out);
        engine.note(
            profile,
            &EntryNote::File(Arc::from(root_path.join("f"))),
            NoteOrigin::Event,
            t0,
            &mut out,
        );
        engine.note(
            profile,
            &EntryNote::Gone(Arc::from(path_b.join("x"))),
            NoteOrigin::Event,
            t0,
            &mut out,
        );
        assert_eq!(take_timers(&mut engine), [TimerKind::Settle, TimerKind::BurstDeadline]);

        let look = crate::testkit::settle_timer(&engine, profile);
        let out =
            engine.step(Input::TimerExpired { profile, kind: TimerKind::Settle, id: look }, t0);
        match probe_requests(&out).next().expect("a probe emitted") {
            ProbeRequest::Subtree { obligation: ProofObligation::Chains(chains), .. } => {
                let read: Vec<&Path> = chains.iter().map(AsRef::as_ref).collect();
                assert_eq!(
                    read,
                    [&*path_a, &*path_b],
                    "the listing, and the one that held what left"
                );
            }
            other => panic!("a look reads chains; got {other:?}"),
        }

        let cost = Duration::from_millis(2);
        let view = dir_snapshot_nested(&[
            ("a", covered(dir_snapshot(&[]))),
            ("b", covered(dir_snapshot(&[]))),
        ]);
        let _ = crate::testkit::answer_probe(&mut engine, profile, proven(view), t0 + cost);
        let mut out = StepOutput::default();
        engine.note(
            profile,
            &EntryNote::Listing(Arc::clone(&path_a)),
            NoteOrigin::Event,
            t0 + cost,
            &mut out,
        );
        assert_eq!(
            engine.next_deadline(),
            Some(t0 + cost + cost * LOOK_REST),
            "its rest, then a look"
        );
        let _ = engine.cancel_all_probes();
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
            dir_snapshot_nested(&[("f", ChildEntry::Leaf(leaf))])
        };
        let view = |size| {
            dir_snapshot_nested(&[("a", covered(file(size))), ("b", covered(dir_snapshot(&[])))])
        };
        let (mut engine, profile, root, _) =
            engine_listing(SubtreeScan::builder().build(), view(0), &["a", "b"]);
        let root_path = rpath(&engine, root);
        let (t0, mut out) = (Instant::now(), StepOutput::default());
        engine.start_standard_burst(
            profile,
            EntryNote::File(Arc::from(root_path.join("a/f"))),
            t0,
            &mut out,
        );
        engine.note(
            profile,
            &EntryNote::Listing(Arc::from(root_path.join("b"))),
            NoteOrigin::Event,
            t0,
            &mut out,
        );
        let look = crate::testkit::settle_timer(&engine, profile);
        let _ = engine.step(Input::TimerExpired { profile, kind: TimerKind::Settle, id: look }, t0);
        let _ = crate::testkit::answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), t0);

        crate::testkit::drain_due(&mut engine, t0 + SETTLE);
        let out = crate::testkit::answer_probe(&mut engine, profile, proven(view(5)), t0 + SETTLE);

        assert_eq!(out.effects().len(), 1, "the write the burst was told is no surprise");
        let _ = engine.cancel_all_probes();
    }

    /// A look is never the burst's last: one answered past the deadline, showing an entry for the
    /// first time, fires nothing, and the closing read the reached deadline owes goes at once.
    #[test]
    fn a_look_answered_at_a_reached_deadline_is_followed_by_the_closing_read() {
        let (mut engine, profile, _root, a, _b) = engine_with_two_children();
        let (t0, mut out) = (Instant::now(), StepOutput::default());
        engine.start_standard_burst(profile, EntryNote::Listing(rpath(&engine, a)), t0, &mut out);
        let look = crate::testkit::settle_timer(&engine, profile);
        let _ = engine.step(Input::TimerExpired { profile, kind: TimerKind::Settle, id: look }, t0);
        let reached = t0 + MAX_SETTLE;
        let deadline = crate::testkit::deadline_timer(&engine, profile);
        let _ = engine.step(
            Input::TimerExpired { profile, kind: TimerKind::BurstDeadline, id: deadline },
            reached,
        );

        let shown = dir_snapshot(&[("new", EntryKind::File, 1)]);
        let out = crate::testkit::answer_probe(&mut engine, profile, proven(shown), reached);

        assert!(out.effects().is_empty(), "a look's answer concludes nothing");
        assert!(
            matches!(
                engine
                    .profiles
                    .get(profile)
                    .and_then(Profile::pre_fire_burst)
                    .map(|burst| &burst.phase),
                Some(PreFirePhase::Verifying { reach: Reach::Close, .. })
            ),
            "the deadline's closing read follows at once",
        );
        let _ = engine.cancel_all_probes();
    }

    /// Nor is a look that could not read: answered unread, or failed for want of a resource, past
    /// the deadline, it is followed by the closing read at once.
    #[test]
    fn a_look_that_could_not_read_at_a_reached_deadline_is_followed_by_the_closing_read() {
        let denied = BTreeSet::from([Arc::from(Path::new("/root/a/x"))]);
        let unread = ProbeOutcome::SubtreeProven {
            snapshot: dir_snapshot(&[]),
            authority: ProofAuthority::certify(denied),
        };
        let wanting = ProbeOutcome::Failed(ProbeFailure::Pressure { errno: 24 });
        for answer in [unread, wanting] {
            let (mut engine, profile, _root, a, _b) = engine_with_two_children();
            let (t0, mut out) = (Instant::now(), StepOutput::default());
            engine.start_standard_burst(
                profile,
                EntryNote::Listing(rpath(&engine, a)),
                t0,
                &mut out,
            );
            let look = crate::testkit::settle_timer(&engine, profile);
            let _ =
                engine.step(Input::TimerExpired { profile, kind: TimerKind::Settle, id: look }, t0);
            let deadline = crate::testkit::deadline_timer(&engine, profile);
            let reached = t0 + MAX_SETTLE;
            let _ = engine.step(
                Input::TimerExpired { profile, kind: TimerKind::BurstDeadline, id: deadline },
                reached,
            );

            let _ = crate::testkit::answer_probe(&mut engine, profile, answer, reached);

            assert!(
                matches!(
                    engine
                        .profiles
                        .get(profile)
                        .and_then(Profile::pre_fire_burst)
                        .map(|burst| &burst.phase),
                    Some(PreFirePhase::Verifying { reach: Reach::Close, .. })
                ),
                "the deadline's closing read follows at once",
            );
            let _ = engine.cancel_all_probes();
        }
    }

    /// A look leaves what the burst could not read as it is — it was not sent for it — and a closing
    /// read that reads all it was sent for clears it, so a directory that closes again is named
    /// again.
    #[test]
    fn only_a_closing_read_clears_what_the_burst_could_not_read() {
        let (mut engine, profile, root, _a, b) = engine_with_two_children();
        let (root_path, path_b) = (rpath(&engine, root), rpath(&engine, b));
        let (now, mut out) = (Instant::now(), StepOutput::default());
        let unread = |engine: &Engine| {
            let burst =
                engine.profiles.get(profile).and_then(Profile::pre_fire_burst).expect("a burst");
            burst.unread.iter().map(Arc::clone).collect::<Vec<_>>()
        };
        engine.start_standard_burst(profile, EntryNote::Listing(root_path), now, &mut out);
        engine.transition_to_verifying(profile, Reach::Close, now, &mut out);
        let _ = engine.take_owner_probe(profile);
        engine.note_walk_unread(profile, [&path_b], now, &mut out);
        engine.transition_to_batching(profile, &mut out);

        engine.transition_to_verifying(profile, Reach::Look, now, &mut out);
        let _ = engine.take_owner_probe(profile);
        engine.note_walk_read(profile, None, now);
        assert_eq!(unread(&engine), [Arc::clone(&path_b)], "a look leaves it");

        engine.transition_to_batching(profile, &mut out);
        engine.transition_to_verifying(profile, Reach::Close, now, &mut out);
        let _ = engine.take_owner_probe(profile);
        engine.note_walk_read(profile, None, now);
        assert!(unread(&engine).is_empty(), "a closing read that read clears it");
    }

    /// `finish_burst_to_idle` reached with a *genuinely armed* `Active(PreFire(Verifying))` (the
    /// slot in flight, NOT pre-consumed) is loud rather than silently orphaning its correlation:
    /// its entry assert trips in a debug build, and in a release one the slot's own tripwire as the
    /// burst is dropped.
    #[test]
    #[cfg_attr(
        debug_assertions,
        should_panic(expected = "finish_burst_to_idle: probe slot still armed")
    )]
    #[cfg_attr(not(debug_assertions), should_panic(expected = "ProbeSlot dropped while armed"))]
    fn finish_burst_to_idle_armed_slot_panics_in_either_build() {
        let (mut engine, profile) = engine_with_profile();
        let mut out = StepOutput::default();
        let resource = engine.profiles.get(profile).unwrap().resource();
        let resource_path = rpath(&engine, resource);
        engine.start_standard_burst(
            profile,
            EntryNote::Listing(Arc::clone(&resource_path)),
            Instant::now(),
            &mut out,
        );
        engine.transition_to_verifying(profile, Reach::Close, Instant::now(), &mut out);
        // Genuinely armed: NO `take_owner_probe` pre-consume. This is the whole point — the slot
        // reaches finish_burst_to_idle armed.
        assert!(
            engine.pending_probe_for(profile).is_some(),
            "fixture: Verifying slot genuinely armed (NOT pre-consumed)",
        );

        // Trips `finish_burst_to_idle`'s entry `debug_assert` that the probe slot is disarmed. The
        // slot is never disarmed, so no `cancel_all_probes` teardown is reachable (and unwinding
        // through it would itself trip the ProbeSlot Drop tripwire) — `#[should_panic]` is the
        // contract.
        engine.finish_burst_to_idle(profile, &mut out);
    }

    /// The legitimate caller path — a probe response that already disarmed the slot via
    /// `take_owner_probe` — does NOT trip the assert. `finish_burst_to_idle` returns normally and
    /// the Profile lands in `Idle`. Pins the assert as a precondition witness, not a blanket ban on
    /// the function.
    #[test]
    fn finish_burst_to_idle_after_disarm_returns_to_idle() {
        let (mut engine, profile) = engine_with_profile();
        let mut out = StepOutput::default();
        let resource = engine.profiles.get(profile).unwrap().resource();
        let resource_path = rpath(&engine, resource);
        engine.start_standard_burst(
            profile,
            EntryNote::Listing(Arc::clone(&resource_path)),
            Instant::now(),
            &mut out,
        );
        engine.transition_to_verifying(profile, Reach::Close, Instant::now(), &mut out);
        // Mirror the real response path: the Verifying slot is disarmed via `take_owner_probe` before
        // burst-end.
        let _ = engine.take_owner_probe(profile);
        assert!(
            engine.pending_probe_for(profile).is_none(),
            "slot consumed, mirroring on_probe_response"
        );

        engine.finish_burst_to_idle(profile, &mut out);

        assert!(
            matches!(engine.profiles.get(profile).unwrap().state(), ProfileState::Idle),
            "legitimate disarmed caller path returns the Profile to Idle",
        );
    }

    #[test]
    fn event_storm_during_batching_does_not_amplify_settle() {
        // A storm of a file's notes during Batching inserts no timer: each moves the window alone,
        // and the timer's pop re-arms where the window's close moved, otherwise reads. The heap's
        // inserts are bounded by reads, not by events.
        let (mut engine, profile) = engine_with_profile();
        let mut out = StepOutput::default();
        let resource = engine.profiles.get(profile).unwrap().resource();
        let file: Arc<Path> = Arc::from(rpath(&engine, resource).join("f"));
        let t0 = Instant::now();
        engine.start_standard_burst(profile, EntryNote::File(Arc::clone(&file)), t0, &mut out);

        // Ten notes at 50 ms intervals during the Standard burst.
        let mut last_event = t0;
        for index in 1..=10 {
            last_event = t0 + Duration::from_millis(50 * index);
            let mut out = StepOutput::default();
            engine.note(
                profile,
                &EntryNote::File(Arc::clone(&file)),
                NoteOrigin::Event,
                last_event,
                &mut out,
            );
        }

        // ── Invariant 1: the window opened at the latest note, at its entry.
        let burst =
            engine.profiles.get(profile).and_then(Profile::pre_fire_burst).expect("a burst");
        assert_eq!(
            burst.opened,
            Some(WindowOpening {
                at: last_event,
                by: WindowTrigger::Event,
                path: Some(Arc::clone(&file))
            }),
            "the window opened at the most recent note",
        );
        let initial_settle_timer = crate::testkit::settle_timer(&engine, profile);

        // ── Invariant 2: the storm inserted no timer. The heap holds what `start_standard_burst`
        // armed, one settle timer and the deadline, taken off it here so that what the reschedule
        // below arms is all it holds.
        assert_eq!(
            take_timers(&mut engine),
            [TimerKind::Settle, TimerKind::BurstDeadline],
            "exactly one settle timer per burst (no per-event reinsert)",
        );

        // ── Invariant 3: the initial timer pops before the window's close moved to `last_event +
        // settle`: `on_settle_expired` re-arms a fresh timer there, and the phase stays Batching.
        let expiry_now = t0 + SETTLE; // initial timer's deadline
        let _ = engine.step(
            Input::TimerExpired { profile, kind: TimerKind::Settle, id: initial_settle_timer },
            expiry_now,
        );

        let rescheduled_timer = crate::testkit::settle_timer(&engine, profile);
        assert_ne!(
            rescheduled_timer, initial_settle_timer,
            "the re-arm mints a fresh TimerId; the initial id is no longer referenced",
        );

        // ── Invariant 4: the re-armed timer is at the window's close, `last_event + settle`.
        assert_eq!(
            engine.next_deadline(),
            Some(last_event + SETTLE),
            "the re-armed timer is at last_event + settle",
        );

        // ── Invariant 5: when the re-armed timer expires and no further notes have come in, the
        // window has closed and on_settle_expired reads.
        let final_expiry = last_event + SETTLE;
        let _ = engine.step(
            Input::TimerExpired { profile, kind: TimerKind::Settle, id: rescheduled_timer },
            final_expiry,
        );
        let final_phase =
            &engine.profiles.get(profile).and_then(Profile::pre_fire_burst).expect("a burst").phase;
        assert!(
            matches!(final_phase, PreFirePhase::Verifying { .. }),
            "after quiet ≥ settle, on_settle_expired reads; got {final_phase:?}",
        );
        let _ = engine.cancel_all_probes();
    }

    #[test]
    fn finish_burst_to_idle_returns_profile_to_idle() {
        let (mut engine, profile) = engine_with_profile();
        let mut out = StepOutput::default();
        engine.start_seed_burst(profile, None, Instant::now(), &mut out);
        out.watch_ops.clear();
        // Production reaches `finish_burst_to_idle` from a probe-response / effect-complete path
        // that has already disarmed the in-flight slot via `take_owner_probe`. Mirror that consume.
        let _ = engine.take_owner_probe(profile);

        engine.finish_burst_to_idle(profile, &mut out);

        assert!(matches!(engine.profiles.get(profile).unwrap().state(), ProfileState::Idle));
    }

    #[test]
    fn finish_burst_to_idle_on_idle_is_noop() {
        let (mut engine, profile) = engine_with_profile();
        let mut out = StepOutput::default();
        engine.finish_burst_to_idle(profile, &mut out);
        assert!(out.watch_ops.is_empty());
        assert!(out.probe_ops().is_empty());
    }

    #[test]
    fn burst_deadline_unchanged_across_phase_transitions() {
        let (mut engine, profile) = engine_with_profile();
        let mut out = StepOutput::default();
        engine.start_seed_burst(profile, None, Instant::now(), &mut out);
        let deadline = |engine: &Engine| {
            engine
                .profiles
                .get(profile)
                .and_then(Profile::pre_fire_burst)
                .expect("a burst")
                .deadline
        };
        let armed = deadline(&engine);
        assert!(matches!(armed, Deadline::Armed(_)), "a burst arms its deadline at its birth");
        let resource = engine.profiles.get(profile).unwrap().resource();
        let resource_path = rpath(&engine, resource);

        engine.note(
            profile,
            &EntryNote::Listing(resource_path),
            NoteOrigin::Event,
            Instant::now(),
            &mut out,
        );
        let _ = engine.take_owner_probe(profile);
        engine.transition_to_batching(profile, &mut out);
        assert_eq!(armed, deadline(&engine), "no note and no rest arms the deadline again");
    }

    #[test]
    fn transition_to_draining_swaps_phase_only() {
        let (mut engine, profile) = engine_with_profile();
        let mut out = StepOutput::default();
        engine.start_seed_burst(profile, None, Instant::now(), &mut out);
        // A Seed is Verifying at its birth. Production reaches `transition_to_draining` only from a
        // Verifying probe response, which has already disarmed the slot via `take_owner_probe`.
        // Mirror that consume here.
        let _ = engine.take_owner_probe(profile);

        engine.transition_to_draining(profile, &mut out);

        let burst =
            engine.profiles.get(profile).and_then(Profile::pre_fire_burst).expect("a burst");
        assert!(matches!(burst.phase, PreFirePhase::Draining));
        assert!(matches!(burst.owed, PathScope::Whole), "the rest of the burst stands");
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
        let (mut engine, profile) = engine_with_profile();
        let mut out = StepOutput::default();

        engine.transition_to_verifying(profile, Reach::Close, Instant::now(), &mut out);

        assert!(out.probe_ops().is_empty(), "helper bails before any probe-side side effects");
        let saw = out.diagnostics.iter().any(|diagnostic| {
            matches!(
                diagnostic,
                specter_core::Diagnostic::InvalidBurstTransition {
                    profile: p,
                    helper: specter_core::BurstHelper::TransitionToVerifying,
                    observed: specter_core::ProfileStateDiscriminant::Idle,
                } if *p == profile,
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
        let (mut engine, profile) = engine_with_profile();
        let mut out = StepOutput::default();
        engine.start_seed_burst(profile, None, Instant::now(), &mut out);
        // Drop the first burst's emissions; only the second call is under test.
        let mut out = StepOutput::default();

        engine.start_seed_burst(profile, None, Instant::now(), &mut out);

        assert!(
            out.probe_ops().is_empty(),
            "second start_seed_burst emits no Probe (precondition bails)",
        );
        let saw = out.diagnostics.iter().any(|diagnostic| {
            matches!(
                diagnostic,
                specter_core::Diagnostic::InvalidBurstTransition {
                    profile: p,
                    helper: specter_core::BurstHelper::StartSeedBurst,
                    observed: specter_core::ProfileStateDiscriminant::ActivePreFire,
                } if *p == profile,
            )
        });
        assert!(
            saw,
            "InvalidBurstTransition emitted with helper=StartSeedBurst, \
             observed=ActivePreFire; got {:?}",
            out.diagnostics,
        );
        let _ = engine.cancel_all_probes();
    }

    #[test]
    fn precondition_on_stale_profile_is_silent() {
        // Stale `ProfileId` is a benign post-detach race — no diagnostic. The precondition
        // discriminates "live but wrong state" (loud) from "no longer exists" (silent).
        let (mut engine, profile) = engine_with_profile();
        engine.profiles.detach(&mut engine.tree, profile);
        let mut out = StepOutput::default();

        engine.transition_to_verifying(profile, Reach::Close, Instant::now(), &mut out);

        assert!(
            out.diagnostics.is_empty(),
            "stale ProfileId triggers no diagnostic; got {:?}",
            out.diagnostics,
        );
    }

    // ---------------------------------------------------------------------------
    // walk — where a walk roots over what it is sent to read, and what it reads afresh there.
    //
    // Paths root at the deepest directory on the way to their component-LCA — of the paths, not of
    // surviving slot ids — that the Profile's view lists, descended from the always-live anchor
    // together with the Tree, and are read as chains; a file anchor, or the whole subtree owed, roots
    // at the anchor and reads it whole; nothing to read is no walk.
    // ---------------------------------------------------------------------------

    use crate::burst::walk;
    use specter_core::testkit::path_set;
    use specter_core::{ContribKey, PathScope, PathSet, ResourceId};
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
        let mut engine = Engine::new();
        let root = engine.tree.ensure_root("/root", ResourceRole::User);
        engine.tree.set_kind(root, ResourceKind::Dir);
        let a = engine.tree.ensure_child(root, "a", ResourceRole::User).expect("test live parent");
        engine.tree.set_kind(a, ResourceKind::Dir);
        let b = engine.tree.ensure_child(root, "b", ResourceRole::User).expect("test live parent");
        engine.tree.set_kind(b, ResourceKind::Dir);
        let profile = attach_with_sub(
            &mut engine,
            Profile::new(
                root,
                ProfileIdentity::new(SubtreeScan::builder().build(), MAX_SETTLE, mask),
                None,
            ),
        );
        list(
            &mut engine,
            profile,
            dir_snapshot_nested(&[
                ("a", covered(dir_snapshot(&[]))),
                ("b", covered(dir_snapshot(&[]))),
            ]),
        );
        (engine, profile, root, a, b)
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
    /// `config` with `snapshot` as its view, and a Tree slot at each anchor-relative path of `slots`
    /// (returned in order). The slots only name what an event can land on: the root is read off the
    /// view alone.
    fn engine_listing(
        config: SubtreeScan, snapshot: Arc<DirSnapshot>, slots: &[&str],
    ) -> (Engine, specter_core::ProfileId, ResourceId, Vec<ResourceId>) {
        let mut engine = Engine::new();
        let root = engine.tree.ensure_root("/root", ResourceRole::User);
        engine.tree.set_kind(root, ResourceKind::Dir);
        let slots = slots
            .iter()
            .map(|relative| {
                relative.split('/').fold(root, |parent, segment| {
                    engine
                        .tree
                        .ensure_child(parent, segment, ResourceRole::User)
                        .expect("test live parent")
                })
            })
            .collect();
        let profile = attach_with_sub(
            &mut engine,
            Profile::new(root, ProfileIdentity::new(config, MAX_SETTLE, EVENTS_COMPLETE), None),
        );
        list(&mut engine, profile, snapshot);
        (engine, profile, root, slots)
    }

    /// Where a walk over `paths` roots for `profile`.
    fn root_of(engine: &Engine, profile: specter_core::ProfileId, paths: PathSet) -> ResourceId {
        walk(engine.profiles.get(profile).unwrap(), PathScope::Paths(paths), &engine.tree)
            .expect("paths to read")
            .0
    }

    #[test]
    fn walk_over_no_paths_is_no_walk() {
        // Nothing to read is no walk, asked before the listing: a file anchor, which holds none,
        // takes no read for an empty one either.
        let (engine, profile, _root, _a, _b) = engine_with_two_children();
        assert!(
            walk(
                engine.profiles.get(profile).unwrap(),
                PathScope::Paths(PathSet::new()),
                &engine.tree
            )
            .is_none()
        );
        let (engine, profile, _parent, _file_anchor) = engine_with_file_anchor();
        assert!(
            walk(
                engine.profiles.get(profile).unwrap(),
                PathScope::Paths(PathSet::new()),
                &engine.tree
            )
            .is_none()
        );
    }

    #[test]
    fn walk_one_path_at_the_anchor_roots_at_the_anchor() {
        // One path equal to the anchor: the lone-path LCA is the anchor itself, and the descent never
        // leaves it.
        let (engine, profile, root, _a, _b) = engine_with_two_children();
        assert_eq!(root_of(&engine, profile, path_set(&["/root"])), root);
    }

    #[test]
    fn walk_one_deep_path_roots_at_itself() {
        // One path at a deeper directory the listing holds as read: the lone-path LCA is that path,
        // and the descent reaches its slot.
        let (engine, profile, _root, a, _b) = engine_with_two_children();
        assert_eq!(root_of(&engine, profile, path_set(&["/root/a"])), a);
    }

    #[test]
    fn walk_a_lone_file_roots_at_its_parent_dir() {
        // The dominant single-file-edit case: the lone path is a File leaf, so its component-LCA is
        // the file itself. The listing holds it as a leaf, not as a directory it read, so the descent
        // stops at the directory that lists it. A walk reads directories — a File-rooted walk is
        // misread downstream as the anchor's removal.
        let (engine, profile, root, _slots) = engine_listing(
            SubtreeScan::builder().build(),
            dir_snapshot(&[("f", EntryKind::File, 1)]),
            &["f"],
        );
        assert_eq!(
            root_of(&engine, profile, path_set(&["/root/f"])),
            root,
            "a lone File leaf roots the walk at the directory that lists it, not the File slot",
        );
    }

    #[test]
    fn walk_two_siblings_root_at_their_parent() {
        // Two sibling paths: their component-LCA is the parent (`/root` here), the anchor.
        let (engine, profile, root, _a, _b) = engine_with_two_children();
        assert_eq!(root_of(&engine, profile, path_set(&["/root/a", "/root/b"])), root);
    }

    #[test]
    fn walk_roots_at_a_shared_intermediate_ancestor() {
        // Two leaves under disjoint depth-3 branches share a depth-2 ancestor (`l2`). The
        // component-LCA of their paths is `/root/l1/l2`, a directory the listing holds as read; the
        // descent reaches it — not collapsing to the anchor and not returning either leaf.
        let (engine, profile, _root, slots) = engine_listing(
            SubtreeScan::builder().build(),
            dir_snapshot_nested(&[(
                "l1",
                covered(dir_snapshot_nested(&[(
                    "l2",
                    covered(dir_snapshot_nested(&[
                        ("a", covered(dir_snapshot(&[("x", EntryKind::File, 1)]))),
                        ("b", covered(dir_snapshot(&[("y", EntryKind::File, 2)]))),
                    ])),
                )])),
            )]),
            &["l1/l2", "l1/l2/a/x", "l1/l2/b/y"],
        );
        assert_eq!(
            root_of(&engine, profile, path_set(&["/root/l1/l2/a/x", "/root/l1/l2/b/y"])),
            slots[0],
            "component-LCA of leaves under a and b is l2",
        );
    }

    #[test]
    fn walk_a_boundary_roots_at_its_parent_dir() {
        // max_depth = 2: the walker admits the depth-2 Dir `l2` but does not descend into it, so
        // the listing holds it as a boundary (`Uncovered`); an exempt identity event (`rm` of the
        // dir, observed through co-located demand) can still name it. The descent stops above it,
        // at `l1`, whose read observes the boundary's identity. Rooted at `l2` the commit's splice
        // — unable to look `l2` up as a read directory — would refuse.
        let (engine, profile, _root, slots) = engine_listing(
            SubtreeScan::builder().max_depth(NonZeroU32::new(2)).build(),
            dir_snapshot_nested(&[("l1", covered(dir_snapshot(&[("l2", EntryKind::Dir, 2)])))]),
            &["l1", "l1/l2"],
        );
        assert_eq!(
            root_of(&engine, profile, path_set(&["/root/l1/l2"])),
            slots[0],
            "a boundary Dir roots the walk at the directory that lists it",
        );
    }

    #[test]
    fn walk_recursive_false_roots_at_the_anchor() {
        // recursive=false: every depth-1 Dir is a boundary the listing holds by identity alone, so
        // the descent never leaves the anchor — the wholesale-replace arm that always grafts.
        let (engine, profile, root, _slots) = engine_listing(
            SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
            dir_snapshot(&[("a", EntryKind::Dir, 1)]),
            &["a"],
        );
        assert_eq!(root_of(&engine, profile, path_set(&["/root/a"])), root);
    }

    #[test]
    fn walk_a_mount_root_roots_at_its_parent_dir() {
        // A mount inside a recursive subtree watch. The shape descends into `mnt` (no depth bound)
        // and the engine, whose Tree slots carry no device, watches it, so the mount's own churn
        // names it; but the walker stopped at the device boundary and listed it `Uncovered`. The
        // descent reads the listing, not the shape: it stops at the anchor, which lists `mnt`. A
        // walk rooted at `mnt` would carry no prior and could not graft.
        let (engine, profile, root, _slots) = engine_listing(
            SubtreeScan::builder().build(),
            dir_snapshot(&[("mnt", EntryKind::Dir, 1)]),
            &["mnt"],
        );
        assert_eq!(
            root_of(&engine, profile, path_set(&["/root/mnt"])),
            root,
            "a mount root roots the walk at the directory that lists it",
        );
    }

    #[test]
    fn walk_an_unlisted_slot_roots_at_the_nearest_listed_dir() {
        // The Tree holds `a/c`, a slot this Profile's listing does not hold — another Profile
        // anchored inside the subtree keeps it alive, and an event there reaches this Profile by
        // scope. The descent stops at `a`, the deepest directory the listing holds on the way: rooted
        // at `c` the walk would carry no prior, and the splice could not find `c` in the listing it
        // splices into.
        let (engine, profile, _root, slots) = engine_listing(
            SubtreeScan::builder().build(),
            dir_snapshot_nested(&[("a", covered(dir_snapshot(&[])))]),
            &["a", "a/c"],
        );
        assert_eq!(
            root_of(&engine, profile, path_set(&["/root/a/c"])),
            slots[0],
            "an unlisted slot roots the walk at the nearest directory the listing holds",
        );
    }

    #[test]
    fn walk_a_denied_dir_roots_at_its_parent_dir() {
        // The listing holds `a` denied — the walk could not read it — while another Profile anchored
        // beneath it keeps the slots alive and an event there reaches this Profile by scope. The
        // descent stops at the anchor, which lists `a`: a walk rooted at `a` would have no prior to
        // stand on.
        let (engine, profile, root, _slots) = engine_listing(
            SubtreeScan::builder().build(),
            dir_snapshot_nested(&[("a", denied(1))]),
            &["a", "a/x"],
        );
        assert_eq!(
            root_of(&engine, profile, path_set(&["/root/a/x"])),
            root,
            "a denied directory roots the walk at the directory that lists it",
        );
    }

    #[test]
    fn walk_a_reaped_slot_roots_one_level_up() {
        // The listing still holds `a/gone`, but its slot was reaped, so the Tree names nothing there:
        // the descent stops one level up, at `a` — not at the anchor. The path stays the basis and
        // the stop moves the root only up; silently (no diagnostic — delete-recreate churn would
        // flood logs).
        let (mut engine, profile, _root, slots) = engine_listing(
            SubtreeScan::builder().build(),
            dir_snapshot_nested(&[(
                "a",
                covered(dir_snapshot_nested(&[
                    ("gone", covered(dir_snapshot(&[]))),
                    ("kept", covered(dir_snapshot(&[]))),
                ])),
            )]),
            &["a", "a/gone", "a/kept"],
        );
        let (a, gone) = (slots[0], slots[1]);
        assert!(engine.tree.try_reap(gone));
        assert!(
            engine.tree.get(a).is_some(),
            "fixture: the sibling slot keeps `a` live across the reap's upward cascade",
        );
        assert_eq!(
            root_of(&engine, profile, path_set(&["/root/a/gone"])),
            a,
            "a reaped slot stops the descent one level up, not at the anchor",
        );
    }

    #[test]
    fn walk_the_whole_subtree_or_no_listing_reads_the_anchor_whole() {
        // A file anchor is the whole of what it reads: kqueue per-file FDs surface events at the
        // file directly, and rooting past it would route the probe outside the Profile's coverage.
        // The whole subtree owed reads the anchor whole, whatever paths a directory anchor names,
        // and so does a walk over no view, which has nothing to root at or skip against.
        let (engine, profile, _parent, file_anchor) = engine_with_file_anchor();
        let file = engine.profiles.get(profile).unwrap();
        for read in [PathScope::Paths(path_set(&["/parentdir/main.rs"])), PathScope::Whole] {
            assert!(matches!(
                walk(file, read, &engine.tree),
                Some((resource, ProofObligation::WholeSubtree)) if resource == file_anchor,
            ));
        }

        let (mut engine, profile, root, _a, _b) = engine_with_two_children();
        assert!(matches!(
            walk(engine.profiles.get(profile).unwrap(), PathScope::Whole, &engine.tree),
            Some((resource, ProofObligation::WholeSubtree)) if resource == root,
        ));
        let _ = engine.profiles.get_mut(profile).unwrap().take_view();
        let paths = PathScope::Paths(path_set(&["/root/a"]));
        assert!(
            matches!(
                walk(engine.profiles.get(profile).unwrap(), paths, &engine.tree),
                Some((resource, ProofObligation::WholeSubtree)) if resource == root,
            ),
            "over no view",
        );
    }

    /// Build an Engine with a File-anchored Profile under a parent dir. `parent/main.rs` (file) is
    /// the anchor; the parent dir exists but is outside the Profile's coverage. Mirrors the
    /// production `attach_sub` flow's anchor-classification step by stamping `Profile.kind =
    /// Some(File)` post-attach — without it the typed dispatch in `transition_to_verifying` defaults
    /// to Subtree.
    fn engine_with_file_anchor()
    -> (Engine, specter_core::ProfileId, specter_core::ResourceId, specter_core::ResourceId) {
        let mut engine = Engine::new();
        let parent = engine.tree.ensure_root("/parentdir", ResourceRole::User);
        engine.tree.set_kind(parent, ResourceKind::Dir);
        let file_anchor = engine
            .tree
            .ensure_child(parent, "main.rs", ResourceRole::User)
            .expect("test live parent");
        engine.tree.set_kind(file_anchor, ResourceKind::File);
        let profile = attach_with_sub(
            &mut engine,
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
        (engine, profile, parent, file_anchor)
    }

    #[test]
    fn transition_to_verifying_on_file_anchor_targets_anchor() {
        // File-anchored Profile: a Standard burst's walk roots at the anchor itself, not the parent
        // dir. The walk rule reads a File-kind anchor whole before any path-LCA resolution. This
        // test pins that through the emission path — rooting past the anchor would route the probe
        // outside the Profile's coverage and (downstream) wholesale-replace `Profile::view` with a
        // Dir snapshot at the parent.
        let (mut engine, profile, _parent, file_anchor) = engine_with_file_anchor();
        let mut start_out = StepOutput::default();
        let (file_anchor_path, now) = (rpath(&engine, file_anchor), Instant::now());
        engine.start_standard_burst(
            profile,
            EntryNote::File(file_anchor_path),
            now,
            &mut start_out,
        );

        let mut probe_out = StepOutput::default();
        engine.transition_to_verifying(profile, Reach::Close, now, &mut probe_out);

        let request = probe_requests(&probe_out).next().expect("Standard probe emitted");
        let anchor_path = engine.tree.path_of(file_anchor).expect("anchor path resolves");
        assert!(
            matches!(
                request,
                ProbeRequest::AnchorFile { target_path, .. } if *target_path == anchor_path,
            ),
            "Standard burst on a File-anchored Profile must emit ProbeRequest::AnchorFile \
             at the anchor's path",
        );
        let _ = engine.cancel_all_probes();
    }

    #[test]
    fn a_closing_read_reads_the_chain_of_everything_it_was_told() {
        // The closing read reads the chain of *every* path the burst was told, with no
        // subtree-of-root filter (the root is an ancestor-or-equal of every chain by construction).
        // A listing named at an ancestor (`/root`) and one at a sibling (`/root/b`) both stay beside
        // `/root/a` — none is dropped.
        let (mut engine, profile, root, a, b) = engine_with_two_children();
        let (root_path, path_a, path_b) =
            (rpath(&engine, root), rpath(&engine, a), rpath(&engine, b));
        let now = Instant::now();
        let mut out = StepOutput::default();
        engine.start_standard_burst(
            profile,
            EntryNote::Listing(Arc::clone(&path_a)),
            now,
            &mut out,
        );
        engine.note(
            profile,
            &EntryNote::Listing(Arc::clone(&root_path)),
            NoteOrigin::Event,
            now,
            &mut out,
        );
        engine.note(
            profile,
            &EntryNote::Listing(Arc::clone(&path_b)),
            NoteOrigin::Event,
            now,
            &mut out,
        );

        let mut probe_out = StepOutput::default();
        engine.transition_to_verifying(profile, Reach::Close, now, &mut probe_out);

        match probe_requests(&probe_out).next().expect("a probe emitted") {
            ProbeRequest::Subtree { obligation: ProofObligation::Chains(chains), .. } => {
                let has = |want: &Path| chains.iter().any(|p| p.as_ref() == want);
                assert!(has(&path_a), "the trigger is a chain");
                assert!(has(&path_b), "a sibling chain is not filtered");
                assert!(has(&root_path), "an ancestor's chain is not filtered out");
                assert_eq!(chains.iter().count(), 3, "exactly what it was told, no more");
            }
            other => panic!("a Standard burst's closing read reads chains; got {other:?}"),
        }
        let _ = engine.cancel_all_probes();
    }

    /// Begin a Standard burst at `profile` told `trigger`, take its closing read, and finish the
    /// burst: where the read rooted and the chains it read.
    fn closing_read(
        engine: &mut Engine, profile: specter_core::ProfileId, trigger: EntryNote,
    ) -> (Arc<Path>, Vec<Arc<Path>>) {
        let (now, mut out) = (Instant::now(), StepOutput::default());
        engine.start_standard_burst(profile, trigger, now, &mut out);
        let mut probe_out = StepOutput::default();
        engine.transition_to_verifying(profile, Reach::Close, now, &mut probe_out);
        let read = match probe_requests(&probe_out).next().expect("a probe emitted") {
            ProbeRequest::Subtree {
                target_path,
                obligation: ProofObligation::Chains(chains),
                ..
            } => (Arc::clone(target_path), chains.iter().map(Arc::clone).collect()),
            other => panic!("a closing read over chains; got {other:?}"),
        };
        let _ = engine.cancel_all_probes();
        engine.finish_burst_to_idle(profile, &mut out);
        read
    }

    /// What a walk covered, and what its commit showed that no event announced, are owed every later
    /// closing read: a burst told `a`, whose closing read read it and found the root's listing moved
    /// unannounced, and then told `b`, reads all three at its next close, rooted at the common
    /// ancestor of all it owes — not at `b` alone.
    #[test]
    fn a_closing_read_reads_again_all_the_burst_owes() {
        let (mut engine, profile, root, a, b) = engine_with_two_children();
        let (root_path, path_a, path_b) =
            (rpath(&engine, root), rpath(&engine, a), rpath(&engine, b));
        let now = Instant::now();
        let mut out = StepOutput::default();
        engine.start_standard_burst(
            profile,
            EntryNote::Listing(Arc::clone(&path_a)),
            now,
            &mut out,
        );
        engine.transition_to_verifying(profile, Reach::Close, now, &mut out);
        let _ = engine.take_owner_probe(profile);
        let surprise = WindowReopening {
            by: WindowTrigger::Surprise,
            owed: std::iter::once(Arc::clone(&root_path)).collect(),
            path: Some(Arc::clone(&root_path)),
        };
        engine.note_walk_read(profile, Some(surprise), now);
        engine.note(
            profile,
            &EntryNote::Listing(Arc::clone(&path_b)),
            NoteOrigin::Event,
            now,
            &mut out,
        );
        engine.transition_to_batching(profile, &mut out);

        let mut probe_out = StepOutput::default();
        engine.transition_to_verifying(profile, Reach::Close, now, &mut probe_out);
        match probe_requests(&probe_out).next().expect("a probe emitted") {
            ProbeRequest::Subtree {
                target_path,
                obligation: ProofObligation::Chains(chains),
                ..
            } => {
                assert_eq!(*target_path, root_path, "rooted where a and b meet");
                let read: Vec<&Path> = chains.iter().map(AsRef::as_ref).collect();
                assert_eq!(
                    read,
                    [root_path.as_ref(), path_a.as_ref(), path_b.as_ref()],
                    "the root, which the read found moved unannounced, and a, which it covered, too"
                );
            }
            other => panic!("a closing read over chains; got {other:?}"),
        }
        let _ = engine.cancel_all_probes();
    }

    /// An entry on a slot the Tree holds unbound — a watch the sensor refused, or one that left with
    /// its object — has no watch to speak for it, so every closing read reads it; one whose watch
    /// is bound is left to the watch.
    #[test]
    fn a_closing_read_reads_every_unbound_slot_of_its_view() {
        let (mut engine, profile, root, a, b) = engine_with_two_children();
        let (path_a, path_b) = (rpath(&engine, a), rpath(&engine, b));
        let _ = engine.tree.claim(b, ContribKey::Descendant(profile), EVENTS_COMPLETE);
        assert_eq!(
            closing_read(&mut engine, profile, EntryNote::Listing(Arc::clone(&path_a))),
            (Arc::clone(&path_a), vec![Arc::clone(&path_a)]),
            "b's watch speaks for it",
        );

        engine.tree.refuse(b);
        assert_eq!(
            closing_read(&mut engine, profile, EntryNote::Listing(Arc::clone(&path_a))),
            (rpath(&engine, root), vec![path_a, path_b]),
            "b's watch was refused: the close reads it beside what it was told",
        );
    }

    #[test]
    fn transition_to_verifying_standard_uses_lowest_common_ancestor() {
        let (mut engine, profile, root, a, b) = engine_with_two_children();
        let (path_a, path_b) = (rpath(&engine, a), rpath(&engine, b));
        let now = Instant::now();
        // Standard burst told two siblings → component-LCA of `/root/a` + `/root/b` is `/root`,
        // resolving to the anchor.
        let mut out = StepOutput::default();
        engine.start_standard_burst(
            profile,
            EntryNote::Listing(Arc::clone(&path_a)),
            now,
            &mut out,
        );
        engine.note(
            profile,
            &EntryNote::Listing(Arc::clone(&path_b)),
            NoteOrigin::Event,
            now,
            &mut out,
        );

        let mut probe_out = StepOutput::default();
        engine.transition_to_verifying(profile, Reach::Close, now, &mut probe_out);

        let request = probe_requests(&probe_out).next().expect("Standard probe emitted");
        // Subtree variant carries `target_path` and the proof `obligation`; a Standard burst on a
        // Dir-anchored Profile produces `Chains`.
        let anchor_path = engine.tree.path_of(root).expect("anchor path resolves");
        match request {
            ProbeRequest::Subtree { target_path, obligation, .. } => {
                assert_eq!(
                    *target_path, anchor_path,
                    "sibling component-LCA resolves to the anchor",
                );
                let ProofObligation::Chains(chains) = obligation else {
                    panic!("Standard burst obligation must be Chains; got {obligation:?}");
                };
                assert_eq!(chains.iter().count(), 2);
            }
            other => panic!(
                "Standard burst on Dir-anchored Profile must emit ProbeRequest::Subtree; \
                 got {other:?}",
            ),
        }
        let _ = engine.cancel_all_probes();
    }

    #[test]
    fn a_closing_read_on_a_mask_missing_a_class_reads_the_whole_subtree() {
        // A mask that misses a class of the subtree's proof leaves no watch to speak for the whole
        // subtree: every closing read roots at the anchor and reads it whole, though the burst was
        // told of one deep child. Both halves are needed — `Chains` alone takes every off-chain frame
        // whose mtime held from the view unread, and a root below the anchor leaves what lies outside
        // it unread. (The control that hears both classes reads chains:
        // `transition_to_verifying_standard_uses_lowest_common_ancestor`.)
        let (mut engine, profile, root, a, _b) = engine_with_two_children_masked(NO_EVENTS);
        let path_a = rpath(&engine, a);
        let now = Instant::now();
        let mut out = StepOutput::default();
        engine.start_standard_burst(
            profile,
            EntryNote::Listing(Arc::clone(&path_a)),
            now,
            &mut out,
        );

        let mut probe_out = StepOutput::default();
        engine.transition_to_verifying(profile, Reach::Close, now, &mut probe_out);

        let request = probe_requests(&probe_out).next().expect("Standard probe emitted");
        let anchor_path = engine.tree.path_of(root).expect("anchor path resolves");
        match request {
            ProbeRequest::Subtree { target_path, obligation, .. } => {
                assert_eq!(*target_path, anchor_path, "rooted at the anchor, not at what was told");
                assert!(
                    matches!(obligation, ProofObligation::WholeSubtree),
                    "the whole subtree, no frame taken from the view unread; got {obligation:?}",
                );
            }
            other => panic!("expected ProbeRequest::Subtree; got {other:?}"),
        }
        let _ = engine.cancel_all_probes();
    }

    #[test]
    fn transition_to_verifying_ships_anchor_basis_for_sub_anchor_lowest_common_ancestor() {
        // Two grandchildren /root/sub/{a,b} told → component-LCA /root/sub, strictly below the anchor
        // /root. The emitted Subtree probe ships target_path = /root/sub (recursion root) AND
        // anchor_path = /root (scope basis). Measuring the walker's `relative` from target_path would
        // desync exclude/pattern/depth from the engine's `covers` for any burst whose LCA sits below
        // the anchor. (transition_to_verifying_standard_uses_lowest_common_ancestor covers only the
        // sibling-LCA==anchor case; this pins the genuine split.)
        let mut engine = Engine::new();
        let root = engine.tree.ensure_root("/root", ResourceRole::User);
        engine.tree.set_kind(root, ResourceKind::Dir);
        let sub = engine.tree.ensure_child(root, "sub", ResourceRole::User).expect("live parent");
        engine.tree.set_kind(sub, ResourceKind::Dir);
        let a = engine.tree.ensure_child(sub, "a", ResourceRole::User).expect("live parent");
        engine.tree.set_kind(a, ResourceKind::Dir);
        let b = engine.tree.ensure_child(sub, "b", ResourceRole::User).expect("live parent");
        engine.tree.set_kind(b, ResourceKind::Dir);
        let profile = attach_with_sub(
            &mut engine,
            Profile::new(
                root,
                ProfileIdentity::new(SubtreeScan::builder().build(), MAX_SETTLE, EVENTS_COMPLETE),
                None,
            ),
        );
        list(
            &mut engine,
            profile,
            dir_snapshot_nested(&[(
                "sub",
                covered(dir_snapshot_nested(&[
                    ("a", covered(dir_snapshot(&[]))),
                    ("b", covered(dir_snapshot(&[]))),
                ])),
            )]),
        );
        let (path_a, path_b) = (rpath(&engine, a), rpath(&engine, b));
        let now = Instant::now();
        let mut out = StepOutput::default();
        engine.start_standard_burst(
            profile,
            EntryNote::Listing(Arc::clone(&path_a)),
            now,
            &mut out,
        );
        engine.note(
            profile,
            &EntryNote::Listing(Arc::clone(&path_b)),
            NoteOrigin::Event,
            now,
            &mut out,
        );

        let mut probe_out = StepOutput::default();
        engine.transition_to_verifying(profile, Reach::Close, now, &mut probe_out);

        let request = probe_requests(&probe_out).next().expect("Standard probe emitted");
        let sub_path = engine.tree.path_of(sub).expect("sub path resolves");
        let root_path = engine.tree.path_of(root).expect("anchor path resolves");
        match request {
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
        let _ = engine.cancel_all_probes();
    }

    #[test]
    fn transition_to_verifying_reuses_target_arc_as_anchor_when_lowest_common_ancestor_is_anchor() {
        // Sibling-LCA resolves to the anchor (target == anchor), so the producer takes the
        // `Arc::clone(&target_path)` fast path: the emitted anchor_path is byte-equal to target_path
        // AND the same allocation — a refcount bump, not a second `path_of` walk.
        let (mut engine, profile, root, a, b) = engine_with_two_children();
        let (path_a, path_b) = (rpath(&engine, a), rpath(&engine, b));
        let now = Instant::now();
        let mut out = StepOutput::default();
        engine.start_standard_burst(
            profile,
            EntryNote::Listing(Arc::clone(&path_a)),
            now,
            &mut out,
        );
        engine.note(
            profile,
            &EntryNote::Listing(Arc::clone(&path_b)),
            NoteOrigin::Event,
            now,
            &mut out,
        );

        let mut probe_out = StepOutput::default();
        engine.transition_to_verifying(profile, Reach::Close, now, &mut probe_out);

        let request = probe_requests(&probe_out).next().expect("Standard probe emitted");
        let anchor_path = engine.tree.path_of(root).expect("anchor path resolves");
        match request {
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
        let _ = engine.cancel_all_probes();
    }
}
