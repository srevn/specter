//! What a walk's answer says of its watch's tree, and what the watch does with that, on either side
//! of its burst's fire.

use crate::discovery::MatchSet;
use crate::watch::graft::Commit;
use crate::watch::path::Prefix;
use crate::watch::state::{
    AnchorState, Baseline, DescentFinding, EntryNote, HeldAnchor, NoteOrigin, PathSet, Reaction,
    StableReason, TreeSnapshot,
};
use crate::watch::turn::Turn;
use crate::watch::{Seat, WatchState};
use specter_core::{
    Denial, Diagnostic, EntryPath, NonEmptyPathSet, ProbeCorrelation, ProbeFailure, ProbeOutcome,
    ProofAuthority, listing_at,
};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

/// What a walk's answer says of its watch's tree, whatever the walk was sent for.
#[derive(Debug)]
enum WalkAnswer {
    /// The walk read all it was sent for: the tree at its root. Or all but `unread`, directories
    /// that bound the proof and make no hole in it ([`Denial::Bound`]), which the tree holds denied,
    /// or as they were last read.
    Read { root: EntryPath, tree: TreeSnapshot, unread: PathSet },
    /// The walk had cause to read these directories and could not; none, where it lacked a resource.
    /// Nothing of its answer is the view: a region no read saw must never become the baseline.
    Unread(Option<NonEmptyPathSet>),
    /// The directory at the walk's root, this one below the anchor, left its name: nothing is there,
    /// or another directory is.
    Gone(Arc<Path>),
    /// Nothing is at the anchor.
    Vanished,
}

/// What a walk's answer comes to for the watch it is told to.
#[derive(Debug)]
pub(crate) enum AnswerVerdict {
    /// It echoes no walk the watch waits for, and moves nothing.
    Stale,
    /// It is taken in: the burst reads on, or is over.
    Taken,
    /// It is taken in, into the view of a dynamic watch over a tree that moves still. These, of the
    /// matches that lists, are those that stood there as the watch attached: the engine's to mint
    /// ([`crate::Engine::mint_matches`]), and in this step, for the baseline holds the directory of
    /// each as read from now on, and one left to a later answer would be taken for one that appeared.
    OwesMints(MatchSet),
    /// It is taken in, and concluded a dynamic watch's burst, which is over, or asks on for a
    /// directory it could not read. The pass over these, all the matches its view lists, is the
    /// engine's to run ([`crate::Engine::reconcile_matches`]), and in this step, as
    /// [`Self::OwesMints`] is.
    OwesPass(MatchSet),
    /// It is taken in, and concluded the burst on a run, which a watch below may hold back. The burst
    /// stands as it concluded until the engine says which ([`crate::Engine::fire`]).
    OwesRun(StableReason),
}

impl WatchState {
    /// The prober answered `outcome` to the walk sent under `correlation`. Where the watch waits
    /// for that walk ([`HeldAnchor::walk`]), what the answer says ([`HeldAnchor::certify_answer`])
    /// is taken in on the side of the fire its burst is on, which moves the burst on
    /// ([`HeldAnchor::on_read_answer`], [`HeldAnchor::on_rebase_answer`]).
    #[must_use]
    pub(crate) fn on_answer(
        &mut self, correlation: ProbeCorrelation, outcome: ProbeOutcome, turn: &mut Turn<'_>,
    ) -> AnswerVerdict {
        let Self { anchor: AnchorState::Held(held), prefix, baseline, reaction } = self else {
            return AnswerVerdict::Stale;
        };
        let Some(walk) = held.walk().filter(|walk| walk.correlation == correlation) else {
            return AnswerVerdict::Stale;
        };
        match held.certify_answer(&walk.root, outcome, prefix, turn) {
            // The watch rests on the denial and takes no look: an anchor still there would be found,
            // read and denied again, a walk's round trip at a time, for as long as it is denied.
            Err(denial) => {
                self.lose_anchor(denial, turn);
                AnswerVerdict::Taken
            }
            Ok(answer) if held.is_past_fire() => {
                held.on_rebase_answer(answer, baseline, turn);
                AnswerVerdict::Taken
            }
            Ok(answer) => held.on_read_answer(answer, baseline, reaction, turn),
        }
    }
}

impl HeldAnchor {
    /// What `outcome`, the answer of a walk rooted at `root`, says of the tree the watch holds; the
    /// answer's own lines are said. Nothing at the anchor, or another object than the view is of,
    /// puts the watch's path in doubt ([`Prefix::doubt_path`]), and it looks for what the name holds
    /// in the step's round. Where the anchor refused the read, `Err` is what it is lost to: no answer
    /// its burst could take in, on either side of its fire.
    fn certify_answer(
        &self, root: &EntryPath, outcome: ProbeOutcome, prefix: &Prefix, turn: &mut Turn<'_>,
    ) -> Result<WalkAnswer, DescentFinding> {
        let (tree, authority) = match outcome {
            // One `lstat` has nothing to skip, so its answer carries no certificate.
            ProbeOutcome::AnchorOk(leaf) => {
                (TreeSnapshot::File(leaf), ProofAuthority::Authoritative)
            }
            ProbeOutcome::SubtreeProven { snapshot, authority } => {
                (TreeSnapshot::Dir(snapshot), authority)
            }
            ProbeOutcome::Vanished if root.is_base() => {
                turn.say(Diagnostic::ProbeVanished { watch: turn.reference() });
                prefix.doubt_path(turn);
                return Ok(WalkAnswer::Vanished);
            }
            // An `rm -rf` racing the walk, or a swap no note told: it says nothing of the anchor,
            // and no line is said.
            ProbeOutcome::Vanished => {
                return Ok(WalkAnswer::Gone(Arc::from(root.under(&turn.seat().path))));
            }
            // The root could not be looked up: a directory the walk had cause to read and could not,
            // as one its certificate names is, and what the view holds of it stands in for it, as
            // the walker has the earlier listing of any other. Taken for the anchor's, a refusal
            // there would give up a healthy view.
            ProbeOutcome::Failed(ProbeFailure::Denied { .. }) if !root.is_base() => {
                let denied = BTreeSet::from([Arc::from(root.under(&turn.seat().path))]);
                let held = self.view_dir().and_then(|view| listing_at(view, root.segments()));
                let Some(listing) = held else {
                    return Ok(WalkAnswer::Unread(NonEmptyPathSet::new(denied)));
                };
                (TreeSnapshot::Dir(Arc::clone(listing)), ProofAuthority::certify(denied))
            }
            ProbeOutcome::Failed(failure) => {
                turn.say(Diagnostic::ProbeFailed { watch: turn.reference(), failure });
                return match failure {
                    ProbeFailure::Denied { .. } => Err(DescentFinding::Denied(turn.seat().anchor)),
                    ProbeFailure::Pressure { .. } => Ok(WalkAnswer::Unread(None)),
                };
            }
        };
        let (prior_kind, response_kind) = (self.kind(), tree.kind());
        if prior_kind != response_kind {
            // The walker's breach, for it answers every swap of a file and a directory `Vanished`:
            // taken as that, loud in a debug build.
            debug_assert!(
                false,
                "walker contract violated: response {response_kind:?} \
                 for kind {prior_kind:?} (watch = {:?})",
                turn.id(),
            );
            turn.say(Diagnostic::AnchorKindMismatch {
                watch: turn.reference(),
                prior_kind,
                response_kind,
            });
            return self.certify_answer(root, ProbeOutcome::Vanished, prefix, turn);
        }
        // The anchor is a name, and its view and its kernel watch are of an object: the read finds
        // another there, whatever it proves. It is taken in all the same: dropped, it would have a
        // command that makes its own directory anew run on that, without end.
        if root.is_base() && self.view().is_some_and(|view| view.fs_id() != tree.fs_id()) {
            prefix.doubt_path(turn);
        }
        Ok(match (authority, turn.seat().scan_config.denial()) {
            (ProofAuthority::Undischarged { denied }, Denial::Hole) => {
                WalkAnswer::Unread(Some(denied))
            }
            (ProofAuthority::Undischarged { denied }, Denial::Bound) => {
                let unread = denied.iter().map(Arc::clone).collect();
                WalkAnswer::Read { root: root.clone(), tree, unread }
            }
            (ProofAuthority::Authoritative, _) => {
                WalkAnswer::Read { root: root.clone(), tree, unread: PathSet::default() }
            }
        })
    }

    /// The walk its burst waits for before its fire answered `answer`: what that says is taken in,
    /// and the burst moves on. It concludes ([`Self::conclude`], [`Self::match_view`]); it gives
    /// up, where its last read could not read ([`Self::reads_last`]); or it reads on
    /// ([`Self::read_on`]).
    fn on_read_answer(
        &mut self, answer: WalkAnswer, baseline: &mut Baseline, reaction: &mut Reaction,
        turn: &mut Turn<'_>,
    ) -> AnswerVerdict {
        match answer {
            // What was read is taken into the view before it is judged, so the watch set follows
            // the tree at the pace of reads: a first answer, the anchor's over no view, is the view
            // whole, and any other is grafted onto it.
            WalkAnswer::Read { root, tree, unread } => {
                let Seat { path, scan_config, .. } = turn.seat();
                let origin = if root.is_base() && self.view().is_none() {
                    // Each entry it shows is seen for the first time, and none could have been
                    // announced: the anchor's appearance asks. One that shows none leaves the window
                    // as it is, open since the anchor's hold.
                    let origin = baseline.appearance(path).filter(|_| !tree.is_empty());
                    self.hold_view(tree, turn);
                    origin
                } else if let Some(Commit { prior, diff }) = self.graft(&root, &tree, &unread, turn)
                {
                    let proof = scan_config.proof_classes();
                    self.sort_diff(&diff, &root.under(path), &prior, &tree, proof)
                } else {
                    debug_assert!(
                        false,
                        "a view holds no place for an answer: {root:?} (watch = {:?})",
                        turn.id(),
                    );
                    self.abandon_burst(turn.now(), turn.spec());
                    return AnswerVerdict::Taken;
                };
                let state = match reaction {
                    Reaction::Spawn(state) => state,
                    Reaction::Mint { .. } => {
                        return self.match_view(origin, &unread, baseline, turn);
                    }
                };
                baseline.note_first_view(self);
                if let Some(reason) = self.note_walk_read(unread, origin, turn.now(), turn.spec()) {
                    return self.conclude(reason, baseline, state, turn);
                }
            }
            // Read again a `settle` on, but where it was the burst's last: the burst gives up rather
            // than rest again against a region that stays unreadable, and names the first of it. A
            // want of a resource names none, and has said its own line.
            WalkAnswer::Unread(unread) => {
                self.name_unread(unread.as_ref(), turn);
                if self.reads_last() {
                    if let Some(unread) = unread {
                        turn.say(Diagnostic::QuiescenceCeilingUnreadable {
                            watch: turn.reference(),
                            first_unread: Arc::clone(unread.first()).into(),
                        });
                    }
                    self.abandon_burst(turn.now(), turn.spec());
                    return AnswerVerdict::Taken;
                }
                self.note_walk_unread(turn.now(), turn.spec());
            }
            // A departure the walk read. The next read takes the listing that held the root, one
            // level up, so a root that goes on vanishing climbs to the anchor in at most its depth.
            WalkAnswer::Gone(root) => self.note_walk_gone(root, turn.now()),
            // Where the name holds the anchor still, nothing was read of it: the burst reads again,
            // and never gives up on this.
            WalkAnswer::Vanished => self.note_walk_unread(turn.now(), turn.spec()),
        }
        self.read_on(turn);
        AnswerVerdict::Taken
    }

    /// [`Self::on_read_answer`]'s twin past the fire: the read after the run answered `answer`, and
    /// the burst ends, but where the walk's root was gone, and no read taken. One taken is a cut of
    /// the post-command tree, which proves nothing, so none is taken again.
    fn on_rebase_answer(
        &mut self, answer: WalkAnswer, baseline: &mut Baseline, turn: &mut Turn<'_>,
    ) {
        // What was found of the anchor as the run's was left to this read, and the watch may stand
        // on an object that left the name, or another have taken it since that was read. Asked before
        // the answer ends the burst that says so.
        if self.is_in_doubt() {
            turn.doubt_hold();
        }
        match answer {
            // Never sorted: what the commands wrote unannounced, owed, would restart a burst after
            // each run without end.
            WalkAnswer::Read { root, tree, unread } => {
                if self.graft(&root, &tree, &unread, turn).is_none() {
                    debug_assert!(
                        false,
                        "a view holds no place for an answer: {root:?} (watch = {:?})",
                        turn.id(),
                    );
                    return self.abandon_burst(turn.now(), turn.spec());
                }
                baseline.rebase(self, &turn.seat().path);
                self.end_burst(turn.now(), turn.spec());
            }
            // The view stays the tree the fire was decided on, and the baseline where the run's end
            // left it, never moved blind.
            WalkAnswer::Unread(unread) => {
                self.name_unread(unread.as_ref(), turn);
                self.abandon_burst(turn.now(), turn.spec());
            }
            // The run's own, as all its read finds is: the read goes on at the listing that held
            // the root, and climbs as one before a fire does. The next burst's, it would run the
            // command on its own work, without end where each run takes the root away unheard. What
            // an event has said since the run ended is the next burst's all the same.
            WalkAnswer::Gone(root) => {
                self.note(&EntryNote::Gone(root), NoteOrigin::Own, turn);
                self.read_after_run(turn);
            }
            // What the look finds is measured against the baseline the run's end left.
            WalkAnswer::Vanished => self.abandon_burst(turn.now(), turn.spec()),
        }
    }

    /// The walk in flight had cause to read each directory of `unread` and could not: each that is
    /// news to the burst is named ([`Diagnostic::QuiescenceUnreadable`], [`Self::note_unread`]).
    fn name_unread(&mut self, unread: Option<&NonEmptyPathSet>, turn: &mut Turn<'_>) {
        for dir in unread.into_iter().flat_map(NonEmptyPathSet::iter) {
            if self.note_unread(dir) {
                turn.say(Diagnostic::QuiescenceUnreadable {
                    watch: turn.reference(),
                    unread: Arc::clone(dir).into(),
                });
            }
        }
    }
}
