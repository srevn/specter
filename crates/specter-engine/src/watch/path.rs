//! A watch's way to its anchor: the directory of its path it stands on, its anchor held and lost by
//! one act each, and what it rests on where its path stops.
//!
//! While its run is awaited a watch keeps what it holds: what is found of its anchor meanwhile waits,
//! at both acts, for the read after the run.

use crate::tree::ClaimKey;
use crate::watch::turn::Turn;
use crate::watch::{AnchorState, DescentFinding, DescentState, HeldAnchor, WatchState};
use specter_core::{
    ClassSet, DescentWitness, Diagnostic, LossyPath, ProbeFailure, ResourceId, ResourceKind,
    WatchRefusal,
};

/// The directory of its path a watch stands on, by its one claim above its anchor
/// ([`ClaimKey::Prefix`]): where it waits, or, while it holds its anchor, the nearest directory above
/// it that bound, by an answer, when it last came to stand. `None` where its anchor is `/`, and where
/// no directory it would stand on has bound.
///
/// The slot and the claim move together, by these edges alone. A claim under its key on any other
/// slot awaits an answer, inside a step's round alone.
#[derive(Debug, Default)]
pub(super) struct Prefix(Option<ResourceId>);

impl Prefix {
    #[must_use]
    pub(super) const fn dir(&self) -> Option<ResourceId> {
        self.0
    }

    /// Whether the watch stands on `dir`, a directory of its path, now: where it does, what stopped
    /// it below `dir` is something to rest on.
    ///
    /// A name made after a directory's watch stood raises a note there, and one made before it is
    /// in any look taken after. So a look is believed where the watch of the directory it stopped
    /// in stood before it, and the watch that rests on it is told every note that directory raises
    /// from then on: its claim is made in the step of the look, and no note is stepped inside a step.
    ///
    /// - On its own prefix it stands: it came to stand there by an answer, and an ask out for that
    ///   slot now is another claim's, for another class.
    /// - Elsewhere it claims `dir` for `structure`. Where that claim owes no ask and none is out,
    ///   an answer put that watch there, whichever claim asked: its prefix moves to `dir`
    ///   ([`Self::move_to`]), and it stands.
    /// - While an ask for `dir` is out, its own claim's or another's, it does not: the answer tells
    ///   it. From here to that answer, and no longer, it holds a claim on a slot that is not its
    ///   prefix.
    ///
    /// Make before break: it keeps where it stood until `dir` has answered, so its path is heard
    /// across the move. That is also what ends a refused move: the watch climbs back to a directory
    /// it still stands on, and rests. Let go first, that directory would be asked for again, its
    /// answer would send the watch down, and the refusal would be met again, without end.
    fn stand(&mut self, dir: ResourceId, turn: &mut Turn<'_>) -> bool {
        if self.0 == Some(dir) {
            return true;
        }
        turn.claim(dir, ClaimKey::Prefix, ClassSet::STRUCTURE);
        if turn.is_ask_out(dir) {
            return false;
        }
        self.move_to(dir, turn);
        true
    }

    /// The watch, which holds its anchor, stands again on the nearest directory above it that has
    /// not refused its watch ([`Self::stand`]). It stands there already, but where its path stopped
    /// higher up while its run was awaited ([`WatchState::lose_anchor`]): left there, it would never
    /// hear a directory between renamed away. A directory that refused is passed by, or its refusal
    /// would be met again at each change of the one above it, and at each save of the anchor; but a
    /// watch the news took its stand from asks its anchor's directory whatever that last answered,
    /// as at its first hold.
    fn stand_nearest(&mut self, turn: &mut Turn<'_>) {
        let nearest = turn
            .tree()
            .ancestors(turn.seat().anchor)
            .find(|&dir| self.0.is_none() || turn.tree().refusal(dir).is_none());
        if let Some(dir) = nearest {
            self.stand(dir, turn);
        }
    }

    /// The watch comes to stand on `dir`, which its claim holds and an answer bound: its claim on
    /// the directory it leaves, if on another, is let go.
    pub(super) fn move_to(&mut self, dir: ResourceId, turn: &mut Turn<'_>) {
        if let Some(left) = self.0.replace(dir).filter(|&left| left != dir) {
            turn.release(left, ClaimKey::Prefix);
        }
    }

    /// Its claim on `dir` is let go, whether the watch stood there or awaited an answer; returns
    /// whether it stood there.
    pub(super) fn leave(&mut self, dir: ResourceId, turn: &mut Turn<'_>) -> bool {
        turn.release(dir, ClaimKey::Prefix);
        self.0.take_if(|prefix| *prefix == dir).is_some()
    }
}

impl WatchState {
    /// A look down its path is over: `stopped` is what stopped it, nothing where its anchor is there,
    /// as a match's listing says with no look ([`crate::Engine::mint`]).
    ///
    /// - A watch without its anchor claims the one that is there, which asks whoever else's watch
    ///   stands there ([`crate::tree::Tree::claim`]): at the answer it holds it, or loses the claim
    ///   to an absence or a refusal ([`crate::Engine::on_watch_outcome`]). Where its path stopped,
    ///   it is stopped too ([`Self::stop`]).
    /// - One that holds its anchor, in doubt that it still does, has the anchor's watch asked again,
    ///   by no claim: the answer says whether the anchor is the one it holds. It stands again nearest
    ///   it ([`Prefix::stand_nearest`]). Where its path stopped, or a lookup was refused, the anchor
    ///   is lost to that ([`Self::lose_anchor`]).
    pub(crate) fn on_look(&mut self, stopped: Option<DescentFinding>, turn: &mut Turn<'_>) {
        match (&self.anchor, stopped) {
            // A lookup that wanted a resource observed nothing of the path, so the hold stands until
            // the anchor's watch, asked again, says otherwise, as at a read that wanted one. The
            // bind resolves the names above the anchor through a link a look stops at, so a link
            // left at a moved directory's name keeps the hold to the next doubt.
            (
                AnchorState::Held(_),
                None | Some(DescentFinding::Failed(_, ProbeFailure::Pressure { .. })),
            ) => {
                turn.reask_anchor();
                self.prefix.stand_nearest(turn);
            }
            (AnchorState::Held(_), Some(finding)) => self.lose_anchor(finding, turn),
            (AnchorState::Pending(_), None) => {
                turn.claim(turn.seat().anchor, ClaimKey::Anchor, turn.seat().events);
            }
            (AnchorState::Pending(_), Some(finding)) => self.stop(finding, turn),
        }
    }

    /// The anchor's watch is on an object of `kind` the watch has not read, as its slot's answer
    /// found it ([`crate::Engine::on_watch_outcome`]): the anchor it waited for, or another under
    /// the name of the one it held. The watch holds it, and reads it whole at once, asked for quiet
    /// where it appeared ([`HeldAnchor::read_whole_subtree`],
    /// [`crate::watch::Baseline::appearance`]).
    ///
    /// - Another under the name appeared. What was held of the last goes, the claims under its view
    ///   let go ([`HeldAnchor::replace`]), but for its burst before its fire: that stands, its
    ///   deadline and what woke it as they were, for a replaced anchor is a change like another.
    /// - One it waited for appeared where its path was seen incomplete. The watch comes to stand on
    ///   its anchor's directory, where it has one ([`Prefix::stand`]), and where it had come to rest
    ///   [`Diagnostic::PendingPathMaterialized`] says its wait lifted, with the word it read.
    ///
    /// While its run is awaited the finding waits for the read after it, which is then of the whole
    /// subtree ([`HeldAnchor::owe_whole`]), and none of this is done.
    pub(super) fn hold_anchor(&mut self, kind: ResourceKind, turn: &mut Turn<'_>) {
        let Self { anchor, prefix, baseline, reaction } = self;
        match anchor {
            AnchorState::Held(held) if held.awaits_run() => held.owe_whole(Some(turn.now())),
            AnchorState::Held(held) => {
                turn.release_view(&held.replace(kind));
                baseline.note_appeared();
                reaction.note_appeared();
                held.read_whole_subtree(baseline.appearance(&turn.seat().path), turn);
            }
            AnchorState::Pending(descent) => {
                if descent.witness() == DescentWitness::Appeared {
                    baseline.note_appeared();
                    reaction.note_appeared();
                }
                if descent.finding().is_some() {
                    turn.say(Diagnostic::PendingPathMaterialized {
                        watch: turn.reference(),
                        prior: descent.label(),
                        witness: descent.witness(),
                    });
                }
                if let Some(dir) = turn.tree().parent(turn.seat().anchor) {
                    prefix.stand(dir, turn);
                }
                let mut held = HeldAnchor::new(kind);
                held.read_whole_subtree(baseline.appearance(&turn.seat().path), turn);
                *anchor = AnchorState::Held(held);
            }
        }
    }

    /// The anchor is not there, or refused the watch, as `finding` says: the watch gives up all it
    /// held of it. The read in flight is cancelled and the claims under its view are let go; its
    /// burst ends, with the quiet it waited for and the hold it kept on those above it. Its claim
    /// on the anchor goes too, or, where it held none, the one that awaited the answer. The baseline
    /// stands, for the anchor's return to be measured against. While its run is awaited the finding
    /// waits, as at a hold ([`Self::hold_anchor`]), and the watch gives up nothing.
    ///
    /// Either way it is stopped at `finding` ([`Self::stop`]).
    pub(super) fn lose_anchor(&mut self, finding: DescentFinding, turn: &mut Turn<'_>) {
        match &mut self.anchor {
            // It wakes no burst, under a run as at rest: that change begins at the anchor's return.
            AnchorState::Held(held) if held.awaits_run() => held.owe_whole(None),
            AnchorState::Held(held) => {
                // A denial is the answer of the read it denied, which is out no more.
                if held.walk().is_some() && !matches!(finding, DescentFinding::Denied(_)) {
                    turn.cancel_walk();
                }
                turn.release_view(held);
                turn.release(turn.seat().anchor, ClaimKey::Anchor);
                self.anchor = AnchorState::Pending(DescentState::new(DescentWitness::Unobserved));
            }
            AnchorState::Pending(_) => turn.release(turn.seat().anchor, ClaimKey::Anchor),
        }
        self.stop(finding, turn);
    }

    /// The watch is stopped at `finding`: a look down its path met it ([`Self::on_look`]), its anchor
    /// was lost to it ([`Self::lose_anchor`]), or an ask at the slot of its stand was refused there
    /// or found nothing ([`crate::Engine::refuse`], [`crate::Engine::vanish`]). An absence marks
    /// its path seen incomplete, believed or not; then the watch comes to stand on the directory
    /// above the finding's slot, and waits there ([`DescentState::wait`]) — now where it stands
    /// there, and by the answer where its claim there awaits one
    /// ([`crate::Engine::on_watch_outcome`]). So an ask's finding climbs: a watch refused the
    /// directory it would stand on, or told nothing is there, stands on the one above, and where it
    /// ends does not turn on where it stood. Where no directory is above, `/` having refused its
    /// watch, it waits standing where it stood, deaf to its path until an overflow, its anchor's
    /// slot bound anew ([`crate::Engine::place`]), or a reload that replaces it.
    ///
    /// A watch that holds its anchor rests on nothing: where it stands moves, and no more.
    pub(super) fn stop(&mut self, finding: DescentFinding, turn: &mut Turn<'_>) {
        let Self { anchor, prefix, .. } = self;
        let above = turn.tree().parent(finding.resource());
        match anchor {
            AnchorState::Held(_) => {
                if let Some(dir) = above {
                    prefix.stand(dir, turn);
                }
            }
            AnchorState::Pending(descent) => {
                if !finding.is_refusal() {
                    descent.note_incomplete();
                }
                if above.is_none_or(|dir| prefix.stand(dir, turn)) {
                    descent.wait(finding, prefix, turn);
                }
            }
        }
    }
}

impl DescentState {
    /// The watch comes to rest on `finding`, standing on `prefix` ([`Self::wait_on`]): a line says
    /// so where that is news, and none where it rested on it already.
    fn wait(&mut self, finding: DescentFinding, prefix: &Prefix, turn: &mut Turn<'_>) {
        if !self.wait_on(finding) {
            return;
        }
        // Each slot read below is of the watch's path, which its anchor's holds live.
        let prefix = match prefix.dir().map(|dir| turn.tree().path_of(dir)) {
            Some(Some(path)) => Some(LossyPath::from(path)),
            // No line, rather than one that says it stands on none.
            Some(None) => {
                debug_assert!(false, "wait: its prefix is gone (watch = {:?})", turn.id());
                return;
            }
            None => None,
        };
        match (finding, prefix, turn.tree().name(finding.resource())) {
            (DescentFinding::Absent(_), Some(prefix), Some(segment)) => {
                turn.say(Diagnostic::PendingPathAwaitingSegment {
                    watch: turn.reference(),
                    prefix,
                    segment: segment.into(),
                });
            }
            (DescentFinding::Unwatchable(_, kind), Some(prefix), Some(segment)) => {
                turn.say(Diagnostic::PendingPathUnwatchable {
                    watch: turn.reference(),
                    prefix,
                    segment: segment.into(),
                    kind,
                });
            }
            (DescentFinding::Failed(_, failure), Some(prefix), Some(_)) => {
                turn.say(Diagnostic::PendingPathLookFailed {
                    watch: turn.reference(),
                    prefix: prefix.clone(),
                    failure,
                });
                turn.say(Diagnostic::WatchParked {
                    watch: turn.reference(),
                    prefix: Some(prefix),
                    refusal: None,
                });
            }
            // The slot's own line may be long past, so the park says the refusal, as the Tree holds
            // it: a copy in the watch's rest would go stale at another watch's ask.
            (DescentFinding::Refused(slot), prefix, _) => {
                let tree = turn.tree();
                let refusal = tree
                    .path_of(slot)
                    .zip(tree.refusal(slot))
                    .map(|(path, failure)| WatchRefusal { path: path.into(), failure });
                debug_assert!(
                    refusal.is_some(),
                    "wait: {slot:?} refused nothing (watch = {:?})",
                    turn.id(),
                );
                turn.say(Diagnostic::WatchParked { watch: turn.reference(), prefix, refusal });
            }
            // The line before said the denial.
            (DescentFinding::Denied(_), prefix, _) => {
                turn.say(Diagnostic::WatchParked {
                    watch: turn.reference(),
                    prefix,
                    refusal: None,
                });
            }
            (_, _, None) => {
                debug_assert!(false, "wait: its finding's slot is gone (watch = {:?})", turn.id());
            }
            // `/`, found gone by an ask, is in no directory: a line would have no place.
            (_, None, _) => {}
        }
    }
}
