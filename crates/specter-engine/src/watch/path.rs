//! A watch's way to its anchor, from its arrival to its leaving: the directory of its path it stands
//! on, what it does with a look down that path, with a departure on it, with a change of that
//! directory and with news of the kernel watches it claims there, its anchor held and lost by one
//! act each, what it rests on where its path stops, and all it lets go of as it leaves.
//!
//! Without its anchor a watch stands by answers: on the directory it waits in by whichever claim's
//! answer bound that ([`Prefix::stand`]), and at its anchor by its own, asked for even where another
//! claim's kernel watch stands there ([`WatchState::on_look`]). An answer that finds nothing at the
//! name, or refuses, is what it rests on, standing on the directory above ([`WatchState::stop`]).
//!
//! While it holds its anchor it moves by findings alone. A departure says one object left one name,
//! at some instant past, and nothing of what the names hold now: so one at its anchor's name, or at
//! the directory it stands on by whichever claim bound that, puts the hold in doubt at most, and
//! the watch looks down its path in the same step ([`crate::Engine::descend`]). So does a read that
//! finds the anchor's object gone from its name ([`Turn::doubt_path`]), and a word to look again,
//! where the disk answers for the path ([`WatchState::on_look_again`]). A look says what a name
//! holds, and a bind that its kernel watch is on that: the anchor is held at the answer that finds
//! another object there, and lost at the one that finds none or is refused
//! ([`WatchState::hold_anchor`], [`WatchState::lose_anchor`]).
//!
//! While its run is awaited a watch keeps what it holds: what is found of its anchor meanwhile, to
//! hold it anew or to lose it, waits for the read after the run. So does another object found there
//! until that read has answered, where no event led to it.

use crate::claim::SlotNews;
use crate::tree::ClaimKey;
use crate::watch::WatchState;
use crate::watch::state::{
    AnchorState, HeldAnchor, NoteOrigin, PathFinding, PendingPath, Reaction, ViewVerdict,
};
use crate::watch::turn::Turn;
use specter_core::{
    ClaimKind, ClassSet, DetachReason, Diagnostic, LossyPath, MintEntry, PathWitness, ProbeFailure,
    ResourceId, ResourceKind, WatchRefusal,
};
use std::sync::Arc;

/// The directory of its path a watch stands on, by its one claim above its anchor
/// ([`ClaimKey::Prefix`]): where it waits, or, while it holds its anchor, the nearest directory above
/// it that bound, by an answer, when it last came to stand. `None` where its anchor is `/`, and where
/// no directory it would stand on has bound.
///
/// The slot and the claim move together, by these edges alone, until the watch leaves, and its prefix
/// with it ([`WatchState::leave`]). A claim under its key on any other slot awaits an answer, inside
/// a step's round alone.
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
    /// A name made after a directory's kernel watch stood raises a note there, and one made before
    /// it is in any look taken after. So a look is believed where the kernel watch of the directory
    /// it stopped in stood before it, and the watch that rests on it is told every event of that
    /// directory from then on: its claim is made in the step of the look, whose events were all told
    /// before it.
    ///
    /// - On its own prefix it stands: an answer bound that, and what an ask out for it now finds is
    ///   told to the watch as it answers ([`WatchState::on_prefix_news`]).
    /// - Elsewhere it claims `dir` for `structure`. Where that claim owes no ask and none is out,
    ///   an answer put the kernel watch there, whichever claim asked: its prefix moves to `dir`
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
    /// not refused its kernel watch ([`Self::stand`]). It stands there already, unless it stood
    /// higher up for something gone since: a cut in its path while its run was awaited
    /// ([`WatchState::lose_anchor`]), or a refusal that another watch's ask has lifted. Left there,
    /// it would never hear a directory between renamed away. A directory that refuses still is passed
    /// by, or its refusal would be met again at each change of the one above it, and at each save
    /// of the anchor; but a watch whose stand has gone asks for its anchor's directory whatever that
    /// last answered, as at its first hold.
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
    fn move_to(&mut self, dir: ResourceId, turn: &mut Turn<'_>) {
        if let Some(left) = self.0.replace(dir).filter(|&left| left != dir) {
            turn.release(left, ClaimKey::Prefix);
        }
    }

    /// Its claim on `dir` is let go, whether the watch stood there or awaited an answer; returns
    /// whether it stood there.
    fn leave(&mut self, dir: ResourceId, turn: &mut Turn<'_>) -> bool {
        turn.release(dir, ClaimKey::Prefix);
        self.0.take_if(|prefix| *prefix == dir).is_some()
    }
}

impl WatchState {
    /// The watch arrives, its first act: it says so ([`Diagnostic::WatchAttached`]), and goes for
    /// its anchor. A match, which entered its dynamic watch's set as `entry`, takes its listing's
    /// word for it and no look ([`Self::on_look`]): it claims its anchor, and holds it at the claim's
    /// answer. Any other looks down its path in the step's round ([`crate::Engine::descend`]).
    pub(crate) fn arrive(&mut self, entry: Option<MintEntry>, turn: &mut Turn<'_>) {
        turn.say(Diagnostic::WatchAttached { watch: turn.reference(), entry });
        match entry {
            Some(_) => self.on_look(None, turn),
            None => turn.look_for_anchor(),
        }
    }

    /// A look down its path is over: `stopped` is what stopped it, nothing where its anchor is there,
    /// as a match's listing says with no look ([`Self::arrive`]).
    ///
    /// - A watch without its anchor claims the one that is there, which asks even where another
    ///   claim's kernel watch stands there ([`crate::tree::Tree::claim`]): at the answer it holds
    ///   it, or loses the claim to an absence or a refusal ([`Self::on_anchor_news`]). Where its
    ///   path stopped, it is stopped too ([`Self::stop`]).
    /// - One that holds its anchor, in doubt that it still does, has the anchor's kernel watch asked
    ///   for again, by no claim: the answer says whether the anchor is the one it holds. It stands
    ///   again nearest it ([`Prefix::stand_nearest`]). Where its path stopped, or a lookup was
    ///   refused, the anchor is lost to that ([`Self::lose_anchor`]).
    pub(crate) fn on_look(&mut self, stopped: Option<PathFinding>, turn: &mut Turn<'_>) {
        match (&self.anchor, stopped) {
            // A lookup that wanted a resource observed nothing of the path, so the hold stands until
            // the anchor's kernel watch, asked for again, says otherwise, as at a read that wanted
            // one. The bind resolves the names above the anchor through a link a look stops at, so
            // a link left at a moved directory's name keeps the hold to the next doubt.
            (
                AnchorState::Held(_),
                None | Some(PathFinding::Failed(_, ProbeFailure::Pressure { .. })),
            ) => {
                turn.reask(turn.seat().anchor);
                self.prefix.stand_nearest(turn);
            }
            (AnchorState::Held(_), Some(finding)) => self.lose_anchor(finding, turn),
            (AnchorState::Pending(_), None) => {
                turn.claim(turn.seat().anchor, ClaimKey::Anchor, turn.seat().events);
            }
            (AnchorState::Pending(_), Some(finding)) => self.stop(finding, turn),
        }
    }

    /// The watch has looked down its path with nothing said of that ([`crate::step::Step::looks`]):
    /// `stopped` is what stopped it, as at [`Self::on_look`].
    ///
    /// - Where the disk refused the look, the watch is left as it is.
    /// - Where it answered, by an absence too, what the watch stands by there may have left it
    ///   unheard. The path is asked for again ([`Turn::reask_path`]), and then the watch looks down
    ///   it as any does: for its anchor, or to say whether it still holds it. No tree is read but a
    ///   dynamic watch's, asked for no quiet ([`HeldAnchor::read_whole_subtree`]).
    pub(crate) fn on_look_again(&mut self, stopped: Option<PathFinding>, turn: &mut Turn<'_>) {
        // Nothing says that the path moved, so a refusal is no reason to give anything up. An ask
        // goes by the same path: refused too, it would take the anchor from a watch that runs, and
        // from one that waits the directory it hears.
        if stopped.is_some_and(PathFinding::is_refusal) {
            return;
        }
        turn.reask_path();
        match &mut self.anchor {
            AnchorState::Pending(_) => turn.look_for_anchor(),
            AnchorState::Held(held) => {
                turn.doubt_anchor();
                // A dynamic watch's tree is paths too: a directory of its chain opened, or a volume
                // mounted on one, is told by no kernel either.
                if matches!(self.reaction, Reaction::Mint { .. }) {
                    held.read_whole_subtree(None, turn);
                }
            }
        }
    }

    /// The listing of the directory it stands on moved, as an event says
    /// ([`crate::Engine::tell_change`]). A watch that waits looks down its path again. One that holds
    /// its anchor does, to say whether it still does, where that listing is its one word of it: of
    /// a directory gone between the two, where it stands above its anchor's own; and of its anchor's
    /// return, while the run that keeps it held is awaited.
    pub(crate) fn on_prefix_event(&self, turn: &mut Turn<'_>) {
        let anchor = turn.seat().anchor;
        match (&self.anchor, turn.tree().is_bound(anchor)) {
            (AnchorState::Pending(_), _) => turn.look_for_anchor(),
            // Of the anchor's own departure its own watch says, and there is no directory between.
            (AnchorState::Held(_), true) if turn.tree().parent(anchor) == self.prefix.dir() => {}
            // A hold its run kept is put in doubt by the read after the run, as that answers. Asked
            // for before it, the anchor would be compared with the tree the run was decided on, and
            // the command's own writes run on. One no run kept is in doubt already, by the departure
            // the same drain told.
            (AnchorState::Held(held), false) if !held.awaits_run() => {}
            (AnchorState::Held(_), _) => turn.doubt_anchor(),
        }
    }

    /// The object at `resource`, its anchor or the directory it stands on, left its name
    /// ([`crate::Engine::depart`]): it stands there no more. A hold is put in doubt, and a watch
    /// that waits looks down its path again, seen incomplete.
    pub(crate) fn on_path_departure(&mut self, resource: ResourceId, turn: &mut Turn<'_>) {
        // At its anchor it stands on nothing, and there is no claim to let go.
        self.prefix.leave(resource, turn);
        match &mut self.anchor {
            AnchorState::Held(_) => turn.doubt_anchor(),
            AnchorState::Pending(pending) => {
                pending.note_incomplete();
                turn.look_for_anchor();
            }
        }
    }

    /// `news` of its anchor's kernel watch, which it claims, as `origin` says
    /// ([`crate::Engine::tell_news`]): a bind holds the anchor where the watch waited for it, and
    /// where what it bound is not what the view holds ([`Self::hold_anchor`]); and an answer that
    /// finds nothing there, or refuses, loses it, held or awaited ([`Self::lose_anchor`]).
    pub(crate) fn on_anchor_news(
        &mut self, news: SlotNews, origin: NoteOrigin, turn: &mut Turn<'_>,
    ) {
        let anchor = turn.seat().anchor;
        match (&self.anchor, news) {
            // Its claim awaited this answer.
            (AnchorState::Pending(_), SlotNews::Kept(bound) | SlotNews::Placed(bound)) => {
                self.hold_anchor(bound.kind(), origin, turn);
            }
            // The view is of another object where a run replaced its anchor, whose kernel watch moved
            // at once, and the read after it took nothing: the watch then holds what that one is
            // on. Past its fire the view is the tree its run was decided on, and the read to come
            // says what the name holds.
            (AnchorState::Held(held), SlotNews::Kept(bound)) => {
                if !held.is_past_fire()
                    && held.compare(anchor, bound, turn) == Some(ViewVerdict::Other)
                {
                    self.hold_anchor(bound.kind(), origin, turn);
                }
            }
            // Held on where the view has it just as it was bound, and there alone. Unread, the read
            // in flight may be of the object the last registration was on; moved, what moved it went
            // unheard, or it is another object under a number the last one freed.
            (AnchorState::Held(held), SlotNews::Placed(bound)) => {
                if held.compare(anchor, bound, turn) != Some(ViewVerdict::AsRead) {
                    self.hold_anchor(bound.kind(), origin, turn);
                }
            }
            (_, SlotNews::Vanished) => self.lose_anchor(PathFinding::Absent(anchor), turn),
            (state, SlotNews::Refused(failure)) => {
                // Said of a claim it held by, and gives up: one that awaited the refused answer held
                // nothing, and one whose holder awaits its run stays.
                if let AnchorState::Held(held) = state
                    && !held.awaits_run()
                {
                    turn.say(Diagnostic::WatchClaimPurged {
                        watch: turn.reference(),
                        claim: ClaimKind::Anchor,
                        path: Arc::clone(&turn.seat().path).into(),
                        failure,
                    });
                }
                self.lose_anchor(PathFinding::Refused(anchor), turn);
            }
        }
    }

    /// `news` of the kernel watch of `dir`, a directory of its path, which it stands on or awaits
    /// an answer of ([`crate::Engine::tell_news`]). By a bind it stands there. By an answer that
    /// finds nothing, or refuses, it stands there no more, and is stopped at `dir` ([`Self::stop`]).
    /// A hold that stood there is put in doubt by whatever says the directory may be another: a
    /// kernel watch placed anew, or an absence, which then stops nothing.
    pub(crate) fn on_prefix_news(&mut self, dir: ResourceId, news: SlotNews, turn: &mut Turn<'_>) {
        match news {
            // Its claim awaited this answer. A watch that waits looks again: its last look is older
            // than the kernel watch it now stands by.
            SlotNews::Kept(_) | SlotNews::Placed(_) if self.prefix.dir() != Some(dir) => {
                self.prefix.move_to(dir, turn);
                if !self.holds_anchor() {
                    turn.look_for_anchor();
                }
            }
            // It stood there, and was told all that was said since.
            SlotNews::Kept(_) => {}
            // It stood there by a registration that may have been on another directory, which puts
            // in doubt what it knows by that: its hold, or the absence it rests on. A refusal it
            // rests on is no word of the path, and stands.
            SlotNews::Placed(_) => match &self.anchor {
                AnchorState::Held(_) => turn.doubt_anchor(),
                AnchorState::Pending(pending) => {
                    if pending.finding().is_some_and(|finding| !finding.is_refusal()) {
                        turn.look_for_anchor();
                    }
                }
            },
            // Its claim goes whichever side of its anchor it is on, so before that is asked. One
            // that holds its anchor and only awaited `dir` is in no doubt, and climbs.
            SlotNews::Vanished => {
                if self.prefix.leave(dir, turn) && self.holds_anchor() {
                    turn.doubt_anchor();
                } else {
                    self.stop(PathFinding::Absent(dir), turn);
                }
            }
            // Said of a claim it stood by: one that awaited the refused answer never stood.
            SlotNews::Refused(failure) => {
                if self.prefix.leave(dir, turn)
                    && let Some(path) = turn.path_of(dir)
                {
                    turn.say(Diagnostic::WatchClaimPurged {
                        watch: turn.reference(),
                        claim: ClaimKind::Prefix,
                        path: path.into(),
                        failure,
                    });
                }
                self.stop(PathFinding::Refused(dir), turn);
            }
        }
    }

    /// The anchor's kernel watch is on an object of `kind` the watch has not read, as a bind found
    /// it ([`Self::on_anchor_news`]): the anchor it waited for, or another under the name of the
    /// one it held. The watch holds it, and reads it whole at once, asked for quiet where it appeared
    /// ([`HeldAnchor::read_whole_subtree`], [`crate::watch::state::Baseline::appearance`]).
    ///
    /// - Another under the name appeared. What was held of the last goes, the claims under its view
    ///   let go ([`HeldAnchor::replace`]), and each directory below that a watch stands on is asked
    ///   for again ([`Turn::reask_below`]). Its burst before its fire stands, its deadline and what
    ///   woke it as they were, for a replaced anchor is a change like another.
    /// - One it waited for appeared where its path was seen incomplete. The watch comes to stand on
    ///   its anchor's directory, where it has one ([`Prefix::stand`]), and where it had come to rest
    ///   [`Diagnostic::PendingPathMaterialized`] says its wait lifted, with the word it read.
    ///
    /// Past its fire the finding may be the run's, as one of an entry is ([`HeldAnchor::take_note`]):
    /// while the run is awaited, whoever says it, and where no event does, until the read after the
    /// run answers. None of this is done then. The whole subtree is the run's to fold
    /// ([`HeldAnchor::absorb_whole`]), and the hold is in doubt until that read has answered
    /// ([`HeldAnchor::is_in_doubt`]): it says what the name held once the run was over, and the ask
    /// after it whether another has taken it since. One in flight that roots below the anchor says
    /// nothing of the name, and is sent again.
    fn hold_anchor(&mut self, kind: ResourceKind, origin: NoteOrigin, turn: &mut Turn<'_>) {
        let Self { anchor, prefix, baseline, .. } = self;
        match anchor {
            // The run's. Held anew, the watch would run its command on that command's own work:
            // without end, where each run makes the path again unheard, and another watch's read
            // finds it.
            AnchorState::Held(held)
                if held.awaits_run() || held.is_past_fire() && origin != NoteOrigin::Event =>
            {
                held.absorb_whole(Some(turn.now()));
                if held.walk().is_some_and(|walk| !walk.root.is_base()) {
                    held.read_after_run(turn);
                }
            }
            AnchorState::Held(held) => {
                held.replace(kind).release_view(turn);
                turn.reask_below(turn.seat().anchor);
                baseline.note_appeared();
                held.read_whole_subtree(baseline.appearance(&turn.seat().path), turn);
            }
            AnchorState::Pending(pending) => {
                if pending.witness() == PathWitness::Appeared {
                    baseline.note_appeared();
                }
                if pending.finding().is_some() {
                    turn.say(Diagnostic::PendingPathMaterialized {
                        watch: turn.reference(),
                        prior: pending.label(),
                        witness: pending.witness(),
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

    /// The anchor is not there, or was refused, as `finding` says: the watch gives up all it held
    /// of it. The read in flight is cancelled and the claims under its view are let go; its burst
    /// ends, with the quiet it waited for and the hold it kept on those above it. Its claim on the
    /// anchor goes too, or, where it held none, the one that awaited the answer. Where the anchor
    /// is gone, each directory below that a watch stands on is asked for again
    /// ([`Turn::reask_below`]). The baseline stands, for the anchor's return to be measured against.
    /// While its run is awaited the finding waits, as at a hold ([`Self::hold_anchor`]), and the
    /// watch gives up nothing.
    ///
    /// Either way it is stopped at `finding` ([`Self::stop`]).
    pub(super) fn lose_anchor(&mut self, finding: PathFinding, turn: &mut Turn<'_>) {
        match &mut self.anchor {
            // It wakes no burst, under a run as at rest: that change begins at the anchor's return.
            AnchorState::Held(held) if held.awaits_run() => held.absorb_whole(None),
            AnchorState::Held(held) => {
                // A denial is the answer of the read it denied, which is out no more.
                if held.walk().is_some() && !matches!(finding, PathFinding::Denied(_)) {
                    turn.cancel_walk();
                }
                held.release_view(turn);
                turn.release(turn.seat().anchor, ClaimKey::Anchor);
                // A refusal says nothing of what the names below hold.
                if !finding.is_refusal() {
                    turn.reask_below(turn.seat().anchor);
                }
                self.anchor = AnchorState::Pending(PendingPath::new(PathWitness::Unobserved));
            }
            AnchorState::Pending(_) => turn.release(turn.seat().anchor, ClaimKey::Anchor),
        }
        self.stop(finding, turn);
    }

    /// The watch leaves for `reason`, its last act: it says so, and how many commands of the run it
    /// awaits are still out ([`Diagnostic::WatchDetached`]). The read it has in flight is cancelled,
    /// and each claim it holds is let go by its key — its view's, its anchor's, and the one above
    /// its anchor, on its prefix.
    pub(crate) fn leave(&self, reason: DetachReason, turn: &mut Turn<'_>) {
        turn.say(Diagnostic::WatchDetached {
            watch: turn.reference(),
            reason,
            running: self.held().and_then(HeldAnchor::outstanding),
        });
        if let Some(held) = self.held() {
            if held.walk().is_some() {
                turn.cancel_walk();
            }
            held.release_view(turn);
        }
        turn.release(turn.seat().anchor, ClaimKey::Anchor);
        // No watch leaves inside a step's round, so its claim above its anchor is on its prefix, or
        // there is none.
        if let Some(dir) = self.prefix.dir() {
            turn.release(dir, ClaimKey::Prefix);
        }
    }

    /// The watch is stopped at `finding`: a look down its path met it ([`Self::on_look`]), its anchor
    /// was lost to it ([`Self::lose_anchor`]), or an ask at the slot of its stand was refused there
    /// or found nothing ([`Self::on_prefix_news`]). An absence marks its path seen incomplete,
    /// believed or not; then the watch comes to stand on the directory above the finding's slot,
    /// and waits there ([`PendingPath::wait`]) — now where it stands there, and by the answer where
    /// its claim there awaits one ([`Self::on_prefix_news`]). So an ask's finding climbs: a watch
    /// refused the directory it would stand on, or told nothing is there, stands on the one above,
    /// and where it ends does not turn on where it stood. Where no directory is above, `/` having
    /// refused its kernel watch, it waits standing where it stood, deaf to its path until an
    /// overflow, its anchor's slot bound anew ([`SlotNews::Placed`]), or a word to look again
    /// ([`Self::on_look_again`]).
    ///
    /// A watch that holds its anchor rests on nothing: where it stands moves, and no more.
    fn stop(&mut self, finding: PathFinding, turn: &mut Turn<'_>) {
        let Self { anchor, prefix, .. } = self;
        let above = turn.tree().parent(finding.resource());
        match anchor {
            AnchorState::Held(_) => {
                if let Some(dir) = above {
                    prefix.stand(dir, turn);
                }
            }
            AnchorState::Pending(pending) => {
                if !finding.is_refusal() {
                    pending.note_incomplete();
                }
                if above.is_none_or(|dir| prefix.stand(dir, turn)) {
                    pending.wait(finding, prefix, turn);
                }
            }
        }
    }
}

impl PendingPath {
    /// The watch comes to rest on `finding`, standing on `prefix` ([`Self::wait_on`]): a line says
    /// so where that is news, and none where it rested on it already.
    fn wait(&mut self, finding: PathFinding, prefix: &Prefix, turn: &mut Turn<'_>) {
        if !self.wait_on(finding) {
            return;
        }
        let prefix = match prefix.dir().map(|dir| turn.path_of(dir)) {
            Some(Some(path)) => Some(LossyPath::from(path)),
            // No line, rather than one that says it stands on none.
            Some(None) => return,
            None => None,
        };
        match (finding, prefix, turn.tree().name(finding.resource())) {
            (PathFinding::Absent(_), Some(prefix), Some(segment)) => {
                turn.say(Diagnostic::PendingPathAwaitingSegment {
                    watch: turn.reference(),
                    prefix,
                    segment: segment.into(),
                });
            }
            (PathFinding::Unwatchable(_, kind), Some(prefix), Some(segment)) => {
                turn.say(Diagnostic::PendingPathUnwatchable {
                    watch: turn.reference(),
                    prefix,
                    segment: segment.into(),
                    kind,
                });
            }
            (PathFinding::Failed(_, failure), Some(prefix), Some(_)) => {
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
            (PathFinding::Refused(slot), prefix, _) => {
                let refusal = turn
                    .path_of(slot)
                    .zip(turn.tree().refusal(slot))
                    .map(|(path, failure)| WatchRefusal { path: path.into(), failure });
                debug_assert!(
                    refusal.is_some(),
                    "wait: {slot:?} refused nothing (watch = {:?})",
                    turn.id(),
                );
                turn.say(Diagnostic::WatchParked { watch: turn.reference(), prefix, refusal });
            }
            // The line before said the denial.
            (PathFinding::Denied(_), prefix, _) => {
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
