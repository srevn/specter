//! A watch's look down its path, and what it finds there: the anchor, held or lost by one edge each,
//! and the directory a watch stands on, and waits in where its path stops.
//!
//! A watch looks down its path from `/`, a name at a time, by the watcher the step's round is lent
//! ([`Engine::descend`]): nothing is bound on the way, so no directory it passes is refused, spends
//! a descriptor or raises a note. One that holds no anchor claims it where it is there
//! ([`Engine::claim_anchor`]). One that holds its anchor looks where that hold is in doubt, and asks
//! for the anchor's watch again where its path reaches it, or its look could not say
//! ([`Engine::reask_anchor`]). Either is held at that ask's answer ([`Engine::hold_anchor`]). Where
//! a path stops, a watch holds no anchor from then on ([`Engine::lose_anchor`]), and stands on the
//! directory it stopped in and waits there ([`Engine::stop`]). While its run is awaited what is found
//! of a watch's anchor waits, at both edges, for the read after the run, and the watch keeps what
//! it holds.
//!
//! An attach, a loss, a refusal lifted, a directory gone above the watch, an overflow and a hold in
//! doubt all run that one procedure, and differ in what the watch has seen of its path, or holds,
//! when it starts. It converges from wherever the watch stands, so nothing of a look is kept between
//! steps: only where the watch stands ([`Watch::prefix`]), what it came to rest on
//! ([`DescentFinding`]) and whether it has seen its path incomplete
//! ([`specter_core::DescentWitness`]).

use crate::Engine;
use crate::claim::{claim_watch, reask_watch, release_watch};
use crate::graft::release_view;
use crate::model::{Baseline, ClaimKey, DescentFinding, Watch, WatchState};
use crate::output::StepOutput;
use crate::probe::ProbeOp;
use smallvec::SmallVec;
use specter_core::{
    ClassSet, Diagnostic, EntryKind, LookOutcome, LossyPath, ProbeFailure, ResourceId,
    ResourceKind, WatchId, WatchRefusal, Watcher, WindowOrigin, WindowTrigger,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

impl Engine {
    /// One batch: each watch of `doubts` that still lives and holds its anchor looks down its path
    /// to say whether it still does, then each of `descents` that still lives and holds none looks
    /// down its path for it ([`Self::look_down`]). A name is looked at once a batch, whichever
    /// watches' paths run through it: a batch's looks are microseconds apart, so the one answer is
    /// each watch's.
    ///
    /// - A held watch whose path reaches its anchor has the anchor's watch asked again
    ///   ([`Self::reask_anchor`]), and so does one whose look could not say, a lookup wanting a
    ///   resource ([`ProbeFailure::Pressure`]). Where its path stops, or a lookup is refused, its
    ///   anchor is lost at that finding ([`Self::lose_anchor`]); an absence is the anchor slot's
    ///   departure too, told as its note is ([`Self::depart`]), where a refusal says nothing of what
    ///   the name holds and is this watch's alone.
    /// - A watch without its anchor claims the anchor it finds ([`Self::claim_anchor`]), or stops
    ///   where its path does ([`Self::stop`]).
    ///
    /// A send outlives the state it was made in, so each set is read for the one its watches were
    /// sent in, and a watch an answer has moved since looks at nothing there: one held since it was
    /// sent down for its anchor, and one whose anchor was lost since its hold was put in doubt, which
    /// rests on the finding that lost it.
    ///
    /// The round runs a batch only where no ask is left ([`Self::answer_watches`]): every look
    /// follows every bind asked before it, and what a batch claims is asked after it.
    pub(crate) fn descend(
        &mut self, descents: BTreeSet<WatchId>, doubts: BTreeSet<WatchId>,
        watcher: &mut impl Watcher, out: &mut StepOutput,
    ) {
        let mut seen = BTreeMap::new();
        for watch in doubts {
            let Some(anchor) =
                self.watches.get(watch).filter(|w| w.state().holds_anchor()).map(Watch::anchor)
            else {
                continue;
            };
            match self.look_down(anchor, watcher, &mut seen) {
                // A lookup that wanted a resource observed nothing of the path, so the hold stands
                // until the anchor's watch, asked again, says otherwise, as at a read that wanted
                // one. The bind resolves the names above the anchor through a link a look stops at,
                // so a link left at a moved directory's name keeps the hold to the next doubt.
                None | Some(DescentFinding::Failed(_, ProbeFailure::Pressure { .. })) => {
                    self.reask_anchor(watch, out);
                }
                Some(finding) => {
                    // Unbound before the anchor's claim goes, as its own note does.
                    if !finding.is_refusal() {
                        self.depart(anchor, out);
                    }
                    self.lose_anchor(watch, finding, out);
                }
            }
        }
        for watch in descents {
            let Some(anchor) =
                self.watches.get(watch).filter(|w| !w.state().holds_anchor()).map(Watch::anchor)
            else {
                continue;
            };
            match self.look_down(anchor, watcher, &mut seen) {
                None => self.claim_anchor(watch, out),
                Some(finding) => self.stop(watch, finding, out),
            }
        }
    }

    /// What stopped `anchor`'s path, looked at a name at a time from the one under `/`, at the name
    /// it stopped at; nothing where each name above the anchor holds a directory and its own a file
    /// or a directory. `seen` is what each name its batch has looked at holds. It reads the Tree
    /// and the watcher, and writes neither.
    ///
    /// It starts at `/` whatever the watch stands on: a directory renamed away above a prefix raises
    /// nothing on the prefix, whose object lives on, and only a look at the path finds it. Each name
    /// is the last of the path looked at, so a link on the way is a name not there yet, never
    /// followed. `/` is held by axiom, and never looked at.
    fn look_down(
        &self, anchor: ResourceId, watcher: &mut impl Watcher,
        seen: &mut BTreeMap<ResourceId, LookOutcome>,
    ) -> Option<DescentFinding> {
        let mut look = |name: ResourceId| {
            // A slot of a live anchor's path is live; one the Tree lost holds nothing.
            *seen.entry(name).or_insert_with(|| {
                self.tree.get(name).map_or(LookOutcome::Vanished, |slot| watcher.look(slot.path()))
            })
        };
        let dirs: SmallVec<[ResourceId; 8]> = self.tree.ancestors(anchor).collect();
        // The path's directories below `/`, top down; none where `anchor` is `/` itself, whose path
        // nothing stops.
        let (_root, dirs) = dirs.split_last()?;
        for &name in dirs.iter().rev() {
            match look(name) {
                LookOutcome::Found(EntryKind::Dir) => {}
                LookOutcome::Found(_) | LookOutcome::Vanished => {
                    return Some(DescentFinding::Absent(name));
                }
                LookOutcome::Failed(failure) => return Some(DescentFinding::Failed(name, failure)),
            }
        }
        match look(anchor) {
            LookOutcome::Found(kind) => ResourceKind::try_from(kind)
                .err()
                .map(|unwatchable| DescentFinding::Unwatchable(anchor, unwatchable)),
            LookOutcome::Vanished => Some(DescentFinding::Absent(anchor)),
            LookOutcome::Failed(failure) => Some(DescentFinding::Failed(anchor, failure)),
        }
    }

    /// `watch`'s anchor is there: a look found it, or a listing says so of a match. The watch claims
    /// it, which asks whoever else's watch stands there ([`crate::model::Tree::claim`]), and at the
    /// answer holds it, as the kind its stat says, or loses the claim to an absence or a refusal
    /// ([`Self::on_watch_outcome`]).
    pub(crate) fn claim_anchor(&mut self, watch: WatchId, out: &mut StepOutput) {
        let Some((anchor, events)) = self.watches.get(watch).map(|w| (w.anchor(), w.events()))
        else {
            return;
        };
        claim_watch(&mut self.tree, anchor, ClaimKey::Anchor(watch), events, out);
    }

    /// `watch` holds its anchor, and a look taken as that hold was in doubt found its path reaching
    /// it, or could not say: the anchor's watch is asked again, by no claim ([`reask_watch`]), and
    /// its answer says whether the anchor is the one the watch holds ([`Self::on_watch_outcome`]).
    ///
    /// The watch stands again on the nearest directory above its anchor that has not refused its
    /// watch ([`Self::stand`]). It stands there already, but where its path stopped higher up while
    /// its run was awaited ([`Self::lose_anchor`]): left there, it would never hear a directory
    /// between renamed away. A directory that refused is passed by, or its refusal would be met again
    /// at each change of the one above it, and at each save of the anchor; but a watch the news took
    /// its stand from asks its anchor's directory whatever that last answered, as at its first hold.
    fn reask_anchor(&mut self, watch: WatchId, out: &mut StepOutput) {
        let Some((anchor, prefix)) = self.watches.get(watch).map(|w| (w.anchor(), w.prefix()))
        else {
            return;
        };
        reask_watch(&mut self.tree, anchor, out);
        let nearest = self
            .tree
            .ancestors(anchor)
            .find(|&dir| prefix.is_none() || self.tree.refusal(dir).is_none());
        if let Some(dir) = nearest {
            self.stand(watch, dir, out);
        }
    }

    /// `id`'s anchor's watch is on an object the watch has not read, of `kind`, as its slot's answer
    /// found it ([`Self::on_watch_outcome`]): the anchor it waited for, or another under the name
    /// of the one it held. The watch holds it, and reads it whole at once
    /// ([`Self::read_whole_subtree`]): a burst before its fire stands, its deadline and what woke
    /// it as they were, for a replaced anchor is a change like another. What else it held of the
    /// last object goes ([`Watch::hold_anchor`]), the claims under its view let go
    /// ([`release_view`]). One that waited comes to stand on its anchor's directory, where it has
    /// one ([`Self::stand`]), and where it had come to rest [`Diagnostic::PendingPathMaterialized`]
    /// says its wait lifted, with the word it read. While its run is awaited the finding waits for
    /// the read after it, which is then of the whole subtree
    /// ([`crate::model::HeldAnchor::owe_whole`]), and none of this is done.
    ///
    /// What it sees for the first time asks it for quiet, at the anchor, whether that appeared,
    /// returned or took the last one's name. A baseline never set is a first hold over a path never
    /// seen incomplete, which asks nothing: what a watch attached over is never run on.
    pub(crate) fn hold_anchor(
        &mut self, id: WatchId, kind: ResourceKind, now: Instant, out: &mut StepOutput,
    ) {
        let Some(watch) = self.watches.get_mut(id) else {
            return;
        };
        if watch.state().awaits_run() {
            self.watches.write_burst(id, |held, _| held.owe_whole(Some(now)));
            return;
        }
        let ended = watch.hold_anchor(kind);
        let asked = match watch.baseline() {
            Baseline::Unset => None,
            Baseline::Absent | Baseline::Snapshot(_) => Some(WindowOrigin {
                by: WindowTrigger::Event,
                path: Some(Arc::clone(watch.path()).into()),
            }),
        };
        match ended {
            WatchState::Held(last) => {
                release_view(&last, id, watch.anchor(), &mut self.tree, out);
            }
            WatchState::Pending(descent) => {
                if descent.finding().is_some() {
                    out.diagnostics.push(Diagnostic::PendingPathMaterialized {
                        watch: watch.reference(id),
                        prior: descent.label(),
                        witness: descent.witness(),
                    });
                }
                if let Some(dir) = self.tree.parent(watch.anchor()) {
                    self.stand(id, dir, out);
                }
            }
        }
        self.read_whole_subtree(id, asked, now, out);
        // What it held back it may hold no longer: a scan may refuse the file that took a directory's
        // name, and a burst an `absorb` takes in, born in place of a run's read, runs nothing.
        self.sweep_draining(out);
    }

    /// `id`'s anchor is not there, or refused it, as `finding` says: the watch gives up all it held
    /// of it ([`crate::model::Watches::lose_anchor`]). The read in flight is cancelled and the claims
    /// under its view are let go ([`release_view`]); its burst ends, with the quiet it waited for,
    /// and what drained for it is rested ([`Self::sweep_draining`]). Its claim on the anchor goes
    /// too, or, where it held none, the one that awaited the answer. The baseline stands, for the
    /// anchor's return to be measured against. While its run is awaited the finding waits, as at a
    /// hold ([`Self::hold_anchor`]), and the watch gives up nothing.
    ///
    /// Either way it is stopped at `finding` ([`Self::stop`]): where it holds its anchor still, that
    /// moves where it stands alone.
    pub(crate) fn lose_anchor(
        &mut self, id: WatchId, finding: DescentFinding, out: &mut StepOutput,
    ) {
        let Some(watch) = self.watches.get(id) else {
            return;
        };
        if watch.state().awaits_run() {
            // It wakes no burst, under a run as at rest: that change begins at the anchor's return.
            self.watches.write_burst(id, |held, _| held.owe_whole(None));
        } else {
            let anchor = watch.anchor();
            if let Some(held) = self.watches.lose_anchor(id) {
                // A denial is the answer of the read it denied, which is out no more.
                if held.walk().is_some() && !matches!(finding, DescentFinding::Denied(_)) {
                    out.push_probe_op(ProbeOp::Cancel { owner: id });
                }
                release_view(&held, id, anchor, &mut self.tree, out);
                if held.burst().is_some() {
                    self.sweep_draining(out);
                }
            }
            release_watch(&mut self.tree, anchor, ClaimKey::Anchor(id), out);
        }
        self.stop(id, finding, out);
    }

    /// `id` is stopped at `finding`: a look down its path met it, its anchor was lost to it
    /// ([`Self::lose_anchor`]), or an ask at the slot of its stand was refused there or found nothing
    /// ([`Self::refuse`], [`Self::vanish`]). An absence marks its path seen incomplete, believed or
    /// not; then the watch comes to stand on the directory above the finding's slot, and waits there
    /// ([`Self::wait`]) — now where it stands there, and by the answer where its claim there awaits
    /// one ([`Self::on_watch_outcome`]). So an ask's finding climbs: a watch refused the directory
    /// it would stand on, or told nothing is there, stands on the one above, and where it ends does
    /// not turn on where it stood. Where no directory is above, `/` having refused its watch, it
    /// waits standing where it stood, deaf to its path until an overflow, its anchor's slot bound
    /// anew ([`Self::place`]), or a reload that replaces it.
    pub(crate) fn stop(&mut self, id: WatchId, finding: DescentFinding, out: &mut StepOutput) {
        if !finding.is_refusal()
            && let Some(watch) = self.watches.get_mut(id)
        {
            watch.note_incomplete();
        }
        if let Some(dir) = self.tree.parent(finding.resource())
            && !self.stand(id, dir, out)
        {
            return;
        }
        self.wait(id, finding, out);
    }

    /// Whether `id` stands on `dir`, a directory of its path, now: where it does, what stopped it
    /// below `dir` is something to rest on.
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
    ///   ([`Self::move_prefix`]), and it stands.
    /// - While an ask for `dir` is out, its own claim's or another's, it does not: the answer tells
    ///   it. From here to that answer, and no longer, it holds a claim on a slot that is not its
    ///   prefix.
    ///
    /// Make before break: it keeps where it stood until `dir` has answered, so its path is heard
    /// across the move. That is also what ends a refused move: the watch climbs back to a directory
    /// it still stands on, and rests. Let go first, that directory would be asked for again, its
    /// answer would send the watch down, and the refusal would be met again, without end.
    fn stand(&mut self, id: WatchId, dir: ResourceId, out: &mut StepOutput) -> bool {
        let Some(watch) = self.watches.get(id) else {
            return false;
        };
        if watch.prefix() == Some(dir) {
            return true;
        }
        claim_watch(&mut self.tree, dir, ClaimKey::Prefix(id), ClassSet::STRUCTURE, out);
        if out.asks.contains_key(&dir) {
            return false;
        }
        self.move_prefix(id, dir, out);
        true
    }

    /// `watch` comes to stand on `dir`, which its claim holds and an answer bound: its prefix moves
    /// there, and its claim on the directory it leaves is let go.
    pub(crate) fn move_prefix(&mut self, watch: WatchId, dir: ResourceId, out: &mut StepOutput) {
        let Some(left) = self.watches.get_mut(watch).and_then(|w| w.replace_prefix(dir)) else {
            return;
        };
        release_watch(&mut self.tree, left, ClaimKey::Prefix(watch), out);
    }

    /// `id` comes to rest on `finding`, standing where it does: the one writer of what a watch
    /// without its anchor rests on ([`Watch::wait_on`]), which says a line where that is news and
    /// nothing where the watch rested on it already. A watch that holds its anchor rests on nothing:
    /// a stop moves where it stands, and no more.
    fn wait(&mut self, id: WatchId, finding: DescentFinding, out: &mut StepOutput) {
        let Some(watch) = self.watches.get_mut(id) else {
            return;
        };
        if !watch.wait_on(finding) {
            return;
        }
        // The directory it stands on is a slot of its path, which its anchor's holds live: a miss
        // says nothing, rather than that it stands on none.
        let prefix = match watch.prefix().map(|prefix| self.tree.path_of(prefix)) {
            Some(Some(path)) => Some(LossyPath::from(path)),
            Some(None) => return,
            None => None,
        };
        match (finding, prefix, self.tree.name(finding.resource())) {
            (DescentFinding::Absent(_), Some(prefix), Some(segment)) => {
                out.diagnostics.push(Diagnostic::PendingPathAwaitingSegment {
                    watch: watch.reference(id),
                    prefix,
                    segment: segment.into(),
                });
            }
            (DescentFinding::Unwatchable(_, kind), Some(prefix), Some(segment)) => {
                out.diagnostics.push(Diagnostic::PendingPathUnwatchable {
                    watch: watch.reference(id),
                    prefix,
                    segment: segment.into(),
                    kind,
                });
            }
            (DescentFinding::Failed(_, failure), Some(prefix), Some(_)) => {
                out.diagnostics.push(Diagnostic::PendingPathLookFailed {
                    watch: watch.reference(id),
                    prefix: prefix.clone(),
                    failure,
                });
                out.diagnostics.push(Diagnostic::WatchParked {
                    watch: watch.reference(id),
                    prefix: Some(prefix),
                    refusal: None,
                });
            }
            // The slot's own line may be long past, so the park says the refusal, as the Tree holds
            // it: a copy in the watch's rest would go stale at another watch's ask.
            (DescentFinding::Refused(slot), prefix, _) => {
                let refusal =
                    self.tree.path_of(slot).zip(self.tree.refusal(slot)).map(|(path, failure)| {
                        WatchRefusal { path: LossyPath::from(path), failure }
                    });
                out.diagnostics.push(Diagnostic::WatchParked {
                    watch: watch.reference(id),
                    prefix,
                    refusal,
                });
            }
            // The line before said the denial.
            (DescentFinding::Denied(_), prefix, _) => {
                out.diagnostics.push(Diagnostic::WatchParked {
                    watch: watch.reference(id),
                    prefix,
                    refusal: None,
                });
            }
            // A look's finding is met below a directory the watch stands on, at a slot its anchor
            // holds live: a miss says nothing rather than a line with no place.
            (_, None, _) | (_, _, None) => {}
        }
    }
}
