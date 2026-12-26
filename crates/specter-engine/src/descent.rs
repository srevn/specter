//! The looks a step's watches take down their paths, a batch at a time, each told what its own met.
//!
//! A watch looks down its path from `/`, a name at a time, by the watcher the step's round is lent
//! ([`Engine::descend`]): nothing is bound on the way, so no directory it passes is refused, spends
//! a descriptor or raises a note. What the watch then does is its turn's: claims its anchor, asks
//! for it again, loses it, or waits where its path stopped ([`crate::watch::WatchState::on_look`]).
//!
//! An attach, a loss, a refusal lifted, a directory gone above the watch, an overflow and a hold in
//! doubt all run that one procedure, and differ in what the watch has seen of its path, or holds,
//! when it starts. So does an operator's word, for each watch whose path the disk answers for. It
//! converges from wherever the watch stands, so nothing of a look is kept between steps: only where
//! the watch stands ([`crate::watch::WatchState::prefix`]), what it came to rest on
//! ([`DescentFinding`]) and whether it has seen its path incomplete
//! ([`specter_core::DescentWitness`]).

use crate::Engine;
use crate::step::Step;
use crate::watch::{DescentFinding, WatchState};
use smallvec::SmallVec;
use specter_core::{EntryKind, LookOutcome, ResourceId, ResourceKind, Watcher};
use std::collections::BTreeMap;

impl Engine {
    /// One batch: each watch `step` holds in doubt ([`Step::doubts`]) that still lives and holds
    /// its anchor looks down its path to say whether it still does, then each it sends down for its
    /// anchor ([`Step::descents`]) that still lives and holds none looks down its path for it
    /// ([`Self::look_down`]). A name is looked at once a batch, whichever watches' paths run through
    /// it: a batch's looks are microseconds apart, so the one answer is each watch's.
    ///
    /// An absence that stops the path of a watch that holds its anchor is the anchor slot's departure
    /// too, told as its note is ([`Self::depart`]), where a refusal says nothing of what the name
    /// holds and is this watch's alone.
    ///
    /// A send outlives the state it was made in, so each set is read for the one its watches were
    /// sent in, and a watch an answer has moved since looks at nothing there: one held since it was
    /// sent down for its anchor, and one whose anchor was lost since its hold was put in doubt, which
    /// rests on the finding that lost it.
    ///
    /// Before either, each watch an operator has look again ([`Step::looks`]) looks down its path
    /// to say whether the disk answers for it at all. Where it does the watch is told so
    /// ([`WatchState::on_look_again`]), and looks in the next batch as any other, once what it asks
    /// for is answered; where it does not, the watch is left as it is.
    ///
    /// The round runs a batch only where no ask is left ([`Self::answer_watches`]): every look
    /// follows every bind asked before it, and what a batch claims is asked after it.
    pub(crate) fn descend(&mut self, watcher: &mut impl Watcher, step: &mut Step) {
        // Each taken before the first look: a watch this batch sends down looks in the next, once
        // what the batch claims is bound.
        let looks = std::mem::take(&mut step.looks);
        let doubts = std::mem::take(&mut step.doubts);
        let descents = std::mem::take(&mut step.descents);
        let mut seen = BTreeMap::new();
        for id in looks {
            let Some(watch) = self.watches.get(id) else {
                continue;
            };
            let stopped = self.look_down(watch.seat.anchor, watcher, &mut seen);
            // Nothing says that the path moved, so a refusal is no reason to give anything up. An
            // ask goes by the same path: refused too, it would take the anchor from a watch that
            // runs, and from one that waits the directory it hears.
            if stopped.is_none_or(|finding| !finding.is_refusal()) {
                self.lend(id, step, WatchState::on_look_again);
            }
        }
        for id in doubts {
            let Some(watch) = self.watches.get(id).filter(|watch| watch.state.holds_anchor())
            else {
                continue;
            };
            let anchor = watch.seat.anchor;
            let stopped = self.look_down(anchor, watcher, &mut seen);
            // Unbound before the anchor's claim goes, as its own note does.
            if stopped.is_some_and(|finding| !finding.is_refusal()) {
                self.depart(anchor, step);
            }
            self.lend(id, step, |state, turn| state.on_look(stopped, turn));
        }
        for id in descents {
            let Some(watch) = self.watches.get(id).filter(|watch| !watch.state.holds_anchor())
            else {
                continue;
            };
            let stopped = self.look_down(watch.seat.anchor, watcher, &mut seen);
            self.lend(id, step, |state, turn| state.on_look(stopped, turn));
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
        // No other slot of its path can be gone, a live slot's ancestors being live. One the Tree
        // lost has none, and would pass for `/`, whose path nothing stops.
        debug_assert!(
            self.tree.get(anchor).is_some(),
            "look_down: the anchor's slot is gone (anchor = {anchor:?})",
        );
        let mut look = |name: ResourceId| {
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
}
