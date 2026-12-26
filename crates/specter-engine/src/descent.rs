//! The looks a step's watches take down their paths, a batch at a time, each told what its own met.
//!
//! A watch looks down its path from `/`, a name at a time, by the watcher the step's round is lent
//! ([`Engine::descend`]): nothing is bound on the way, so no directory it passes is refused, spends
//! a descriptor or raises a note. What the watch then does is its turn's: claims its anchor, asks
//! for it again, loses it, or waits where its path stopped ([`crate::watch::WatchState::on_look`]).
//!
//! An attach, a loss, a refusal lifted, a directory gone above the watch, an overflow, a hold in
//! doubt and, where the disk answers for the path, a word to look again ([`crate::Input::LookAgain`])
//! all run that one procedure, and differ in what the watch has seen of its path, or holds, when it
//! starts. It converges from wherever the watch stands, so nothing of a look is kept between steps:
//! only where the watch stands ([`crate::watch::WatchState::prefix`]), what it came to rest on
//! ([`DescentFinding`]) and whether it has seen its path incomplete
//! ([`specter_core::DescentWitness`]).

use crate::Engine;
use crate::step::Step;
use crate::watch::DescentFinding;
use smallvec::SmallVec;
use specter_core::{EntryKind, LookOutcome, ResourceId, ResourceKind, Watcher};
use std::collections::BTreeMap;

impl Engine {
    /// One batch: each living watch `step` sends down its path looks down it ([`Self::look_down`]),
    /// and is told what stopped it there. The batch takes them by why they look:
    ///
    /// 1. With nothing said of the path ([`Step::looks`]), to say whether the disk answers for it.
    ///    Where it does the watch looks in the next batch too, as one of the two below, once what
    ///    it then asks for is answered ([`crate::watch::WatchState::on_look_again`]).
    /// 2. In doubt that it still holds its anchor ([`Step::doubts`]), to say whether it does. An
    ///    absence that stops its path is the anchor slot's departure too, told as its note is
    ///    ([`Self::depart`]), where a refusal says nothing of what the name holds and is this watch's
    ///    alone.
    /// 3. For its anchor, which it does not hold ([`Step::descents`]).
    ///
    /// A send outlives the state it was made in, so the last two are each read for the state their
    /// watches were sent in, and a watch an answer has moved since looks at nothing there: one whose
    /// anchor was lost since its hold was put in doubt, which rests on the finding that lost it,
    /// and one held since it was sent down for its anchor.
    ///
    /// A name is looked at once a batch, whichever watches' paths run through it: a batch's looks
    /// are microseconds apart, so the one answer is each watch's.
    ///
    /// The round runs a batch only where no ask is left ([`Self::answer_watches`]): every look
    /// follows every bind asked before it, and what a batch asks for is put after it.
    pub(crate) fn descend(&mut self, watcher: &mut impl Watcher, step: &mut Step) {
        // Each taken before the first look: a watch this batch sends down looks in the next, once
        // what the batch asks for is answered.
        let looks = std::mem::take(&mut step.looks);
        let doubts = std::mem::take(&mut step.doubts);
        let descents = std::mem::take(&mut step.descents);
        let mut seen = BTreeMap::new();
        for id in looks {
            let Some(watch) = self.watches.get(id) else {
                continue;
            };
            let stopped = self.look_down(watch.seat.anchor, watcher, &mut seen);
            self.lend(id, step, |state, turn| state.on_look_again(stopped, turn));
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
