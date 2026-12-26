//! A slot's watch: the claims that ask for it, the answer each ask brings, and what became of it,
//! told to each claim there by its role.
//!
//! A claim's arrival or release, an overflow, a path in doubt, and a hold in doubt found whole owe
//! the sensor a word of the slot where the Tree's edge says so ([`Tree::claim`], [`Tree::release`],
//! [`Tree::reask`]), and what the kernel says of it moves it: an answer binds it ([`Tree::bind`]),
//! and a departure or a refusal unbinds it ([`Tree::depart`], [`Tree::refuse`]). A step's asks are
//! the slots it owes a word on, each beside the claims that asked: the step's round puts each to
//! the watcher the engine is lent once, as the Tree holds the slot at its turn, and handles its
//! answer where it is put; where no ask is left, the watches the step sent down their paths look, a
//! batch at a time ([`Engine::answer_watches`]). Nothing at the name is the slot's departure, not a
//! failure; a failure routes one way, whatever the install met; and a watch that binds answers with
//! the stat taken once its registration stood, which the engine compares with the views the
//! registration cannot vouch for. A watch that stood vouches for every change after it was
//! registered, so what it cannot vouch for is a read taken before: the view of a claim that read
//! its entry first and has just asked, and — where the registration is new, or stood through a
//! refusal of the slot's last ask — every view on the slot, and every read in flight there, which
//! may have read the object the registration left.
//!
//! What became of the watch is one word ([`SlotNews`]), written on the Tree and then told to each
//! claim there ([`Engine::tell`]). The engine says who hears it, and in what order; what a watch
//! does with it is the watch's, by what its claim is for: its anchor
//! ([`crate::watch::WatchState::on_anchor_news`]), the directory of its path it stands on
//! ([`crate::watch::WatchState::on_prefix_news`]), or an entry of its view
//! ([`crate::watch::WatchState::on_entry_news`]).

use crate::Engine;
use crate::step::Step;
use crate::tree::{ClaimKey, Resource, Tree};
use crate::watch::{HeldAnchor, NoteOrigin};
use smallvec::SmallVec;
use specter_core::{
    ClassSet, Diagnostic, EntryStat, ResourceId, WatchFailure, WatchId, WatchOutcome, Watcher,
};

/// `key` claims `resource`'s watch with `mask`, in place of what it claimed there before, and the
/// sensor is owed a word of the slot, `key` among the claims that asked, where [`Tree::claim`] says
/// so.
pub(crate) fn claim_watch(
    tree: &mut Tree, resource: ResourceId, key: ClaimKey, mask: ClassSet, step: &mut Step,
) {
    if tree.claim(resource, key, mask) {
        let askers = step.asks.entry(resource).or_default();
        if !askers.contains(&key) {
            askers.push(key);
        }
    }
}

/// `key` lets go of `resource`'s watch, and the sensor is owed a word of the slot where
/// [`Tree::release`] says so: the watch let go where no claim is left, or asked for again with the
/// narrowed union. A claim that asked stays among those that did: who an answer is told to is read
/// off the slot as it comes ([`Engine::tell`]). The slot stays: what else holds it is the Tree's to
/// weigh ([`Tree::try_reap`]), where a holder lets go of it.
pub(crate) fn release_watch(tree: &mut Tree, resource: ResourceId, key: ClaimKey, step: &mut Step) {
    if tree.release(resource, key) {
        step.asks.entry(resource).or_default();
    }
}

/// What `resource`'s watch said is in doubt — an overflow lost some of it, or a watch is in doubt
/// of its path, which ends there or leads through it — and the sensor is owed a word of the slot
/// again, by no claim, where [`Tree::reask`] says so.
pub(crate) fn reask_watch(tree: &mut Tree, resource: ResourceId, step: &mut Step) {
    if tree.reask(resource) {
        step.asks.entry(resource).or_default();
    }
}

/// What became of a slot's watch, as each claim on the slot is told it ([`Engine::tell`]): an ask's
/// answer, or a departure, which the Tree holds already.
///
/// A change of the object the watch is on is none: it moves neither the slot nor what a watch holds
/// by its claim there. The watches whose trees cover the slot are told the event itself, and which
/// others look again is read ([`Engine::reobserve`]).
#[derive(Clone, Copy, Debug)]
pub(crate) enum SlotNews {
    /// The watch stood on the object the name holds, found so. To a claim that awaited it the
    /// registration is new.
    Kept(EntryStat),
    /// The watch is on that object by a registration that vouches for no look and no read before
    /// it: one placed anew, or one kept at a slot held refused, which heard until now what the claims
    /// before that refusal asked for.
    Placed(EntryStat),
    /// The ask found nothing at the name, or another object than the one it registered: an
    /// observation taken as the ask was put, which a watch rests on as on a look's.
    Vanished,
    /// The sensor refused the ask.
    Refused(WatchFailure),
    /// The object the watch was on left the name, as a note says, or a look: one object left one
    /// name, at some instant past, and nothing is said of what the name holds now.
    Departed,
}

impl Engine {
    /// The claims on `resource`, by their keys: who its news is told to, read before any of them
    /// acts on it, since a claim that goes changes the map and moves its holder out of the state
    /// that holds it. They come in the keys' order, an anchor's before a prefix's: where one answer
    /// holds an anchor and moves another watch's stand off the anchor's directory, the hold claims
    /// that directory first and stands on the watch still there, and the move's release asks nothing.
    ///
    /// A claim that outlives its watch is the breach of the removal that left it, loud in a debug
    /// build; in a release one it is told nothing.
    fn claims(&self, resource: ResourceId) -> SmallVec<[ClaimKey; 4]> {
        let claims: SmallVec<[ClaimKey; 4]> =
            self.tree.get(resource).map_or_default(|r| r.claims().keys().copied().collect());
        debug_assert!(
            claims.iter().all(|claim| self.watches.get(claim.holder()).is_some()),
            "a claim outlives its watch: {claims:?} at {resource:?}",
        );
        claims
    }

    /// The watches anchored at `resource` that hold no anchor and no claim there: each waits
    /// elsewhere, or nowhere.
    fn anchored_without_claim(&self, resource: ResourceId) -> impl Iterator<Item = WatchId> + '_ {
        let claims = self.tree.get(resource).map(Resource::claims);
        self.watches.anchored_at(&self.tree, resource).filter_map(move |(id, watch)| {
            (!watch.state.holds_anchor()
                && !claims.is_some_and(|c| c.contains_key(&ClaimKey::Anchor(id))))
            .then_some(id)
        })
    }

    /// A slot's watch said something of its object other than its departure — its listing moved, or
    /// what an anchor's name holds did: each watch that stands there without its anchor, and each
    /// anchored there without it, looks down its path again.
    ///
    /// A watch that holds its anchor looks down its path to say whether it still does
    /// ([`Self::descend`]) where the listing is its one word of that. While the anchor's slot is
    /// bound that is the going of a directory between, heard by a watch that stands above the
    /// anchor's own: of the anchor's going its own watch says. While the slot is unbound it is the
    /// anchor's return, wherever the watch stands, for as long as the run that keeps it held is
    /// awaited: the read after that run says what the name holds. A hold no run kept is in doubt
    /// already, by the departure the same drain told.
    pub(crate) fn reobserve(&self, resource: ResourceId, step: &mut Step) {
        step.descents.extend(self.anchored_without_claim(resource));
        for claim in self.claims(resource) {
            match claim {
                ClaimKey::Prefix(id) => {
                    let Some(watch) = self.watches.get(id) else {
                        continue;
                    };
                    let anchor = watch.seat.anchor;
                    if !watch.state.holds_anchor() {
                        step.descents.insert(id);
                    } else if self.tree.is_bound(anchor) {
                        if self.tree.parent(anchor) != Some(resource) {
                            step.doubts.insert(id);
                        }
                    } else if watch.state.held().is_some_and(HeldAnchor::awaits_run) {
                        // The read after the run puts the hold in doubt as it answers. Asked for
                        // before that, the anchor would be compared with the tree the run was decided
                        // on, and the command's own writes run on.
                        step.doubts.insert(id);
                    }
                }
                // The note's dispatch tells them, to the watches that cover the slot.
                ClaimKey::Anchor(_) | ClaimKey::Descendant(_) => {}
            }
        }
    }

    /// The object at `resource` left its name — a note said so, or a look found a held anchor's path
    /// stopped short of it ([`Self::descend`]): the slot is unbound ([`Tree::depart`]), and each
    /// claim there is told it departed ([`SlotNews::Departed`]), once, until an answer binds the
    /// slot again. Each watch anchored there with no claim looks down its path again: the name may
    /// hold its anchor now.
    ///
    /// Neither sayer meets a claim that awaits its answer: a step's notes are told before its round,
    /// and a batch of looks starts with none, its doubts claiming only directories their looks found,
    /// before any anchor is claimed.
    pub(crate) fn depart(&mut self, resource: ResourceId, step: &mut Step) {
        if self.tree.depart(resource) {
            step.descents.extend(self.anchored_without_claim(resource));
            self.tell(resource, SlotNews::Departed, &[], step);
        }
    }

    /// Put each slot `step` owes the sensor a word on to `watcher`, and handle its answer; then,
    /// where none is owed, have the watches `step` sends down their paths look, a batch
    /// ([`Self::descend`]): those an operator has look again, those that say whether they still hold
    /// their anchor, and those that look for it; until none is left. The least slot owed is always
    /// next, one an answer has just owed among them, and is put once however many edges owed it, as
    /// the Tree holds it then: its watch asked for its union where a claim holds it, let go where
    /// none does. A batch runs only where no ask is left, so every look follows every bind asked
    /// before it, and no claim awaits an answer as a batch starts.
    ///
    /// It ends. Between two batches the asks drain: an answer owes a word only by letting a claim
    /// go, which removes one of the claims that exist, or by a climb, a directory toward `/`. No
    /// answer that finds nothing or refuses sends a watch without its anchor down its path: it rests
    /// on the answer ([`Self::on_watch_outcome`]). So over a disk that stands still a watch takes
    /// one descent, one more after the bind of the directory it comes to wait in, one more for each
    /// directory a climb binds above an absence or a refusal an ask met, and one more where another
    /// claim's ask binds its anchor's slot anew ([`SlotNews::Placed`]); a further one needs the disk
    /// to move between a bind and the look after it, or the sensor to refuse what it bound and bind
    /// it again. A hold is put in doubt inside a round by a claim its watch stood on going, once a
    /// claim, by a watch placed anew on the directory it stands on, once a slot on a disk that stands
    /// still, by its anchor's slot departing, told once until an answer binds that slot again, or
    /// by an operator's look, which a step takes once and nothing in a round sends. Its look then
    /// owes two asks at most, its anchor's and its stand's, whose answers hold the anchor, lose it,
    /// or wait for its run's end, and none puts the hold in doubt again. No answer commits a view
    /// or fires. The loop asserts, in debug builds, a bound a spin reaches: the slots owed as the
    /// round starts, whatever the step reaped, and two asks of every slot for every watch, between
    /// two batches; and as many batches. A writer that moves a watched path under its looks that
    /// many times inside one step reaches it too.
    pub(crate) fn answer_watches(&mut self, watcher: &mut impl Watcher, step: &mut Step) {
        let bound = step.asks.len() + 2 * (self.tree.len() + 1) * (self.watches.len() + 1);
        let (mut asked, mut batches) = (0, 0);
        loop {
            if let Some((id, askers)) = step.asks.pop_first() {
                asked += 1;
                debug_assert!(asked <= bound, "the answers keep asking: {asked} asks");
                match self.tree.get(id).filter(|resource| resource.is_claimed()) {
                    Some(resource) => {
                        let outcome = watcher.watch(id, resource.path(), resource.events_union());
                        self.on_watch_outcome(id, &askers, outcome, step);
                    }
                    None => watcher.unwatch(id),
                }
            } else if step.looks.is_empty() && step.doubts.is_empty() && step.descents.is_empty() {
                break;
            } else {
                batches += 1;
                debug_assert!(batches <= bound, "the descents keep looking: {batches} batches");
                asked = 0;
                self.descend(watcher, step);
            }
        }
    }

    /// What `outcome`, the answer to `resource`'s watch that `askers` asked for, says became of it:
    /// written on the slot, and told to each claim there ([`Self::tell`]).
    ///
    /// A watch anchored there with no claim waits elsewhere, and looks down its path again where
    /// the slot's watch is placed anew: the name may hold its anchor now. By an answer that finds
    /// nothing there, or refuses, no watch without its anchor is sent down: one sent would look again
    /// at a name its look and its bind disagree on, without end, and two anchored at that name would
    /// send each other down. So where another object took the name as the ask was put, a watch may
    /// rest a step on a name that is not empty, the directory above owing the note that sends it
    /// down; and a name whose look and bind disagree for good is said to be awaited while the disk
    /// holds it.
    fn on_watch_outcome(
        &mut self, resource: ResourceId, askers: &[ClaimKey], outcome: WatchOutcome,
        step: &mut Step,
    ) {
        let news = match outcome {
            WatchOutcome::Kept(bound) if self.tree.refusal(resource).is_none() => {
                self.tree.bind(resource, bound.kind());
                SlotNews::Kept(bound)
            }
            WatchOutcome::Kept(bound) | WatchOutcome::Placed(bound) => {
                self.tree.bind(resource, bound.kind());
                step.descents.extend(self.anchored_without_claim(resource));
                SlotNews::Placed(bound)
            }
            WatchOutcome::Vanished => {
                self.tree.depart(resource);
                SlotNews::Vanished
            }
            WatchOutcome::Failed(failure) => {
                // Said where it is news to the slot. A watch that rests on the refusal asks again
                // at each change of the directory it stands on, which is how a replaced directory
                // or a repaired file is found, and a refusal that only repeats says nothing.
                if self.tree.refuse(resource, failure)
                    && let Some(path) = self.tree.path_of(resource)
                {
                    step.say(Diagnostic::KernelWatchRefused { path: path.into(), failure });
                }
                SlotNews::Refused(failure)
            }
        };
        self.tell(resource, news, askers, step);
    }

    /// Each claim on `resource` is told `news` in a turn of its holder's, by its role, beside who
    /// says it: its own ask, where it is among `askers`, or whoever led the step there
    /// ([`Step::origin`]). The Tree holds the news already, so a claim that goes reads the slot as
    /// the news left it: its release asks no narrowed union of a watch that was refused, or at a
    /// name that holds nothing.
    fn tell(&mut self, resource: ResourceId, news: SlotNews, askers: &[ClaimKey], step: &mut Step) {
        for claim in self.claims(resource) {
            let origin = if askers.contains(&claim) { NoteOrigin::Own } else { step.origin };
            self.lend(claim.holder(), step, |state, turn| match claim {
                ClaimKey::Anchor(_) => state.on_anchor_news(news, origin, turn),
                ClaimKey::Prefix(_) => state.on_prefix_news(resource, news, turn),
                ClaimKey::Descendant(_) => state.on_entry_news(resource, news, origin, turn),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{claim_watch, release_watch};
    use crate::Engine;
    use crate::input::Input;
    use crate::step::Step;
    use crate::testkit::{DEFAULT_EVENTS, Harness, PRESSURE, anchor_request, asks};
    use crate::tree::{ClaimKey, Resource, Tree};
    use smallvec::smallvec;
    use specter_core::{
        ClassSet, ResourceId, StateLabel, WatchId, WatchOutcome, WatchRequest, WatcherEvent,
    };
    use std::collections::BTreeMap;
    use std::time::Instant;

    /// A Tree holding `/anchor`, which no claim holds yet.
    fn fresh() -> (Tree, ResourceId) {
        let mut tree = Tree::default();
        let fs_root = tree.ensure_root();
        let anchor = tree.ensure_child(fs_root, "anchor").expect("a live /");
        (tree, anchor)
    }

    /// A claim the Tree owes an ask owes its slot a word, the claim among those that asked, once
    /// however often it asks before the slot's turn: here again, for another class. The round puts
    /// the slot's union then.
    #[test]
    fn claim_watch_asks_by_its_key() {
        let (mut tree, resource) = fresh();
        let mut step = Step::new(Instant::now());
        let key = ClaimKey::Anchor(WatchId::default());
        claim_watch(&mut tree, resource, key, ClassSet::CONTENT, &mut step);
        claim_watch(&mut tree, resource, key, ClassSet::METADATA, &mut step);
        assert_eq!(step.asks, BTreeMap::from([(resource, smallvec![key])]));
        assert_eq!(asks(&tree, &step), [(resource, Some(ClassSet::METADATA))]);
    }

    /// A release that narrows the union owes its slot a word, by no claim; so does the last one,
    /// which the round puts as a let-go.
    #[test]
    fn release_watch_asks_for_a_narrowed_union_and_lets_the_last_claim_go() {
        let (mut tree, resource) = fresh();
        let mut step = Step::new(Instant::now());
        let watch = WatchId::default();
        let (anchor, prefix) = (ClaimKey::Anchor(watch), ClaimKey::Prefix(watch));
        claim_watch(&mut tree, resource, anchor, ClassSet::CONTENT, &mut step);
        claim_watch(&mut tree, resource, prefix, ClassSet::METADATA, &mut step);
        step.asks.clear();

        release_watch(&mut tree, resource, anchor, &mut step);
        assert_eq!(step.asks, BTreeMap::from([(resource, smallvec![])]));
        assert_eq!(asks(&tree, &step), [(resource, Some(ClassSet::METADATA))]);
        step.asks.clear();

        release_watch(&mut tree, resource, prefix, &mut step);
        assert_eq!(asks(&tree, &step), [(resource, None)]);
        assert_eq!(tree.get(resource).map(Resource::is_claimed), Some(false), "the slot stays");
    }

    /// The round where no test of the edge reads it: under a watcher of its own whose disk moves as
    /// a watch is put, which no stated disk does, the round ends, each watch resting on the absence
    /// a bind finds however often the disk moves; and a read an answer cancels in the step that would
    /// send it never leaves, which the step's probe ops alone show.
    mod round {
        use super::*;
        use crate::ProbeOp;
        use crate::testkit::{DiskWatcher, watches};
        use specter_core::{LookOutcome, LossyPath, StateAccount, Watcher};
        use std::path::Path;
        use std::sync::Arc;
        use std::time::Instant;

        /// A watcher whose disk loses `dir` as a watch is put there and holds it again before the
        /// next look, `moves` times: a writer that removes and makes a directory under the round,
        /// or, moved without end, a name whose look and bind disagree for good.
        struct Moving {
            watcher: DiskWatcher,
            dir: String,
            moves: usize,
        }

        impl Watcher for Moving {
            fn watch(
                &mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet,
            ) -> WatchOutcome {
                if self.moves == 0 || **path != *Path::new(&self.dir) {
                    return self.watcher.watch(resource, path, events);
                }
                self.moves -= 1;
                self.watcher.disk_mut().remove(&self.dir);
                let outcome = self.watcher.watch(resource, path, events);
                self.watcher.disk_mut().create(&format!("{}/", self.dir));
                outcome
            }

            fn unwatch(&mut self, resource: ResourceId) {
                self.watcher.unwatch(resource);
            }

            fn look(&mut self, path: &Path) -> LookOutcome {
                self.watcher.look(path)
            }
        }

        /// A watch that waits for `name` under `dir`.
        fn waiting(name: &str, dir: &str) -> StateAccount {
            let under = LossyPath::from(Path::new(dir));
            StateAccount::Pending { awaits: name.into(), under, unwatchable: None }
        }

        /// A directory a watch would wait in is gone at each of `moves` asks and there again at the
        /// look after: the watch rests on the absence an ask there finds, standing on the directory
        /// above, so it asks three times at most, and looks down its path twice, a look a name, or
        /// three times where one move leaves the directory there at the third ask. From two moves
        /// on it waits for the directory under its parent, where a kernel's note of the move would
        /// send it down.
        #[test]
        fn a_directory_moved_under_its_bind_costs_three_asks_at_most() {
            for depth in 1..=6 {
                // `depth` directories, each named `d`.
                let dir = "/d".repeat(depth);
                let parent = if depth == 1 { "/".to_owned() } else { "/d".repeat(depth - 1) };
                for moves in 0..=8 {
                    let mut watcher =
                        Moving { watcher: DiskWatcher::new([]), dir: dir.clone(), moves };
                    for level in 1..=depth {
                        watcher.watcher.disk_mut().create(&format!("{}/", "/d".repeat(level)));
                    }
                    let mut engine = Engine::new();
                    let wanted = watches([anchor_request("a", &format!("{dir}/a"))]);
                    let now = Instant::now();

                    let _ = engine.step(wanted, now, &mut watcher);

                    let (looks, asks) = (watcher.watcher.looks(), watcher.watcher.asks());
                    let (batches, asked, rests) = match moves {
                        0 => (2, 1, waiting("a", &dir)),
                        1 => (3, 3, waiting("a", &dir)),
                        _ => (2, 3, waiting("d", &parent)),
                    };
                    assert_eq!(looks.len(), batches * (depth + 1), "depth {depth}, {moves} moves");
                    assert_eq!(asks.len(), asked, "depth {depth}, {moves} moves: {asks:?}");
                    let state = engine.watch("a").expect("attached").state(now);
                    assert_eq!(state, rests, "depth {depth}, {moves} moves");
                }
            }
        }

        /// Two watches at one name whose bind never finds it, attached a step apart, each rest on
        /// the absence its own ask finds. The first looks down its path twice and asks three times,
        /// its anchor's watch before and after its directory's; the second looks once and asks once,
        /// standing by the first's directory, and its answer tells the first nothing.
        #[test]
        fn two_watches_at_a_name_its_bind_never_finds_each_rest_on_their_own_ask() {
            let mut watcher = Moving {
                watcher: DiskWatcher::new(["/w/a/"]),
                dir: "/w/a".into(),
                moves: usize::MAX,
            };
            let mut engine = Engine::new();
            let now = Instant::now();
            let first = anchor_request("p", "/w/a");
            let _ = engine.step(watches([first.clone()]), now, &mut watcher);
            assert_eq!(watcher.watcher.looks(), ["/w", "/w/a", "/w", "/w/a"]);
            assert_eq!(watcher.watcher.asks(), ["/w/a", "/w", "/w/a"]);
            let (looked, asked) = (watcher.watcher.looks().len(), watcher.watcher.asks().len());

            let _ = engine.step(watches([first, anchor_request("q", "/w/a")]), now, &mut watcher);

            assert_eq!(watcher.watcher.looks()[looked..], ["/w", "/w/a"]);
            assert_eq!(watcher.watcher.asks()[asked..], ["/w/a"]);
            for name in ["p", "q"] {
                let state = engine.watch(name).expect("attached").state(now);
                assert_eq!(state, waiting("a", "/w"), "{name}");
            }
        }

        /// A held anchor asked for again at an overflow, its bind never finding it again: the answer
        /// is the anchor's loss, on which the watch rests, in the overflow's step, whatever a look
        /// would find at the name.
        #[test]
        fn a_held_anchor_its_bind_never_finds_again_rests_in_the_step() {
            let mut watcher =
                Moving { watcher: DiskWatcher::new(["/w/a/"]), dir: "/w/a".into(), moves: 0 };
            let mut engine = Engine::new();
            let now = Instant::now();
            let _ = engine.step(watches([anchor_request("a", "/w/a")]), now, &mut watcher);
            assert_eq!(engine.watch("a").expect("attached").label(), StateLabel::Verifying);
            watcher.moves = usize::MAX;
            let asked = watcher.watcher.asks().len();

            let overflow = Input::WatcherEvents(vec![WatcherEvent::Overflow]);
            let _ = engine.step(overflow, now, &mut watcher);

            assert_eq!(watcher.watcher.asks()[asked..], ["/w", "/w/a"]);
            assert_eq!(engine.watch("a").expect("attached").state(now), waiting("a", "/w"));
        }

        /// A held anchor asked for again as its walk is sent, and refused: the walk never leaves.
        /// An overflow reseeds the watch at rest and asks for its anchor's watch again in one step;
        /// the round takes in what the refusal does, which loses the anchor and cancels the walk in
        /// its place.
        #[test]
        fn a_held_anchor_refused_as_its_walk_is_sent_never_sends_it() {
            let mut harness = Harness::new(["/w/a/"]);
            harness.attach(WatchRequest { events: DEFAULT_EVENTS, ..anchor_request("a", "/w/a") });
            harness.read("a");
            harness.refuse_next("/w/a", PRESSURE);
            let watch = harness.watch("a").id();

            let overflowed = harness.overflow();

            assert!(
                matches!(overflowed.probe_ops.get(&watch), Some(ProbeOp::Cancel { .. })),
                "a cancel leaves in place of the reseed's walk",
            );
            assert_eq!(harness.watch("a").label(), StateLabel::Parked);
        }
    }
}
