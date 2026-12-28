//! A slot's watch: the claims that ask for it, the answer each ask brings, and what those claims
//! are told: what the watch says of its object, and what became of it.
//!
//! The sensor is owed a word of a slot where the Tree's edge says so: as a claim comes or goes, or
//! what the slot's watch said is in doubt ([`crate::tree::Tree::claim`],
//! [`crate::tree::Tree::release`], [`crate::tree::Tree::reask`]). What the kernel says of the slot
//! moves it: an answer binds it ([`crate::tree::Tree::bind`]), and a departure or a refusal unbinds
//! it ([`crate::tree::Tree::depart`], [`crate::tree::Tree::refuse`]). A step's asks are the slots
//! it owes a word on, each beside the claims that asked: the step's round puts each to the watcher
//! the engine is lent once, as the Tree holds the slot at its turn, and handles its answer where it
//! is put; where no ask is left, the watches the step sent down their paths look, a batch at a time
//! ([`Engine::answer_watches`]). Nothing at the name is the slot's departure, not a failure; a
//! failure routes one way, whatever the install met; and a watch that binds answers with the stat
//! taken once its registration stood, which the engine compares with the views the registration
//! cannot vouch for. A watch that stood vouches for every change after it was registered, so what
//! it cannot vouch for is a read taken before: the view of a claim that read its entry first and
//! has just asked, and — where the registration is new, or stood through a refusal of the slot's
//! last ask — every view on the slot, and every read in flight there, which may have read the object
//! the registration left.
//!
//! The claims on a slot are told three things, each by a function of its own, and no other watch is
//! told any: a change of the object there, to each claim that asked for it ([`Engine::tell_change`]);
//! that the object left its name, by each claim's role ([`Engine::depart`]); and what an ask's answer
//! says became of the slot's watch, to every claim ([`Engine::tell_news`]). The engine says who
//! hears, and in what order; what a watch does with it is the watch's.

use crate::Engine;
use crate::step::Step;
use crate::tree::{ClaimKey, Resource};
use crate::watch::NoteOrigin;
use smallvec::SmallVec;
use specter_core::{
    ClassSet, Departure, Diagnostic, EntryStat, FsEvent, Line, ResourceId, WatchFailure, WatchId,
    WatchOutcome, Watcher,
};
use std::collections::BTreeMap;

/// What an ask's answer says became of a slot's watch, as each claim on the slot is told it
/// ([`Engine::tell_news`]).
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
}

impl Engine {
    /// The claims on `resource`, each with its mask: who is told of its kernel watch, read before
    /// any of them acts on what it is told, since a claim that goes changes the map and moves its
    /// holder out of the state that holds it. They come in the keys' order, an anchor's before a
    /// prefix's: where one answer holds an anchor and moves another watch's stand off the anchor's
    /// directory, the hold claims that directory first and stands by the kernel watch still there,
    /// and the move's release asks nothing.
    ///
    /// A claim that outlives its watch is the breach of the removal that left it, loud in a debug
    /// build; in a release one it is told nothing.
    fn claims(&self, resource: ResourceId) -> SmallVec<[(ClaimKey, ClassSet); 4]> {
        let claims: SmallVec<[(ClaimKey, ClassSet); 4]> =
            self.tree.get(resource).map_or_default(|slot| {
                slot.claims().iter().map(|(&claim, &mask)| (claim, mask)).collect()
            });
        debug_assert!(
            claims.iter().all(|(claim, _)| self.watches.get(claim.holder()).is_some()),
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

    /// The object at `resource` changed in `classes`, as its kernel watch says: each claim there is
    /// told of those it asked for, since the one watch is asked for what every claim wants.
    pub(crate) fn tell_change(&mut self, resource: ResourceId, classes: ClassSet, step: &mut Step) {
        for (claim, mask) in self.claims(resource) {
            let Some(event) = FsEvent::changed(classes & mask) else {
                continue;
            };
            self.lend(claim.holder(), step, |state, turn| match claim {
                ClaimKey::Anchor(_) | ClaimKey::Entry(_) => state.on_event(resource, event, turn),
                ClaimKey::Prefix(_) => state.on_prefix_event(turn),
            });
        }
    }

    /// The object at `resource` left its name. Its kernel watch says so, `departure` being how; or,
    /// where that is `None`, a look does, which found a held anchor's path stopped short of it
    /// ([`Self::descend`]). The slot is unbound ([`crate::tree::Tree::depart`]), and each claim there
    /// is told by its role:
    ///
    /// - One on its holder's path, at its anchor or where it stands, once, until an answer says
    ///   otherwise. Told each time, the watch would look down its path at the departure of an object
    ///   that had left its name already, and run on what its own command had put there since.
    /// - An entry's, each time its kernel watch says so, unless it asked for a file's attributes
    ///   alone, which a departure is none of. What an ask finds of the name first may be folded into
    ///   a run, and the event is not ([`NoteOrigin`]). A look tells it nothing: that is another
    ///   watch's, down its own path, and a watch hears of its entries what it would alone.
    ///
    /// Neither sayer meets a claim that awaits its answer, so an anchor's here is a held anchor's:
    /// a step's events are told before its round, and a batch of looks starts with none, its doubts
    /// claiming only directories their looks found, before any anchor is claimed.
    pub(crate) fn depart(
        &mut self, resource: ResourceId, departure: Option<Departure>, step: &mut Step,
    ) {
        let is_news = self.tree.depart(resource);
        for (claim, mask) in self.claims(resource) {
            match (claim, departure) {
                (ClaimKey::Anchor(watch) | ClaimKey::Prefix(watch), _) if is_news => {
                    self.lend(watch, step, |state, turn| state.on_path_departure(resource, turn));
                }
                (ClaimKey::Entry(watch), Some(departure)) if mask != ClassSet::METADATA => {
                    self.lend(watch, step, |state, turn| {
                        state.on_event(resource, FsEvent::Gone(departure), turn);
                    });
                }
                (ClaimKey::Anchor(_) | ClaimKey::Prefix(_) | ClaimKey::Entry(_), _) => {}
            }
        }
    }

    /// The round of `step`: each slot it owes the sensor a word on is put to `watcher`, and its
    /// answer handled; then, where none is owed, the watches it sends down their paths look, a batch
    /// ([`Self::descend`]); until neither is left. A slot is put once however many edges owed it,
    /// as the Tree holds it then: its kernel watch asked for its union where a claim holds it, let
    /// go where none does. A batch runs only where no ask is left, so every look follows every bind
    /// asked before it, and no claim awaits an answer as a batch starts.
    ///
    /// The watcher may have less room than a step asks for, and says so by a refusal alone: on Linux
    /// the limit is the user's, whose other programs spend it too. So what the round starts with
    /// goes by what a refusal would lose. What no claim holds is let go of first, for the room it
    /// leaves. A path refused loses its whole watch, and a directory every entry made in it: of these
    /// the least slot is always next, one an answer has just owed among them. A file that views list
    /// ([`Resource::is_claimed_as_file`]) loses what is written in it in place, which the next read
    /// finds: the files wait until none of those is left.
    pub(crate) fn answer_watches(&mut self, watcher: &mut impl Watcher, step: &mut Step) {
        // What a spin would reach: the slots owed as the round starts, whatever the step reaped,
        // and two asks of every slot for every watch, between two batches; and as many batches. A
        // writer that moves a watched path under its looks that many times inside one step reaches
        // it too.
        let bound = step.asks.len() + 2 * (self.tree.len() + 1) * (self.watches.len() + 1);
        let (mut asked, mut batches) = (0, 0);
        for (id, _) in
            step.asks.extract_if(.., |&id, _| !self.tree.get(id).is_some_and(Resource::is_claimed))
        {
            watcher.unwatch(id);
        }
        // A directory's ask stays among the step's: a watch that comes to stand there looks for it
        // ([`crate::watch::turn::Turn::is_ask_out`]). Where a view lists the name as a file still,
        // that watch's own claim owes the slot a word anew, the first there for a listing.
        let mut files: BTreeMap<_, _> = step
            .asks
            .extract_if(.., |&id, _| self.tree.get(id).is_some_and(Resource::is_claimed_as_file))
            .collect();
        // The loop ends. Between two batches the asks drain: an answer owes a word only by letting
        // a claim go, which removes one of the claims that exist, by a climb, a directory toward
        // `/`, or by an anchor found gone, of slots strictly below it
        // ([`crate::watch::WatchState::on_anchor_news`]): one owed without end would want one nearer
        // `/` owed so too. No answer that finds nothing or refuses sends a watch without its anchor
        // down its path: it rests on the answer ([`Self::on_watch_outcome`]). So over a disk that
        // stands still a watch takes one descent, one more after the bind of the directory it comes
        // to wait in, one more for each directory a climb binds above an absence or a refusal an
        // ask met, and one more where another claim's ask binds its anchor's slot anew
        // ([`SlotNews::Placed`]); a further one needs the disk to move between a bind and the look
        // after it, or the sensor to refuse what it bound and bind it again.
        //
        // A hold is put in doubt inside a round where a claim its watch stood by goes, once a claim;
        // where a kernel watch is placed anew on the directory it stands on, once a slot on a disk
        // that stands still; where its anchor's slot departs, told once until an answer binds that
        // slot again; or by a look the input sent, of which the round takes each once and sends none
        // ([`Step::looks`]). Its look then owes two asks at most, its anchor's and its stand's, whose
        // answers hold the anchor, lose it, or wait for its run's end, and none puts the hold in
        // doubt again. No answer commits a view or fires.
        loop {
            if let Some((id, mut askers)) = step.asks.pop_first().or_else(|| files.pop_first()) {
                // A file an answer owes a word on before its turn is put now, once, for each claim
                // that asked.
                askers.extend(files.remove(&id).into_iter().flatten());
                asked += 1;
                debug_assert!(asked <= bound, "the answers keep asking: {asked} asks");
                match self.tree.get(id).filter(|resource| resource.is_claimed()) {
                    Some(resource) => {
                        let outcome = watcher.watch(id, resource.path(), resource.events_union());
                        self.on_watch_outcome(id, outcome, &askers, step);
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

    /// What `outcome`, the answer to `resource`'s kernel watch that `askers` asked for, says became
    /// of it: written on the slot, and told to each claim there ([`Self::tell_news`]).
    ///
    /// A watch anchored there with no claim waits elsewhere, and looks down its path again where
    /// the kernel watch is placed anew: the name may hold its anchor now. By an answer that finds
    /// nothing there, or refuses, no watch without its anchor is sent down: one sent would look again
    /// at a name its look and its bind disagree on, without end, and two anchored at that name would
    /// send each other down. So where another object took the name as the ask was put, a watch may
    /// rest a step on a name that is not empty, the directory above owing the event that sends it
    /// down; and a name whose look and bind disagree for good is said to be awaited while the disk
    /// holds it.
    fn on_watch_outcome(
        &mut self, resource: ResourceId, outcome: WatchOutcome, askers: &[ClaimKey],
        step: &mut Step,
    ) {
        let news = match outcome {
            WatchOutcome::Kept(bound) if self.tree.refusal(resource).is_none() => {
                self.tree.bind(resource);
                SlotNews::Kept(bound)
            }
            WatchOutcome::Kept(bound) | WatchOutcome::Placed(bound) => {
                self.tree.bind(resource);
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
                    step.say(Line {
                        watch: None,
                        diagnostic: Diagnostic::KernelWatchRefused { path: path.into(), failure },
                    });
                }
                SlotNews::Refused(failure)
            }
        };
        self.tell_news(resource, news, askers, step);
    }

    /// Each claim on `resource` is told `news` in a turn of its holder's, by its role, beside who
    /// says it: its own ask, where it is among `askers`, or whoever led the step there
    /// ([`Step::origin`]). The Tree holds the news already, so a claim that goes reads the slot as
    /// the news left it: its release asks no narrowed union of a watch that was refused, or at a
    /// name that holds nothing.
    fn tell_news(
        &mut self, resource: ResourceId, news: SlotNews, askers: &[ClaimKey], step: &mut Step,
    ) {
        for (claim, _) in self.claims(resource) {
            let origin = if askers.contains(&claim) { NoteOrigin::Own } else { step.origin };
            self.lend(claim.holder(), step, |state, turn| match claim {
                ClaimKey::Anchor(_) => state.on_anchor_news(news, origin, turn),
                ClaimKey::Prefix(_) => state.on_prefix_news(resource, news, turn),
                ClaimKey::Entry(_) => state.on_entry_news(resource, news, origin, turn),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    /// The round where no test of the edge reads it: under a watcher of its own whose disk moves as
    /// a watch is put, which no stated disk does, the round ends, each watch resting on the absence
    /// a bind finds however often the disk moves; and a read an answer cancels in the step that would
    /// send it never leaves, which the step's probe ops alone show.
    mod round {
        use crate::input::Input;
        use crate::testkit::{DEFAULT_EVENTS, Harness, PRESSURE, anchor_request, moment, watches};
        use crate::{Engine, ProbeOp};
        use specter_core::testkit::DiskWatcher;
        use specter_core::{
            ClassSet, LookOutcome, LossyPath, ResourceId, StateAccount, StateLabel, WatchOutcome,
            WatchRequest, Watcher,
        };
        use std::path::Path;
        use std::sync::Arc;
        use std::time::Instant;

        /// A watcher whose disk moves `dir` as a watch is put there, `moves` times: a writer that
        /// removes a directory and makes it again under the round.
        struct Moving {
            watcher: DiskWatcher,
            dir: String,
            finds: Finds,
            moves: usize,
        }

        /// What a watch put at a moved directory finds there.
        #[derive(Clone, Copy)]
        enum Finds {
            /// Nothing: the directory is there again before the next look. Moved without end, it is
            /// a name whose look and bind disagree for good.
            Nothing,
            /// Another directory than the last one there.
            Another,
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
                let made = format!("{}/", self.dir);
                match self.finds {
                    Finds::Nothing => {
                        let outcome = self.watcher.watch(resource, path, events);
                        self.watcher.disk_mut().create(&made);
                        outcome
                    }
                    Finds::Another => {
                        self.watcher.disk_mut().create(&made);
                        self.watcher.watch(resource, path, events)
                    }
                }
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
                    let watcher = DiskWatcher::new([]);
                    let mut watcher =
                        Moving { watcher, dir: dir.clone(), finds: Finds::Nothing, moves };
                    for level in 1..=depth {
                        watcher.watcher.disk_mut().create(&format!("{}/", "/d".repeat(level)));
                    }
                    let mut engine = Engine::new();
                    let wanted = watches([anchor_request("a", &format!("{dir}/a"))]);
                    let now = Instant::now();

                    let _ = engine.step(wanted, moment(now), &mut watcher);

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
                finds: Finds::Nothing,
                moves: usize::MAX,
            };
            let mut engine = Engine::new();
            let now = Instant::now();
            let first = anchor_request("p", "/w/a");
            let _ = engine.step(watches([first.clone()]), moment(now), &mut watcher);
            assert_eq!(watcher.watcher.looks(), ["/w", "/w/a", "/w", "/w/a"]);
            assert_eq!(watcher.watcher.asks(), ["/w/a", "/w", "/w/a"]);
            let (looked, asked) = (watcher.watcher.looks().len(), watcher.watcher.asks().len());

            let _ = engine.step(
                watches([first, anchor_request("q", "/w/a")]),
                moment(now),
                &mut watcher,
            );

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
            let mut watcher = Moving {
                watcher: DiskWatcher::new(["/w/a/"]),
                dir: "/w/a".into(),
                finds: Finds::Nothing,
                moves: 0,
            };
            let mut engine = Engine::new();
            let now = Instant::now();
            let _ = engine.step(watches([anchor_request("a", "/w/a")]), moment(now), &mut watcher);
            assert_eq!(engine.watch("a").expect("attached").label(), StateLabel::Verifying);
            watcher.moves = usize::MAX;
            let asked = watcher.watcher.asks().len();

            let overflow = Input::WatcherEvents(vec![watcher.watcher.overflow()]);
            let _ = engine.step(overflow, moment(now), &mut watcher);

            assert_eq!(watcher.watcher.asks()[asked..], ["/w", "/w/a"]);
            assert_eq!(engine.watch("a").expect("attached").state(now), waiting("a", "/w"));
        }

        /// A held anchor replaced under each ask there, a watch nested in it standing on the same
        /// directory: each answer has the outer watch hold another, and ask again for what is
        /// strictly below it, so the slot is asked for once and the round ends. Asked for again at
        /// each, it would go on for as long as the writer does.
        #[test]
        fn an_anchor_replaced_under_each_ask_is_asked_for_once() {
            let mut watcher = Moving {
                watcher: DiskWatcher::new(["/v/x/"]),
                dir: "/v".into(),
                finds: Finds::Another,
                moves: 0,
            };
            let mut engine = Engine::new();
            let now = Instant::now();
            let wanted = watches([anchor_request("n", "/v"), anchor_request("x", "/v/x")]);
            let _ = engine.step(wanted, moment(now), &mut watcher);
            watcher.moves = usize::MAX;
            let asked = watcher.watcher.asks().len();

            let overflow = Input::WatcherEvents(vec![watcher.watcher.overflow()]);
            let _ = engine.step(overflow, moment(now), &mut watcher);

            assert_eq!(watcher.watcher.asks()[asked..], ["/", "/v", "/v/x"]);
            assert_eq!(engine.watch("n").expect("attached").label(), StateLabel::Verifying);
            assert_eq!(engine.watch("x").expect("attached").state(now), waiting("x", "/v"));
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
