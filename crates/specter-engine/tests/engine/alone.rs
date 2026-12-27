//! A watch hears beside a neighbour what it hears alone: an event reaches it by a claim of its own,
//! in the classes that claim asked for, and never because another watch asked.
//!
//! It is stepped twice over the same edits, by itself and beside another watch. What a neighbour
//! *asks* reaches it all the same: a bind is told to each claim on its slot, and takes the slot's
//! one watch to the object the name holds by then. So the two are set side by side over what a drain
//! tells, and over no other step ([`Twin::drain`]), for as long as they stand alike.

use super::request;
use proptest::prelude::*;
use proptest::sample::select;
use specter_core::{
    ClassSet, Diagnostic, EffectOutcome, EntryKind, EntryStat, LookOutcome, ProbeRead, ResourceId,
    StateLabel, Watcher, WatcherEvent,
};
use specter_engine::testkit::Harness;
use specter_engine::{Input, WatchAccount};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The paths an edit names, each under `w`'s anchor.
const PATHS: [&str; 7] = ["/w/a", "/w/b", "/w/a/a", "/w/a/b", "/w/b/a", "/w/a/a/a", "/w/a/a/b"];

/// What both sides begin with, each path a file.
const TREE: [&str; 3] = ["/w/a/a/a", "/w/a/b", "/w/b"];

const MASKS: [ClassSet; 5] = [
    ClassSet::DEFAULT_SUBTREE_ROOT,
    ClassSet::STRUCTURE,
    ClassSet::CONTENT,
    ClassSet::METADATA,
    ClassSet::DEFAULT_PER_FILE,
];

/// An edit at the paths it names; one that states nothing of the disk as it is, is made on neither
/// side.
#[derive(Clone, Debug)]
enum Edit {
    File(&'static str),
    Dir(&'static str),
    Write(&'static str),
    Chmod(&'static str),
    Remove(&'static str),
    Replace(&'static str),
    Rename(&'static str, &'static str),
}

/// What is stepped between two drains: the read a watch has in flight answered, its run ended, or
/// the clock moved on by so many ms.
#[derive(Clone, Debug)]
enum Step {
    Read(&'static str),
    End(&'static str),
    Wait(u64),
}

fn any_edit() -> impl Strategy<Value = Edit> {
    let path = || select(&PATHS[..]);
    prop_oneof![
        3 => path().prop_map(Edit::File),
        2 => path().prop_map(Edit::Dir),
        3 => path().prop_map(Edit::Write),
        2 => path().prop_map(Edit::Chmod),
        2 => path().prop_map(Edit::Remove),
        2 => path().prop_map(Edit::Replace),
        2 => (path(), path()).prop_map(|(from, to)| Edit::Rename(from, to)),
    ]
}

fn any_step() -> impl Strategy<Value = Step> {
    let name = || select(&["w", "n"][..]);
    prop_oneof![
        3 => name().prop_map(Step::Read),
        1 => name().prop_map(Step::End),
        2 => select(&[0, 50, 100, 400][..]).prop_map(Step::Wait),
    ]
}

/// `w` on `/w` by itself, and beside `n`, over one disk each, edited alike.
struct Twin {
    alone: Harness,
    beside: Harness,
}

impl Twin {
    /// Both at rest over [`TREE`], `w` hearing `w` and `n`, on `anchor`, hearing `n`.
    fn new(w: ClassSet, anchor: &str, n: ClassSet) -> Self {
        let [alone, mut beside] = [(), ()].map(|()| {
            let mut side = Harness::new(TREE);
            side.attach(request("w", "/w", w));
            side.read("w");
            side
        });
        beside.attach(request("n", anchor, n));
        beside.read("n");
        Self { alone, beside }
    }

    const fn sides(&mut self) -> [&mut Harness; 2] {
        [&mut self.alone, &mut self.beside]
    }

    fn stands_alike(&self) -> bool {
        standing(&self.beside) == standing(&self.alone)
    }

    fn kind(&mut self, path: &str) -> Option<EntryKind> {
        match self.alone.watcher_mut().look(Path::new(path)) {
            LookOutcome::Found(kind) => Some(kind),
            LookOutcome::Vanished => None,
            LookOutcome::Failed(failure) => panic!("no directory is closed: {failure:?}"),
        }
    }

    /// Whether nothing is at `path`, in a directory that is there.
    fn is_free(&mut self, path: &str) -> bool {
        let (dir, _) = path.rsplit_once('/').expect("an absolute path");
        self.kind(path).is_none() && self.kind(dir) == Some(EntryKind::Dir)
    }

    fn edit(&mut self, edit: &Edit) {
        let is_stated = match *edit {
            Edit::File(path) | Edit::Dir(path) => self.is_free(path),
            Edit::Write(path) | Edit::Chmod(path) | Edit::Replace(path) => {
                self.kind(path) == Some(EntryKind::File)
            }
            Edit::Remove(path) => self.kind(path).is_some(),
            Edit::Rename(from, to) => {
                self.kind(from).is_some() && self.is_free(to) && !Path::new(to).starts_with(from)
            }
        };
        if !is_stated {
            return;
        }
        for disk in self.sides().map(Harness::disk_mut) {
            match *edit {
                Edit::File(path) => disk.create(path),
                Edit::Dir(path) => disk.create(&format!("{path}/")),
                Edit::Write(path) => disk.write(path, 1),
                Edit::Chmod(path) => disk.chmod(path),
                Edit::Remove(path) => disk.remove(path),
                Edit::Replace(path) => disk.replace(path),
                Edit::Rename(from, to) => disk.rename(from, to),
            }
        }
    }

    fn step(&mut self, step: &Step) {
        for side in self.sides() {
            // None on the side `n` is not on.
            let label = |name| side.engine().watch(name).map(WatchAccount::label);
            match *step {
                Step::Read(name) => {
                    if let Some(StateLabel::Verifying | StateLabel::Rebasing) = label(name) {
                        side.read(name);
                    }
                }
                Step::End(name) => {
                    if label(name) == Some(StateLabel::Awaiting) {
                        side.end_run(name, EffectOutcome::Ok);
                    }
                }
                Step::Wait(ms) => side.advance(Duration::from_millis(ms)),
            }
        }
    }

    /// Each side is told what its watches heard. Where the two stood alike before it, and nobody
    /// asks for a watch after it, `w` stands beside `n` as it does alone, and as much is said of it.
    ///
    /// But not where a path one of them is told at, which `w` has asked for, was not watched alike:
    /// its watch may be on another object since `n` asked for it, or have last looked at a file at
    /// another moment, and tells of what moved since. A path `w` never asked for is no such one,
    /// whoever hears it.
    fn drain(&mut self) {
        let stood_alike = self.stands_alike();
        let asks = self.alone.watcher().asks().into_iter();
        let asked: BTreeSet<PathBuf> = asks.map(Path::to_path_buf).collect();
        let ask_counts = self.ask_counts();

        let [(alone, watched_alone), (beside, watched_beside)] = self.sides().map(heard);
        let was_watched_alike = alone
            .keys()
            .chain(beside.keys())
            .filter(|&path| asked.contains(path))
            .all(|path| watched_alone.get(path) == watched_beside.get(path));
        let said_alone = tell(&mut self.alone, alone);
        let said_beside = tell(&mut self.beside, beside);

        if stood_alike && was_watched_alike && self.ask_counts() == ask_counts {
            assert_eq!(said_beside, said_alone, "said of it");
            assert_eq!(standing(&self.beside), standing(&self.alone));
        }
    }

    fn ask_counts(&mut self) -> [usize; 2] {
        self.sides().map(|side| side.watcher().asks().len())
    }
}

/// What `side`'s watches heard since its last drain, and the stat each watch it held last took of
/// its object, both by the path of the slot.
fn heard(side: &mut Harness) -> (BTreeMap<PathBuf, WatcherEvent>, BTreeMap<PathBuf, EntryStat>) {
    // Read before the drain, which lets go of the watch of an object that was removed.
    let bound = side.watcher().bound();
    let (paths, watched): (BTreeMap<ResourceId, PathBuf>, _) =
        bound.map(|(slot, path, stat)| ((slot, path.into()), (path.into(), stat))).unzip();
    let by_path = |event| match event {
        WatcherEvent::Fs { resource, .. } => (paths[&resource].clone(), event),
        WatcherEvent::Overflow => panic!("no word is lost"),
    };
    (side.watcher_mut().drain().into_iter().map(by_path).collect(), watched)
}

/// `events` stepped in one drain, in their paths' order, which both sides share where the slots'
/// numbers are each one's own: of a drain's events a window opens at the last. Hands back the lines
/// the step says of `w`.
fn tell(side: &mut Harness, events: BTreeMap<PathBuf, WatcherEvent>) -> Vec<Diagnostic> {
    let w = side.watch("w").id();
    let told = side.step(Input::WatcherEvents(events.into_values().collect()));
    let lines = told.diagnostics.into_iter();
    lines.filter(|line| line.watch().is_some_and(|watch| watch.id == w)).collect()
}

/// How `w` stands: what the door says of it, its view and what that is measured against, and where
/// the read it waits for roots and what it reads afresh.
fn standing(side: &Harness) -> impl Debug + PartialEq {
    let w = side.watch("w");
    let read = w.is_probing().then(|| match &side.request("w").read {
        ProbeRead::Subtree(walk) => (walk.root.clone(), walk.obligation.clone()),
        ProbeRead::AnchorFile => panic!("`/w` is a directory"),
    });
    (w.state(side.now()), w.view(), w.baseline().clone(), read)
}

proptest! {
    /// Whatever is made of the tree, and whatever `n` and `w` are at as they are told of it, `w`
    /// hears by its own claims alone.
    #[test]
    fn a_watch_hears_beside_a_neighbour_what_it_hears_alone(
        [w, n] in prop::array::uniform2(select(&MASKS[..])),
        anchor in select(&["/w", "/w/a"][..]),
        rounds in prop::collection::vec(
            (any_step(), prop::collection::vec(any_edit(), 0..4)),
            1..40,
        ),
    ) {
        let mut twin = Twin::new(w, anchor, n);
        for (step, edits) in &rounds {
            if !twin.stands_alike() {
                break;
            }
            twin.step(step);
            for edit in edits {
                twin.edit(edit);
            }
            twin.drain();
        }
    }
}
