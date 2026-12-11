//! What a watch says of itself, read through the door, over a stated disk.

use compact_str::CompactString;
use specter_core::testkit::{covered_at, dir_snapshot_nested_at, file, leaf};
use specter_core::{
    AbsorbMode, BurstAccount, ClassSet, DirSnapshot, EffectCompletion, EffectOutcome, EntryKind,
    FsEvent, Holder, LossyPath, ProbeFailure, ProbeOutcome, ProofAuthority, Sample, ScopeAccount,
    SubAttachAnchor, SubAttachRequest, SubParameters, SubRegistryDiff, UnwatchableKind,
    UnwatchedAccount, WatchState, WindowAccount, WindowTrigger,
};
use specter_engine::testkit::{
    DEFAULT_EVENTS, Harness, MAX_SETTLE, PRESSURE, anchor_request, discovery_request,
};
use specter_engine::{Input, WatchReaction};
use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// The watch `w` on `/w` as a config lowers it, settling at `settle`: it hears its tree's listings
/// and its files' content, and is forced at an hour.
fn request(settle: Duration) -> SubAttachRequest {
    let request = anchor_request("w", SubAttachAnchor::Path(PathBuf::from("/w")));
    SubAttachRequest {
        max_settle: Duration::from_hours(1),
        events: DEFAULT_EVENTS,
        parameters: SubParameters { settle, ..request.parameters },
        ..request
    }
}

/// A disk holding `/w`, whose one entry is the file `a`, of `size` bytes.
fn disk(size: u64) -> Arc<DirSnapshot> {
    dir_snapshot_nested_at(1, &[("w", covered_at(2, &[("a", file(3, size))]))])
}

fn path(path: &str) -> LossyPath {
    LossyPath::from(Path::new(path))
}

/// A watch walked from rest through a run says, at each state, the wait that governs it: a burst
/// before its run its window, its deadline and its next read; a read in flight how long; a run how
/// many of its commands ended; and, where the read after it could not be taken, what that read left
/// for the next change.
#[test]
fn a_watch_says_what_each_state_of_a_run_waits_for() {
    let ms = Duration::from_millis;
    let mut harness = Harness::new(disk(0));
    harness.attach(request(ms(200)));
    harness.read("w");
    let state = |harness: &Harness| harness.watch("w").state(harness.now());
    assert_eq!(state(&harness), WatchState::Idle { left_unread: None });

    harness.advance(ms(10));
    harness.inject("/w/a", FsEvent::Changed(ClassSet::CONTENT));
    let window = |quiet| BurstAccount {
        opened: Some(WindowAccount {
            quiet_ms: quiet,
            opened_by: WindowTrigger::Event,
            opened_path: Some(path("/w/a")),
        }),
        window_ms: 200,
        deadline_in_ms: 3_600_000 - quiet,
        unread: Sample { count: 0, first: vec![] },
    };
    harness.advance(ms(50));
    assert_eq!(state(&harness), WatchState::Batching { burst: window(50), reads_in_ms: 150 });

    harness.advance(ms(180));
    assert_eq!(state(&harness), WatchState::Verifying { burst: window(230), read_ms: 30 });

    harness.set_disk(disk(5));
    let fired = harness.read("w");
    let effect = fired.effects().first().expect("the grown file runs the watch");
    assert_eq!(state(&harness), WatchState::Awaiting { commands: NonZeroU32::MIN, ended: 0 });

    harness.advance(Duration::from_secs(1));
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    harness.advance(ms(7));
    assert_eq!(state(&harness), WatchState::Rebasing { read_ms: 7 });

    let locked: Arc<Path> = Arc::from(Path::new("/w/locked"));
    harness.answer(
        "w",
        ProbeOutcome::SubtreeProven {
            snapshot: dir_snapshot_nested_at(2, &[("a", file(3, 5))]),
            authority: ProofAuthority::certify(BTreeSet::from([locked])),
        },
    );
    assert_eq!(
        state(&harness),
        WatchState::Idle {
            left_unread: Some(ScopeAccount::Paths(Sample { count: 1, first: vec![path("/w")] })),
        },
        "what the run absorbed, left unread by the read after it",
    );
}

/// `w`, settling at 100 ms, at rest over its file `a` until a write to `a` wakes it.
fn woken() -> Harness {
    let mut harness = Harness::new(disk(0));
    harness.attach(request(Duration::from_millis(100)));
    harness.read("w");
    harness.inject("/w/a", FsEvent::Changed(ClassSet::CONTENT));
    harness
}

/// What `w`, resting, says of its next read at the clock.
fn reads_in_ms(harness: &Harness) -> u64 {
    match harness.watch("w").state(harness.now()) {
        WatchState::Batching { reads_in_ms, .. } => reads_in_ms,
        other => panic!("expected w batching, got {other:?}"),
    }
}

/// A resting burst says its next read is due when the read is sent: after a second event, at its
/// rest's instant, past its armed timer's; after its settle is shortened, at the armed timer's, past
/// its rest's.
#[test]
fn a_resting_burst_says_when_its_read_is_sent() {
    let ms = Duration::from_millis;

    let mut harness = woken();
    harness.advance(ms(50));
    harness.inject("/w/a", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance(ms(10));
    assert_eq!(reads_in_ms(&harness), 90, "a second event");
    harness.advance(ms(89));
    assert!(!harness.watch("w").is_probing(), "a second event: rests again");
    harness.advance(ms(1));
    assert!(harness.watch("w").is_probing(), "a second event: its read sent");

    let mut harness = woken();
    harness.advance(ms(50));
    let shortened = SubRegistryDiff {
        modified_parameters: vec![request(ms(25))],
        ..SubRegistryDiff::default()
    };
    harness.step(Input::ConfigDiff(shortened));
    harness.advance(ms(10));
    assert_eq!(reads_in_ms(&harness), 40, "a settle shortened");
    harness.advance(ms(39));
    assert!(!harness.watch("w").is_probing(), "a settle shortened: rests on");
    harness.advance(ms(1));
    assert!(harness.watch("w").is_probing(), "a settle shortened: its read sent");
}

/// A watch whose path is not there yet waits for its next name under the deepest directory that is,
/// and says what holds the name where a look found what no watch is put on.
#[test]
fn a_pending_watch_says_what_it_waits_for() {
    let mut harness =
        Harness::new(dir_snapshot_nested_at(1, &[("w", leaf(EntryKind::Symlink, 2))]));
    harness.step(Input::AttachSub(request(Duration::from_millis(200))));
    let pending = |unwatchable| WatchState::Pending {
        awaits: CompactString::const_new("w"),
        under: path("/"),
        unwatchable,
    };
    assert_eq!(harness.watch("w").state(harness.now()), pending(None));
    harness.read("w");
    assert_eq!(harness.watch("w").state(harness.now()), pending(Some(UnwatchableKind::Symlink)));
}

/// A watch whose anchor refused its read rests parked until a change in the anchor's parent.
#[test]
fn a_parked_watch_says_where_it_resumes() {
    let mut harness = Harness::new(disk(0));
    harness.attach(request(Duration::from_millis(200)));
    harness.read("w");
    harness.advance(Duration::from_millis(10));
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance(Duration::ZERO);
    harness.answer("w", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
    assert_eq!(
        harness.watch("w").state(harness.now()),
        WatchState::Parked { resumes_at: Some(path("/")) },
    );
}

/// A watch settled while a nested watch's burst may run a command is held by it, named; once the
/// nested watch is removed while its command runs, by its name still, said removed.
#[test]
fn a_draining_watch_says_which_nested_watch_holds_it() {
    let mut harness = Harness::new(dir_snapshot_nested_at(
        1,
        &[("src", covered_at(2, &[("in", covered_at(3, &[("a", file(4, 0))]))]))],
    ));
    // The outer hears its files' metadata alone and the inner their content, so each change below
    // wakes one of them.
    for (name, anchor, events) in
        [("outer", "/src", ClassSet::METADATA), ("inner", "/src/in", ClassSet::CONTENT)]
    {
        let anchor = SubAttachAnchor::Path(PathBuf::from(anchor));
        harness.attach(SubAttachRequest { events, ..anchor_request(name, anchor) });
        harness.read(name);
    }
    harness.set_disk(dir_snapshot_nested_at(
        1,
        &[(
            "src",
            covered_at(
                2,
                &[
                    ("b", file(5, 0)),
                    ("in", covered_at(3, &[("a", file(4, 0)), ("c", file(6, 0))])),
                ],
            ),
        )],
    ));
    harness.advance(Duration::from_millis(10));
    harness.inject("/src/in/a", FsEvent::Changed(ClassSet::CONTENT));
    harness.inject("/src/in/a", FsEvent::Changed(ClassSet::METADATA));
    harness.conclude("outer");

    let held_by = |harness: &Harness| match harness.watch("outer").state(harness.now()) {
        WatchState::Draining { held_by, .. } => held_by,
        other => panic!("expected the outer draining, got {other:?}"),
    };
    assert_eq!(
        held_by(&harness),
        Sample { count: 1, first: vec![Holder::Watch(CompactString::const_new("inner"))] },
    );

    harness.conclude("inner");
    assert_eq!(
        held_by(&harness),
        Sample { count: 1, first: vec![Holder::Watch(CompactString::const_new("inner"))] },
        "a run the watch still holds names it once",
    );
    harness.step(Input::DetachSub(harness.watch("inner").id()));
    assert_eq!(
        held_by(&harness),
        Sample { count: 1, first: vec![Holder::Removed(CompactString::const_new("inner"))] },
        "its run holds the outer as it runs on",
    );
}

/// A watch says what its mask wakes it for and what holds no kernel watch on its tree: on a mask
/// that hears both classes, each entry whose watch was refused; on one without `content`, the class
/// no event announces at any entry, and still each directory whose watch was refused.
#[test]
fn a_watch_says_what_its_mask_wakes_for_and_what_holds_no_kernel_watch() {
    let mut harness = Harness::new(dir_snapshot_nested_at(
        1,
        &[
            ("both", covered_at(2, &[("a", file(3, 0))])),
            ("dirs", covered_at(4, &[("d", covered_at(5, &[]))])),
        ],
    ));
    for (name, events, entry) in
        [("both", ClassSet::SUBTREE_CHANGES, "/both/a"), ("dirs", ClassSet::STRUCTURE, "/dirs/d")]
    {
        let anchor = SubAttachAnchor::Path(PathBuf::from(format!("/{name}")));
        harness.attach(SubAttachRequest { events, ..anchor_request(name, anchor) });
        harness.refuse_next(entry, PRESSURE);
        harness.read(name);
    }

    let mask = |name| {
        let watch = harness.watch(name);
        match watch.reaction() {
            WatchReaction::Spawn { max_settle, events, .. } => {
                (max_settle, events, watch.unwatched())
            }
            other @ WatchReaction::Mint { .. } => panic!("a watch runs its program: {other:?}"),
        }
    };
    let holds_none = |unannounced, entry| UnwatchedAccount {
        unannounced,
        entries: Sample { count: 1, first: vec![path(entry)] },
    };
    assert_eq!(
        mask("both"),
        (MAX_SETTLE, ClassSet::SUBTREE_CHANGES, holds_none(ClassSet::EMPTY, "/both/a")),
    );
    assert_eq!(
        mask("dirs"),
        (MAX_SETTLE, ClassSet::STRUCTURE, holds_none(ClassSet::CONTENT, "/dirs/d")),
        "the class no event announces, and the directory a whole read reads anyway",
    );
}

/// A dynamic watch says which directories of the walk that finds its matches hold no kernel watch,
/// as a watch says its tree's.
#[test]
fn a_dynamic_watch_says_which_directories_of_its_walk_hold_no_kernel_watch() {
    let mut harness = Harness::new(dir_snapshot_nested_at(
        1,
        &[("srv", covered_at(2, &[("a", covered_at(3, &[]))]))],
    ));
    harness.attach(discovery_request("disc", "/srv/*/log"));
    // The walk lists `/srv/a`, which holds no `log`: nothing is minted.
    harness.refuse_next("/srv/a", PRESSURE);
    harness.read("disc");

    let disc = harness.watch("disc");
    assert!(matches!(disc.reaction(), WatchReaction::Mint { .. }), "{:?}", disc.reaction());
    assert_eq!(
        disc.unwatched(),
        UnwatchedAccount {
            unannounced: ClassSet::EMPTY,
            entries: Sample { count: 1, first: vec![path("/srv/a")] },
        },
    );
}

/// A burst a change woke that settled on the baseline is counted suppressed, from its Profile's
/// count, and runs nothing.
#[test]
fn a_woken_burst_that_runs_nothing_is_counted_suppressed() {
    let mut harness = Harness::new(disk(0));
    harness.attach(request(Duration::from_millis(200)));
    harness.read("w");
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.conclude("w");

    let WatchReaction::Spawn { history, suppressed_count, .. } = harness.watch("w").reaction()
    else {
        panic!("a watch runs its program")
    };
    assert_eq!((history.fire_count, suppressed_count), (0, 1));
}

/// An `absorb` window armed for a duration is lent while it is live, `expiry > now`, and persists
/// until then; arming it folds nothing.
#[test]
fn an_absorb_window_is_lent_while_it_is_live() {
    let mut harness = Harness::new(disk(0));
    harness.attach(request(Duration::from_millis(200)));
    let window = Duration::from_mins(1);
    harness.step(Input::ArmAbsorb { sub: harness.watch("w").id(), duration: Some(window) });

    let armed = harness.now();
    let w = harness.watch("w");
    let live: Vec<AbsorbMode> = w.absorb_windows(armed).map(|window| window.mode).collect();
    assert_eq!(live, [AbsorbMode::PersistUntil], "a duration persists until its expiry");
    let WatchReaction::Spawn { absorb_count, .. } = w.reaction() else {
        panic!("a watch runs its program")
    };
    assert_eq!(absorb_count, 0, "arming folds nothing");
    let lapsed = armed + window + Duration::from_secs(1);
    assert_eq!(w.absorb_windows(lapsed).count(), 0, "a window past its expiry is lent none");
}

/// A dynamic watch counts the watches it minted, one a match its walk found.
#[test]
fn a_dynamic_watch_counts_the_watches_it_minted() {
    let mut harness = Harness::new(dir_snapshot_nested_at(
        1,
        &[("srv", covered_at(2, &[("a", covered_at(3, &[]))]))],
    ));
    harness.attach(discovery_request("disc", "/srv/*"));
    harness.read("disc");

    let WatchReaction::Mint { minted_count, .. } = harness.watch("disc").reaction() else {
        panic!("a dynamic watch mints a watch a match")
    };
    assert_eq!(minted_count, 1, "one live minted Sub attributes to disc");
}
