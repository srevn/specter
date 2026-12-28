//! What a watch says of itself, read through the door, over a stated disk.

use super::{path, reads_in_ms};
use compact_str::CompactString;
use specter_core::testkit::watch_name;
use specter_core::{
    AbsorbAccount, AbsorbMode, BurstAccount, ClassSet, EffectOutcome, Holder, ProbeFailure,
    ProbeOutcome, Sample, ScopeAccount, SettleSpec, StateAccount, UnwatchableKind,
    UnwatchedAccount, WatchRequest, WindowAccount, WindowTrigger,
};
use specter_engine::testkit::{
    DEFAULT_EVENTS, Harness, PRESSURE, anchor_request, discovery_request, watches,
};
use specter_engine::{Input, ReactionAccount};
use std::num::NonZeroU32;
use std::time::Duration;

/// The watch `w` on `/w` as a config lowers it, settling at `settle`: it hears its tree's listings
/// and its files' content, and is forced at an hour.
fn request(settle: Duration) -> WatchRequest {
    let mut request = WatchRequest { events: DEFAULT_EVENTS, ..anchor_request("w", "/w") };
    request.parameters.settle = SettleSpec { settle, max_settle: Duration::from_hours(1) };
    request
}

/// A watch walked from rest through a run says, at each state, the wait that governs it: a burst
/// before its run its window, its deadline and its next read; a read in flight how long; a run how
/// many of its commands ended; and, where the read after it could not be taken, what that read left
/// for the next change.
#[test]
fn a_watch_says_what_each_state_of_a_run_waits_for() {
    let ms = Duration::from_millis;
    let mut harness = Harness::new(["/w/a"]);
    harness.attach(request(ms(200)));
    harness.read("w");
    let state = |harness: &Harness| harness.watch("w").state(harness.now());
    assert_eq!(state(&harness), StateAccount::Idle { left_unread: None });

    harness.advance(ms(10));
    harness.edit(|disk| disk.write("/w/a", 5));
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
    assert_eq!(state(&harness), StateAccount::Batching { burst: window(50), reads_in_ms: 150 });

    harness.advance(ms(180));
    assert_eq!(state(&harness), StateAccount::Verifying { burst: window(230), read_ms: 30 });

    harness.read("w");
    assert_eq!(state(&harness), StateAccount::Awaiting { commands: NonZeroU32::MIN, ended: 0 });

    harness.advance(Duration::from_secs(1));
    harness.edit(|disk| {
        disk.create("/w/locked/");
        disk.close("/w/locked");
    });
    harness.end_run("w", EffectOutcome::Ok);
    harness.advance(ms(7));
    assert_eq!(state(&harness), StateAccount::Rebasing { read_ms: 7 });

    harness.read("w");
    assert_eq!(
        state(&harness),
        StateAccount::Idle {
            left_unread: Some(ScopeAccount::Paths(Sample { count: 1, first: vec![path("/w")] })),
        },
        "what the run absorbed, left unread by the read after it",
    );
}

/// `w`, settling at 100 ms, at rest over its file `a` until a write to `a` wakes it.
fn woken() -> Harness {
    let mut harness = Harness::new(["/w/a"]);
    harness.attach(request(Duration::from_millis(100)));
    harness.read("w");
    harness.edit(|disk| disk.write("/w/a", 1));
    harness
}

/// A resting burst says its next read is due when the read is sent: after a second event, at its
/// rest's instant, past the instant it rests until; after its settle is shortened, at the instant
/// it rests until, past its rest's.
#[test]
fn a_resting_burst_says_when_its_read_is_sent() {
    let ms = Duration::from_millis;

    let mut harness = woken();
    harness.advance(ms(50));
    harness.edit(|disk| disk.write("/w/a", 2));
    harness.advance(ms(10));
    assert_eq!(reads_in_ms(&harness, "w"), 90, "a second event");
    harness.advance(ms(89));
    assert!(!harness.watch("w").is_probing(), "a second event: rests again");
    harness.advance(ms(1));
    assert!(harness.watch("w").is_probing(), "a second event: its read sent");

    let mut harness = woken();
    harness.advance(ms(50));
    harness.step(watches([request(ms(25))]));
    harness.advance(ms(10));
    assert_eq!(reads_in_ms(&harness, "w"), 40, "a settle shortened");
    harness.advance(ms(39));
    assert!(!harness.watch("w").is_probing(), "a settle shortened: rests on");
    harness.advance(ms(1));
    assert!(harness.watch("w").is_probing(), "a settle shortened: its read sent");
}

/// A write heard after a settle shortened under a rest rests the burst again by that settle: its
/// read is sent a settle after the write, before the instant it rested until.
#[test]
fn a_write_after_a_settle_shortened_under_a_rest_rests_it_by_that_settle() {
    let ms = Duration::from_millis;
    let mut harness = woken();
    harness.advance(ms(50));
    harness.step(watches([request(ms(25))]));
    harness.advance(ms(10));

    harness.edit(|disk| disk.write("/w/a", 2));

    assert_eq!(reads_in_ms(&harness, "w"), 25);
    harness.advance(ms(24));
    assert!(!harness.watch("w").is_probing(), "it rests on");
    harness.advance(ms(1));
    assert!(harness.watch("w").is_probing(), "its read sent");
}

/// A burst whose deadline falls while its read is in flight says the deadline is reached: none of
/// it is left.
#[test]
fn a_burst_past_its_deadline_says_it_reached() {
    let mut harness = woken();
    harness.advance_to_read("w");

    harness.advance(Duration::from_hours(1));

    match harness.watch("w").state(harness.now()) {
        StateAccount::Verifying { burst, .. } => assert_eq!(burst.deadline_in_ms, 0),
        other => panic!("expected w reading, got {other:?}"),
    }
}

/// A watch whose path is not there yet waits for its next name under the deepest directory that is,
/// and says what holds the name where a look found what no watch is put on.
#[test]
fn a_pending_watch_says_what_it_waits_for() {
    let mut harness = Harness::new([]);
    harness.attach(request(Duration::from_millis(200)));
    let pending = |unwatchable| StateAccount::Pending {
        awaits: CompactString::const_new("w"),
        under: path("/"),
        unwatchable,
    };
    assert_eq!(harness.watch("w").state(harness.now()), pending(None));
    harness.edit(|disk| disk.symlink("/w"));
    assert_eq!(harness.watch("w").state(harness.now()), pending(Some(UnwatchableKind::Symlink)));
}

/// A watch whose anchor refused its read rests parked until a change in the anchor's parent.
#[test]
fn a_parked_watch_says_where_it_resumes() {
    let mut harness = Harness::new(["/w/a"]);
    harness.attach(request(Duration::from_millis(200)));
    harness.read("w");
    harness.advance(Duration::from_millis(10));
    harness.edit(|disk| disk.create("/w/b"));
    harness.advance(Duration::ZERO);
    harness.answer("w", ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
    assert_eq!(
        harness.watch("w").state(harness.now()),
        StateAccount::Parked { resumes_at: Some(path("/")) },
    );
}

/// A watch settled while a nested watch's burst may run a command is held by it, named; once the
/// nested watch is removed while its command runs, by its name still, said removed.
#[test]
fn a_draining_watch_says_which_nested_watch_holds_it() {
    let mut harness = Harness::new(["/src/in/a"]);
    // The outer hears its files' metadata alone and the inner their content: the write below wakes
    // the inner, and the change of mode beside it the outer.
    for (name, anchor, events) in
        [("outer", "/src", ClassSet::METADATA), ("inner", "/src/in", ClassSet::CONTENT)]
    {
        harness.attach(WatchRequest { events, ..anchor_request(name, anchor) });
        harness.read(name);
    }
    harness.advance(Duration::from_millis(10));
    harness.edit(|disk| {
        disk.write("/src/in/a", 1);
        disk.chmod("/src/in/a");
    });
    harness.conclude("outer");

    let held_by = |harness: &Harness| match harness.watch("outer").state(harness.now()) {
        StateAccount::Draining { held_by, .. } => held_by,
        other => panic!("expected the outer draining, got {other:?}"),
    };
    assert_eq!(
        held_by(&harness),
        Sample { count: 1, first: vec![Holder::Watch(watch_name("inner"))] },
    );

    harness.conclude("inner");
    assert_eq!(
        held_by(&harness),
        Sample { count: 1, first: vec![Holder::Watch(watch_name("inner"))] },
        "a run the watch still holds names it once",
    );
    harness.detach("inner");
    assert_eq!(
        held_by(&harness),
        Sample { count: 1, first: vec![Holder::Removed(watch_name("inner"))] },
        "its run holds the outer as it runs on",
    );
}

/// A watch says what its mask wakes it for and what holds no kernel watch on its tree: on a mask
/// that hears both classes, each entry whose watch was refused; on one without `content`, the class
/// no event announces at any entry, and still each directory whose watch was refused.
#[test]
fn a_watch_says_what_its_mask_wakes_for_and_what_holds_no_kernel_watch() {
    let mut harness = Harness::new(["/both/a", "/dirs/d/"]);
    for (name, events, entry) in
        [("both", ClassSet::SUBTREE_CHANGES, "/both/a"), ("dirs", ClassSet::STRUCTURE, "/dirs/d")]
    {
        harness.attach(WatchRequest { events, ..anchor_request(name, &format!("/{name}")) });
        harness.refuse_next(entry, PRESSURE);
        harness.read(name);
    }

    let mask = |name| {
        let watch = harness.watch(name);
        match watch.reaction() {
            ReactionAccount::Spawn { events, .. } => (events, watch.unwatched()),
            other @ ReactionAccount::Mint { .. } => panic!("a watch runs its actions: {other:?}"),
        }
    };
    let holds_none = |unannounced, entry| UnwatchedAccount {
        unannounced,
        entries: Sample { count: 1, first: vec![path(entry)] },
    };
    assert_eq!(mask("both"), (ClassSet::SUBTREE_CHANGES, holds_none(ClassSet::EMPTY, "/both/a")));
    assert_eq!(
        mask("dirs"),
        (ClassSet::STRUCTURE, holds_none(ClassSet::CONTENT, "/dirs/d")),
        "the class no event announces, and the directory a whole read reads anyway",
    );
}

/// A dynamic watch says which directories of the walk that finds its matches hold no kernel watch,
/// as a watch says its tree's.
#[test]
fn a_dynamic_watch_says_which_directories_of_its_walk_hold_no_kernel_watch() {
    let mut harness = Harness::new(["/srv/a/"]);
    harness.attach(discovery_request("disc", "/srv/*/log"));
    // The walk lists `/srv/a`, which holds no `log`: nothing is minted.
    harness.refuse_next("/srv/a", PRESSURE);
    harness.read("disc");

    let disc = harness.watch("disc");
    assert!(matches!(disc.reaction(), ReactionAccount::Mint { .. }), "{:?}", disc.reaction());
    assert_eq!(
        disc.unwatched(),
        UnwatchedAccount {
            unannounced: ClassSet::EMPTY,
            entries: Sample { count: 1, first: vec![path("/srv/a")] },
        },
    );
}

/// A burst a change woke that settled on the baseline is counted suppressed, from its watch's count,
/// and runs nothing.
#[test]
fn a_woken_burst_that_runs_nothing_is_counted_suppressed() {
    let mut harness = Harness::new(["/w/a"]);
    harness.attach(request(Duration::from_millis(200)));
    harness.read("w");
    harness.edit(|disk| {
        disk.create("/w/passing");
        disk.remove("/w/passing");
    });
    harness.conclude("w");

    let ReactionAccount::Spawn { history, suppressed_count, .. } = harness.watch("w").reaction()
    else {
        panic!("a watch runs its actions")
    };
    assert_eq!((history.fire_count, suppressed_count), (0, 1));
}

/// Over a watch at rest an `absorb` window is told by what is left of it, and at its end no more;
/// arming it folds nothing.
#[test]
fn an_absorb_window_is_told_by_what_is_left_of_it() {
    let mut harness = Harness::new(["/w/a"]);
    harness.attach(request(Duration::from_millis(200)));
    harness.read("w");
    let window = Duration::from_mins(1);
    harness.step(Input::ArmAbsorb { watch: harness.watch("w").id(), duration: Some(window) });

    let armed = harness.now();
    let w = harness.watch("w");
    let left = |left_ms| Some(AbsorbAccount { left_ms, mode: AbsorbMode::PersistUntil });
    for (since, told) in
        [(Duration::ZERO, left(60_000)), (Duration::from_secs(45), left(15_000)), (window, None)]
    {
        assert_eq!(w.absorb_windows(armed + since).next(), told, "{since:?} on");
    }
    let ReactionAccount::Spawn { absorb_count, .. } = w.reaction() else {
        panic!("a watch runs its actions")
    };
    assert_eq!(absorb_count, 0, "arming folds nothing");
}

/// A dynamic watch counts the watches it minted, one a match its walk found.
#[test]
fn a_dynamic_watch_counts_the_watches_it_minted() {
    let mut harness = Harness::new(["/srv/a/"]);
    harness.attach(discovery_request("disc", "/srv/*"));
    harness.read("disc");

    let ReactionAccount::Mint { minted_count, .. } = harness.watch("disc").reaction() else {
        panic!("a dynamic watch mints a watch a match")
    };
    assert_eq!(minted_count, 1, "one live match attributes to disc");
}
