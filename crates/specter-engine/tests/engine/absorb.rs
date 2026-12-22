//! An `absorb` window: a burst woken inside it, or met by its arming, folds where it would run —
//! its view taken as the baseline, said and counted — once for a window of no duration and until it
//! lapses for one of a duration; a burst that would run nothing leaves it standing. Past a run, what
//! wakes the next burst is the first change the run leaves it, whenever that burst starts.

use super::request;
use specter_core::{
    AbsorbMode, ClassSet, Departure, Diagnostic, EffectCompletion, EffectOutcome, FsEvent,
    StateLabel,
};
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, SETTLE};
use specter_engine::{AbsorbWindow, Baseline, Input, ReactionAccount, StepOutput};
use std::time::Duration;

/// `w` on `/w`, hearing its tree's listings and its files' content, at rest.
fn watching() -> Harness {
    let mut harness = Harness::new(["/w/"]);
    harness.attach(request("w", "/w", DEFAULT_EVENTS));
    harness.read("w");
    harness
}

/// An `absorb` of `w` for `duration`, at the clock.
fn absorb(harness: &mut Harness, duration: Option<Duration>) -> StepOutput {
    harness.step(Input::ArmAbsorb { watch: harness.watch("w").id(), duration })
}

/// `name` made in `w`'s tree, heard at its listing.
fn make(harness: &mut Harness, name: &str) {
    harness.disk_mut().create(&format!("/w/{name}"));
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
}

/// `name` made in `w`'s tree ([`make`]), and the burst it opens concluded: the step that concluded
/// it.
fn drift(harness: &mut Harness, name: &str) -> StepOutput {
    make(harness, name);
    harness.conclude("w")
}

/// `w` on `/w`, which holds `a.rs`, at rest, its bound two settles on.
fn bounded() -> Harness {
    let mut harness = Harness::new(["/w/a.rs"]);
    let mut watch = request("w", "/w", DEFAULT_EVENTS);
    watch.parameters.settle.max_settle = SETTLE * 2;
    harness.attach(watch);
    harness.read("w");
    harness
}

/// `a.rs` written in [`bounded`]'s tree, heard at itself.
fn write(harness: &mut Harness) {
    harness.disk_mut().write("/w/a.rs", 1);
    harness.inject("/w/a.rs", FsEvent::Changed(ClassSet::CONTENT));
}

/// [`bounded`]'s command running over writes to `a.rs`: one, or, for a run `forced` at its bound,
/// one each half settle until it. The harness, and the command's end.
fn running(forced: bool) -> (Harness, Input) {
    let mut harness = bounded();
    for _ in 0..if forced { 4 } else { 1 } {
        write(&mut harness);
        harness.advance(SETTLE / 2);
    }
    let fired = harness.conclude("w");
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    assert_eq!(effect.forced, forced);
    let end = Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok));
    (harness, end)
}

/// A quiet tree's run ([`running`]), its command, which wrote `a.rs`, ended: the read after it in
/// flight.
fn rebasing() -> Harness {
    let (mut harness, end) = running(false);
    write(&mut harness);
    harness.step(end);
    assert_eq!(harness.watch("w").label(), StateLabel::Rebasing);
    harness
}

/// Whether `out` says `w`'s burst folded.
fn folded(harness: &Harness, out: &StepOutput) -> bool {
    let watch = harness.watch("w").reference();
    out.diagnostics.contains(&Diagnostic::QuiescenceAbsorbed { watch })
}

/// How many commands the watch `name` ran, and how many bursts of its tree folded.
fn counts(harness: &Harness, name: &str) -> (u64, u64) {
    match harness.watch(name).reaction() {
        ReactionAccount::Spawn { history, absorb_count, .. } => (history.fire_count, absorb_count),
        other @ ReactionAccount::Mint { .. } => panic!("{name} runs its program: {other:?}"),
    }
}

/// The windows live on `w`'s tree at the clock.
fn windows(harness: &Harness) -> Vec<AbsorbWindow> {
    harness.watch("w").absorb_windows(harness.now()).copied().collect()
}

/// A burst born under a live window folds where it would run: no Effect, the fold said, its view
/// taken as the baseline, and counted folded, not run.
#[test]
fn a_burst_born_under_a_live_window_folds_where_it_would_run() {
    let mut harness = watching();
    absorb(&mut harness, None);

    let concluded = drift(&mut harness, "echo.rs");

    assert!(concluded.effects().is_empty(), "{:?}", concluded.effects());
    assert!(folded(&harness, &concluded), "{:?}", concluded.diagnostics);
    let w = harness.watch("w");
    assert_eq!(w.label(), StateLabel::Idle);
    let view = w.view().expect("read");
    assert_eq!(w.baseline(), &Baseline::Snapshot(view), "the view it folded is the baseline");
    assert_eq!(counts(&harness, "w"), (0, 1), "folded, not run");
}

/// A burst born to read its tree whole folds under a live window as any other does: here a file made
/// whose note an overflow lost, which that read finds.
#[test]
fn a_burst_that_reads_whole_under_a_live_window_folds_what_an_overflow_lost() {
    let mut harness = watching();
    absorb(&mut harness, None);
    harness.disk_mut().create("/w/echo.rs");
    harness.step(Input::SensorOverflow);

    let concluded = harness.conclude("w");

    assert!(folded(&harness, &concluded), "{:?}", concluded.diagnostics);
    assert_eq!(counts(&harness, "w"), (0, 1), "folded, not run");
}

/// `v`, of `w`'s mask, attached at `/w` beside it, reads its own tree; a window is armed on `w`
/// alone. A change folds where `w` would run, said, and runs `v`: `w`'s record counts it folded,
/// not run, and `v`'s run, not folded.
#[test]
fn a_window_armed_on_one_of_two_watches_of_one_mask() {
    let mut harness = watching();
    harness.attach(request("v", "/w", DEFAULT_EVENTS));
    harness.read("v");
    absorb(&mut harness, None);

    let concluded = drift(&mut harness, "echo.rs");

    assert!(concluded.effects().is_empty(), "{:?}", concluded.effects());
    assert!(folded(&harness, &concluded), "{:?}", concluded.diagnostics);
    let ran = harness.conclude("v");
    assert_eq!(ran.effects().len(), 1, "{:?}", ran.effects());
    assert_eq!(counts(&harness, "w"), (0, 1), "w: folded, not run");
    assert_eq!(counts(&harness, "v"), (1, 0), "v: run, not folded");
}

/// A window armed while a burst rests for its read folds that burst, as one it was born under; armed
/// for no duration, it is spent by that fold, its settle not yet lapsed, and the next burst runs.
#[test]
fn a_window_armed_for_no_duration_folds_the_resting_burst_and_is_spent() {
    let mut harness = watching();
    harness.disk_mut().create("/w/a.rs");
    harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
    // Its look shows `a.rs` for the first time: it rests for its closing read.
    harness.advance(Duration::ZERO);
    harness.read("w");
    harness.advance(SETTLE / 2);
    absorb(&mut harness, None);

    let first = harness.conclude("w");

    assert!(first.effects().is_empty(), "{:?}", first.effects());
    assert!(folded(&harness, &first), "{:?}", first.diagnostics);
    assert_eq!(windows(&harness), [], "spent");
    let next = drift(&mut harness, "b.rs");
    assert_eq!(next.effects().len(), 1, "the next burst runs");
    assert_eq!(counts(&harness, "w"), (1, 1));
}

/// A file saved by rename inside the window of an `absorb` for no duration, and again past it, within
/// a `settle` of the first: the two are one burst, which folds, to the watch on the file itself as
/// to the one on its directory.
#[test]
fn an_absorb_over_a_file_saved_twice_folds_once_on_itself_as_on_its_directory() {
    for anchor in ["/w", "/w/f"] {
        let mut harness = Harness::new(["/w/f"]);
        harness.attach(request("w", anchor, DEFAULT_EVENTS));
        harness.read("w");
        absorb(&mut harness, None);

        for apart in [SETTLE / 2, SETTLE * 3 / 4] {
            harness.advance(apart);
            harness.disk_mut().replace("/w/f");
            harness.inject("/w/f", FsEvent::Gone(Departure::Removed));
            harness.inject("/w", FsEvent::Changed(ClassSet::STRUCTURE));
        }
        assert_eq!(windows(&harness), [], "fixture: the window lapsed between the two");
        harness.conclude("w");

        assert_eq!(counts(&harness, "w"), (0, 1), "on {anchor}");
    }
}

/// A window armed for a duration folds each burst born inside it, and lapses at its end: the first
/// burst born after it runs.
#[test]
fn a_window_for_a_duration_folds_each_burst_born_inside_it() {
    let mut harness = watching();
    absorb(&mut harness, Some(SETTLE * 5));

    for name in ["a.rs", "b.rs"] {
        let concluded = drift(&mut harness, name);
        assert!(folded(&harness, &concluded), "{name}: {:?}", concluded.diagnostics);
    }
    assert_eq!(counts(&harness, "w"), (0, 2));
    harness.advance(SETTLE * 5);
    let lapsed = drift(&mut harness, "c.rs");

    assert_eq!(lapsed.effects().len(), 1, "a burst born past its end runs");
}

/// A writer that never rests is taken in at its bound where it began inside a window, and runs at
/// its next: it goes on in another burst, woken as that starts, past the window's end.
#[test]
fn a_writer_that_never_rests_runs_once_a_window_has_lapsed() {
    let mut harness = bounded();
    absorb(&mut harness, Some(SETTLE));

    for ended in [(0, 1), (1, 1)] {
        for _ in 0..4 {
            write(&mut harness);
            harness.advance(SETTLE / 2);
        }
        // Its bound sent the closing read, which the writer goes on through.
        write(&mut harness);
        harness.read("w");
        assert_eq!(counts(&harness, "w"), ended);
    }
}

/// A burst that would run nothing leaves the window standing: an overflow's reseed over an unchanged
/// tree pins, silently, and the window folds the first burst that would run.
#[test]
fn a_burst_that_would_run_nothing_leaves_the_window_standing() {
    let mut harness = watching();
    absorb(&mut harness, None);
    harness.step(Input::SensorOverflow);

    let reseeded = harness.read("w");

    assert!(reseeded.effects().is_empty(), "{:?}", reseeded.effects());
    assert!(!folded(&harness, &reseeded), "it pins, silently: {:?}", reseeded.diagnostics);
    assert_eq!(windows(&harness).len(), 1, "the window stands");
    let concluded = drift(&mut harness, "echo.rs");
    assert!(folded(&harness, &concluded), "{:?}", concluded.diagnostics);
    assert_eq!(counts(&harness, "w"), (0, 1));
}

/// A window armed while the read after a run is in flight folds the burst that read restarts, born
/// under it: here on a write said while it read.
#[test]
fn a_burst_a_run_restarts_under_a_live_window_folds() {
    let mut harness = rebasing();
    absorb(&mut harness, None);
    write(&mut harness);
    harness.read("w");
    assert_eq!(harness.watch("w").label(), StateLabel::Batching, "a burst restarts");

    let concluded = harness.conclude("w");

    assert!(concluded.effects().is_empty(), "{:?}", concluded.effects());
    assert!(folded(&harness, &concluded), "{:?}", concluded.diagnostics);
    assert_eq!(counts(&harness, "w"), (1, 1), "the run before it ran, the restart folded");
}

/// Past a run a window takes in what it does at rest, whatever tells the change and however long
/// the burst it wakes is in starting: of two acts the second comes once the window has lapsed, and
/// the read after the run, or a forced run's command, ends later still. Two files made, the watched
/// directory replaced, or a file whose note an overflow lost, is taken in whole. A path gone inside
/// the window and back past it is not: that change begins at its return.
#[test]
fn a_window_takes_in_past_a_run_what_it_does_at_rest() {
    type Act = fn(&mut Harness);
    let nothing: Act = |_| {};
    let replace: Act = |harness| {
        harness.disk_mut().rename("/w", "/old");
        harness.disk_mut().create("/w/");
        harness.inject("/w", FsEvent::Gone(Departure::Renamed));
    };
    let lose_word: Act = |harness| {
        harness.disk_mut().create("/w/b.rs");
        harness.step(Input::SensorOverflow);
    };
    let remove: Act = |harness| {
        harness.disk_mut().remove("/w");
        harness.inject("/w", FsEvent::Gone(Departure::Removed));
    };
    let make_again: Act = |harness| {
        harness.disk_mut().create("/w/");
        harness.inject("/", FsEvent::Changed(ClassSet::STRUCTURE));
    };
    let scenes: [(&str, [Act; 2], u64); 5] = [
        ("two files made", [|h| make(h, "b.rs"), |h| make(h, "c.rs")], 1),
        ("the directory replaced", [replace, nothing], 1),
        ("a file made, then the directory replaced", [|h| make(h, "b.rs"), replace], 1),
        ("a file made unheard, an overflow", [lose_word, nothing], 1),
        ("the directory gone, then back", [remove, make_again], 0),
    ];
    for (scene, acts, folds) in scenes {
        let (forced, end) = running(true);
        for (stand, mut harness, end) in [
            ("at rest", bounded(), None),
            ("the read after a run in flight", rebasing(), None),
            ("a forced run's command running", forced, Some(end)),
        ] {
            absorb(&mut harness, None);
            for act in acts {
                harness.advance(SETTLE * 3 / 5);
                act(&mut harness);
            }
            assert_eq!(windows(&harness), [], "fixture: the window lapsed between the two");
            harness.advance(SETTLE);
            if let Some(end) = end {
                harness.step(end);
            }
            while harness.watch("w").label() == StateLabel::Rebasing {
                harness.read("w");
            }

            harness.conclude("w");

            assert_eq!(counts(&harness, "w").1, folds, "{scene}, {stand}");
        }
    }
}

/// Neither what a run absorbs nor what its own binds found as it started wakes the next burst: a
/// window armed over the command, which alone writes inside it, lapses, and what those binds found
/// is run on. Here that is `a.rs` written past the read that ran it, whose watch the run's commit
/// asked for again where an overflow had lost word of it.
#[test]
fn a_window_a_runs_command_alone_wrote_in_lapses() {
    let mut harness = bounded();
    write(&mut harness);
    harness.advance_to_read("w");
    harness.step(Input::SensorOverflow);
    let read = harness.disk().probe(harness.request("w"));
    harness.disk_mut().write("/w/a.rs", 1);
    let fired = harness.answer("w", read);
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    absorb(&mut harness, None);
    harness.advance(SETTLE * 3 / 5);
    write(&mut harness);
    harness.advance(SETTLE * 3 / 5);
    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    harness.read("w");

    harness.conclude("w");

    assert_eq!(counts(&harness, "w"), (2, 0));
}

/// An `absorb` for no duration arms a window of one settle, spent at its first fold; one for a
/// duration, a window of that duration, which its folds leave standing. A later arming takes the
/// earlier one's place, and each is said.
#[test]
fn an_absorb_arms_a_window_of_a_settle_or_of_its_duration() {
    let mut harness = watching();
    let (watch, armed_at) = (harness.watch("w").reference(), harness.now());

    let once = absorb(&mut harness, None);

    let mode = AbsorbMode::ConsumeOnFirst;
    assert_eq!(windows(&harness), [AbsorbWindow { expiry: armed_at + SETTLE, mode }]);
    assert!(once.diagnostics.contains(&Diagnostic::AbsorbArmed { watch: watch.clone(), mode }));
    let duration = Duration::from_secs(30);
    let lasting = absorb(&mut harness, Some(duration));
    let mode = AbsorbMode::PersistUntil;
    assert_eq!(windows(&harness), [AbsorbWindow { expiry: armed_at + duration, mode }]);
    assert!(lasting.diagnostics.contains(&Diagnostic::AbsorbArmed { watch, mode }));
}
