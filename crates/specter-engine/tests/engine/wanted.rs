//! The watches wanted, stepped whole: a watch the set no longer names is removed, and one it names
//! at another seat replaced, every leaver before any arrival; one it names with other parameters is
//! rebound in place, a dynamic watch with each watch it minted, and one it names by another path to
//! where it stands runs on unsaid. A removal lets its tree go at once, and keeps nothing of it but
//! a run it started.

use super::detached;
use proptest::prelude::*;
use proptest::sample::select;
use specter_core::testkit::{exec_actions, line};
use specter_core::{
    AttachPath, ClassSet, DetachReason, Diagnostic, EffectCompletion, EffectOutcome, Failures,
    Line, MintEntry, PatternSpec, SettleSpec, StateAccount, StateLabel, SubtreeScan, Termination,
    WantedWatch, WatchParameters, WatchRequest,
};
use specter_engine::testkit::{
    DEFAULT_EVENTS, Harness, MAX_SETTLE, NO_EVENTS, PRESSURE, SETTLE, anchor_request,
    discovery_request, one_level, probe_response, watches,
};
use specter_engine::{Input, ProbeOp, WatchAccount};
use std::collections::BTreeMap;
use std::iter;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// The fixtures' watch `name` on `anchor`, hearing its tree's listings and its files' content.
fn request(name: &str, anchor: &str) -> WatchRequest {
    WatchRequest { events: DEFAULT_EVENTS, ..anchor_request(name, anchor) }
}

/// A watch the set no longer names while its burst reads is gone at its removal: one line, its read
/// cancelled, each kernel watch its tree held let go, and nothing of it at work. The read's late
/// answer is stale, and of no watch. The read is kept before the removal: no name finds it after.
#[test]
fn a_removal_mid_read_cancels_it_and_reaps_at_once() {
    let mut harness = Harness::new(["/src/a"]);
    harness.attach(request("A", "/src"));
    harness.read("A");
    let watch = harness.watch("A").id();
    harness.edit(|disk| disk.write("/src/a", 1));
    harness.advance_to_read("A");
    let request = harness.request("A").clone();

    let removal = harness.detach("A");

    let detached = Diagnostic::WatchDetached { reason: DetachReason::Removed, running: None };
    assert_eq!(removal.lines[..], [line("A", detached)]);
    let cancel = removal.probe_ops.get(&watch);
    assert!(matches!(cancel, Some(ProbeOp::Cancel { .. })), "its read is cancelled: {cancel:?}");
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
    assert_eq!(harness.engine().active_count(), 0);

    let late = harness.step(probe_response(&request, harness.disk().probe(&request)));
    let stale = Diagnostic::StaleProbeResponse { correlation: request.correlation };
    assert_eq!(late.lines[..], [Line { watch: None, diagnostic: stale }]);
}

/// An edit of a watch's parameters while its burst rests rebinds it in place: one line, its number
/// and its burst standing — nothing detached or reaped — no watch asked for again or let go, and no
/// read sent.
#[test]
fn a_parameters_edit_mid_burst_rebinds_in_place() {
    let mut harness = Harness::new(["/src/a"]);
    harness.attach(request("A", "/src"));
    harness.read("A");
    let a = harness.watch("A").id();
    harness.edit(|disk| disk.write("/src/a", 1));
    let asked = harness.watcher().asks().len();
    let mut watch = request("A", "/src");
    watch.parameters.settle.settle = SETTLE * 2;

    let edit = harness.step(watches([watch]));

    assert_eq!(edit.lines[..], [line("A", Diagnostic::WatchRebound)], "one line");
    assert_eq!(harness.watch("A").id(), a, "its number stands");
    assert_eq!(harness.watch("A").label(), StateLabel::Batching, "its burst rests on");
    assert_eq!(harness.watcher().asks().len(), asked, "no watch asked for again");
    assert_eq!(harness.watcher().held(), ["/", "/src", "/src/a"], "and none let go");
}

/// An edit of a watch's settle at rest moves the window its next burst opens for.
#[test]
fn a_settle_edit_moves_the_next_window() {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(request("A", "/src"));
    harness.read("A");
    let mut watch = request("A", "/src");
    watch.parameters.settle.settle = SETTLE * 2;
    harness.step(watches([watch]));

    harness.edit(|disk| disk.create("/src/x"));
    harness.advance(Duration::ZERO);
    harness.read("A");

    let StateAccount::Batching { reads_in_ms, .. } = harness.watch("A").state(harness.now()) else {
        panic!("its look rests the burst: {:?}", harness.watch("A").state(harness.now()))
    };
    assert_eq!(reads_in_ms, 200, "the window closes the new settle after its look");
}

/// An edit of a watch's `max_settle` bounds the burst a change opens after it, and one under that
/// burst rebinds the watch and leaves the deadline the burst armed.
#[test]
fn a_max_settle_edit_bounds_the_next_burst_and_leaves_an_armed_deadline() {
    let mut harness = Harness::new(["/src/a"]);
    harness.attach(request("A", "/src"));
    harness.read("A");
    let watch = request("A", "/src");
    let mut doubled = watch.clone();
    doubled.parameters.settle.max_settle = MAX_SETTLE * 2;
    harness.step(watches([doubled]));
    let deadline_in = |harness: &Harness| {
        let StateAccount::Batching { burst, .. } = harness.watch("A").state(harness.now()) else {
            panic!("its burst rests: {:?}", harness.watch("A").state(harness.now()))
        };
        Duration::from_millis(burst.deadline_in_ms)
    };

    harness.edit(|disk| disk.write("/src/a", 1));
    assert_eq!(deadline_in(&harness), MAX_SETTLE * 2, "the burst is bounded by the new ceiling");

    let edit = harness.step(watches([watch]));

    assert_eq!(edit.lines[..], [line("A", Diagnostic::WatchRebound)], "one line");
    assert_eq!(deadline_in(&harness), MAX_SETTLE * 2, "and the deadline the burst armed");
}

/// A watch refused its anchor's kernel watch while its command runs, and removed then, leaves its
/// run as any removed watch does: kept to its end, which says under the watch's name that the command
/// failed, and then that nothing is left. The same end delivered again is no run's: said of no watch,
/// it wakes nothing.
#[test]
fn a_run_refused_its_anchor_is_kept_past_its_watch_and_ends_once() {
    let mut harness = Harness::new(["/var/w/big.bin"]);
    harness.attach(request("test", "/var/w"));
    harness.read("test");
    harness.edit(|disk| disk.write("/var/w/big.bin", 2));
    let fired = harness.conclude("test");
    let [effect] = &fired.effects[..] else { panic!("one Effect: {:?}", fired.effects) };
    harness.refuse_next("/var/w", PRESSURE);
    harness.overflow();
    harness.detach("test");
    assert_eq!(harness.engine().active_count(), 1, "its run is at work");
    let outcome = EffectOutcome::Failed(Termination::Exit { code: 2 });
    let completion = || Input::EffectComplete(EffectCompletion::new(effect, outcome));

    let ended = harness.step(completion());
    let again = harness.step(completion());

    let failures = Failures { count: NonZeroU32::MIN, last: Termination::Exit { code: 2 } };
    let failed = Diagnostic::RunFailed { commands: NonZeroU32::MIN, failures };
    assert_eq!(ended.lines[..], [line("test", failed), line("test", Diagnostic::WatchReaped)]);
    let unawaited =
        Diagnostic::EffectCompleteUnawaited { correlation: effect.correlation, outcome };
    assert_eq!(again.lines[..], [Line { watch: None, diagnostic: unawaited }], "its line alone");
    assert_eq!(harness.engine().active_count(), 0);
}

/// The one watch wanted, as `request` asks for it, its path leading to `anchor`.
fn leading_to(anchor: &str, request: &WatchRequest) -> Input {
    let anchor = AttachPath::parse(anchor).expect("a test path");
    let wanted = WantedWatch { request: Arc::new(request.clone()), anchor };
    Input::Watches(iter::once(wanted).collect())
}

/// A path written anew that leads where it did is an edit its watch sits through: nothing is said
/// of it and nothing asked for it, and the watch, its number standing, says its path as last written.
#[test]
fn a_path_written_anew_that_leads_where_it_did_keeps_its_watch_unsaid() {
    let mut harness = Harness::new(["/src/a"]);
    harness.attach(request("A", "/src"));
    harness.read("A");
    let (watch, asked) = (harness.watch("A").id(), harness.watcher().asks().len());
    let rewritten = request("A", "/link");

    let edit = harness.step(leading_to("/src", &rewritten));

    assert!(edit.lines.is_empty() && edit.probe_ops.is_empty(), "{edit:?}");
    assert_eq!(harness.watcher().asks().len(), asked, "no watch asked for again");
    assert_eq!((harness.watch("A").id(), harness.watch("A").request()), (watch, &rewritten));
}

/// A path that comes to lead elsewhere, its block standing as it was written, replaces its watch: a
/// link retargeted between two loads.
#[test]
fn a_path_that_comes_to_lead_elsewhere_replaces_its_watch() {
    let mut harness = Harness::new(["/src/", "/next/"]);
    let linked = request("A", "/link");
    harness.step(leading_to("/src", &linked));
    harness.read("A");

    let edit = harness.step(leading_to("/next", &linked));

    assert_eq!(detached(&edit), [("A", DetachReason::Replaced, None)]);
    assert_eq!(&*harness.watch("A").anchor(), Path::new("/next"));
}

/// An edit of a watch's seat at the same path replaces it in one step: the watch removed, its tree
/// at rest reaped at once and its slots with it, and a watch of another number attached under its
/// name on a tree of its own, which finds its anchor again and reads it.
#[test]
fn a_seat_edit_at_the_same_path_attaches_on_a_tree_anew() {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(request("A", "/src"));
    harness.read("A");
    let watch = harness.watch("A").id();

    let edit = harness.step(watches([WatchRequest { scan: one_level(), ..request("A", "/src") }]));

    assert_eq!(detached(&edit), [("A", DetachReason::Replaced, None)]);
    assert_ne!(harness.watch("A").id(), watch, "another watch under the name, on another tree");
    assert_eq!(harness.watch("A").label(), StateLabel::Verifying, "its Seed reads its anchor");
    assert_eq!(harness.watcher().held(), ["/", "/src"], "each let go, then asked for again");
}

/// An edit of a dynamic watch's seat replaces it and what it minted, in one step: the dynamic watch
/// and its match detached, both as replaced, and the replacement attached, whose first walk mints
/// the match again, of another number.
#[test]
fn a_dynamic_watchs_seat_edit_cascades_and_remints() {
    let mut harness = Harness::new(["/data/x/"]);
    harness.attach(discovery_request("disc", "/data/*"));
    harness.read("disc");
    let (template, minted) = (harness.watch("disc").id(), harness.watch("disc@/data/x").id());

    let edit = harness.step(watches([WatchRequest {
        scan: one_level(),
        ..discovery_request("disc", "/data/*")
    }]));

    let both = ["disc", "disc@/data/x"].map(|name| (name, DetachReason::Replaced, None));
    assert_eq!(detached(&edit), both);
    assert!(harness.engine().watch("disc@/data/x").is_none(), "its match detached");
    assert_ne!(harness.watch("disc").id(), template, "the replacement attached");
    harness.read("disc");
    assert_ne!(harness.watch("disc@/data/x").id(), minted, "the match minted again");
}

/// A dynamic watch the set no longer names takes what it minted with it, in one step: it is detached,
/// each match after it, all as removed, every tree at rest reaped and every watch let go.
#[test]
fn a_removed_dynamic_watch_cascades() {
    let mut harness = Harness::new(["/data/x/", "/data/y/"]);
    harness.attach(discovery_request("disc", "/data/*"));
    harness.read("disc");
    let matches = ["disc@/data/x", "disc@/data/y"];
    for name in matches {
        harness.read(name);
    }

    let removed = harness.detach("disc");

    let [x, y] = matches;
    let removals = ["disc", x, y].map(|name| (name, DetachReason::Removed, None));
    assert_eq!(detached(&removed), removals);
    assert_eq!(harness.engine().watches().count(), 0);
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// An edit of a dynamic watch's parameters rebinds it and each watch it minted in place: one line,
/// no watch asked for again or let go, each match keeping its number, and a match's next run runs
/// the new actions. What it has read stands: a match made after the edit is an appearance.
#[test]
fn a_parameters_edit_rebinds_a_template_and_the_set_it_minted() {
    let mut harness = Harness::new(["/data/a/", "/data/b/"]);
    // The matches hear their tree's listings, so a change in one wakes it.
    let watch = WatchRequest { events: DEFAULT_EVENTS, ..discovery_request("disc", "/data/*") };
    harness.attach(watch.clone());
    harness.read("disc");
    let matches = ["disc@/data/a", "disc@/data/b"];
    for name in matches {
        harness.read(name);
    }
    let minted = matches.map(|name| harness.watch(name).id());
    let asked = harness.watcher().asks().len();
    let actions = exec_actions([["/bin/new"]]);
    let mut edit = watch;
    edit.parameters.spawn.actions = Arc::clone(&actions);

    let out = harness.step(watches([edit]));

    assert_eq!(out.lines[..], [line("disc", Diagnostic::WatchRebound)], "one line");
    assert_eq!(harness.watcher().asks().len(), asked, "no watch asked for again");
    assert_eq!(matches.map(|name| harness.watch(name).id()), minted, "each match keeps its number");

    harness.edit(|disk| disk.create("/data/a/f"));
    let fired = harness.conclude("disc@/data/a");
    assert!(
        matches!(&fired.effects[..], [effect] if Arc::ptr_eq(&effect.actions, &actions)),
        "the match's next run runs the new actions: {:?}",
        fired.effects,
    );

    harness.edit(|disk| disk.create("/data/c/"));
    let out = harness.conclude("disc");
    let appeared = Diagnostic::WatchAttached { entry: Some(MintEntry::Appeared) };
    assert!(
        out.lines.contains(&line("disc@/data/c", appeared)),
        "a match after the edit is an appearance: {:?}",
        out.lines,
    );
}

/// An edit of a dynamic watch's settle moves the window its match's next burst opens for.
#[test]
fn a_dynamic_watchs_settle_edit_moves_its_matches_next_window() {
    let mut harness = Harness::new(["/srv/x/"]);
    // The match hears its tree's listings, so a change in it wakes it.
    let watch = WatchRequest { events: DEFAULT_EVENTS, ..discovery_request("disc", "/srv/*") };
    harness.attach(watch.clone());
    harness.read("disc");
    harness.read("disc@/srv/x");
    let mut edit = watch;
    edit.parameters.settle.settle = SETTLE * 5;
    harness.step(watches([edit]));

    harness.edit(|disk| disk.create("/srv/x/f"));
    harness.advance(Duration::ZERO);
    harness.read("disc@/srv/x");

    let StateAccount::Batching { reads_in_ms, .. } =
        harness.watch("disc@/srv/x").state(harness.now())
    else {
        panic!("its look rests the burst: {:?}", harness.watch("disc@/srv/x").state(harness.now()))
    };
    assert_eq!(reads_in_ms, 500, "the window closes the new settle after its look");
}

/// A watch wanted at the seat another leaves in the same step starts from the tree it finds, and so
/// does the leaver's successor: each founds a tree of its own and finds its anchor anew, its Seed
/// reading.
#[test]
fn an_arrival_at_the_seat_a_leaver_leaves_starts_from_the_tree_it_finds() {
    let mut harness = Harness::new(["/srv/x/", "/srv/y/"]);
    harness.attach(request("b", "/srv/x"));
    harness.read("b");
    let left = harness.watch("b").id();

    harness.step(watches([request("a", "/srv/x"), request("b", "/srv/y")]));

    for name in ["a", "b"] {
        assert_ne!(harness.watch(name).id(), left, "{name} sits on the tree b left");
        assert_eq!(harness.watch(name).label(), StateLabel::Verifying, "{name}");
        assert!(harness.watch(name).view().is_none(), "{name} holds a view it never read");
    }
}

/// Two watches trading paths at rest both start afresh: each founds a tree of its own at its new
/// path, and finds its anchor anew, its Seed reading.
#[test]
fn two_watches_trading_paths_at_rest_both_start_afresh() {
    let mut harness = Harness::new(["/srv/x/", "/srv/y/"]);
    for (name, anchor) in [("a", "/srv/x"), ("b", "/srv/y")] {
        harness.attach(request(name, anchor));
        harness.read(name);
    }
    let left = ["a", "b"].map(|name| harness.watch(name).id());

    harness.step(watches([request("a", "/srv/y"), request("b", "/srv/x")]));

    for name in ["a", "b"] {
        assert!(!left.contains(&harness.watch(name).id()), "{name} sits on a tree left");
        assert_eq!(harness.watch(name).label(), StateLabel::Verifying, "{name}");
        assert!(harness.watch(name).view().is_none(), "{name} holds a view it never read");
    }
}

/// A replaced watch's two lines are said in one step, apart: every leaver's line first, in the names'
/// order, under its reason, then each arrival's.
#[test]
fn a_replaced_watchs_two_lines_part_around_every_other_leaver() {
    let mut harness = Harness::new(["/srv/a/", "/srv/b/", "/srv/c/"]);
    harness.attach(request("a", "/srv/a"));
    harness.attach(request("b", "/srv/b"));

    let out = harness.step(watches([
        WatchRequest { scan: one_level(), ..request("a", "/srv/a") },
        request("c", "/srv/c"),
    ]));

    assert_eq!(
        detached(&out),
        [("a", DetachReason::Replaced, None), ("b", DetachReason::Removed, None)]
    );
    let lines: Vec<(&str, &str)> = out
        .lines
        .iter()
        .filter_map(|line| match &line.diagnostic {
            Diagnostic::WatchDetached { .. } => Some(("detached", line.watch.as_deref()?)),
            Diagnostic::WatchAttached { entry: None } => Some(("attached", line.watch.as_deref()?)),
            _ => None,
        })
        .collect();
    let said = [("detached", "a"), ("detached", "b"), ("attached", "a"), ("attached", "c")];
    assert_eq!(lines, said);
}

/// A dynamic watch whose pattern is edited under the same prefix is replaced: its template would
/// anchor where it does, and matches another chain there.
#[test]
fn a_dynamic_watchs_chain_edited_under_its_prefix_replaces_it() {
    let mut harness = Harness::new(["/data/x/"]);
    harness.attach(discovery_request("disc", "/data/x*"));

    let edit = harness.step(watches([discovery_request("disc", "/data/y*")]));

    assert_eq!(detached(&edit), [("disc", DetachReason::Replaced, None)]);
}

/// A watch whose path is edited across the pattern's boundary is replaced by the other kind, each
/// way, where its path is the pattern's prefix: the anchor stands, and the kind of watch does not.
#[test]
fn a_path_edited_across_the_patterns_boundary_is_replaced_each_way() {
    let mut harness = Harness::new(["/data/x/"]);
    harness.attach(request("w", "/data"));

    let fixed = harness.watch("w").id();
    let to_pattern = harness.step(watches([discovery_request("w", "/data/*")]));
    assert_eq!(detached(&to_pattern), [("w", DetachReason::Replaced, None)], "to a pattern");
    let dynamic = harness.watch("w").id();
    assert_ne!(dynamic, fixed, "another watch under the name");

    let to_path = harness.step(watches([request("w", "/data")]));
    assert_eq!(detached(&to_path), [("w", DetachReason::Replaced, None)], "to a path");
    assert_ne!(harness.watch("w").id(), dynamic, "and another again");
}

/// What the property draws of a watch: the fields of its request it moves.
#[derive(Clone, Debug)]
struct DrawnWatch {
    target: &'static str,
    scan: SubtreeScan,
    max_settle: Duration,
    events: ClassSet,
    settle: Duration,
}

/// A set the property draws: each of `a`, `b` and `c` wanted or not, at one of the disk's two
/// directories, a path it lacks, or a pattern of their parent matching one of the two.
fn any_set() -> impl Strategy<Value = BTreeMap<&'static str, DrawnWatch>> {
    let watch = (
        select(vec!["/x/y", "/x/z", "/x/q", "/x/y*", "/x/z*"]),
        select(vec![SubtreeScan::default(), one_level()]),
        select(vec![MAX_SETTLE, MAX_SETTLE * 2]),
        select(vec![NO_EVENTS, DEFAULT_EVENTS]),
        select(vec![SETTLE, SETTLE * 2]),
    )
        .prop_map(|(target, scan, max_settle, events, settle)| DrawnWatch {
            target,
            scan,
            max_settle,
            events,
            settle,
        });
    prop::collection::btree_map(select(vec!["a", "b", "c"]), watch, 0..=3)
}

/// The requests a drawn set says, each under its name.
fn requests(drawn: BTreeMap<&'static str, DrawnWatch>) -> Vec<WatchRequest> {
    drawn
        .into_iter()
        .map(|(name, DrawnWatch { target, scan, max_settle, events, settle })| {
            let base = if PatternSpec::is_dynamic(target) {
                discovery_request(name, target)
            } else {
                anchor_request(name, target)
            };
            let parameters =
                WatchParameters { settle: SettleSpec { settle, max_settle }, ..base.parameters };
            WatchRequest { scan, events, parameters, ..base }
        })
        .collect()
}

/// Each read in flight answered from the disk, and each one its answer sends, until none is.
fn read_all(harness: &mut Harness) {
    loop {
        let Some(name) = harness
            .engine()
            .watches()
            .find(|watch| watch.is_probing())
            .map(|watch| watch.name().to_owned())
        else {
            return;
        };
        harness.read(&name);
    }
}

proptest! {
    /// A set stepped over an engine another set brought, at rest or with its reads in flight, leaves
    /// the watches requests declared the set's, name for name, each standing where it is wanted and
    /// running its request, read through the door; and the set stepped again says nothing, sends no
    /// read, and asks no watch and lets none go.
    #[test]
    fn a_set_holds_each_watch_as_asked_and_a_second_step_of_it_is_silent(
        before in any_set(),
        after in any_set(),
        at_rest: bool,
    ) {
        let mut harness = Harness::new(["/x/y/f", "/x/z/"]);
        harness.step(watches(requests(before)));
        if at_rest {
            read_all(&mut harness);
        }
        let wanted = requests(after);

        harness.step(watches(wanted.clone()));

        let mut declared: Vec<&str> = harness
            .engine()
            .watches()
            .map(WatchAccount::name)
            .filter(|name| **name == *name.block())
            .map(|name| &**name)
            .collect();
        declared.sort_unstable();
        let named: Vec<&str> = wanted.iter().map(|request| &*request.name).collect();
        prop_assert_eq!(declared, named);
        for request in &wanted {
            let watch = harness.watch(&request.name);
            prop_assert_eq!(&*watch.anchor(), request.target.written_path().as_path());
            prop_assert_eq!(watch.request(), request);
        }

        let asked = harness.watcher().asks().len();
        let held: Vec<PathBuf> =
            harness.watcher().held().into_iter().map(Path::to_path_buf).collect();
        let again = harness.step(watches(wanted));
        prop_assert!(again.lines.is_empty(), "{:?}", again.lines);
        prop_assert!(again.probe_ops.is_empty(), "{:?}", again.probe_ops);
        prop_assert_eq!(harness.watcher().asks().len(), asked, "no watch asked");
        prop_assert_eq!(harness.watcher().held(), held, "none let go");
    }
}
