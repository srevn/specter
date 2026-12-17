//! The watches wanted, stepped whole: a watch the set no longer names is removed, and one it names
//! at another seat replaced, every leaver before any arrival; one it names with other parameters is
//! rebound in place, a dynamic watch with each watch it minted. A removal leaves its tree to be
//! reaped, at once or where its burst ends.

use super::detached;
use proptest::prelude::*;
use proptest::sample::select;
use specter_core::testkit::single_exec_program;
use specter_core::{
    ArgPart, ArgTemplate, ClassSet, DetachReason, Diagnostic, EffectCompletion, EffectOutcome,
    EffectScope, FsEvent, MintEntry, PatternSpec, ReapTrigger, ScanConfig, SpawnSpec, StateLabel,
    SubAttachRequest, SubAttachTarget, SubParameters, SubRef, SubtreeScan, Termination, WatchState,
};
use specter_engine::testkit::{
    DEFAULT_EVENTS, Harness, MAX_SETTLE, NO_EVENTS, PRESSURE, SETTLE, anchor_request,
    discovery_request, probe_response, watches,
};
use specter_engine::{Input, Watch, WatchReaction};
use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// The fixtures' watch `name` on `anchor`, hearing its tree's listings and its files' content.
fn request(name: &str, anchor: &str) -> SubAttachRequest {
    SubAttachRequest { events: DEFAULT_EVENTS, ..anchor_request(name, anchor) }
}

/// A scan one level deep: a knob that moves a watch to another tree.
fn one_level() -> SubtreeScan {
    SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build()
}

/// A watch the set no longer names while its burst reads leaves its tree to that burst, which ends
/// at the read's answer as any burst does: the read finds the tree changed, and runs nothing, no
/// watch being left to run, and the tree is reaped there. The read is kept before the removal: no
/// name finds it after.
#[test]
fn a_removal_mid_burst_defers_the_reap() {
    let mut harness = Harness::new(["/src/a"]);
    harness.attach(request("A", "/src"));
    harness.read("A");
    let profile = harness.watch("A").profile();
    harness.disk_mut().write("/src/a", 1);
    harness.inject("/src/a", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("A");
    let read = harness.request("A").clone();

    harness.detach("A");
    assert!(harness.engine().watch("A").is_none(), "removed");
    assert_eq!(harness.engine().active_profile_count(), 1, "its tree reads on");

    let end = harness.step(probe_response(&read, harness.disk().probe(&read)));
    assert!(end.effects().is_empty(), "no watch is left to run: {:?}", end.effects());
    let reaped = Diagnostic::ProfileReaped { profile, via: ReapTrigger::DeferredFromBurst };
    assert!(end.diagnostics.contains(&reaped), "{:?}", end.diagnostics);
}

/// A watch removed while a burst born under its `absorb` window reads leaves that window nothing to
/// take in: the read's answer, over a changed tree, says the reap alone.
#[test]
fn a_removal_mid_burst_folds_nothing_under_an_absorb_window() {
    let mut harness = Harness::new(["/src/a"]);
    harness.attach(request("A", "/src"));
    harness.read("A");
    let profile = harness.watch("A").profile();
    harness.step(Input::ArmAbsorb { sub: harness.watch("A").id(), duration: None });
    harness.disk_mut().write("/src/a", 1);
    harness.inject("/src/a", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("A");
    let read = harness.request("A").clone();
    harness.detach("A");

    let end = harness.step(probe_response(&read, harness.disk().probe(&read)));

    let reaped = Diagnostic::ProfileReaped { profile, via: ReapTrigger::DeferredFromBurst };
    assert_eq!(end.diagnostics[..], [reaped]);
}

/// A watch removed while its burst reads, over a watch nested in its tree whose burst is open, is
/// not held for it: the read's answer reaps its tree, the nested watch's alone left at work.
#[test]
fn a_removal_mid_burst_drains_for_no_nested_watch() {
    let mut harness = Harness::new(["/src/mid/foo/"]);
    for (name, anchor) in [("parent", "/src"), ("child", "/src/mid/foo")] {
        harness.attach(request(name, anchor));
        harness.read(name);
    }
    let profile = harness.watch("parent").profile();
    harness.disk_mut().create("/src/mid/foo/x");
    harness.inject("/src/mid/foo", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance(Duration::ZERO);
    for name in ["parent", "child"] {
        harness.read(name);
    }
    harness.advance_to_read("parent");
    assert!(harness.watch("child").is_probing(), "premise: the child's burst is open");
    let read = harness.request("parent").clone();
    harness.detach("parent");

    let end = harness.step(probe_response(&read, harness.disk().probe(&read)));

    let reaped = Diagnostic::ProfileReaped { profile, via: ReapTrigger::DeferredFromBurst };
    assert_eq!(end.diagnostics[..], [reaped]);
    assert_eq!(harness.engine().active_profile_count(), 1);
}

/// An edit of a watch's parameters while its burst rests rebinds it in place: one line, its number
/// and its burst standing — nothing detached, revived or reaped — no watch asked for again or let
/// go, and no read sent.
#[test]
fn a_parameters_edit_mid_burst_rebinds_in_place() {
    let mut harness = Harness::new(["/src/a"]);
    harness.attach(request("A", "/src"));
    harness.read("A");
    let sub = harness.watch("A").id();
    harness.disk_mut().write("/src/a", 1);
    harness.inject("/src/a", FsEvent::Changed(ClassSet::CONTENT));
    let asked = harness.watcher().asks().len();
    let watch = request("A", "/src");
    let parameters = SubParameters { settle: SETTLE * 2, ..watch.parameters.clone() };

    let edit = harness.step(watches([SubAttachRequest { parameters, ..watch }]));

    let rebound =
        Diagnostic::SubRebound { sub: SubRef { id: sub, name: "A".into(), minted_by: None } };
    assert_eq!(edit.diagnostics[..], [rebound], "one line");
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
    let watch = request("A", "/src");
    let parameters = SubParameters { settle: SETTLE * 2, ..watch.parameters.clone() };
    harness.step(watches([SubAttachRequest { parameters, ..watch }]));

    harness.disk_mut().create("/src/x");
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance(Duration::ZERO);
    harness.read("A");

    let WatchState::Batching { reads_in_ms, .. } = harness.watch("A").state(harness.now()) else {
        panic!("its look rests the burst: {:?}", harness.watch("A").state(harness.now()))
    };
    assert_eq!(reads_in_ms, 200, "the window closes the new settle after its look");
}

/// A run's completion that arrives after its watch's tree is gone is said by the watch's number,
/// with its Effect and how its command ended, and wakes nothing: here the watch parked while its
/// command ran, refused at an overflow's re-ask, and its removal from the set reaped the park at
/// once.
#[test]
fn effect_complete_after_its_tree_is_reaped_is_said_unknown() {
    let mut harness = Harness::new(["/var/w/big.bin"]);
    harness.attach(request("test", "/var/w"));
    harness.read("test");
    let sub = harness.watch("test").id();
    harness.disk_mut().write("/var/w/big.bin", 2);
    harness.inject("/var/w/big.bin", FsEvent::Changed(ClassSet::CONTENT));
    let fired = harness.conclude("test");
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    harness.refuse_next("/var/w", PRESSURE);
    harness.step(Input::SensorOverflow);
    assert_eq!(harness.watch("test").label(), StateLabel::Parked);
    harness.detach("test");
    assert_eq!(harness.engine().active_profile_count(), 0, "the park reaped at once");

    let outcome = EffectOutcome::Failed(Termination::Exit { code: 2 });
    let late = harness.step(Input::EffectComplete(EffectCompletion::new(effect, outcome)));

    let correlation = effect.correlation;
    let unknown = Diagnostic::EffectCompleteForUnknownSub { sub, correlation, outcome };
    assert_eq!(late.diagnostics[..], [unknown], "its line alone");
    assert_eq!(harness.engine().active_profile_count(), 0, "it wakes nothing");
}

/// An edit of a watch's seat at the same path replaces it in one step: the watch removed, its tree
/// at rest reaped at once and its slots with it, and a watch of another number attached under its
/// name on a tree of its own, which finds its anchor again and reads it.
#[test]
fn a_seat_edit_at_the_same_path_attaches_on_a_tree_anew() {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(request("A", "/src"));
    harness.read("A");
    let (sub, profile) = (harness.watch("A").id(), harness.watch("A").profile());

    let edit =
        harness.step(watches([SubAttachRequest { scan: one_level(), ..request("A", "/src") }]));

    let a = SubRef { id: sub, name: "A".into(), minted_by: None };
    assert_eq!(detached(&edit), [(a, DetachReason::Replaced)]);
    let reaped = Diagnostic::ProfileReaped { profile, via: ReapTrigger::Immediate };
    assert!(edit.diagnostics.contains(&reaped), "{:?}", edit.diagnostics);
    assert_ne!(harness.watch("A").id(), sub, "another watch under the name");
    assert_ne!(harness.watch("A").profile(), profile, "on another tree");
    assert_eq!(harness.watch("A").label(), StateLabel::Verifying, "its Seed reads its anchor");
    assert_eq!(harness.watcher().held(), ["/", "/src"], "each let go, then asked for again");
}

/// An edit of a dynamic watch's seat replaces it and what it minted, in one step: the dynamic watch
/// and its match detached, each under its reason, and the replacement attached, whose first walk
/// mints the match again, of another number.
#[test]
fn a_dynamic_watchs_seat_edit_cascades_and_remints() {
    let mut harness = Harness::new(["/data/x/"]);
    harness.attach(discovery_request("disc", "/data/*"));
    harness.read("disc");
    let (template, minted) = (harness.watch("disc").id(), harness.watch("disc@/data/x").id());

    let edit = harness.step(watches([SubAttachRequest {
        scan: one_level(),
        ..discovery_request("disc", "/data/*")
    }]));

    let disc = SubRef { id: template, name: "disc".into(), minted_by: None };
    let x = SubRef { id: minted, name: "disc@/data/x".into(), minted_by: Some(template) };
    assert_eq!(
        detached(&edit),
        [(disc, DetachReason::Replaced), (x, DetachReason::TemplateDetached)]
    );
    assert!(harness.engine().watch("disc@/data/x").is_none(), "its match detached");
    assert_ne!(harness.watch("disc").id(), template, "the replacement attached");
    harness.read("disc");
    assert_ne!(harness.watch("disc@/data/x").id(), minted, "the match minted again");
}

/// A dynamic watch the set no longer names takes what it minted with it, in one step: it is detached,
/// each match after it, every tree at rest reaped and every watch let go.
#[test]
fn a_removed_dynamic_watch_cascades() {
    let mut harness = Harness::new(["/data/x/", "/data/y/"]);
    harness.attach(discovery_request("disc", "/data/*"));
    harness.read("disc");
    let matches = ["disc@/data/x", "disc@/data/y"];
    for name in matches {
        harness.read(name);
    }
    let template = harness.watch("disc").id();
    let disc = SubRef { id: template, name: "disc".into(), minted_by: None };
    let minted = matches.map(|name| SubRef {
        id: harness.watch(name).id(),
        name: name.into(),
        minted_by: Some(template),
    });

    let removed = harness.detach("disc");

    let [x, y] = minted;
    assert_eq!(
        detached(&removed),
        [
            (disc, DetachReason::Removed),
            (x, DetachReason::TemplateDetached),
            (y, DetachReason::TemplateDetached),
        ],
    );
    let reaps = removed.diagnostics.iter().filter(|line| {
        matches!(line, Diagnostic::ProfileReaped { via: ReapTrigger::Immediate, .. })
    });
    assert_eq!(reaps.count(), 3, "every tree reaped: {:?}", removed.diagnostics);
    assert_eq!(harness.engine().watches().count(), 0);
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
}

/// An edit of a dynamic watch's parameters rebinds it and each watch it minted in place: one line,
/// no watch asked for again or let go, each match keeping its number, and a match's next run runs
/// the new program. Its enumeration stands closed: a match made after the edit is an appearance.
#[test]
fn a_parameters_edit_rebinds_a_template_and_the_set_it_minted() {
    let mut harness = Harness::new(["/data/a/", "/data/b/"]);
    // The matches hear their tree's listings, so a change in one wakes it.
    let watch = SubAttachRequest { events: DEFAULT_EVENTS, ..discovery_request("disc", "/data/*") };
    harness.attach(watch.clone());
    harness.read("disc");
    let matches = ["disc@/data/a", "disc@/data/b"];
    for name in matches {
        harness.read(name);
    }
    let template = harness.watch("disc").id();
    let minted = matches.map(|name| harness.watch(name).id());
    let asked = harness.watcher().asks().len();
    let program =
        single_exec_program([ArgTemplate::new([ArgPart::literal("/bin/new")])], Duration::MAX);
    let mut edit = watch;
    edit.parameters.spawn = SpawnSpec::new(Arc::clone(&program), EffectScope::SubtreeRoot);

    let out = harness.step(watches([edit]));

    let disc = SubRef { id: template, name: "disc".into(), minted_by: None };
    assert_eq!(out.diagnostics[..], [Diagnostic::SubRebound { sub: disc }], "one line");
    assert_eq!(harness.watcher().asks().len(), asked, "no watch asked for again");
    assert_eq!(matches.map(|name| harness.watch(name).id()), minted, "each match keeps its number");

    harness.disk_mut().create("/data/a/f");
    harness.inject("/data/a", FsEvent::Changed(ClassSet::STRUCTURE));
    let fired = harness.conclude("disc@/data/a");
    assert!(
        matches!(fired.effects(), [effect] if Arc::ptr_eq(&effect.program, &program)),
        "the match's next run runs the new program: {:?}",
        fired.effects(),
    );

    harness.disk_mut().create("/data/c/");
    harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
    let out = harness.conclude("disc");
    assert!(
        out.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::DiscoveryMinted { template: t, entry: MintEntry::Appeared, .. }
                if *t == template
        )),
        "a match after the edit is an appearance: {:?}",
        out.diagnostics,
    );
}

/// An edit of a dynamic watch's settle moves the window its match's next burst opens for.
#[test]
fn a_dynamic_watchs_settle_edit_moves_its_matches_next_window() {
    let mut harness = Harness::new(["/srv/x/"]);
    // The match hears its tree's listings, so a change in it wakes it.
    let watch = SubAttachRequest { events: DEFAULT_EVENTS, ..discovery_request("disc", "/srv/*") };
    harness.attach(watch.clone());
    harness.read("disc");
    harness.read("disc@/srv/x");
    let parameters = SubParameters { settle: SETTLE * 5, ..watch.parameters.clone() };
    harness.step(watches([SubAttachRequest { parameters, ..watch }]));

    harness.disk_mut().create("/srv/x/f");
    harness.inject("/srv/x", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance(Duration::ZERO);
    harness.read("disc@/srv/x");

    let WatchState::Batching { reads_in_ms, .. } =
        harness.watch("disc@/srv/x").state(harness.now())
    else {
        panic!("its look rests the burst: {:?}", harness.watch("disc@/srv/x").state(harness.now()))
    };
    assert_eq!(reads_in_ms, 500, "the window closes the new settle after its look");
}

/// A dynamic watch's rebind reaches each tree it minted onto: the next window that tree opens is
/// the least settle of the watches there, the match's moved with its dynamic watch, an operator's
/// beside the match included.
#[test]
fn a_template_rebind_moves_each_minted_window() {
    let mut harness = Harness::new(["/srv/x/"]);
    let watch = SubAttachRequest { events: DEFAULT_EVENTS, ..discovery_request("disc", "/srv/*") };
    harness.attach(watch.clone());
    harness.read("disc");
    harness.read("disc@/srv/x");
    let operator = request("op", "/srv/x");
    let parameters = SubParameters { settle: SETTLE * 3, ..operator.parameters.clone() };
    let operator = SubAttachRequest { parameters, ..operator };
    harness.attach(operator.clone());
    let shared = harness.watch("disc@/srv/x").profile();
    assert_eq!(harness.watch("op").profile(), shared, "premise: op joins the match's tree");
    let mut slow = watch;
    slow.parameters.settle = SETTLE * 5;

    harness.step(watches([slow, operator]));
    assert_eq!(harness.watch("disc@/srv/x").settle(), SETTLE * 5, "the rebind reaches the match");

    harness.disk_mut().create("/srv/x/f");
    harness.inject("/srv/x", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance(Duration::ZERO);
    harness.read("op");
    let WatchState::Batching { reads_in_ms, .. } = harness.watch("op").state(harness.now()) else {
        panic!("its look rests the burst: {:?}", harness.watch("op").state(harness.now()))
    };
    assert_eq!(reads_in_ms, 300, "op's settle, the least once the match's moved");
}

/// A watch wanted at the seat another leaves in the same step starts from the tree it finds: the
/// leaver goes first, its tree at rest reaped, so neither the arrival nor the leaver's successor
/// sits on that tree, its baseline and its counts; each finds its anchor anew, its Seed reading.
#[test]
fn an_arrival_at_the_seat_a_leaver_leaves_starts_from_the_tree_it_finds() {
    let mut harness = Harness::new(["/srv/x/", "/srv/y/"]);
    harness.attach(request("b", "/srv/x"));
    harness.read("b");
    let left = harness.watch("b").profile();

    harness.step(watches([request("a", "/srv/x"), request("b", "/srv/y")]));

    for name in ["a", "b"] {
        assert_ne!(harness.watch(name).profile(), left, "{name} sits on the tree b left");
        assert_eq!(harness.watch(name).label(), StateLabel::Verifying, "{name}");
        assert!(harness.watch(name).view().is_none(), "{name} holds a view it never read");
    }
}

/// Two watches trading paths at rest both start afresh: each leaves before either arrives, its tree
/// reaped, so neither sits on the tree the other left, and each finds its anchor anew, its Seed
/// reading.
#[test]
fn two_watches_trading_paths_at_rest_both_start_afresh() {
    let mut harness = Harness::new(["/srv/x/", "/srv/y/"]);
    for (name, anchor) in [("a", "/srv/x"), ("b", "/srv/y")] {
        harness.attach(request(name, anchor));
        harness.read(name);
    }
    let left = ["a", "b"].map(|name| harness.watch(name).profile());

    harness.step(watches([request("a", "/srv/y"), request("b", "/srv/x")]));

    for name in ["a", "b"] {
        assert!(!left.contains(&harness.watch(name).profile()), "{name} sits on a tree left");
        assert_eq!(harness.watch(name).label(), StateLabel::Verifying, "{name}");
        assert!(harness.watch(name).view().is_none(), "{name} holds a view it never read");
    }
}

/// A watch trading onto the tree another leaves in its burst joins that burst: the tree, whose reap
/// waited for the burst's end, is taken up again, and runs for the change made before the trade.
#[test]
fn a_watch_trading_onto_a_tree_in_a_burst_joins_it() {
    let mut harness = Harness::new(["/srv/x/", "/srv/y/f"]);
    for (name, anchor) in [("a", "/srv/x"), ("b", "/srv/y")] {
        harness.attach(request(name, anchor));
        harness.read(name);
    }
    let tree = harness.watch("b").profile();
    harness.disk_mut().write("/srv/y/f", 1);
    harness.inject("/srv/y/f", FsEvent::Changed(ClassSet::CONTENT));

    let traded = harness.step(watches([request("a", "/srv/y"), request("b", "/srv/x")]));

    assert_eq!(harness.watch("a").profile(), tree, "a sits on the tree b left in its burst");
    let revived = Diagnostic::ReapPendingCancelled { profile: tree };
    assert!(traded.diagnostics.contains(&revived), "{:?}", traded.diagnostics);
    let fired = harness.conclude("a");
    assert_eq!(fired.effects().len(), 1, "a runs for the change: {:?}", fired.effects());
}

/// A replaced watch's two lines are said in one step, apart: every leaver's line first, in the names'
/// order, under its reason, then each arrival's.
#[test]
fn a_replaced_watchs_two_lines_part_around_every_other_leaver() {
    let mut harness = Harness::new(["/srv/a/", "/srv/b/", "/srv/c/"]);
    harness.attach(request("a", "/srv/a"));
    harness.attach(request("b", "/srv/b"));
    let [a, b] = ["a", "b"].map(|name| SubRef {
        id: harness.watch(name).id(),
        name: name.into(),
        minted_by: None,
    });

    let out = harness.step(watches([
        SubAttachRequest { scan: one_level(), ..request("a", "/srv/a") },
        request("c", "/srv/c"),
    ]));

    assert_eq!(detached(&out), [(a, DetachReason::Replaced), (b, DetachReason::Removed)]);
    let lines: Vec<(&str, &str)> = out
        .diagnostics
        .iter()
        .filter_map(|line| match line {
            Diagnostic::SubDetached { sub, .. } => Some(("detached", sub.name.as_str())),
            Diagnostic::SubAttached { sub, .. } => Some(("attached", sub.name.as_str())),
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
    let disc = SubRef { id: harness.watch("disc").id(), name: "disc".into(), minted_by: None };

    let edit = harness.step(watches([discovery_request("disc", "/data/y*")]));

    assert_eq!(detached(&edit), [(disc, DetachReason::Replaced)]);
}

/// A watch whose path is edited across the pattern's boundary is replaced by the other kind, each
/// way, where its path is the pattern's prefix: the anchor stands, and the kind of watch does not.
#[test]
fn a_path_edited_across_the_patterns_boundary_is_replaced_each_way() {
    let mut harness = Harness::new(["/data/x/"]);
    harness.attach(request("w", "/data"));
    let held = |harness: &Harness| SubRef {
        id: harness.watch("w").id(),
        name: "w".into(),
        minted_by: None,
    };

    let fixed = held(&harness);
    let to_pattern = harness.step(watches([discovery_request("w", "/data/*")]));
    assert_eq!(detached(&to_pattern), [(fixed, DetachReason::Replaced)], "to a pattern");

    let dynamic = held(&harness);
    let to_path = harness.step(watches([request("w", "/data")]));
    assert_eq!(detached(&to_path), [(dynamic, DetachReason::Replaced)], "to a path");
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
        select(vec![SubtreeScan::builder().build(), one_level()]),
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
fn requests(drawn: BTreeMap<&'static str, DrawnWatch>) -> Vec<SubAttachRequest> {
    drawn
        .into_iter()
        .map(|(name, DrawnWatch { target, scan, max_settle, events, settle })| {
            let base = if PatternSpec::is_dynamic(target) {
                discovery_request(name, target)
            } else {
                anchor_request(name, target)
            };
            let parameters = SubParameters { settle, ..base.parameters };
            SubAttachRequest { scan, max_settle, events, parameters, ..base }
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
    /// the watches requests declared the set's, name for name, each sitting as asked, read through
    /// the door; and the set stepped again says nothing, sends no read, and asks no watch and lets
    /// none go.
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
            .filter(|watch| watch.template().is_none())
            .map(Watch::name)
            .collect();
        declared.sort_unstable();
        let named: Vec<&str> = wanted.iter().map(|request| request.name.as_str()).collect();
        prop_assert_eq!(declared, named);
        for request in &wanted {
            let watch = harness.watch(&request.name);
            // A path's watch reads its tree under its scan, and a pattern's the chain; a pattern's
            // scan is its matches', which the door does not say.
            let scan_config = match &request.target {
                SubAttachTarget::Path(_) => ScanConfig::Subtree(request.scan.clone()),
                SubAttachTarget::Pattern(pattern) => {
                    ScanConfig::MatchChain(Arc::clone(&pattern.chain))
                }
            };
            let (WatchReaction::Spawn { parameters, max_settle, events, .. }
            | WatchReaction::Mint { parameters, max_settle, events, .. }) = watch.reaction();
            prop_assert_eq!(&*watch.anchor(), request.target.path().as_path());
            prop_assert_eq!(&**watch.scan_config(), &scan_config);
            prop_assert_eq!(parameters, &request.parameters);
            prop_assert_eq!((max_settle, events), (request.max_settle, request.events));
        }

        let asked = harness.watcher().asks().len();
        let held: Vec<PathBuf> =
            harness.watcher().held().into_iter().map(Path::to_path_buf).collect();
        let again = harness.step(watches(wanted));
        prop_assert!(again.diagnostics.is_empty(), "{:?}", again.diagnostics);
        prop_assert!(again.probe_ops().is_empty(), "{:?}", again.probe_ops());
        prop_assert_eq!(harness.watcher().asks().len(), asked, "no watch asked");
        prop_assert_eq!(harness.watcher().held(), held, "none let go");
    }
}
