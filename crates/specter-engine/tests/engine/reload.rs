//! A reload's diff, stepped whole: each watch it names removed, edited or added in one step. An edit
//! of a watch's parameters rebinds it in place, a dynamic watch with each watch it minted; an edit
//! of its identity replaces it, and what it minted with it; a removal leaves its tree to be reaped,
//! at once or where its burst ends.

use super::{detached, path};
use compact_str::CompactString;
use specter_core::testkit::single_exec_program;
use specter_core::{
    ArgPart, ArgTemplate, ClassSet, DetachReason, Diagnostic, EffectCompletion, EffectOutcome,
    EffectScope, FsEvent, MintEntry, ReapTrigger, SpawnSpec, StateLabel, SubAttachAnchor,
    SubAttachRequest, SubParameters, SubRef, SubRegistryDiff, SubtreeScan, Termination, WatchState,
};
use specter_engine::testkit::{
    DEFAULT_EVENTS, Harness, PRESSURE, SETTLE, anchor_request, discovery_request, probe_response,
};
use specter_engine::{Input, Watch};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// The fixtures' watch `name` on `anchor`, hearing its tree's listings and its files' content.
fn request(name: &str, anchor: &str) -> SubAttachRequest {
    let anchor = SubAttachAnchor::Path(PathBuf::from(anchor));
    SubAttachRequest { events: DEFAULT_EVENTS, ..anchor_request(name, anchor) }
}

/// A reload whose one change is `request` added.
fn addition(request: SubAttachRequest) -> Input {
    Input::ConfigDiff(SubRegistryDiff { added: vec![request], ..SubRegistryDiff::default() })
}

/// A reload whose one change is the watch `name` removed.
fn removal(name: &str) -> Input {
    Input::ConfigDiff(SubRegistryDiff {
        removed: vec![CompactString::from(name)],
        ..SubRegistryDiff::default()
    })
}

/// A reload whose one change is the identity of `request`'s watch edited.
fn identity_edit(request: SubAttachRequest) -> Input {
    Input::ConfigDiff(SubRegistryDiff {
        modified_identity: vec![request],
        ..SubRegistryDiff::default()
    })
}

/// A reload whose one change is the parameters of `request`'s watch edited.
fn parameters_edit(request: SubAttachRequest) -> Input {
    Input::ConfigDiff(SubRegistryDiff {
        modified_parameters: vec![request],
        ..SubRegistryDiff::default()
    })
}

/// A watch a reload removes while its burst reads leaves its tree to that burst, which ends at the
/// read's answer as any burst does: the read finds the tree changed, and runs nothing, no watch being
/// left to run, and the tree is reaped there. The read is kept before the removal: no name finds it
/// after.
#[test]
fn config_diff_mid_burst_remove_defers_reap() {
    let mut harness = Harness::new(["/src/a"]);
    harness.attach(request("A", "/src"));
    harness.read("A");
    let profile = harness.watch("A").profile();
    harness.disk_mut().write("/src/a", 1);
    harness.inject("/src/a", FsEvent::Changed(ClassSet::CONTENT));
    harness.advance_to_read("A");
    let read = harness.request("A").clone();

    harness.step(removal("A"));
    assert!(harness.engine().watch("A").is_none(), "removed");
    assert_eq!(harness.engine().active_profile_count(), 1, "its tree reads on");

    let end = harness.step(probe_response(&read, harness.disk().probe(&read)));
    assert!(end.effects().is_empty(), "no watch is left to run: {:?}", end.effects());
    let reaped = Diagnostic::ProfileReaped { profile, via: ReapTrigger::DeferredFromBurst };
    assert!(end.diagnostics.contains(&reaped), "{:?}", end.diagnostics);
}

/// An edit of a watch's parameters while its burst rests rebinds it in place: one line, its number
/// and its burst standing — nothing detached, revived or reaped — no watch asked for again or let
/// go, and no read sent.
#[test]
fn config_diff_modified_parameters_mid_burst_rebinds_in_place() {
    let mut harness = Harness::new(["/src/a"]);
    harness.attach(request("A", "/src"));
    harness.read("A");
    let sub = harness.watch("A").id();
    harness.disk_mut().write("/src/a", 1);
    harness.inject("/src/a", FsEvent::Changed(ClassSet::CONTENT));
    let asked = harness.watcher().asks().len();

    let edit = harness.step(parameters_edit(request("A", "/src")));

    let rebound =
        Diagnostic::SubRebound { sub: SubRef { id: sub, name: "A".into(), minted_by: None } };
    assert_eq!(edit.diagnostics[..], [rebound], "one line");
    assert_eq!(harness.watch("A").label(), StateLabel::Batching, "its burst rests on");
    assert_eq!(harness.watcher().asks().len(), asked, "no watch asked for again");
    assert_eq!(harness.watcher().held(), ["/", "/src", "/src/a"], "and none let go");
}

/// An edit of a watch's settle at rest moves the window its next burst opens for.
#[test]
fn config_diff_modified_parameters_settle_change_moves_the_next_window() {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(request("A", "/src"));
    harness.read("A");
    let watch = request("A", "/src");
    let parameters = SubParameters { settle: SETTLE * 2, ..watch.parameters.clone() };
    harness.step(parameters_edit(SubAttachRequest { parameters, ..watch }));

    harness.disk_mut().create("/src/x");
    harness.inject("/src", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance(Duration::ZERO);
    harness.read("A");

    let WatchState::Batching { reads_in_ms, .. } = harness.watch("A").state(harness.now()) else {
        panic!("its look rests the burst: {:?}", harness.watch("A").state(harness.now()))
    };
    assert_eq!(reads_in_ms, 200, "the window closes the new settle after its look");
}

/// An edit of a watch's identity whose request the attach refuses leaves the watch as it was: the
/// refusal's line alone, the watch's number and tree standing, no watch asked for or let go. The
/// attach's gate is asked before the removal the edit would make; no config the loader takes builds
/// such a request.
#[test]
fn config_diff_modified_identity_validate_failure_leaves_old_watch_in_place() {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(request("A", "/src"));
    harness.read("A");
    let sub = harness.watch("A").id();
    let asked = harness.watcher().asks().len();

    let edit = harness.step(identity_edit(request("A", "relative/path")));

    assert!(
        matches!(edit.diagnostics.as_slice(), [Diagnostic::AttachPathInvalid { .. }]),
        "the refusal's line alone: {:?}",
        edit.diagnostics,
    );
    assert_eq!(harness.watch("A").id(), sub, "the watch stands");
    assert_eq!(harness.watch("A").label(), StateLabel::Idle);
    assert_eq!(harness.watcher().asks().len(), asked, "no watch asked for");
    assert_eq!(harness.watcher().held(), ["/", "/src"], "and none let go");
}

/// A reload resolves each name it carries against the watches it holds. A removal of a name no watch
/// holds is said unknown and detaches nothing, by no number; an edit of the parameters of a name no
/// watch holds attaches it, said so, so a watch whose earlier attach was refused is attached by a
/// later reload rather than skipped for good.
#[test]
fn config_diff_unknown_removed_diagnoses_unknown_modified_retries_as_attach() {
    let mut harness = Harness::new([]);

    let removed = harness.step(removal("ghost"));
    let edited = harness.step(parameters_edit(request("revenant", "/revenant")));

    let unknown = Diagnostic::ConfigDiffUnknownSub { name: "ghost".into() };
    assert_eq!(removed.diagnostics[..], [unknown], "its line alone");
    let attached = Diagnostic::ConfigDiffRebindFallbackAttach { name: "revenant".into() };
    assert!(edited.diagnostics.contains(&attached), "{:?}", edited.diagnostics);
    assert!(harness.engine().watch("revenant").is_some(), "attached");
}

/// A run's completion that arrives after its watch's tree is gone is said by the watch's number,
/// with its Effect and how its command ended, and wakes nothing: here the watch parked while its
/// command ran, refused at an overflow's re-ask, and a reload's removal reaped the park at once.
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
    harness.step(removal("test"));
    assert_eq!(harness.engine().active_profile_count(), 0, "the park reaped at once");

    let outcome = EffectOutcome::Failed(Termination::Exit { code: 2 });
    let late = harness.step(Input::EffectComplete(EffectCompletion::new(effect, outcome)));

    let correlation = effect.correlation;
    let unknown = Diagnostic::EffectCompleteForUnknownSub { sub, correlation, outcome };
    assert_eq!(late.diagnostics[..], [unknown], "its line alone");
    assert_eq!(harness.engine().active_profile_count(), 0, "it wakes nothing");
}

/// An edit of a watch's identity at the same path replaces it in one step: the watch removed, its
/// tree at rest reaped at once and its slots with it, and a watch of another number attached under
/// its name on a tree of its own, which looks for its anchor under `/` again and reads it.
#[test]
fn config_diff_modified_identity_same_path_attaches_on_a_tree_anew() {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(request("A", "/src"));
    harness.read("A");
    let (sub, profile) = (harness.watch("A").id(), harness.watch("A").profile());
    let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();

    let edit =
        harness.step(identity_edit(SubAttachRequest { scan: one_level, ..request("A", "/src") }));

    let a = SubRef { id: sub, name: "A".into(), minted_by: None };
    assert_eq!(detached(&edit), [(a, DetachReason::ConfigDiffIdentityChanged)]);
    let reaped = Diagnostic::ProfileReaped { profile, via: ReapTrigger::Immediate };
    assert!(edit.diagnostics.contains(&reaped), "{:?}", edit.diagnostics);
    assert_ne!(harness.watch("A").id(), sub, "another watch under the name");
    let looking = WatchState::Pending { awaits: "src".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("A").state(harness.now()), looking);
    harness.read("A");
    assert_eq!(harness.watch("A").label(), StateLabel::Verifying, "its Seed reads its anchor");
}

/// A dynamic watch a reload adds attaches as an attached one does: it looks for its prefix in the
/// diff's own step, and its first walk mints a watch a match.
#[test]
fn config_diff_add_dynamic_attaches_and_first_reconcile_mints() {
    let mut harness = Harness::new(["/data/x/"]);

    harness.step(addition(discovery_request("disc", "/data/*")));

    let looking =
        WatchState::Pending { awaits: "data".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("disc").state(harness.now()), looking);
    assert!(harness.watch("disc").is_probing(), "its look leaves with the diff");
    harness.read("disc");
    let minted = harness.read("disc");
    let template = harness.watch("disc").id();
    assert!(
        minted.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::DiscoveryMinted { template: t, entry: MintEntry::Enumerated, .. }
                if *t == template
        )),
        "{:?}",
        minted.diagnostics,
    );
    assert_eq!(harness.watch("disc@/data/x").template().map(Watch::id), Some(template));
}

/// An edit of a dynamic watch's identity replaces it and what it minted, in one step: the dynamic
/// watch and its match detached, each under its reason, and the replacement attached, whose first
/// walk mints the match again, of another number.
#[test]
fn config_diff_modify_template_cascades_and_remints() {
    let mut harness = Harness::new(["/data/x/"]);
    harness.attach(discovery_request("disc", "/data/*"));
    harness.read("disc");
    let (template, minted) = (harness.watch("disc").id(), harness.watch("disc@/data/x").id());

    let edit = harness.step(identity_edit(discovery_request("disc", "/data/*")));

    let disc = SubRef { id: template, name: "disc".into(), minted_by: None };
    let x = SubRef { id: minted, name: "disc@/data/x".into(), minted_by: Some(template) };
    assert_eq!(
        detached(&edit),
        [(disc, DetachReason::ConfigDiffIdentityChanged), (x, DetachReason::TemplateDetached)]
    );
    assert!(harness.engine().watch("disc@/data/x").is_none(), "its match detached");
    assert_ne!(harness.watch("disc").id(), template, "the replacement attached");
    harness.read("disc");
    assert_ne!(harness.watch("disc@/data/x").id(), minted, "the match minted again");
}

/// A dynamic watch a reload removes takes what it minted with it, in one step: it is detached, each
/// match after it, every tree at rest reaped and every watch let go.
#[test]
fn config_diff_remove_dynamic_cascades() {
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

    let removed = harness.step(removal("disc"));

    let [x, y] = minted;
    assert_eq!(
        detached(&removed),
        [
            (disc, DetachReason::ConfigDiffRemoved),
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
fn config_diff_modified_parameters_rebinds_a_template_and_the_set_it_minted() {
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

    let out = harness.step(parameters_edit(edit));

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

/// A dynamic watch's rebind reaches each tree it minted onto: a match rebound apart by its own name
/// takes the dynamic watch's parameters back at its next rebind, and the next window that tree opens
/// is the least settle of the watches there — an operator's beside the match included.
#[test]
fn config_diff_modified_parameters_of_a_template_moves_each_minted_window() {
    let mut harness = Harness::new(["/srv/x/"]);
    let watch = SubAttachRequest { events: DEFAULT_EVENTS, ..discovery_request("disc", "/srv/*") };
    harness.attach(watch.clone());
    harness.read("disc");
    harness.read("disc@/srv/x");
    let operator = request("op", "/srv/x");
    let parameters = SubParameters { settle: SETTLE * 3, ..operator.parameters.clone() };
    harness.attach(SubAttachRequest { parameters, ..operator });
    let shared = harness.watch("disc@/srv/x").profile();
    assert_eq!(harness.watch("op").profile(), shared, "premise: op joins the match's tree");
    let mut slow = watch.clone();
    slow.parameters.settle = SETTLE * 5;
    harness.step(parameters_edit(slow.clone()));

    let mut apart = watch;
    apart.name = "disc@/srv/x".into();
    apart.parameters.settle = SETTLE / 2;
    let out = harness.step(parameters_edit(apart));
    let template = harness.watch("disc").id();
    let x = SubRef {
        id: harness.watch("disc@/srv/x").id(),
        name: "disc@/srv/x".into(),
        minted_by: Some(template),
    };
    assert_eq!(out.diagnostics[..], [Diagnostic::SubRebound { sub: x }], "named with its template");
    assert_eq!(harness.watch("disc@/srv/x").settle(), SETTLE / 2, "premise: the match runs apart");

    let mut command = slow;
    command.parameters.spawn = SpawnSpec::new(
        single_exec_program([ArgTemplate::new([ArgPart::literal("/bin/new")])], Duration::MAX),
        EffectScope::SubtreeRoot,
    );
    harness.step(parameters_edit(command));
    assert_eq!(harness.watch("disc@/srv/x").settle(), SETTLE * 5, "the rebind restores the match");

    harness.disk_mut().create("/srv/x/f");
    harness.inject("/srv/x", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance(Duration::ZERO);
    harness.read("op");
    let WatchState::Batching { reads_in_ms, .. } = harness.watch("op").state(harness.now()) else {
        panic!("its look rests the burst: {:?}", harness.watch("op").state(harness.now()))
    };
    assert_eq!(reads_in_ms, 300, "op's settle, the least once the match is restored");
}
