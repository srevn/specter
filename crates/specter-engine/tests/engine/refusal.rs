//! A watch the kernel refuses: each claim on the refused slot purged, a line each, the watch whose
//! anchor or descent leaned on it parked, and a view's claim kept.

use compact_str::CompactString;
use specter_core::{
    ClaimKind, ClassSet, Diagnostic, FsEvent, LossyPath, ProbeOutcome, ProbeResponse, ProfileId,
    ReapTrigger, StateLabel, SubAttachAnchor, SubAttachRequest, WatchState,
};
use specter_engine::testkit::{Harness, MAX_SETTLE, PRESSURE, anchor_request};
use specter_engine::{Input, StepOutput};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The fixtures' watch `name` on `anchor`.
fn request(name: &str, anchor: &str) -> SubAttachRequest {
    anchor_request(name, SubAttachAnchor::Path(PathBuf::from(anchor)))
}

/// The Profiles whose `claim` the refusal `out` steps purges, each at the slot the sensor refused.
fn purges(out: &StepOutput, claim: ClaimKind) -> Vec<ProfileId> {
    let refused = out.diagnostics.iter().find_map(|line| match line {
        Diagnostic::WatchOpRejected { resource, .. } => Some(*resource),
        _ => None,
    });
    out.diagnostics
        .iter()
        .filter_map(|line| match line {
            Diagnostic::ProfileClaimPurged { profile, claim: kind, resource, .. }
                if *kind == claim && Some(*resource) == refused =>
            {
                Some(*profile)
            }
            _ => None,
        })
        .collect()
}

/// A watch whose anchor's watch is refused loses its anchor's claim, which lets the watch go, and
/// parks; its detach then reaps it.
#[test]
fn anchor_claim_purged_then_detach_no_panic() {
    let mut harness = Harness::new(["/src/"]);
    harness.attach(SubAttachRequest { events: ClassSet::CONTENT, ..request("build", "/src") });
    harness.read("build");
    let profile = harness.watch("build").profile();
    assert_eq!(harness.watcher().watched("/src"), Some(ClassSet::CONTENT));

    // An overflow reseeds the watch, and its anchor's watch, asked for again, is refused.
    harness.refuse_next("/src", PRESSURE);
    let overflow = harness.step(Input::SensorOverflow);

    assert_eq!(purges(&overflow, ClaimKind::Anchor), [profile]);
    assert_eq!(harness.watch("build").label(), StateLabel::Parked);
    assert_eq!(harness.watcher().watched("/src"), None, "the anchor's watch let go");
    let detach = harness.step(Input::DetachSub(harness.watch("build").id()));
    let reaped = Diagnostic::ProfileReaped { profile, via: ReapTrigger::Immediate };
    assert!(detach.diagnostics.contains(&reaped), "{:?}", detach.diagnostics);
}

/// One refusal at an anchor two watches share purges each one's claim, a line each, and parks both;
/// the anchor's removal, heard at its parent, sends each looking for it, and either detaches alone.
#[test]
fn anchor_claim_purged_for_two_profiles_each_no_panic() {
    let mut harness = Harness::new(["/src/"]);
    // Q's bound gives it a Profile of its own on the same anchor.
    for (name, max_settle) in [("P", MAX_SETTLE), ("Q", MAX_SETTLE + Duration::from_secs(1))] {
        harness.attach(SubAttachRequest {
            events: ClassSet::CONTENT,
            max_settle,
            ..request(name, "/src")
        });
        harness.read(name);
    }
    let (p, q) = (harness.watch("P").profile(), harness.watch("Q").profile());

    harness.refuse_next("/src", PRESSURE);
    let overflow = harness.step(Input::SensorOverflow);
    assert_eq!(purges(&overflow, ClaimKind::Anchor), [p, q], "one purge a watch");
    assert_eq!(harness.watcher().watched("/src"), None, "the anchor's watch let go");

    harness.disk_mut().remove("/src");
    harness.inject("/", FsEvent::Changed(ClassSet::STRUCTURE));
    let looking = WatchState::Pending {
        awaits: CompactString::const_new("src"),
        under: LossyPath::from(Path::new("/")),
        unwatchable: None,
    };
    for name in ["P", "Q"] {
        assert_eq!(harness.watch(name).state(harness.now()), looking, "{name}");
    }

    let detach = harness.step(Input::DetachSub(harness.watch("P").id()));
    let reaped = Diagnostic::ProfileReaped { profile: p, via: ReapTrigger::Immediate };
    assert!(detach.diagnostics.contains(&reaped), "{:?}", detach.diagnostics);
    assert_eq!(harness.watch("Q").state(harness.now()), looking, "Q looks on");
}

/// A watch whose anchor's parent's watch is refused loses its parent's claim, which lets that watch
/// go, and keeps its anchor watched: the anchor's removal or rename goes unheard. Its detach then
/// reaps it.
#[test]
fn watch_root_parent_claim_purged_then_reap_no_panic() {
    let mut harness = Harness::new(["/var/log/"]);
    harness.attach(SubAttachRequest { events: ClassSet::CONTENT, ..request("watch", "/var/log") });
    harness.read("watch");
    let profile = harness.watch("watch").profile();
    assert_eq!(harness.watcher().held(), ["/var", "/var/log"]);

    harness.refuse_next("/var", PRESSURE);
    let overflow = harness.step(Input::SensorOverflow);

    assert_eq!(purges(&overflow, ClaimKind::WatchRootParent), [profile]);
    assert_eq!(
        harness.watcher().held(),
        ["/var/log"],
        "the parent's watch let go, the anchor's kept"
    );
    // The overflow's reseed, read: the watch rests before it detaches.
    harness.read("watch");
    let detach = harness.step(Input::DetachSub(harness.watch("watch").id()));
    let reaped = Diagnostic::ProfileReaped { profile, via: ReapTrigger::Immediate };
    assert!(detach.diagnostics.contains(&reaped), "{:?}", detach.diagnostics);
}

/// A descent whose prefix's watch is refused loses its prefix's claim and parks with no way back:
/// its read in flight is cancelled, nothing is held that would hear its anchor appear, and the read's
/// late answer is stale.
#[test]
fn descent_prefix_claim_purged_then_anchor_appears_no_recovery() {
    let mut harness = Harness::new(["/foo/"]);
    harness.step(Input::AttachSub(request("watch", "/foo/bar")));
    harness.read("watch");
    // Its descent waits at `/foo` for `bar`, its read in flight.
    let late = harness.request("watch").clone();

    harness.refuse_next("/foo", PRESSURE);
    let overflow = harness.step(Input::SensorOverflow);

    assert_eq!(purges(&overflow, ClaimKind::DescentPrefix), [late.owner()]);
    let watch = harness.watch("watch");
    assert_eq!(watch.state(harness.now()), WatchState::Parked { resumes_at: None });
    assert!(!watch.is_probing(), "its read cancelled");
    assert!(harness.watcher().held().is_empty(), "{:?}", harness.watcher().held());
    let response = ProbeResponse {
        owner: late.owner(),
        correlation: late.correlation(),
        outcome: ProbeOutcome::Vanished,
    };
    let stale = harness.step(Input::ProbeResponse(response));
    let line =
        Diagnostic::StaleProbeResponse { owner: late.owner(), correlation: late.correlation() };
    assert!(stale.diagnostics.contains(&line), "{:?}", stale.diagnostics);
}

/// A refusal unbinds its slot and keeps a view's claim on it: the anchor's purge asks no narrowed
/// union of the refused watch, the outer watch's entry stays claimed, so no let-go reaches the
/// kernel, and the next claim to arrive asks.
#[test]
fn a_refusal_unbinds_its_slot_and_keeps_a_views_claim() {
    let mut harness = Harness::new(["/p/w/"]);
    harness.attach(SubAttachRequest { events: ClassSet::CONTENT, ..request("inner", "/p/w") });
    harness.read("inner");
    harness.attach(SubAttachRequest { events: ClassSet::STRUCTURE, ..request("outer", "/p") });
    let inner = harness.watch("inner").profile();

    // The outer watch's first read claims `w`, widening its watch: the kernel refuses the widening.
    harness.refuse_next("/p/w", PRESSURE);
    let asked = harness.watcher().asks().len();
    let read = harness.read("outer");

    assert_eq!(purges(&read, ClaimKind::Anchor), [inner], "the anchor's purge");
    assert_eq!(harness.watch("inner").label(), StateLabel::Parked, "from rest");
    assert_eq!(harness.watcher().asks()[asked..], ["/p/w"], "the refused ask, and no narrowing");
    assert_eq!(harness.watcher().watched("/p/w"), Some(ClassSet::CONTENT), "no let-go");
    harness.attach(SubAttachRequest { events: ClassSet::STRUCTURE, ..request("late", "/p/w") });
    assert_eq!(harness.watcher().asks().last(), Some(&Path::new("/p/w")), "the next claim asks");
}
