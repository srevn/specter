//! A dynamic watch over a stated disk: its walk reads its pattern's chain, and each pass its burst
//! ends on mints a watch for each match it lacks, cold where its walk first reads the match and an
//! appearance where the match came under watch, and reaps each one a listing says is gone. A match's
//! watch runs as any watch does; it outlives its match's loss, which its own descent recovers.

use super::{detached, fire_standard_once, path, undischarged};
use specter_core::testkit::{
    anchor_ok, covered, dir_snapshot, dir_snapshot_nested, empty_program, file_leaf, proven,
    segment_observed, uncovered,
};
use specter_core::{
    ChildEntry, ClassSet, Departure, DetachReason, Diagnostic, DirChild, DirSnapshot,
    EffectCompletion, EffectOutcome, EffectScope, EntryKind, FsEvent, Holder, LossyPath, MintEntry,
    ProbeOutcome, ProbeRequest, ProbeResponse, Profile, ProfileId, ProfileState, ProofAuthority,
    ReapTrigger, ResourceId, ResourceKind, Sample, SpawnSpec, StateLabel, Sub, SubAttachAnchor,
    SubAttachRequest, SubId, SubRef, SubtreeScan, TreeSnapshot, UnwatchableKind, WatchState,
};
use specter_engine::testkit::{
    DEFAULT_EVENTS, Harness, MAX_SETTLE, SETTLE, Verify, anchor_request, answer_probe, attach,
    attach_discovery, attach_request, complete_effect_to_rebasing, conclude_with,
    discovery_request, drain_due, last_probe_path, minted_subs_of, pre_place_dir, profile_of,
    seed_to_idle_with,
};
use specter_engine::{Engine, Input, StepOutput, Watch, WatchOp, WatchReaction};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The names of the watches `template` minted, in name order.
fn minted<'h>(harness: &'h Harness, template: &str) -> Vec<&'h str> {
    let template = harness.watch(template).id();
    let mut names: Vec<&str> = harness
        .engine()
        .watches()
        .filter(|watch| watch.template().map(Watch::id) == Some(template))
        .map(Watch::name)
        .collect();
    names.sort_unstable();
    names
}

/// What each `DiscoveryMinted` line `out` says: the dynamic watch, the match's path, and how the
/// match entered.
fn mints(out: &StepOutput) -> Vec<(SubId, LossyPath, MintEntry)> {
    out.diagnostics
        .iter()
        .filter_map(|line| match line {
            Diagnostic::DiscoveryMinted { template, path, entry, .. } => {
                Some((*template, path.clone(), *entry))
            }
            _ => None,
        })
        .collect()
}

/// What each `DiscoveryUnsupportedAnchorKind` line `out` says: the dynamic watch, the match's path,
/// and what holds its name.
fn unsupported(out: &StepOutput) -> Vec<(SubId, LossyPath, UnwatchableKind)> {
    out.diagnostics
        .iter()
        .filter_map(|line| match line {
            Diagnostic::DiscoveryUnsupportedAnchorKind { template, path, kind } => {
                Some((*template, path.clone(), *kind))
            }
            _ => None,
        })
        .collect()
}

/// `name`'s burst concluded over a walk that cannot read `dirs` ([`undischarged`]): each read
/// answered so where it is sent, and read again, until the burst's deadline makes the last its pass
/// goes on from. Hands back that answer's step. Panics on a watch that holds no burst, and on a read
/// sent past the deadline.
fn conclude_denied<const N: usize>(
    harness: &mut Harness, name: &str, dirs: [&str; N],
) -> StepOutput {
    let deadline = match harness.watch(name).state(harness.now()) {
        WatchState::Batching { burst, .. } | WatchState::Verifying { burst, .. } => {
            harness.now() + Duration::from_millis(burst.deadline_in_ms)
        }
        other => panic!("{name} holds no burst: {other:?}"),
    };
    loop {
        harness.advance_to_read(name);
        assert!(harness.now() <= deadline, "{name}'s burst reads past its deadline");
        let denied = undischarged(harness, harness.request(name), dirs);
        let out = harness.answer(name, denied);
        if !matches!(harness.watch(name).label(), StateLabel::Batching | StateLabel::Verifying) {
            return out;
        }
    }
}

/// `disc` on `/srv/*/log`, its walk read over an empty `/srv`, then `made` made there and heard:
/// the look the change owes in flight as the burst's deadline falls.
fn looking_at_the_deadline<const N: usize>(made: [&str; N]) -> Harness {
    let mut harness = Harness::new(["/srv/"]);
    harness.attach(discovery_request("disc", "/srv/*/log"));
    harness.read("disc");
    for entry in made {
        harness.disk_mut().create(entry);
    }
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance(Duration::ZERO);
    let WatchState::Verifying { burst, .. } = harness.watch("disc").state(harness.now()) else {
        panic!("its look reads: {:?}", harness.watch("disc").state(harness.now()))
    };
    harness.advance(Duration::from_millis(burst.deadline_in_ms));
    assert!(harness.watch("disc").is_probing(), "fixture: the look is in flight at the deadline");
    harness
}

/// A dynamic watch's first walk reads its pattern's chain under the chain's scan, and its pass mints
/// a watch for each match, a directory or a file, named for the dynamic watch and the match's path:
/// each said by a line naming its dynamic watch, cold, its Seed's read leaving in the pass's step.
/// A pass over a tree whose matches stand mints nothing, each match keeping its watch.
#[test]
fn cold_seed_reconcile_mints_per_terminus_then_re_reconcile_dedups() {
    // Beside the matches, what the chain's scan leaves out: a name off the chain, a file where the
    // chain names a directory, and what lies below a match.
    let mut harness = Harness::new(["/srv/a/log/deep", "/srv/a/other/", "/srv/b/log", "/srv/c"]);
    harness.attach(discovery_request("disc", "/srv/*/log"));

    let out = harness.read("disc");

    let template = harness.watch("disc").id();
    assert_eq!(harness.watch("disc").label(), StateLabel::Idle, "the pass ends the burst");
    assert!(out.effects().is_empty(), "a dynamic watch runs nothing");
    assert_eq!(
        mints(&out),
        [
            (template, path("/srv/a/log"), MintEntry::Enumerated),
            (template, path("/srv/b/log"), MintEntry::Enumerated),
        ],
        "a match a line, in path order",
    );
    let kinds: Vec<ResourceKind> = out
        .diagnostics
        .iter()
        .filter_map(|line| match line {
            Diagnostic::DiscoveryMinted { kind, .. } => Some(*kind),
            _ => None,
        })
        .collect();
    assert_eq!(kinds, [ResourceKind::Dir, ResourceKind::File], "each as the walk lists it");
    let matches = ["disc@/srv/a/log", "disc@/srv/b/log"];
    assert_eq!(minted(&harness, "disc"), matches);
    let attached = out.diagnostics.iter().filter(|line| {
        matches!(line, Diagnostic::SubAttached { sub, .. } if sub.minted_by == Some(template))
    });
    assert_eq!(attached.count(), 2, "each match's attach line names its dynamic watch");
    for name in matches {
        let watch = harness.watch(name);
        assert!(matches!(watch.reaction(), WatchReaction::Spawn { .. }), "{name} runs a program");
        assert!(watch.is_probing(), "{name}'s Seed reads in the pass's step");
    }
    for name in matches {
        harness.read(name);
    }
    let ids = matches.map(|name| harness.watch(name).id());

    harness.disk_mut().create("/srv/d/");
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    let again = harness.conclude("disc");

    assert!(mints(&again).is_empty(), "a pass over standing matches mints nothing");
    assert_eq!(matches.map(|name| harness.watch(name).id()), ids, "each keeps its watch");
}

/// Two engines driven alike mint alike: the same lines in the same order, and each watch under the
/// same number, on a tree of the same number.
#[test]
fn identically_driven_engines_mint_identically() {
    let drive = || {
        let mut harness = Harness::new(["/data/x/", "/data/y/"]);
        for name in ["alpha", "beta"] {
            harness.attach(discovery_request(name, "/data/*"));
        }
        let out = harness.read("alpha");
        let watches: Vec<(String, SubId, ProfileId)> = harness
            .engine()
            .watches()
            .map(|watch| (watch.name().to_owned(), watch.id(), watch.profile()))
            .collect();
        (mints(&out), watches)
    };
    assert_eq!(drive(), drive());
}

/// A pattern under `/` anchors its walk at `/` itself: its Seed reads at once, with no look before
/// it, and it watches its anchor alone, `/` having no parent. A match's path joins `/` with one
/// separator.
#[test]
fn a_pattern_under_the_root_watches_no_parent() {
    let mut harness = Harness::new(["/x/"]);
    harness.step(Input::AttachSub(discovery_request("disc", "/*")));
    assert_eq!(harness.watch("disc").label(), StateLabel::Verifying, "its Seed reads at once");
    assert_eq!(harness.watcher().asks(), ["/"], "its anchor's watch alone");

    let out = harness.read("disc");

    let template = harness.watch("disc").id();
    assert_eq!(mints(&out), [(template, path("/x"), MintEntry::Enumerated)]);
    assert_eq!(minted(&harness, "disc"), ["disc@/x"]);
}

/// A prefix its descent finds at once is enumerated cold, whatever its parent said while the look
/// was in flight: a change there owes the descent a look, and a presence no absence preceded is no
/// appearance. The first pass mints each match cold, and the match's Seed pins.
#[test]
fn a_prefix_found_at_once_enumerates_cold() {
    let mut harness = Harness::new(["/data/x/"]);
    harness.step(Input::AttachSub(discovery_request("disc", "/data/*")));
    // `/` lists `data`: the look in flight.
    harness.disk_mut().create("/other/");
    harness.inject("/", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.read("disc");

    let out = harness.conclude("disc");

    assert!(out.effects().is_empty(), "a dynamic watch runs nothing");
    let template = harness.watch("disc").id();
    assert_eq!(mints(&out), [(template, path("/data/x"), MintEntry::Enumerated)]);
    let pinned = harness.read("disc@/data/x");
    assert!(pinned.effects().is_empty(), "a first enumeration's Seed pins");
    assert_eq!(harness.watch("disc@/data/x").label(), StateLabel::Idle);
}

/// The safe delivery (`mv staging/app /srv/app`, then quiet): a match that appears whole under a
/// dynamic watch whose walk has read its tree is minted an appearance, and the appearance alone runs
/// the match's watch, once.
#[test]
fn witnessed_appearance_mints_a_watch_that_fires() {
    let mut harness = Harness::new(["/srv/", "/staging/app/"]);
    harness.attach(discovery_request("disc", "/srv/*"));
    harness.read("disc");

    harness.disk_mut().rename("/staging/app", "/srv/app");
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    let out = harness.conclude("disc");

    let template = harness.watch("disc").id();
    assert_eq!(mints(&out), [(template, path("/srv/app"), MintEntry::Appeared)]);
    let fired = harness.conclude("disc@/srv/app");
    assert_eq!(fired.effects().len(), 1, "the appearance runs its watch, nothing heard after it");
}

/// A prefix its descent saw absent arrives with a match in it (`mv staging/in /data/in`): what came
/// with it appeared under watch. Each dynamic watch on the walk, one that joined after the absence
/// was seen among them, mints the match an appearance, and the run it owes is each match's.
#[test]
fn a_prefix_seen_absent_delivers_appearances_to_every_template_on_it() {
    let mut harness = Harness::new(["/data/", "/staging/in/a/"]);
    // Its look finds no `in` under `/data`: it waits there.
    harness.attach(discovery_request("alpha", "/data/in/*"));
    harness.attach(discovery_request("beta", "/data/in/*"));
    assert_eq!(harness.watch("beta").profile(), harness.watch("alpha").profile(), "one walk");

    harness.disk_mut().rename("/staging/in", "/data/in");
    harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.read("alpha");
    let out = harness.conclude("alpha");

    let (alpha, beta) = (harness.watch("alpha").id(), harness.watch("beta").id());
    assert_eq!(
        mints(&out),
        [
            (alpha, path("/data/in/a"), MintEntry::Appeared),
            (beta, path("/data/in/a"), MintEntry::Appeared),
        ],
    );
    let fired = harness.conclude("alpha@/data/in/a");
    let ran: Vec<&str> = fired.effects().iter().map(|effect| effect.sub_name.as_str()).collect();
    assert_eq!(ran, ["alpha@/data/in/a", "beta@/data/in/a"], "the delivered match runs each");
}

/// An untar's entries, made milliseconds apart, wake one burst: each is read at once by the look
/// its listing's note owes, which mints nothing, and the one closing read, a discovery settle after
/// the last, ends in one pass that mints them all.
#[test]
fn storm_coalesces_into_one_window_and_one_reconcile() {
    let mut harness = Harness::new(["/data/"]);
    harness.attach(discovery_request("disc", "/data/*"));
    harness.read("disc");

    for entry in ["/data/x/", "/data/y/", "/data/z.log"] {
        harness.disk_mut().create(entry);
        harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
        harness.advance(Duration::ZERO);
        let look = harness.read("disc");
        assert!(mints(&look).is_empty(), "nothing is minted mid-storm");
        harness.advance(Duration::from_millis(10));
    }
    let out = harness.conclude("disc");

    let template = harness.watch("disc").id();
    assert_eq!(
        mints(&out),
        [
            (template, path("/data/x"), MintEntry::Appeared),
            (template, path("/data/y"), MintEntry::Appeared),
            (template, path("/data/z.log"), MintEntry::Appeared),
        ],
        "one pass mints the storm whole",
    );
}

/// The deadline falls while the look a change owes is in flight: the closing read follows the look's
/// answer at once, the burst's last, and its pass mints and ends the burst. A match is minted within
/// the walk's ceiling, however its tree churns.
#[test]
fn forced_ceiling_reconciles_and_seals() {
    let mut harness = looking_at_the_deadline(["/srv/x/", "/srv/x/log/"]);

    harness.read("disc");
    assert!(harness.watch("disc").is_probing(), "the closing read follows the look at once");
    let out = harness.read("disc");

    let template = harness.watch("disc").id();
    assert_eq!(mints(&out), [(template, path("/srv/x/log"), MintEntry::Appeared)]);
    assert_eq!(harness.watch("disc").label(), StateLabel::Idle, "the pass ends the burst");
}

/// A look is never a burst's last, so its answer at the ceiling is not lowered: a look that could
/// not read a directory names nothing, and the closing read sent at once after it, which could not
/// either, names the directory, once, as the pass goes on without it.
#[test]
fn a_look_at_the_ceiling_is_not_lowered_and_the_closing_read_is() {
    let mut harness = looking_at_the_deadline(["/srv/x/"]);
    let named = |out: &StepOutput| {
        out.diagnostics
            .iter()
            .filter(|line| matches!(line, Diagnostic::DiscoveryDenied { .. }))
            .count()
    };

    let look = harness.answer("disc", undischarged(&harness, harness.request("disc"), ["/srv/x"]));
    assert_eq!(named(&look), 0, "a look's answer is not lowered");
    let close = harness.answer("disc", undischarged(&harness, harness.request("disc"), ["/srv/x"]));
    assert_eq!(named(&close), 1, "the closing read's is, once");
}

/// A match's Seed is bounded from the pass that minted it, never from its dynamic watch's attach: a
/// walk answered a second after the attach mints a watch whose deadline is a whole `max_settle` on.
#[test]
fn minted_seed_burst_deadline_derives_from_reconcile_now() {
    let mut harness = Harness::new(["/data/x/"]);
    harness.attach(discovery_request("disc", "/data/*"));
    harness.advance(Duration::from_secs(1));

    harness.read("disc");

    let WatchState::Verifying { burst, .. } = harness.watch("disc@/data/x").state(harness.now())
    else {
        panic!("its Seed reads: {:?}", harness.watch("disc@/data/x").state(harness.now()))
    };
    assert_eq!(Duration::from_millis(burst.deadline_in_ms), MAX_SETTLE);
}

/// A match no watch can anchor, a symbolic link, is minted nothing, while a regular file beside it
/// is minted in the same pass; the first such match is named, once in a dynamic watch's life, and
/// the next passed in silence. A regular file that takes a link's name is minted an appearance, and
/// runs: each pass reads the name afresh, and the link was never of the set.
#[test]
fn unsupported_terminus_skips_mint_and_warns_once() {
    let mut harness = Harness::new(["/srv/a/", "/srv/b/", "/srv/c/current"]);
    for link in ["/srv/a/current", "/srv/b/current"] {
        harness.disk_mut().symlink(link);
    }
    harness.attach(discovery_request("disc", "/srv/*/current"));

    let out = harness.read("disc");

    let template = harness.watch("disc").id();
    assert_eq!(mints(&out), [(template, path("/srv/c/current"), MintEntry::Enumerated)]);
    assert_eq!(
        unsupported(&out),
        [(template, path("/srv/a/current"), UnwatchableKind::Symlink)],
        "the first named, the second passed in silence",
    );
    assert_eq!(minted(&harness, "disc"), ["disc@/srv/c/current"]);
    harness.read("disc@/srv/c/current");

    harness.disk_mut().create("/srv/d/");
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    let again = harness.conclude("disc");
    assert!(unsupported(&again).is_empty(), "named once in the dynamic watch's life");
    assert!(mints(&again).is_empty(), "the links stand: {:?}", mints(&again));

    harness.disk_mut().remove("/srv/a/current");
    harness.disk_mut().create("/srv/a/current");
    harness.inject("/srv/a", FsEvent::Changed(ClassSet::STRUCTURE));
    let replaced = harness.conclude("disc");
    assert_eq!(mints(&replaced), [(template, path("/srv/a/current"), MintEntry::Appeared)]);
    let fired = harness.conclude("disc@/srv/a/current");
    assert_eq!(fired.effects().len(), 1, "a file in a link's place runs, a change witnessed");
}

/// A match a symbolic link takes the place of has left the set: its directory's listing answers for
/// the name, and a link anchors no watch. The pass reaps the watch minted there and names the match,
/// and the match beside it keeps its watch.
#[test]
fn a_match_degraded_to_a_symlink_reaps_its_watch_and_is_named() {
    let mut harness = Harness::new(["/srv/a/", "/srv/s/"]);
    harness.attach(discovery_request("disc", "/srv/*"));
    harness.read("disc");
    for name in ["disc@/srv/a", "disc@/srv/s"] {
        harness.read(name);
    }
    let (template, degraded) = (harness.watch("disc").id(), harness.watch("disc@/srv/s").id());

    harness.disk_mut().remove("/srv/s");
    harness.disk_mut().symlink("/srv/s");
    harness.inject("/srv/s", FsEvent::Gone(Departure::Removed));
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    let out = harness.conclude("disc");

    let reaped = Diagnostic::DiscoverySubReaped { template, sub: degraded, path: path("/srv/s") };
    assert!(out.diagnostics.contains(&reaped), "{:?}", out.diagnostics);
    assert_eq!(
        unsupported(&out),
        [(template, path("/srv/s"), UnwatchableKind::Symlink)],
        "the match the pass went on without is named",
    );
    assert_eq!(minted(&harness, "disc"), ["disc@/srv/a"], "the match beside it keeps its watch");
}

/// The fan-out counts the watches each dynamic watch's passes minted: a pass that takes it past a
/// thousand says so once in the dynamic watch's life, and a later pass past it says nothing.
#[test]
fn fanout_threshold_warns_exactly_once() {
    let mut harness = Harness::new(["/big/"]);
    for i in 0..=1000 {
        harness.disk_mut().create(&format!("/big/d{i:04}/"));
    }
    harness.attach(discovery_request("disc", "/big/*"));
    let warned = |out: &StepOutput| -> Vec<usize> {
        out.diagnostics
            .iter()
            .filter_map(|line| match line {
                Diagnostic::DiscoveryFanoutThreshold { count, .. } => Some(*count),
                _ => None,
            })
            .collect()
    };

    let out = harness.read("disc");
    assert_eq!(mints(&out).len(), 1001);
    assert_eq!(warned(&out), [1001], "said once, with the count");

    harness.disk_mut().create("/big/e/");
    harness.inject("/big", FsEvent::Changed(ClassSet::STRUCTURE));
    let again = harness.conclude("disc");
    assert_eq!(mints(&again).len(), 1);
    assert!(warned(&again).is_empty(), "and never again");
}

/// A watch minted beneath a directory its walk cannot read stands, and counts toward the fan-out: a
/// pass that mints one match beside a thousand such watches takes the dynamic watch past a thousand.
#[test]
fn watches_kept_beneath_a_denied_directory_count_toward_fanout() {
    let mut harness = Harness::new(["/big/held/", "/attic/"]);
    for i in 0..1000 {
        harness.disk_mut().create(&format!("/big/held/m{i:04}/"));
    }
    harness.attach(discovery_request("disc", "/big/*/*"));
    let warned = |out: &StepOutput| {
        out.diagnostics
            .iter()
            .any(|line| matches!(line, Diagnostic::DiscoveryFanoutThreshold { count: 1001, .. }))
    };
    let out = harness.read("disc");
    assert_eq!(mints(&out).len(), 1000);
    assert!(!warned(&out), "a thousand is the threshold, not past it");

    // `held` moved out of the tree, its matches with it, another made in its place, which the walk
    // may not read, and a match made beside it.
    harness.disk_mut().rename("/big/held", "/attic/held");
    for entry in ["/big/held/", "/big/fresh/", "/big/fresh/m/"] {
        harness.disk_mut().create(entry);
    }
    harness.inject("/big/held", FsEvent::Gone(Departure::Renamed));
    harness.inject("/big", FsEvent::Changed(ClassSet::STRUCTURE));
    let ceiling = conclude_denied(&mut harness, "disc", ["/big/held"]);

    assert_eq!(mints(&ceiling).len(), 1, "one new match mints");
    assert!(warned(&ceiling), "the thousand it keeps and the new one take it past a thousand");
}

/// Only a listing reaps a match. A directory above the match, made anew where the walk may not read
/// it, certifies nothing beneath it, so the watch minted there stands through the pass at the walk's
/// ceiling; once the directory can be read, its listing answers for the match's absence, and the
/// watch is reaped.
#[test]
fn minted_watch_beneath_a_denied_directory_is_kept_until_a_listing_answers() {
    let mut harness = Harness::new(["/srv/b/log/", "/attic/"]);
    harness.attach(discovery_request("disc", "/srv/*/log"));
    harness.read("disc");
    harness.read("disc@/srv/b/log");
    let match_watch = harness.watch("disc@/srv/b/log").id();
    let reaped = |out: &StepOutput| {
        out.diagnostics.iter().any(|line| {
            matches!(line, Diagnostic::DiscoverySubReaped { sub, .. } if *sub == match_watch)
        })
    };

    // `b` moved out of the tree, the match with it, and another made in its place.
    harness.disk_mut().rename("/srv/b", "/attic/b");
    harness.disk_mut().create("/srv/b/");
    harness.inject("/srv/b", FsEvent::Gone(Departure::Renamed));
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    let ceiling = conclude_denied(&mut harness, "disc", ["/srv/b"]);
    assert!(!reaped(&ceiling), "nothing is certified beneath a directory the walk could not read");
    assert_eq!(harness.watch("disc@/srv/b/log").id(), match_watch, "its watch stands");

    // The new `b` can be read, and holds no `log`; an entry made beside it wakes the walk.
    harness.disk_mut().create("/srv/c/");
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    let read = harness.conclude("disc");
    assert!(reaped(&read), "a listing that lacks the match reaps its watch");
    assert!(harness.engine().watch("disc@/srv/b/log").is_none());
}

/// A pattern goes on without the directories its walk may not read. Each read before its ceiling
/// names them and is read again; at the ceiling each dynamic watch on the walk names each directory,
/// in that order, before its pass, which mints what was read, cold, and holds the directories as
/// the walk found them, denied.
#[test]
fn a_pattern_at_its_ceiling_names_what_it_was_denied_and_goes_on() {
    let mut harness = Harness::new(["/srv/a/log/", "/srv/x/", "/srv/y/"]);
    for name in ["first", "second"] {
        harness.attach(discovery_request(name, "/srv/*/log"));
    }
    assert_eq!(harness.watch("second").profile(), harness.watch("first").profile(), "one walk");

    let ceiling = conclude_denied(&mut harness, "first", ["/srv/x", "/srv/y"]);

    let (first, second) = (harness.watch("first").id(), harness.watch("second").id());
    let named: Vec<(SubId, LossyPath)> = ceiling
        .diagnostics
        .iter()
        .filter_map(|line| match line {
            Diagnostic::DiscoveryDenied { template, path } => Some((*template, path.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        named,
        [
            (first, path("/srv/x")),
            (first, path("/srv/y")),
            (second, path("/srv/x")),
            (second, path("/srv/y")),
        ],
        "once, at the ceiling, in (dynamic watch, path) order",
    );
    let lines = &ceiling.diagnostics;
    let last_named =
        lines.iter().rposition(|line| matches!(line, Diagnostic::DiscoveryDenied { .. }));
    let first_minted =
        lines.iter().position(|line| matches!(line, Diagnostic::DiscoveryMinted { .. }));
    assert!(last_named < first_minted, "the lines precede the pass");
    assert_eq!(
        mints(&ceiling),
        [
            (first, path("/srv/a/log"), MintEntry::Enumerated),
            (second, path("/srv/a/log"), MintEntry::Enumerated),
        ],
        "each mints what was read, cold",
    );
    assert!(
        !lines.iter().any(|line| matches!(line, Diagnostic::QuiescenceCeilingUnreadable { .. })),
        "a pattern does not refuse at its ceiling",
    );
    let Some(TreeSnapshot::Dir(view)) = harness.watch("first").view() else {
        panic!("a walk's view: {:?}", harness.watch("first").view())
    };
    for name in ["x", "y"] {
        let held = view.entries().get(name);
        assert!(matches!(held, Some(ChildEntry::Dir(DirChild::Denied(_)))), "{name}: {held:?}");
    }
}

/// An overflow's reseed keeps the view the ceiling committed, the directories it held denied among
/// it. Where the reseed's walk reads one of them, the same directory, opened, its matches are minted
/// cold, and a match new beside it an appearance; one it still cannot read, which its view holds
/// denied, is named no more.
#[test]
fn a_branch_denied_at_the_ceiling_opens_cold_through_an_overflow_reseed() {
    let mut harness = Harness::new(["/srv/a/log/", "/srv/x/log/", "/srv/y/"]);
    harness.attach(discovery_request("disc", "/srv/*/log"));
    conclude_denied(&mut harness, "disc", ["/srv/x", "/srv/y"]);
    harness.read("disc@/srv/a/log");
    // `x` opens, and `b` is made, holding a match, in an overflow's window, its notes lost.
    for entry in ["/srv/b/", "/srv/b/log/"] {
        harness.disk_mut().create(entry);
    }
    harness.step(Input::SensorOverflow);
    // The walker names no directory its view holds denied.
    let still_denied = |harness: &Harness| {
        let ProbeOutcome::SubtreeProven { snapshot, .. } =
            undischarged(harness, harness.request("disc"), ["/srv/y"])
        else {
            unreachable!("undischarged answers a listing")
        };
        ProbeOutcome::SubtreeProven { snapshot, authority: ProofAuthority::Authoritative }
    };

    let reseed = harness.answer("disc", still_denied(&harness));
    harness.advance_to_read("disc");
    let close = harness.answer("disc", still_denied(&harness));

    let template = harness.watch("disc").id();
    assert_eq!(
        mints(&close),
        [
            (template, path("/srv/b/log"), MintEntry::Appeared),
            (template, path("/srv/x/log"), MintEntry::Enumerated),
        ],
        "the opened branch's match cold, the new one an appearance",
    );
    let named = reseed.diagnostics.iter().chain(&close.diagnostics);
    assert!(
        !named.into_iter().any(|line| matches!(line, Diagnostic::DiscoveryDenied { .. })),
        "a pass over a directory its view holds denied is silent",
    );
}

/// A branch that opens mints cold. The walk's ceiling held `b` and `d` denied; a later walk reads
/// `b`, the same directory, and `d`, another directory now, beside `c`, new under `/srv`. `b/log`
/// was first seen when its branch opened, so it is minted an enumeration, its Seed cold; `c/log`
/// and `d/log` appeared under watch, each minted an appearance, its Seed's window open.
#[test]
fn opened_branch_mints_cold_beside_appearances() {
    let mut harness = Harness::new(["/srv/a/log/", "/srv/b/log/", "/srv/d/"]);
    harness.attach(discovery_request("disc", "/srv/*/log"));
    conclude_denied(&mut harness, "disc", ["/srv/b", "/srv/d"]);
    harness.read("disc@/srv/a/log");

    harness.disk_mut().remove("/srv/d");
    for entry in ["/srv/c/", "/srv/c/log/", "/srv/d/", "/srv/d/log/"] {
        harness.disk_mut().create(entry);
    }
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    let out = harness.conclude("disc");

    let template = harness.watch("disc").id();
    assert_eq!(
        mints(&out),
        [
            (template, path("/srv/b/log"), MintEntry::Enumerated),
            (template, path("/srv/c/log"), MintEntry::Appeared),
            (template, path("/srv/d/log"), MintEntry::Appeared),
        ],
        "the opened branch an enumeration; a new and a replaced branch appearances",
    );
    let opened = |name| match harness.watch(name).state(harness.now()) {
        WatchState::Batching { burst, .. } | WatchState::Verifying { burst, .. } => {
            burst.opened.is_some()
        }
        other => panic!("{name}'s Seed: {other:?}"),
    };
    assert!(!opened("disc@/srv/b/log"), "an enumeration's Seed is cold");
    for name in ["disc@/srv/c/log", "disc@/srv/d/log"] {
        assert!(opened(name), "an appearance opens {name}'s Seed's window");
    }
}

/// Two dynamic watches on one pattern share its walk, and its pass mints a watch for each match and
/// each dynamic watch, theirs in the order of their numbers; matches of one identity share a tree.
#[test]
fn second_template_shares_the_walk_and_mints_per_template() {
    let mut harness = Harness::new(["/data/x/"]);
    for name in ["disc1", "disc2"] {
        harness.attach(discovery_request(name, "/data/*"));
    }
    assert_eq!(harness.watch("disc2").profile(), harness.watch("disc1").profile(), "one walk");

    let out = harness.read("disc1");

    let (disc1, disc2) = (harness.watch("disc1").id(), harness.watch("disc2").id());
    assert_eq!(
        mints(&out),
        [
            (disc1, path("/data/x"), MintEntry::Enumerated),
            (disc2, path("/data/x"), MintEntry::Enumerated),
        ],
    );
    let tree = |name| harness.watch(name).profile();
    assert_eq!(
        tree("disc1@/data/x"),
        tree("disc2@/data/x"),
        "one tree for the match's two watches"
    );
}

/// A dynamic watch that joins a walk at rest reads it at once, its Seed's read leaving with the
/// attach, and that pass mints for the joiner alone, cold: a join over a standing tree enumerates
/// it, as a restart does, and the match's Seed pins. The pass closes the joiner's enumeration: a
/// match made after it is an appearance to both.
#[test]
fn template_join_on_an_idle_walk_reseeds_and_mints_cold() {
    let mut harness = Harness::new(["/data/x/"]);
    harness.attach(discovery_request("disc1", "/data/*"));
    harness.read("disc1");
    assert_eq!(harness.watch("disc1").label(), StateLabel::Idle, "premise: the walk at rest");

    harness.attach(discovery_request("disc2", "/data/*"));
    assert_eq!(harness.watch("disc2").profile(), harness.watch("disc1").profile(), "it joins");
    assert!(harness.watch("disc2").is_probing(), "the join reads the walk at once");
    let out = harness.read("disc2");

    let (disc1, disc2) = (harness.watch("disc1").id(), harness.watch("disc2").id());
    assert_eq!(
        mints(&out),
        [(disc2, path("/data/x"), MintEntry::Enumerated)],
        "the joiner's alone"
    );
    assert!(out.effects().is_empty());
    let pinned = harness.read("disc2@/data/x");
    assert!(pinned.effects().is_empty(), "a join over a standing tree pins, as a restart does");

    harness.disk_mut().create("/data/y/");
    harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
    let made = harness.conclude("disc1");
    assert_eq!(
        mints(&made),
        [
            (disc1, path("/data/y"), MintEntry::Appeared),
            (disc2, path("/data/y"), MintEntry::Appeared),
        ],
        "the joiner's enumeration closed with its first pass",
    );
}

/// A mint founds its tree on what the walk lists, wherever the match's slot came from: here one a
/// reap took and the pass makes anew, unkinded, whose watch's first read stats the regular file the
/// walk listed.
#[test]
fn a_mint_where_a_reap_took_the_slot_reads_the_match_as_listed() {
    let mut harness = Harness::new(["/data/a"]);
    harness.attach(discovery_request("alpha", "/data/*"));
    harness.read("alpha");
    harness.read("alpha@/data/a");
    // `beta` mints under another scan: its match's watch is on a tree of its own.
    let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    harness.attach(SubAttachRequest { scan: one_level, ..discovery_request("beta", "/data/*") });
    let alpha_tree = harness.watch("alpha@/data/a").profile();
    let detach = harness.step(Input::DetachSub(harness.watch("alpha").id()));
    let reaped = Diagnostic::ProfileReaped { profile: alpha_tree, via: ReapTrigger::Immediate };
    assert!(
        detach.diagnostics.contains(&reaped),
        "premise: the match's tree reaped, its slot with it"
    );

    let out = harness.read("beta");

    let beta = harness.watch("beta").id();
    let kinds: Vec<ResourceKind> = out
        .diagnostics
        .iter()
        .filter_map(|line| match line {
            Diagnostic::DiscoveryMinted { template, kind, .. } if *template == beta => Some(*kind),
            _ => None,
        })
        .collect();
    assert_eq!(kinds, [ResourceKind::File], "the line says the kind the walk listed");
    let read = harness.request("beta@/data/a");
    assert!(matches!(read, ProbeRequest::AnchorFile { .. }), "its Seed stats a file: {read:?}");
}

/// One of two dynamic watches on a pattern detached takes its own match alone: the other, its match,
/// the walk they share and the match's tree, which the two shared, stand, and the next pass mints
/// for neither.
#[test]
fn second_template_detach_leaves_siblings_minted_set_intact() {
    let mut harness = Harness::new(["/data/x/"]);
    for name in ["disc1", "disc2"] {
        harness.attach(discovery_request(name, "/data/*"));
    }
    harness.read("disc1");
    harness.read("disc1@/data/x");
    let tree = |harness: &Harness, name| harness.watch(name).profile();
    assert_eq!(tree(&harness, "disc1@/data/x"), tree(&harness, "disc2@/data/x"), "premise: shared");
    let disc1 = harness.watch("disc1").id();
    let disc1_ref = SubRef { id: disc1, name: "disc1".into(), minted_by: None };
    let x1 = SubRef {
        id: harness.watch("disc1@/data/x").id(),
        name: "disc1@/data/x".into(),
        minted_by: Some(disc1),
    };

    let out = harness.step(Input::DetachSub(disc1));

    assert_eq!(
        detached(&out),
        [(disc1_ref, DetachReason::IpcDisabled), (x1, DetachReason::TemplateDetached)],
    );
    assert!(
        !out.diagnostics.iter().any(|line| matches!(line, Diagnostic::ProfileReaped { .. })),
        "the walk and the match's tree stand on disc2's watches: {:?}",
        out.diagnostics,
    );
    assert_eq!(minted(&harness, "disc2"), ["disc2@/data/x"]);
    harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
    let again = harness.conclude("disc2");
    assert!(mints(&again).is_empty(), "the next pass mints for neither");
}

/// Churn inside a match is no change of the set: the dynamic watch's tree ends at the match, so the
/// note there is outside what its walk proves, and the dynamic watch stays at rest, while the match's
/// own watch, whose anchor it is, runs on it. Nothing is minted again.
#[test]
fn terminus_churn_drops_for_discovery_and_drives_only_the_minted_watch() {
    let mut harness = Harness::new(["/srv/a/log/"]);
    // The matches hear their tree's listings, so a change in one wakes it.
    harness.attach(SubAttachRequest {
        events: DEFAULT_EVENTS,
        ..discovery_request("disc", "/srv/*/log")
    });
    harness.read("disc");
    harness.read("disc@/srv/a/log");

    harness.disk_mut().create("/srv/a/log/f");
    let out = harness.inject("/srv/a/log", FsEvent::Changed(ClassSet::STRUCTURE));

    let walk = harness.watch("disc").profile();
    assert!(
        out.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::EventOutsideProofObject { profile, .. } if *profile == walk
        )),
        "the dynamic watch's tree drops the note at its bound: {:?}",
        out.diagnostics,
    );
    assert!(
        !out.diagnostics
            .iter()
            .any(|line| matches!(line, Diagnostic::SpliceCrossedUncovered { .. })),
        "{:?}",
        out.diagnostics,
    );
    assert_eq!(harness.watch("disc").label(), StateLabel::Idle, "the dynamic watch stays at rest");
    assert_eq!(harness.watch("disc@/srv/a/log").label(), StateLabel::Batching, "the match's wakes");
    let fired = harness.conclude("disc@/srv/a/log");
    assert_eq!(fired.effects().len(), 1, "the match's watch runs on its own tree's change");
    assert_eq!(harness.watch("disc").label(), StateLabel::Idle);
    assert_eq!(minted(&harness, "disc"), ["disc@/srv/a/log"], "nothing minted again");
}

/// A match's watch's run, per file, and a completion of its Effect the engine no longer waits for,
/// each name the dynamic watch that minted it.
#[test]
fn a_minted_watchs_per_file_fire_and_unawaited_completion_name_its_template() {
    let mut harness = Harness::new(["/data/x/"]);
    let mut per_file =
        SubAttachRequest { events: DEFAULT_EVENTS, ..discovery_request("disc", "/data/*") };
    per_file.parameters.spawn = SpawnSpec::new(empty_program(), EffectScope::PerStableFile);
    harness.attach(per_file);
    harness.read("disc");
    harness.read("disc@/data/x");

    harness.disk_mut().create("/data/x/f");
    harness.inject("/data/x", FsEvent::Changed(ClassSet::STRUCTURE));
    let fired = harness.conclude("disc@/data/x");

    let x = harness.watch("disc@/data/x");
    let sub = SubRef {
        id: x.id(),
        name: "disc@/data/x".into(),
        minted_by: Some(harness.watch("disc").id()),
    };
    let line = Diagnostic::SubFired {
        sub: sub.clone(),
        profile: x.profile(),
        count: NonZeroU32::MIN,
        forced: None,
    };
    assert!(fired.diagnostics.contains(&line), "{:?}", fired.diagnostics);
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    let profile = x.profile();
    let completion = || Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok));
    harness.step(completion());
    let late = harness.step(completion());
    let unawaited = Diagnostic::EffectCompleteUnawaited {
        sub,
        profile,
        correlation: effect.correlation,
        outcome: EffectOutcome::Ok,
    };
    assert!(late.diagnostics.contains(&unawaited), "{:?}", late.diagnostics);
}

/// An `absorb` armed on a dynamic watch arms a window on each match's tree, in the order of their
/// watches, and none on its walk, whose pass mints; a match's next burst then folds where it would
/// have run.
#[test]
fn absorbing_a_template_arms_its_matches_and_never_its_own_tree() {
    let mut harness = Harness::new(["/data/a/", "/data/b/", "/data/c/"]);
    // The matches hear their tree's listings, so a change in one wakes it.
    harness.attach(SubAttachRequest {
        events: DEFAULT_EVENTS,
        ..discovery_request("disc", "/data/*")
    });
    harness.read("disc");
    let matches = ["disc@/data/a", "disc@/data/b", "disc@/data/c"];
    for name in matches {
        harness.read(name);
    }

    let duration = Some(Duration::from_mins(1));
    let armed = harness.step(Input::ArmAbsorb { sub: harness.watch("disc").id(), duration });

    let windows: Vec<_> = armed
        .diagnostics
        .iter()
        .filter_map(|line| match line {
            Diagnostic::AbsorbArmed { profile, .. } => Some(*profile),
            _ => None,
        })
        .collect();
    assert_eq!(
        windows,
        matches.map(|name| harness.watch(name).profile()),
        "a window a match's tree"
    );
    harness.disk_mut().create("/data/a/f");
    harness.inject("/data/a", FsEvent::Changed(ClassSet::STRUCTURE));
    let folded = harness.conclude("disc@/data/a");
    assert!(folded.effects().is_empty(), "the match's burst folds, not runs");
    let a = harness.watch("disc@/data/a").profile();
    let fold = Diagnostic::QuiescenceAbsorbed { profile: a };
    assert!(folded.diagnostics.contains(&fold), "{:?}", folded.diagnostics);
}

/// A match that appears where a watch of its identity already runs its command joins that watch's
/// tree, and its appearance is the run's, as its file changed: the line says `content`.
#[test]
fn a_file_appearing_onto_a_running_watch_is_noted_as_a_file() {
    let mut harness = Harness::new(["/data/"]);
    let watch = |request: SubAttachRequest| SubAttachRequest { events: DEFAULT_EVENTS, ..request };
    harness.attach(watch(discovery_request("disc", "/data/*")));
    harness.read("disc");
    harness.disk_mut().create("/data/o");
    harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance(Duration::ZERO);
    harness.read("disc");
    // An operator's watch on `o` runs on a write before the dynamic watch's burst closes.
    let anchor = SubAttachAnchor::Path(PathBuf::from("/data/o"));
    harness.attach(watch(anchor_request("operator", anchor)));
    harness.read("operator");
    harness.disk_mut().write("/data/o", 5);
    harness.inject("/data/o", FsEvent::Changed(ClassSet::CONTENT));
    let fired = harness.conclude("operator");
    assert_eq!(fired.effects().len(), 1, "the write runs the operator's command");

    let out = harness.conclude("disc");

    let template = harness.watch("disc").id();
    assert_eq!(mints(&out), [(template, path("/data/o"), MintEntry::Appeared)]);
    let operator = harness.watch("operator").profile();
    assert_eq!(harness.watch("disc@/data/o").profile(), operator, "the match joins its tree");
    assert!(
        out.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::EventAbsorbedByRun { profile, event: FsEvent::Changed(ClassSet::CONTENT), .. }
                if *profile == operator
        )),
        "the appearance is a file changed: {:?}",
        out.diagnostics,
    );
}

/// The hold on a watch whose tree holds another's is against that watch's commands: a dynamic watch
/// in its tree, its burst under way, holds nothing back, for it runs none.
#[test]
fn mid_burst_discovery_descendant_does_not_drain_covering_watch() {
    let mut harness = Harness::new(["/srv/apps/a/log/"]);
    let outer = SubAttachAnchor::Path(PathBuf::from("/srv"));
    harness.attach(SubAttachRequest { events: DEFAULT_EVENTS, ..anchor_request("outer", outer) });
    harness.read("outer");
    harness.attach(discovery_request("disc", "/srv/apps/*/log"));
    harness.read("disc");
    harness.read("disc@/srv/apps/a/log");

    // An entry made in the dynamic watch's anchor wakes both, each looking at once.
    harness.disk_mut().create("/srv/apps/b/");
    harness.inject("/srv/apps", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance(Duration::ZERO);
    for name in ["outer", "disc"] {
        harness.read(name);
    }
    harness.advance_to_read("outer");
    assert_eq!(harness.watch("disc").label(), StateLabel::Batching, "the walk rests for its close");
    let fired = harness.read("outer");

    assert_ne!(harness.watch("outer").label(), StateLabel::Draining, "nothing holds it back");
    assert_eq!(fired.effects().len(), 1, "the outer watch runs past the walk");
}

/// A match's watch reading in another watch's tree holds that watch's run back, through the dynamic
/// watch's tree between them, as any nested watch does.
#[test]
fn mid_burst_minted_descendant_still_drains_through_discovery() {
    let mut harness = Harness::new(["/srv/apps/a/log/"]);
    let outer = SubAttachAnchor::Path(PathBuf::from("/srv"));
    harness.attach(SubAttachRequest { events: DEFAULT_EVENTS, ..anchor_request("outer", outer) });
    harness.read("outer");
    // The matches hear their tree's listings, so a change in one wakes it.
    let template =
        SubAttachRequest { events: DEFAULT_EVENTS, ..discovery_request("disc", "/srv/apps/*/log") };
    harness.attach(template);
    harness.read("disc");
    harness.read("disc@/srv/apps/a/log");

    // An entry made in the match wakes the outer watch and the match's, each looking at once, and
    // both closing reads leave at once, a settle on.
    harness.disk_mut().create("/srv/apps/a/log/f");
    harness.inject("/srv/apps/a/log", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance(Duration::ZERO);
    for name in ["outer", "disc@/srv/apps/a/log"] {
        harness.read(name);
    }
    harness.advance_to_read("outer");
    assert!(harness.watch("disc@/srv/apps/a/log").is_probing(), "the match's read in flight");
    let out = harness.read("outer");

    assert!(out.effects().is_empty(), "held back, not run");
    let WatchState::Draining { held_by, .. } = harness.watch("outer").state(harness.now()) else {
        panic!("the outer watch drains: {:?}", harness.watch("outer").state(harness.now()))
    };
    let holder = Holder::Watch("disc@/srv/apps/a/log".into());
    assert_eq!(held_by, Sample { count: 1, first: vec![holder] }, "held by the match's watch");
}

/// Open a Standard burst with a `structure` change at `resource` and answer each read of the pass
/// with `snapshot` until it concludes: a read that shows a match or a chain directory for the first
/// time reopens the pass, and the read a `DISCOVERY_SETTLE` on, finding nothing new, reconciles.
/// Returns the concluding read's output and its instant.
fn burst_and_respond(
    engine: &mut Engine, profile: ProfileId, resource: ResourceId, snapshot: &Arc<DirSnapshot>,
    now: Instant,
) -> (StepOutput, Instant) {
    let _ =
        engine.step(Input::FsEvent { resource, event: FsEvent::Changed(ClassSet::STRUCTURE) }, now);
    let Verify { out, at } = conclude_with(engine, profile, || proven(Arc::clone(snapshot)), now);
    (out, at)
}

/// Drive one minted Profile to Idle from whatever entry state it holds. A parked recovery descent
/// advances first (answer the in-flight descent probe with the awaited segment's `kind` — required
/// for that entry alone); the convergence loop then answers whatever probe the burst surfaces (cold
/// walk, verify, re-sample, rebase) with a byte-identical kind-appropriate sample (File anchors
/// `AnchorOk`, Dir anchors an empty subtree), completes any fired effect, and advances the clock a
/// settle window when the burst waits on a timer. Under the EMPTY mask `discovery_request` mints
/// under, a read is sorted against what no event announced, so a burst concludes on two equal reads.
/// Every mint's Seed reads at its birth: an enumeration's, cold, pins on its single sample without
/// a clock advance; an appearance's opens its window, so the loop drains the window's close, then
/// fires and rebases. Returns the instant the Profile rests at Idle.
fn settle_minted(
    engine: &mut Engine, minted: SubId, kind: Option<EntryKind>, mut at: Instant,
) -> Instant {
    let profile = profile_of(engine, minted);
    // A descent whose prefix departed has rewound: every segment above the terminus is a directory.
    while let ProfileState::Pending(descent) =
        engine.profiles().get(profile).expect("minted Profile live").state()
    {
        let kind = if descent.remaining_segments().is_terminal() {
            kind.expect("a parked descent advances on the awaited segment's kind")
        } else {
            EntryKind::Dir
        };
        let _ = answer_probe(engine, profile, segment_observed(Some(kind)), at);
    }
    for _ in 0..10 {
        if matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle) {
            return at;
        }
        if let Some(correlation) = engine.pending_probe_for(profile) {
            let outcome = match engine.profiles().get(profile).expect("minted Profile live").kind()
            {
                Some(ResourceKind::File) => anchor_ok(file_leaf(EntryKind::File, 1)),
                _ => proven(dir_snapshot(&[])),
            };
            let out = engine.step(
                Input::ProbeResponse(ProbeResponse { owner: profile, correlation, outcome }),
                at,
            );
            for effect in out.effects() {
                let _ = engine.step(
                    Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)),
                    at,
                );
            }
        } else {
            at += SETTLE * 2;
            drain_due(engine, at);
        }
    }
    panic!("minted Profile did not converge to Idle");
}

/// Drive every freshly-minted Profile's first-enumeration cold Seed to Idle so later timeline drains
/// never collide with minted-burst timers. The pass never advances the clock — an enumeration mint's
/// cold Seed pins on its single in-flight sample. Appearance mints, whose Seed opened its window,
/// are deliberately *not* converged here: a test that needs one settled drives it through
/// `settle_minted` at its own timeline position.
fn settle_minted_seeds(engine: &mut Engine, template: SubId, at: Instant) {
    let minted: Vec<SubId> = minted_subs_of(engine, template).into_values().collect();
    for sub in minted {
        if engine
            .profiles()
            .get(profile_of(engine, sub))
            .and_then(Profile::pre_fire_burst)
            .is_some_and(|burst| burst.opened.is_none())
        {
            let _ = settle_minted(engine, sub, None, at);
        }
    }
}

/// The `DiscoveryMinted` narration in emission order, projected to `(template, path)`.
fn minted_paths(out: &StepOutput) -> Vec<(SubId, String)> {
    out.diagnostics
        .iter()
        .filter_map(|d| match d {
            Diagnostic::DiscoveryMinted { template, path, .. } => {
                Some((*template, path.display().to_string()))
            }
            _ => None,
        })
        .collect()
}

/// A terminus **delete** is an identity event at the chain's boundary slot — exempt from the
/// proof-relevance drop (it folds to STRUCTURE at a Dir slot and *is* a membership change), so it
/// must drive the discovery reconcile. The pre-fire target clamps to the mid-chain parent (the
/// deepest directory the snapshot lists — probing the vanished terminus itself could not graft),
/// the graft at that parent is clean, and the reconcile reaps the minted Sub whose terminus left
/// the certified set.
#[test]
fn terminus_delete_drives_clamped_reconcile_and_reaps_minted() {
    let mut engine = Engine::new();
    let srv = pre_place_dir(&mut engine, &["srv"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/srv/*/log", now);
    let chain =
        dir_snapshot_nested(&[("a", covered(dir_snapshot_nested(&[("log", uncovered(10))])))]);
    let _ = answer_probe(&mut engine, profile, proven(Arc::clone(&chain)), now);
    settle_minted_seeds(&mut engine, sub, now);
    let a = engine.tree().find(Some(srv), "a").expect("chain dir slot");
    let log = engine.tree().find(Some(a), "log").expect("terminus slot");
    let minted_sub = *minted_subs_of(&engine, sub).values().next().expect("one mint");
    let minted_profile = profile_of(&engine, minted_sub);

    // `rmdir` of the Dir terminus: `Removed` on the minted Profile's anchor FD. Anchor-terminal for
    // the minted Profile (loss-step descent); identity-at-boundary for the discovery Profile (drives
    // the reconcile — removal authority stays with the reconcile, not the terminal).
    let t1 = now + Duration::from_millis(10);
    let _ =
        engine.step(Input::FsEvent { resource: log, event: FsEvent::Gone(Departure::Removed) }, t1);
    assert!(
        matches!(engine.profiles().get(minted_profile).unwrap().state(), ProfileState::Pending(_)),
        "the minted Profile re-enters descent in the loss step",
    );
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Active(_, _)),
        "the identity exemption lets the terminus delete drive the discovery Profile",
    );

    // The departure's look is the first walk; its target is the mid-chain parent, not the vanished
    // terminus — the descent stops above the boundary the listing holds.
    let t2 = t1 + SETTLE * 2;
    let mut probe_path = None;
    while let Some(entry) = engine.pop_expired(t2) {
        let out = engine.step(
            Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
            t2,
        );
        if let Some(path) = last_probe_path(&out) {
            probe_path = Some(path);
        }
    }
    let path_a = engine.tree().path_of(a).expect("chain dir live");
    assert_eq!(
        probe_path.as_deref(),
        Some(&*path_a),
        "verify probe targets the deepest directory the snapshot lists",
    );

    // The honest payload at the parent: `log` is gone from its enumeration, its own departure
    // announcing it. The closing read a settle on finds nothing new: clean graft — membership, not
    // content, is the proof — and the reconcile reaps the minted Sub.
    let _ = answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), t2);
    let t3 = t2 + SETTLE * 2;
    drain_due(&mut engine, t3);
    let out = answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), t3);
    assert!(
        !out.diagnostics.iter().any(|d| matches!(d, Diagnostic::SpliceCrossedUncovered { .. })),
        "the clamped target grafts cleanly; got {:?}",
        out.diagnostics,
    );
    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::DiscoverySubReaped { template, sub: s, .. }
                if *template == sub && *s == minted_sub
        )),
        "reap narration rides the reconcile",
    );
    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::SubDetached {
                sub: SubRef { id, minted_by: Some(template), .. },
                reason: DetachReason::MatchVanished,
                ..
            } if *id == minted_sub && *template == sub
        )),
        "the minted Sub's lifecycle signal carries MatchVanished and its template",
    );
    assert!(engine.subs().get(minted_sub).is_none(), "minted Sub removed");
    assert!(
        engine.profiles().get(minted_profile).is_none(),
        "the Pending minted Profile reaped from the removal pass",
    );
    assert!(minted_subs_of(&engine, sub).is_empty());
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "discovery Profile seals back to Idle",
    );
    let _ = engine.cancel_all_probes();
}

/// A vanished terminus reaps its minted Sub through the reconcile's removal pass
/// (`DiscoverySubReaped` + `SubDetached(MatchVanished)`), not through its own anchor terminal — the
/// loss step parks the minted Profile in a recovery descent (`Pending`), and the certified empty
/// listing then reaps it from there in one step: the graft deletes the leaf entry and its try-reap
/// is refused on the minted back-ref, the removal pass detaches the Sub, and the Profile's reap
/// cascades the slot. The path's reappearance re-mints under a fresh `SubId` — and **fires**: a new
/// drop at the old path is a latched miss (appeared), and continuity across a true vanish is
/// deliberately not preserved, so the fresh Sub owes its own first reaction.
#[test]
fn terminus_vanish_reaps_minted_and_reappearance_remints_fresh() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/data/*", now);
    let _ = answer_probe(
        &mut engine,
        profile,
        proven(dir_snapshot(&[("x.log", EntryKind::File, 5)])),
        now,
    );
    settle_minted_seeds(&mut engine, sub, now);
    let minted = minted_subs_of(&engine, sub);
    let (&terminus, &old_sub) = minted.iter().next().expect("one mint");
    let minted_profile = profile_of(&engine, old_sub);

    // Kernel-faithful vanish pair: `Removed` on the terminus FD (anchor-terminal for the minted
    // Profile; class CONTENT for a File, so the discovery mask drops it as a descendant event) + a
    // `structure` change on the parent (drives the discovery reconcile).
    let t1 = now + Duration::from_millis(10);
    let rm = engine
        .step(Input::FsEvent { resource: terminus, event: FsEvent::Gone(Departure::Removed) }, t1);
    assert!(
        matches!(engine.profiles().get(minted_profile).unwrap().state(), ProfileState::Pending(_)),
        "the loss step re-enters descent — removal authority is the reconcile, not the terminal",
    );
    assert!(engine.subs().get(old_sub).is_some(), "the minted Sub survives its anchor terminal");
    assert!(
        !rm.diagnostics.iter().any(|d| matches!(d, Diagnostic::DiscoverySubReaped { .. })),
        "no reap narration in the loss step; got {:?}",
        rm.diagnostics,
    );

    let (gone, t2) = burst_and_respond(&mut engine, profile, data, &dir_snapshot(&[]), t1);
    assert!(
        gone.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::DiscoverySubReaped { template, sub: s, .. }
                if *template == sub && *s == old_sub
        )),
        "the template's reap narration rides the reconcile; got {:?}",
        gone.diagnostics,
    );
    assert!(
        gone.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::SubDetached { sub: s, reason: DetachReason::MatchVanished, .. }
                if s.id == old_sub
        )),
        "the minted Sub's lifecycle signal carries MatchVanished",
    );
    assert!(minted_paths(&gone).is_empty(), "vanished match mints nothing");
    assert!(engine.subs().get(old_sub).is_none(), "minted Sub removed");
    assert!(
        engine.profiles().get(minted_profile).is_none(),
        "the Pending minted Profile reaped from the removal pass",
    );
    assert!(
        engine.tree().find(Some(data), "x.log").is_none(),
        "the graft's refused try-reap resolves in the same step once the removal pass \
         drops the minted back-ref — no orphan slot",
    );
    assert!(minted_subs_of(&engine, sub).is_empty());

    let (back, t3) = burst_and_respond(
        &mut engine,
        profile,
        data,
        &dir_snapshot(&[("x.log", EntryKind::File, 6)]),
        t2 + Duration::from_millis(10),
    );
    assert_eq!(minted_paths(&back).len(), 1, "reappearance re-mints");
    let new_sub = *minted_subs_of(&engine, sub).values().next().expect("re-minted");
    assert_ne!(new_sub, old_sub, "a re-mint is a fresh Sub, not a revival");
    assert_eq!(
        engine.subs().get(new_sub).unwrap().name,
        "disc@/data/x.log",
        "same path ⇒ same synthesised name (the old entry freed it)",
    );

    // The re-mint is an appearance — the template's enumeration predates the vanish — so the fresh
    // Sub converges through a triggered Seed and fires its own first reaction.
    let _ = settle_minted(&mut engine, new_sub, None, t3);
    assert!(
        engine.subs().get(new_sub).and_then(Sub::fire_history).is_some_and(|h| h.fire_count > 0),
        "vanish → reap → reappear fires: a new drop owes a reaction",
    );
    let _ = engine.cancel_all_probes();
}

/// An ancestor directory rename produces **no terminal at the minted anchor** (the terminus inode
/// is untouched; watch FDs are inode-bound), so only the reconcile can observe the move.
/// Still-matching direction (`a/log → b/log`): one pass reaps the old minted Sub from Idle
/// (`MatchVanished`, narrated with the *old* path — path identity changed, so fresh history is
/// correct) and mints the new path. Non-matching direction (the renamed dir leaves the pattern):
/// reap only. Without the removal pass this shape leaked the old Sub as a permanent anchorless zombie
/// alongside the double mint.
#[test]
fn ancestor_rename_reaps_old_minted_and_mints_new() {
    let mut engine = Engine::new();
    let srv = pre_place_dir(&mut engine, &["srv"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/srv/*/log", now);
    let chain_a =
        dir_snapshot_nested(&[("a", covered(dir_snapshot_nested(&[("log", uncovered(10))])))]);
    let _ = answer_probe(&mut engine, profile, proven(chain_a), now);
    settle_minted_seeds(&mut engine, sub, now);
    let old_sub = *minted_subs_of(&engine, sub).values().next().expect("minted");

    // mv /srv/a /srv/b — kernel-faithful for the minted FD: nothing at all (the minted Profile stays
    // Idle throughout; this is the no-terminal leak shape). Only the discovery anchor's STRUCTURE
    // notification fires, and the certified listing then shows the move.
    let chain_b =
        dir_snapshot_nested(&[("b", covered(dir_snapshot_nested(&[("log", uncovered(11))])))]);
    let t1 = now + Duration::from_millis(10);
    let (moved, t2) = burst_and_respond(&mut engine, profile, srv, &chain_b, t1);
    assert!(
        moved.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::DiscoverySubReaped { template, sub: s, path }
                if *template == sub && *s == old_sub
                    && path.display().to_string() == "/srv/a/log"
        )),
        "the old path reaps, narrated with the OLD path; got {:?}",
        moved.diagnostics,
    );
    assert!(
        moved.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::SubDetached { sub: s, reason: DetachReason::MatchVanished, .. }
                if s.id == old_sub
        )),
        "the reap carries MatchVanished",
    );
    assert_eq!(
        minted_paths(&moved),
        vec![(sub, "/srv/b/log".to_string())],
        "the new path mints in the same pass",
    );
    assert!(engine.subs().get(old_sub).is_none(), "no zombie Sub at the old path");
    let new_sub = *minted_subs_of(&engine, sub).values().next().expect("re-minted");
    assert_ne!(new_sub, old_sub, "path identity changed — fresh history is correct");
    // The rename's re-mint is an appearance (fresh path against an established enumeration) —
    // converge its triggered Seed so the second-half reconcile reaps from Idle.
    let _ = settle_minted(&mut engine, new_sub, None, t2);

    // mv /srv/b out of the pattern: reap only, nothing mints.
    let (gone, _) = burst_and_respond(
        &mut engine,
        profile,
        srv,
        &dir_snapshot(&[]),
        t2 + Duration::from_millis(10),
    );
    assert!(
        gone.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::SubDetached { sub: s, reason: DetachReason::MatchVanished, .. }
                if s.id == new_sub
        )),
        "non-matching rename reaps without minting",
    );
    assert_eq!(minted_paths(&gone), [] as [(SubId, String); 0]);
    assert!(minted_subs_of(&engine, sub).is_empty());
    let _ = engine.cancel_all_probes();
}

/// An atomic replace of a matched terminus is identical to static: the terminal re-enters descent
/// in the loss step (Sub and Profile survive with identity intact), the descent finds the
/// replacement, the triggered Seed runs again (the replacement differs from the baseline the loss
/// kept), and the same-step reconcile neither reaps nor double-mints the still-live terminus
/// (anchor-slot membership keeps it in `M ∩ T` while the minted Profile is mid-recovery). The
/// template carries a content mask (the user's file-watch shape) — single-sample verdicts, unlike
/// the EMPTY-mask fixture template.
#[test]
fn terminus_replace_keeps_minted_sub_and_re_fires() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();

    let mut template = discovery_request("disc", "/data/*");
    template.events = DEFAULT_EVENTS;
    let (sub, profile, _) = attach_request(&mut engine, template, now);
    // Discovery cold Seed: enumerate one terminus -> mint.
    let out = answer_probe(
        &mut engine,
        profile,
        proven(dir_snapshot(&[("x.log", EntryKind::File, 5)])),
        now,
    );
    assert!(out.effects().is_empty(), "discovery never fires");
    let minted = minted_subs_of(&engine, sub);
    assert_eq!(minted.len(), 1);
    let (&terminus, &minted_sub) = minted.iter().next().unwrap();
    let minted_profile = profile_of(&engine, minted_sub);
    assert!(
        engine.profiles().get(minted_profile).unwrap().watch_root_parent().is_some(),
        "minted Profile holds the watch_root_parent recovery channel from attach",
    );
    // Minted cold Seed pins silently.
    let t0 = seed_to_idle_with(
        &mut engine,
        minted_profile,
        anchor_ok(file_leaf(EntryKind::File, 5)),
        now,
    );

    // The minted Sub fires once (in-place content change).
    let t1 = fire_standard_once(&mut engine, minted_sub, terminus, 6, t0 + SETTLE);
    assert!(
        engine.subs().get(minted_sub).and_then(Sub::fire_history).is_some_and(|h| h.fire_count > 0)
    );

    // Atomic replace: the terminal re-enters descent in the loss step — Sub and Profile survive.
    let t2 = t1 + Duration::from_millis(10);
    let out = engine
        .step(Input::FsEvent { resource: terminus, event: FsEvent::Gone(Departure::Removed) }, t2);
    assert!(out.effects().is_empty());
    assert!(
        !out.diagnostics.iter().any(|d| matches!(d, Diagnostic::DiscoverySubReaped { .. })),
        "no reap on the terminal — reconcile is the removal authority",
    );
    assert!(engine.subs().get(minted_sub).is_some(), "minted Sub survives");
    assert!(
        matches!(engine.profiles().get(minted_profile).unwrap().state(), ProfileState::Pending(_)),
        "the loss step re-enters descent",
    );

    // The rename's parent STRUCTURE event drives the discovery burst; the minted Profile's live
    // descent absorbs the same event (its probe is already in flight).
    let t3 = t2 + Duration::from_millis(1);
    let _ = engine
        .step(Input::FsEvent { resource: data, event: FsEvent::Changed(ClassSet::STRUCTURE) }, t3);
    // The minted descent finds the replacement (a fire-worthy change) and materializes into a Seed
    // told the appearance, its read in flight from its birth.
    let out =
        answer_probe(&mut engine, minted_profile, segment_observed(Some(EntryKind::File)), t3);
    assert!(out.effects().is_empty(), "descent itself never fires");

    // The discovery burst's window closes, and it reads.
    let t4 = t3 + SETTLE * 2;
    drain_due(&mut engine, t4);
    let out = answer_probe(
        &mut engine,
        profile,
        proven(dir_snapshot(&[("x.log", EntryKind::File, 7)])),
        t4,
    );
    assert!(out.effects().is_empty(), "reconcile never fires");
    assert!(
        !out.diagnostics.iter().any(|diagnostic| {
            matches!(
                diagnostic,
                Diagnostic::DiscoverySubReaped { .. } | Diagnostic::DiscoveryMinted { .. }
            )
        }),
        "the replaced terminus kept its slot — no reap, no double-mint; got {:?}",
        out.diagnostics,
    );
    assert_eq!(
        minted_subs_of(&engine, sub).into_values().collect::<Vec<_>>(),
        vec![minted_sub],
        "same SubId across the replace",
    );

    // The minted Seed's first read is over no view, which reopens its window; the read a `settle`
    // on runs: the replacement differs from the baseline the loss kept. Full parity with the static
    // replace.
    let out =
        answer_probe(&mut engine, minted_profile, anchor_ok(file_leaf(EntryKind::File, 7)), t4);
    assert!(out.effects().is_empty(), "a read over no view reopens the window");
    let t4 = t4 + SETTLE * 2;
    drain_due(&mut engine, t4);
    let out =
        answer_probe(&mut engine, minted_profile, anchor_ok(file_leaf(EntryKind::File, 7)), t4);
    assert_eq!(out.effects().len(), 1, "the replace re-fires through the surviving Sub");
    assert!(
        engine.subs().get(minted_sub).and_then(Sub::fire_history).is_some_and(|h| h.fire_count > 0),
        "the surviving Sub ran"
    );
    // Drain the fire cycle: effect Ok -> rebase -> Idle.
    let effect = &out.effects()[0];
    let _ = complete_effect_to_rebasing(&mut engine, effect, t4);
    let _ = answer_probe(&mut engine, minted_profile, anchor_ok(file_leaf(EntryKind::File, 7)), t4);
    assert!(matches!(engine.profiles().get(minted_profile).unwrap().state(), ProfileState::Idle));
    let _ = engine.cancel_all_probes();
}

/// Prefix `rm -rf` recovery: every Profile re-enters its own recovery descent (anchor loss is uniform
/// — the minted Sub *survives*, parked `Pending`), the discovery Profile recovers through
/// `watch_root_parent` descent, and the recovery Seed's reconcile finds the reappeared terminus live
/// (slot identity) — no reap, no re-mint.
#[test]
fn prefix_rm_rf_recovery_preserves_minted_sub() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let root = engine.tree().parent(data).expect("FS root");
    let now = Instant::now();
    let mut per_file = discovery_request("disc", "/data/*");
    per_file.parameters.spawn = SpawnSpec::new(empty_program(), EffectScope::PerStableFile);
    let (sub, profile, _) = attach_request(&mut engine, per_file, now);
    let _ =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])), now);
    settle_minted_seeds(&mut engine, sub, now);
    let old_sub = *minted_subs_of(&engine, sub).values().next().expect("minted");
    let x = engine.tree().find(Some(data), "x").expect("terminus slot");

    // rm -rf bottom-up: terminus first (the minted Profile re-enters descent at its
    // watch_root_parent), then the anchor (same uniform loss path for the discovery Profile;
    // watch_root_parent is preserved either way).
    let t1 = now + Duration::from_millis(10);
    let _ =
        engine.step(Input::FsEvent { resource: x, event: FsEvent::Gone(Departure::Removed) }, t1);
    let _ = engine
        .step(Input::FsEvent { resource: data, event: FsEvent::Gone(Departure::Removed) }, t1);
    assert!(
        engine.subs().get(old_sub).is_some(),
        "minted Sub survives the loss window — reconcile is the removal authority",
    );
    assert!(engine.subs().get(sub).is_some(), "template survives anchor loss");

    // Reappearance: the parent's structure change re-enters descent; one hop materialises the anchor
    // and opens the recovery Seed.
    let t2 = t1 + Duration::from_millis(10);
    let _ = engine
        .step(Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::STRUCTURE) }, t2);
    let _ = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::Dir)), t2);
    // The witnessed loss re-entry materializes into a Seed told the appearance, its read in flight
    // from its birth.
    let t3 = t2 + SETTLE * 2;
    let recovered =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 9)])), t3);
    assert!(
        minted_paths(&recovered).is_empty(),
        "the reappeared terminus kept its slot — the still-attached Sub dedups the mint",
    );
    assert!(
        !recovered.diagnostics.iter().any(|d| matches!(d, Diagnostic::DiscoverySubReaped { .. })),
        "a live terminus is never a removal victim",
    );
    let survivor = *minted_subs_of(&engine, sub).values().next().expect("minted");
    assert_eq!(survivor, old_sub, "same Sub across the rm -rf window — identity preserved");
    let _ = engine.cancel_all_probes();
}

/// Overflow force-reseeds the discovery Profile (Idle and mid-burst arms); the reseed's reconcile
/// recovers mints missed inside the unreliable window — and those mints **fire**: the reseed burst
/// is cold, but mints enter by the template's miss, never by how the reconciling burst was born, so
/// the certified-set delta is the appearance witness. The reseed's read is sorted against the view
/// it kept, so a match no event announced reopens the window, and the pass runs on the closing read
/// a discovery settle on.
#[test]
fn overflow_reseed_recovers_missed_mints() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/data/*", now);
    let _ =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])), now);
    settle_minted_seeds(&mut engine, sub, now);

    // Idle arm: overflow reseeds; the Seed's read at its birth surfaces a match the lost events hid.
    let t1 = now + Duration::from_millis(10);
    let _ = engine.step(Input::SensorOverflow, t1);
    assert!(
        engine.pending_probe_for(profile).is_some(),
        "Idle overflow arm reseeds with a fresh cold probe",
    );
    let reseeded = dir_snapshot(&[("x", EntryKind::Dir, 1), ("y", EntryKind::Dir, 2)]);
    let _ = answer_probe(&mut engine, profile, proven(Arc::clone(&reseeded)), t1);
    let Verify { out, at: t1 } =
        conclude_with(&mut engine, profile, || proven(Arc::clone(&reseeded)), t1);
    assert_eq!(
        minted_paths(&out),
        vec![(sub, "/data/y".to_string())],
        "the missed match mints on the reseed reconcile",
    );
    assert!(
        out.diagnostics
            .iter()
            .any(|d| matches!(d, Diagnostic::DiscoveryMinted { entry: MintEntry::Appeared, .. })),
        "the reseed burst is cold, but the latched miss classifies as an appearance",
    );

    // Mid-burst arm: overflow lands while Batching — disarm, finish, reseed, same recovery.
    let t2 = t1 + Duration::from_millis(10);
    let _ = engine
        .step(Input::FsEvent { resource: data, event: FsEvent::Changed(ClassSet::STRUCTURE) }, t2);
    assert!(engine.pending_probe_for(profile).is_none());
    let _ = engine.step(Input::SensorOverflow, t2);
    assert!(
        engine.pending_probe_for(profile).is_some(),
        "mid-burst overflow arm reseeds immediately"
    );
    let reseeded = dir_snapshot(&[
        ("x", EntryKind::Dir, 1),
        ("y", EntryKind::Dir, 2),
        ("z", EntryKind::Dir, 3),
    ]);
    let _ = answer_probe(&mut engine, profile, proven(Arc::clone(&reseeded)), t2);
    let Verify { out: out2, at: t2 } =
        conclude_with(&mut engine, profile, || proven(Arc::clone(&reseeded)), t2);
    assert_eq!(minted_paths(&out2), vec![(sub, "/data/z".to_string())]);
    assert_eq!(minted_subs_of(&engine, sub).len(), 3);

    // The blind-window appearance owes — and fires — its first reaction through the ordinary
    // triggered-Seed convergence. `z` (no later overflow disrupts its Seed) is the witness; `y`'s
    // identical classification is pinned above, but its in-flight triggered Seed was reseeded by
    // the second Global overflow.
    let minted_sub_z = engine.subs().find_by_name("disc@/data/z").expect("minted for z");
    let _ = settle_minted(&mut engine, minted_sub_z, None, t2);
    assert!(
        engine
            .subs()
            .get(minted_sub_z)
            .and_then(Sub::fire_history)
            .is_some_and(|h| h.fire_count > 0),
        "a terminus that appeared inside the blind window fires on the reseed",
    );
    let _ = engine.cancel_all_probes();
}

/// A static Sub joining the minted identity makes the minted Profile mixed; anchor loss is the same
/// uniform recovery descent regardless, and the pin is the registry seam: the projection keys minted
/// Subs only (the static co-resident never confuses it), the recovering terminus is back in the
/// certified set so the Sub is no removal victim, and the dedup finds it still attached — no
/// double-mint after recovery.
#[test]
fn mixed_profile_at_minted_anchor_survives_anchor_loss_without_remint() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/data/*", now);
    let _ =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])), now);
    settle_minted_seeds(&mut engine, sub, now);
    let minted_sub = *minted_subs_of(&engine, sub).values().next().expect("minted");
    let x = engine.tree().find(Some(data), "x").expect("terminus slot");

    // Join the minted Profile with a static Sub of the identical identity (what `discovery_request`
    // mints under: recursive Subtree, EMPTY mask, MAX_SETTLE).
    let (_, static_profile) = attach(
        &mut engine,
        "co-resident",
        SubAttachAnchor::Resource(x),
        SubtreeScan::builder().build(),
        ClassSet::EMPTY,
        MAX_SETTLE,
        now,
    );
    assert_eq!(
        static_profile,
        profile_of(&engine, minted_sub),
        "static Sub joins the minted Profile"
    );

    let t1 = now + Duration::from_millis(10);
    let rm =
        engine.step(Input::FsEvent { resource: x, event: FsEvent::Gone(Departure::Removed) }, t1);
    assert!(
        engine.subs().get(minted_sub).is_some(),
        "anchor loss re-enters descent — the minted Sub survives the terminal",
    );
    assert!(
        !rm.diagnostics.iter().any(|d| matches!(d, Diagnostic::DiscoverySubReaped { .. })),
        "no reap narration in the loss step",
    );

    // The terminus reappears: dedup finds the still-attached minted Sub — no second mint.
    let (out, _) = burst_and_respond(
        &mut engine,
        profile,
        data,
        &dir_snapshot(&[("x", EntryKind::Dir, 2)]),
        t1 + Duration::from_millis(10),
    );
    assert!(minted_paths(&out).is_empty(), "no re-mint past a live Sub");
    assert_eq!(
        *minted_subs_of(&engine, sub).values().next().unwrap(),
        minted_sub,
        "the surviving Sub is the same Sub",
    );
    let _ = engine.cancel_all_probes();
}

/// A `Vanished` descent response releases only the descender's prefix claim: a discovery Profile
/// anchored at the shared prefix keeps its watch (no `Unwatch`, demand drops by exactly the descent's
/// contribution) and its own lifecycle is untouched, while the descender rewinds to the FS root and
/// re-probes.
#[test]
fn descent_vanish_preserves_co_resident_discovery_contribution() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let (_, disc_profile) = attach_discovery(&mut engine, "disc", "/data/*", now);
    let _ = answer_probe(&mut engine, disc_profile, proven(dir_snapshot(&[])), now);
    let demand_resident = engine.tree().get(data).unwrap().watch_demand();

    // A static Sub pends below the discovery anchor; its descent contributes to the shared prefix.
    let (_, static_profile) = attach(
        &mut engine,
        "deep",
        SubAttachAnchor::Path("/data/missing/deep".into()),
        SubtreeScan::builder().build(),
        ClassSet::EMPTY,
        MAX_SETTLE,
        now,
    );
    assert!(matches!(
        engine.profiles().get(static_profile).unwrap().state(),
        ProfileState::Pending(_)
    ));
    assert_eq!(
        engine.tree().get(data).unwrap().watch_demand(),
        demand_resident + 1,
        "descent claim joins the discovery anchor's",
    );

    let out = answer_probe(
        &mut engine,
        static_profile,
        ProbeOutcome::Vanished,
        now + Duration::from_millis(10),
    );

    assert!(
        !out.watch_ops
            .iter()
            .any(|op| matches!(op, WatchOp::Unwatch { resource } if *resource == data)),
        "the co-resident's watch holds the shared prefix — no Unwatch",
    );
    assert_eq!(
        engine.tree().get(data).unwrap().watch_demand(),
        demand_resident,
        "only the descent's own contribution released",
    );
    assert!(
        matches!(engine.profiles().get(disc_profile).unwrap().state(), ProfileState::Idle),
        "discovery Profile untouched by the sibling's rewind",
    );
    assert_eq!(
        last_probe_path(&out),
        Some("/".into()),
        "descender rewound to the FS root and re-probed",
    );
    assert!(matches!(
        engine.profiles().get(static_profile).unwrap().state(),
        ProfileState::Pending(_)
    ));
    let _ = engine.cancel_all_probes();
}

/// `rm -rf` above the anchor: recovery descent rewinds one level per `Vanished` response, the chain
/// terminating at the FS root (where a probe is always answerable), then re-advances component by
/// component and the recovery Seed's reconcile finds the reappeared terminus live — the minted Sub
/// survives the whole cascade. The probe-target ladder `/a/b → /a → / → /a → /a/b → /a/b/c` is the
/// witness.
#[test]
fn recovery_cascade_rewinds_through_parent_to_fs_root() {
    let mut engine = Engine::new();
    let c = pre_place_dir(&mut engine, &["a", "b", "c"]);
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/a/b/c/*", now);
    let _ =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])), now);
    settle_minted_seeds(&mut engine, sub, now);
    let old_sub = *minted_subs_of(&engine, sub).values().next().expect("minted");
    let x = engine.tree().find(Some(c), "x").expect("terminus slot");

    // rm -rf /a, bottom-up: both anchors go terminal and both Profiles re-enter their own recovery
    // descents (the minted Sub stays attached throughout — reconcile is its removal authority, and
    // the terminus reappears below).
    let t1 = now + Duration::from_millis(10);
    let _ =
        engine.step(Input::FsEvent { resource: x, event: FsEvent::Gone(Departure::Removed) }, t1);
    let loss =
        engine.step(Input::FsEvent { resource: c, event: FsEvent::Gone(Departure::Removed) }, t1);
    assert!(engine.subs().get(old_sub).is_some(), "minted Sub survives the cascade's terminals");

    // The loss step itself re-enters descent at the watch_root_parent — no entry event needed. /a/b
    // and /a are gone too, so each probe answers Vanished and the descent rewinds one level,
    // re-arming at the parent.
    assert_eq!(last_probe_path(&loss), Some("/a/b".into()));
    let vanish = |e: &mut Engine, at| answer_probe(e, profile, ProbeOutcome::Vanished, at);
    let rewind1 = vanish(&mut engine, t1);
    assert_eq!(last_probe_path(&rewind1), Some("/a".into()), "first rewind");
    let rewind2 = vanish(&mut engine, t1);
    assert_eq!(
        last_probe_path(&rewind2),
        Some("/".into()),
        "second rewind terminates at the FS root"
    );

    // Forward again: the tree reappears one component per response, the anchor materialises, and
    // the recovery Seed reconciles into a fresh mint.
    let advance1 = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::Dir)), t1);
    assert_eq!(last_probe_path(&advance1), Some("/a".into()));
    let advance2 = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::Dir)), t1);
    assert_eq!(last_probe_path(&advance2), Some("/a/b".into()));
    let advance3 = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::Dir)), t1);
    assert_eq!(
        last_probe_path(&advance3),
        Some("/a/b/c".into()),
        "anchor materialised — the recovery Seed probes the subtree at its birth",
    );
    let t2 = t1 + SETTLE * 2;
    let recovered =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 5)])), t2);
    assert!(
        minted_paths(&recovered).is_empty(),
        "the reappeared terminus kept its slot — no re-mint past the surviving Sub",
    );
    let survivor = *minted_subs_of(&engine, sub).values().next().expect("minted");
    assert_eq!(survivor, old_sub, "same Sub across the rm -rf cascade");
    let _ = engine.cancel_all_probes();
}

/// Three loss → recovery cycles leave every shared refcount where one cycle leaves it: the parent
/// edge's demand, the anchor's demand, and the minted set are invariant across cycles — the minted
/// Sub survives each cycle through its own recovery descent, and repeated recovery neither leaks
/// nor double-releases parent-edge contributions.
#[test]
fn repeated_loss_recovery_cycles_keep_prefix_parent_refcount_invariant() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let root = engine.tree().parent(data).expect("FS root");
    let now = Instant::now();
    let (sub, profile) = attach_discovery(&mut engine, "disc", "/data/*", now);
    let _ =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])), now);
    settle_minted_seeds(&mut engine, sub, now);
    let minted_sub = *minted_subs_of(&engine, sub).values().next().expect("minted");
    let root_demand = engine.tree().get(root).unwrap().watch_demand();
    let anchor_demand = engine.tree().get(data).unwrap().watch_demand();

    let mut at = now;
    for cycle in 0..3u64 {
        at += Duration::from_millis(10);
        let anchor = engine.tree().find(Some(root), "data").expect("anchor slot live this cycle");
        let x = engine.tree().find(Some(anchor), "x").expect("terminus slot");
        let _ = engine
            .step(Input::FsEvent { resource: x, event: FsEvent::Gone(Departure::Removed) }, at);
        let _ = engine.step(
            Input::FsEvent { resource: anchor, event: FsEvent::Gone(Departure::Removed) },
            at,
        );
        let _ = engine.step(
            Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            at,
        );
        let _ = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::Dir)), at);
        // Witnessed loss re-entry ⇒ a Seed told the appearance, its read in flight from its birth.
        at += SETTLE * 2;
        let recovered = answer_probe(
            &mut engine,
            profile,
            proven(dir_snapshot(&[("x", EntryKind::Dir, 20 + cycle)])),
            at,
        );
        assert!(
            minted_paths(&recovered).is_empty(),
            "cycle {cycle}: the surviving Sub dedups the mint",
        );
        assert!(
            !recovered
                .diagnostics
                .iter()
                .any(|d| matches!(d, Diagnostic::DiscoverySubReaped { .. })),
            "cycle {cycle}: a live terminus is never a removal victim",
        );
        // The minted Profile recovers through its own descent — same awaited terminus kind.
        at = settle_minted(&mut engine, minted_sub, Some(EntryKind::Dir), at);

        assert_eq!(
            engine.tree().get(root).unwrap().watch_demand(),
            root_demand,
            "cycle {cycle}: parent-edge demand invariant",
        );
        let anchor = engine.tree().find(Some(root), "data").expect("anchor live");
        assert_eq!(
            engine.tree().get(anchor).unwrap().watch_demand(),
            anchor_demand,
            "cycle {cycle}: anchor demand invariant",
        );
        assert_eq!(
            minted_subs_of(&engine, sub).into_values().collect::<Vec<_>>(),
            vec![minted_sub],
            "cycle {cycle}: same minted Sub across cycles",
        );
        assert_eq!(
            engine.profiles().get(profile).unwrap().watch_root_parent(),
            Some(root),
            "cycle {cycle}: parent edge points at the FS root",
        );
    }
    let _ = engine.cancel_all_probes();
}
