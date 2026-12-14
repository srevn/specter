//! A dynamic watch over a stated disk: its walk reads its pattern's chain, and each pass its burst
//! ends on mints a watch for each match it lacks, cold where its walk first reads the match and an
//! appearance where the match came under watch, and reaps each one a listing says is gone. A match's
//! watch runs as any watch does; it outlives its match's loss, which its own descent recovers.

use super::{detached, path, request, undischarged};
use specter_core::testkit::{empty_program, target_path};
use specter_core::{
    ChildEntry, ClassSet, Departure, DetachReason, Diagnostic, DirChild, EffectCompletion,
    EffectOutcome, EffectScope, FsEvent, Holder, LossyPath, MintEntry, ProbeOutcome, ProbeRequest,
    ProfileId, ProofAuthority, ReapTrigger, ResourceKind, Sample, SpawnSpec, StateLabel,
    SubAttachRequest, SubId, SubRef, SubtreeScan, UnwatchableKind, WatchState,
};
use specter_engine::testkit::{
    DEFAULT_EVENTS, Harness, MAX_SETTLE, anchor_request, discovery_request,
};
use specter_engine::{Input, StepOutput, TreeSnapshot, Watch, WatchReaction};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::Duration;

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

/// `name`, a match's watch, run to rest over the disk: the descent its anchor's loss sent read until
/// it finds the anchor, its burst concluded, each command its run starts ended well, and the read
/// after the run answered.
fn run_to_rest(harness: &mut Harness, name: &str) {
    while harness.watch(name).label() == StateLabel::Pending {
        harness.read(name);
    }
    let concluded = harness.conclude(name);
    for effect in concluded.effects() {
        harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    }
    if harness.watch(name).is_probing() {
        harness.read(name);
    }
    assert_eq!(harness.watch(name).label(), StateLabel::Idle, "{name} at rest");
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
    harness.want(discovery_request("disc", "/*"));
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
    harness.want(discovery_request("disc", "/data/*"));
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
    let detach = harness.unwant("alpha");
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

    let out = harness.unwant("disc1");

    assert_eq!(
        detached(&out),
        [(disc1_ref, DetachReason::Removed), (x1, DetachReason::TemplateDetached)],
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
    harness.attach(watch(anchor_request("operator", "/data/o")));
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
    harness.attach(request("outer", "/srv", DEFAULT_EVENTS));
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
    harness.attach(request("outer", "/srv", DEFAULT_EVENTS));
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

/// The match's own departure, at the bound of the dynamic watch's tree, is a change of the set: the
/// match's watch looks for it, and the dynamic watch's burst reads the deepest directory its view
/// lists on the way, the match's parent, whose listing answers for the match's absence: its watch
/// is reaped, and the burst ends.
#[test]
fn terminus_delete_drives_clamped_reconcile_and_reaps_minted() {
    let mut harness = Harness::new(["/srv/a/log/"]);
    harness.attach(discovery_request("disc", "/srv/*/log"));
    harness.read("disc");
    harness.read("disc@/srv/a/log");
    let template = harness.watch("disc").id();
    let log = SubRef {
        id: harness.watch("disc@/srv/a/log").id(),
        name: "disc@/srv/a/log".into(),
        minted_by: Some(template),
    };
    let log_tree = harness.watch("disc@/srv/a/log").profile();

    harness.disk_mut().remove("/srv/a/log");
    harness.inject("/srv/a/log", FsEvent::Gone(Departure::Removed));
    let looking =
        WatchState::Pending { awaits: "log".into(), under: path("/srv/a"), unwatchable: None };
    assert_eq!(harness.watch("disc@/srv/a/log").state(harness.now()), looking);
    harness.advance(Duration::ZERO);
    let read = harness.request("disc");
    assert_eq!(target_path(read), Path::new("/srv/a"), "the departure's look reads its parent");
    harness.inject("/srv/a", FsEvent::Changed(ClassSet::STRUCTURE));
    let out = harness.conclude("disc");

    let reaped = Diagnostic::DiscoverySubReaped { template, sub: log.id, path: path("/srv/a/log") };
    assert!(out.diagnostics.contains(&reaped), "{:?}", out.diagnostics);
    assert_eq!(detached(&out), [(log, DetachReason::MatchVanished)]);
    assert!(
        !out.diagnostics
            .iter()
            .any(|line| matches!(line, Diagnostic::SpliceCrossedUncovered { .. })),
        "{:?}",
        out.diagnostics,
    );
    let gone = Diagnostic::ProfileReaped { profile: log_tree, via: ReapTrigger::Immediate };
    assert!(out.diagnostics.contains(&gone), "its looking tree reaped: {:?}", out.diagnostics);
    assert!(harness.engine().watch("disc@/srv/a/log").is_none());
    assert_eq!(harness.watch("disc").label(), StateLabel::Idle);
}

/// A match removed is reaped by the pass its parent's listing wakes, never at its own watch's loss,
/// which sends that watch looking for its anchor; the match made again is minted afresh, under the
/// same name, another watch, and runs: a new drop owes a run.
#[test]
fn terminus_vanish_reaps_minted_and_reappearance_remints_fresh() {
    let mut harness = Harness::new(["/data/x.log"]);
    harness.attach(discovery_request("disc", "/data/*"));
    harness.read("disc");
    harness.read("disc@/data/x.log");
    let template = harness.watch("disc").id();
    let old = SubRef {
        id: harness.watch("disc@/data/x.log").id(),
        name: "disc@/data/x.log".into(),
        minted_by: Some(template),
    };
    let old_tree = harness.watch("disc@/data/x.log").profile();

    harness.disk_mut().remove("/data/x.log");
    let loss = harness.inject("/data/x.log", FsEvent::Gone(Departure::Removed));
    assert_eq!(harness.watch("disc@/data/x.log").label(), StateLabel::Pending, "it looks");
    assert!(
        !loss.diagnostics.iter().any(|line| matches!(line, Diagnostic::DiscoverySubReaped { .. })),
        "no reap at the loss: {:?}",
        loss.diagnostics,
    );
    harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
    let gone = harness.conclude("disc");

    let reaped =
        Diagnostic::DiscoverySubReaped { template, sub: old.id, path: path("/data/x.log") };
    assert!(gone.diagnostics.contains(&reaped), "{:?}", gone.diagnostics);
    assert_eq!(detached(&gone), [(old.clone(), DetachReason::MatchVanished)]);
    assert!(mints(&gone).is_empty(), "a match gone mints nothing: {:?}", mints(&gone));
    let tree = Diagnostic::ProfileReaped { profile: old_tree, via: ReapTrigger::Immediate };
    assert!(gone.diagnostics.contains(&tree), "{:?}", gone.diagnostics);
    assert_eq!(harness.watcher().watched("/data/x.log"), None, "no watch is left on the name");

    harness.disk_mut().create("/data/x.log");
    harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
    let back = harness.conclude("disc");

    assert_eq!(mints(&back), [(template, path("/data/x.log"), MintEntry::Appeared)]);
    assert_ne!(harness.watch("disc@/data/x.log").id(), old.id, "another watch, under the name");
    let fired = harness.conclude("disc@/data/x.log");
    assert_eq!(fired.effects().len(), 1, "a new drop owes a run");
}

/// An atomic save over a match is the match's own loss and return: its watch looks for it at once,
/// finds the replacement, and runs it, the replacement differing from the baseline the loss kept;
/// the pass the parent's listing wakes finds the match standing and its watch the same, reaping
/// nothing and minting nothing. Each read is answered where it is sent: the match's Seed closes a
/// settle on, before the dynamic watch's walk closes, a discovery settle on.
#[test]
fn terminus_replace_keeps_minted_watch_and_re_fires() {
    let mut harness = Harness::new(["/data/x.log"]);
    // The matches hear their files' content, so a write wakes one.
    harness.attach(SubAttachRequest {
        events: DEFAULT_EVENTS,
        ..discovery_request("disc", "/data/*")
    });
    harness.read("disc");
    harness.read("disc@/data/x.log");
    harness.disk_mut().write("/data/x.log", 1);
    harness.inject("/data/x.log", FsEvent::Changed(ClassSet::CONTENT));
    let fired = harness.conclude("disc@/data/x.log");
    let [effect] = fired.effects() else { panic!("one Effect: {:?}", fired.effects()) };
    harness.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)));
    let match_watch = harness.watch("disc@/data/x.log").id();

    harness.disk_mut().replace("/data/x.log");
    let loss = harness.inject("/data/x.log", FsEvent::Gone(Departure::Removed));
    assert!(loss.effects().is_empty());
    assert!(
        !loss.diagnostics.iter().any(|line| matches!(line, Diagnostic::DiscoverySubReaped { .. })),
        "the pass, not the loss, reaps: {:?}",
        loss.diagnostics,
    );
    let looking =
        WatchState::Pending { awaits: "x.log".into(), under: path("/data"), unwatchable: None };
    assert_eq!(harness.watch("disc@/data/x.log").state(harness.now()), looking);
    harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
    let found = harness.read("disc@/data/x.log");
    assert!(found.effects().is_empty(), "finding its anchor runs nothing");
    harness.read("disc@/data/x.log");
    harness.advance(Duration::ZERO);
    harness.read("disc");
    let fired = harness.conclude("disc@/data/x.log");
    let pass = harness.conclude("disc");

    assert_eq!(fired.effects().len(), 1, "the replacement runs through the watch that stood");
    assert!(
        !pass.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::DiscoverySubReaped { .. } | Diagnostic::DiscoveryMinted { .. }
        )),
        "the replaced match stands: {:?}",
        pass.diagnostics,
    );
    assert_eq!(harness.watch("disc@/data/x.log").id(), match_watch, "the same watch");
}

/// A rename of a directory above a match moves the match with no note at its own watch, which is on
/// the same object still, so the pass alone sees the move: it reaps the watch at the old path, said
/// with that path, and mints the new one, an appearance. A rename that takes the match out of the
/// pattern reaps alone.
#[test]
fn ancestor_rename_reaps_old_minted_and_mints_new() {
    let mut harness = Harness::new(["/srv/a/log/", "/attic/"]);
    harness.attach(discovery_request("disc", "/srv/*/log"));
    harness.read("disc");
    harness.read("disc@/srv/a/log");
    let template = harness.watch("disc").id();
    let old = SubRef {
        id: harness.watch("disc@/srv/a/log").id(),
        name: "disc@/srv/a/log".into(),
        minted_by: Some(template),
    };

    harness.disk_mut().rename("/srv/a", "/srv/b");
    harness.inject("/srv/a", FsEvent::Gone(Departure::Renamed));
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    let moved = harness.conclude("disc");

    let reaped = Diagnostic::DiscoverySubReaped { template, sub: old.id, path: path("/srv/a/log") };
    assert!(moved.diagnostics.contains(&reaped), "said with the old path: {:?}", moved.diagnostics);
    assert_eq!(detached(&moved), [(old.clone(), DetachReason::MatchVanished)]);
    assert_eq!(mints(&moved), [(template, path("/srv/b/log"), MintEntry::Appeared)]);
    assert!(
        harness.engine().watch("disc@/srv/a/log").is_none(),
        "no watch is left on the old path"
    );
    let new = SubRef {
        id: harness.watch("disc@/srv/b/log").id(),
        name: "disc@/srv/b/log".into(),
        minted_by: Some(template),
    };
    assert_ne!(new.id, old.id, "the path moved: another watch");
    run_to_rest(&mut harness, "disc@/srv/b/log");

    harness.disk_mut().rename("/srv/b", "/attic/b");
    harness.inject("/srv/b", FsEvent::Gone(Departure::Renamed));
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    let gone = harness.conclude("disc");

    assert_eq!(detached(&gone), [(new, DetachReason::MatchVanished)], "out of the pattern: reaped");
    assert!(mints(&gone).is_empty(), "and nothing minted");
    assert!(minted(&harness, "disc").is_empty(), "{:?}", minted(&harness, "disc"));
}

/// An operator's watch on a match, of the identity its dynamic watch mints under, joins the match's
/// tree, a mixed one; the match's loss sends the tree looking for its anchor, its watches standing,
/// and when the match is made again the pass finds the match's watch still there and mints nothing.
#[test]
fn a_mixed_tree_at_a_match_survives_its_loss_without_remint() {
    let mut harness = Harness::new(["/data/x/"]);
    harness.attach(discovery_request("disc", "/data/*"));
    harness.read("disc");
    harness.read("disc@/data/x");
    let match_watch = harness.watch("disc@/data/x").id();
    // The identity `discovery_request` mints under.
    harness.attach(anchor_request("co-resident", "/data/x"));
    let tree = harness.watch("disc@/data/x").profile();
    assert_eq!(harness.watch("co-resident").profile(), tree, "premise: it joins the match's tree");

    harness.disk_mut().remove("/data/x");
    let loss = harness.inject("/data/x", FsEvent::Gone(Departure::Removed));
    assert_eq!(harness.watch("disc@/data/x").label(), StateLabel::Pending, "the tree looks");
    assert!(
        !loss.diagnostics.iter().any(|line| matches!(line, Diagnostic::DiscoverySubReaped { .. })),
        "{:?}",
        loss.diagnostics,
    );

    harness.disk_mut().create("/data/x/");
    harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
    let out = harness.conclude("disc");

    assert!(mints(&out).is_empty(), "no mint past a watch that stands");
    assert_eq!(harness.watch("disc@/data/x").id(), match_watch, "the same watch");
}

/// `rm -rf` of a dynamic watch's prefix: each watch it held looks for its anchor, the dynamic watch
/// for its prefix under `/` and the match's under `/` too, its watch standing; made again, the
/// dynamic watch's recovery finds the match standing, and its pass reaps and mints nothing.
#[test]
fn prefix_rm_rf_recovery_preserves_minted_watch() {
    let mut harness = Harness::new(["/data/x/"]);
    harness.attach(discovery_request("disc", "/data/*"));
    harness.read("disc");
    harness.read("disc@/data/x");
    let match_watch = harness.watch("disc@/data/x").id();

    harness.disk_mut().remove("/data");
    for gone in ["/data/x", "/data"] {
        harness.inject(gone, FsEvent::Gone(Departure::Removed));
    }
    let looking =
        WatchState::Pending { awaits: "data".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("disc").state(harness.now()), looking);
    assert_eq!(harness.watch("disc@/data/x").label(), StateLabel::Pending);
    assert_eq!(harness.watch("disc@/data/x").id(), match_watch, "its watch stands");

    for entry in ["/data/", "/data/x/"] {
        harness.disk_mut().create(entry);
    }
    harness.inject("/", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.read("disc");
    let recovered = harness.conclude("disc");

    assert!(mints(&recovered).is_empty(), "the match's watch stands: nothing minted");
    assert!(
        !recovered
            .diagnostics
            .iter()
            .any(|line| matches!(line, Diagnostic::DiscoverySubReaped { .. })),
        "a standing match is reaped by no pass: {:?}",
        recovered.diagnostics,
    );
    assert_eq!(harness.watch("disc@/data/x").id(), match_watch, "the same watch");
}

/// `rm -rf` above the anchor: the descent the loss sends climbs each level gone, one its look finds
/// gone and one whose watch its climb asks for and the kernel finds nothing at, said a level a line,
/// to `/`, which a look can always read; the tree made again, it walks back down a level a look,
/// and the recovery's pass finds the match's watch standing. What each look reads is the witness.
#[test]
fn recovery_cascade_rewinds_through_parent_to_fs_root() {
    let mut harness = Harness::new(["/a/b/c/x/"]);
    harness.attach(discovery_request("disc", "/a/b/c/*"));
    harness.read("disc");
    harness.read("disc@/a/b/c/x");
    let (walk, match_watch) =
        (harness.watch("disc").profile(), harness.watch("disc@/a/b/c/x").id());
    let looks_at = |harness: &Harness| target_path(harness.request("disc")).to_path_buf();

    harness.disk_mut().remove("/a");
    for gone in ["/a/b/c/x", "/a/b/c"] {
        harness.inject(gone, FsEvent::Gone(Departure::Removed));
    }
    assert_eq!(looks_at(&harness), Path::new("/a/b"), "the loss's look, at the anchor's parent");
    let climbed = harness.read("disc");
    let said = climbed.diagnostics.iter().filter(|line| {
        matches!(line, Diagnostic::PendingPathProbeVanished { profile, .. } if *profile == walk)
    });
    assert_eq!(said.count(), 2, "`/a/b` gone by its look, `/a` by its watch's ask");
    assert_eq!(looks_at(&harness), Path::new("/"));
    harness.read("disc");
    assert!(!harness.watch("disc").is_probing(), "`a` gone, it waits under `/`");

    for entry in ["/a/", "/a/b/", "/a/b/c/", "/a/b/c/x/"] {
        harness.disk_mut().create(entry);
    }
    harness.inject("/", FsEvent::Changed(ClassSet::STRUCTURE));
    let mut down = Vec::new();
    for _ in 0..3 {
        down.push(looks_at(&harness));
        harness.read("disc");
    }
    down.push(looks_at(&harness));

    assert_eq!(down, ["/", "/a", "/a/b", "/a/b/c"].map(PathBuf::from), "a level a look");
    let recovered = harness.conclude("disc");
    assert!(mints(&recovered).is_empty(), "the match's watch stands: nothing minted");
    assert_eq!(harness.watch("disc@/a/b/c/x").id(), match_watch, "the same watch");
}

/// A pattern's prefix removed with its matches, the prefix's departure heard last: each match's loss
/// sends its descent looking in the prefix, and the prefix's departure has each of those climb to
/// the directory above, said, where the dynamic watch's loss looks too, a look each.
#[test]
fn a_prefix_lost_with_its_matches_leaves_each_waiting_under_the_directory_above() {
    let mut harness = Harness::new(["/p/w/a/", "/p/w/b/", "/p/w/c/"]);
    harness.attach(discovery_request("disc", "/p/w/*"));
    harness.read("disc");
    let matches = ["disc@/p/w/a", "disc@/p/w/b", "disc@/p/w/c"];
    for name in matches {
        harness.read(name);
    }

    harness.disk_mut().remove("/p/w");
    for gone in ["/p/w/a", "/p/w/b", "/p/w/c"] {
        harness.inject(gone, FsEvent::Gone(Departure::Removed));
    }
    let lost = harness.inject("/p/w", FsEvent::Gone(Departure::Removed));

    let said = lost
        .diagnostics
        .iter()
        .filter(|line| matches!(line, Diagnostic::PendingPathProbeVanished { .. }));
    assert_eq!(said.count(), 3, "a match's climb a line: {:?}", lost.diagnostics);
    let looking = WatchState::Pending { awaits: "w".into(), under: path("/p"), unwatchable: None };
    for name in std::iter::once("disc").chain(matches) {
        assert_eq!(harness.watch(name).state(harness.now()), looking, "{name}");
        assert!(harness.watch(name).is_probing(), "{name} looks");
    }
}

/// Loss and recovery, three times over, leave the kernel holding what one leaves it holding, each
/// watch registered as before: no recovery leaks a watch or lets one go twice. The match's watch
/// recovers through its own descent each time.
#[test]
fn repeated_loss_recovery_cycles_hold_the_watches_one_holds() {
    let mut harness = Harness::new(["/data/x/"]);
    harness.attach(discovery_request("disc", "/data/*"));
    harness.read("disc");
    harness.read("disc@/data/x");
    let match_watch = harness.watch("disc@/data/x").id();
    let holds = |harness: &Harness| -> Vec<(PathBuf, Option<ClassSet>)> {
        let held = harness.watcher().held();
        held.iter().map(|path| (path.to_path_buf(), harness.watcher().watched(path))).collect()
    };
    let before = holds(&harness);

    for cycle in 0..3 {
        harness.disk_mut().remove("/data");
        for gone in ["/data/x", "/data"] {
            harness.inject(gone, FsEvent::Gone(Departure::Removed));
        }
        for entry in ["/data/", "/data/x/"] {
            harness.disk_mut().create(entry);
        }
        harness.inject("/", FsEvent::Changed(ClassSet::STRUCTURE));
        // The dynamic watch's look finds its prefix, and its Seed reads at once; the match's watch
        // runs to rest, its Seed closing before the walk's.
        harness.read("disc");
        harness.read("disc");
        run_to_rest(&mut harness, "disc@/data/x");
        let recovered = harness.conclude("disc");
        assert!(mints(&recovered).is_empty(), "cycle {cycle}: the match's watch stands");

        assert_eq!(holds(&harness), before, "cycle {cycle}: the kernel holds what it held");
        assert_eq!(
            harness.watch("disc@/data/x").id(),
            match_watch,
            "cycle {cycle}: the same watch"
        );
    }
}

/// A descent that finds its prefix gone gives back its own claim on the prefix's watch alone: a
/// dynamic watch anchored there keeps the watch, its walk at rest, while the descent climbs to `/`
/// and looks again.
#[test]
fn descent_vanish_preserves_co_resident_discovery_watch() {
    let mut harness = Harness::new(["/data/"]);
    harness.attach(discovery_request("disc", "/data/*"));
    harness.read("disc");
    harness.want(anchor_request("deep", "/data/missing/deep"));
    // Its descent starts at the dynamic watch's anchor, the deepest of its path the engine holds.
    let looking =
        WatchState::Pending { awaits: "missing".into(), under: path("/data"), unwatchable: None };
    assert_eq!(harness.watch("deep").state(harness.now()), looking);
    let watched = harness.watcher().watched("/data");

    // `/data` removed while the look is in flight, before any note of it is read.
    harness.disk_mut().remove("/data");
    let out = harness.read("deep");

    assert!(
        out.diagnostics
            .iter()
            .any(|line| matches!(line, Diagnostic::PendingPathProbeVanished { .. })),
        "the look finds its prefix gone: {:?}",
        out.diagnostics,
    );
    assert_eq!(harness.watcher().watched("/data"), watched, "the dynamic watch's claim keeps it");
    assert_eq!(harness.watch("disc").label(), StateLabel::Idle, "its walk at rest");
    let looking =
        WatchState::Pending { awaits: "data".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("deep").state(harness.now()), looking, "the descent climbs to /");
    assert!(harness.watch("deep").is_probing(), "and looks again");
}

/// An overflow reseeds a dynamic watch's walk at rest at once, and one whose burst rests for its
/// read: what its walk reads is set against the view it kept, so a match no lost note announced
/// reopens the window, and the pass mints it on the closing read. The match is an appearance, though
/// the reseed's burst is cold: a mint enters by its dynamic watch's set, never by how the burst was
/// born, and its watch runs.
#[test]
fn overflow_reseed_recovers_missed_mints() {
    let mut harness = Harness::new(["/data/x/"]);
    harness.attach(discovery_request("disc", "/data/*"));
    harness.read("disc");
    harness.read("disc@/data/x");
    let template = harness.watch("disc").id();

    // At rest: `y` made in the overflow's window, its note lost.
    harness.disk_mut().create("/data/y/");
    harness.step(Input::SensorOverflow);
    assert!(harness.watch("disc").is_probing(), "the overflow reseeds the walk at rest at once");
    let out = harness.conclude("disc");
    assert_eq!(mints(&out), [(template, path("/data/y"), MintEntry::Appeared)]);

    // Resting: `z` made and heard, and an overflow before the burst reads.
    harness.disk_mut().create("/data/z/");
    harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.step(Input::SensorOverflow);
    assert!(harness.watch("disc").is_probing(), "the overflow reseeds the resting burst at once");
    let out = harness.conclude("disc");
    assert_eq!(mints(&out), [(template, path("/data/z"), MintEntry::Appeared)]);
    assert_eq!(minted(&harness, "disc"), ["disc@/data/x", "disc@/data/y", "disc@/data/z"]);

    let fired = harness.conclude("disc@/data/z");
    assert_eq!(fired.effects().len(), 1, "a match made in the blind window runs on the reseed");
}
