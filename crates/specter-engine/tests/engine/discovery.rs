//! A dynamic watch over a stated disk: its walk reads its pattern's chain, and it mints a watch for
//! each match, cold at the read that first lists one that stood there as it attached, and an
//! appearance once nothing moves where the match came since; and it reaps each one a listing says
//! is gone. A match's watch runs as any watch does; it outlives its match's loss, and finds its
//! anchor again itself.

use super::{detached, path, reads_whole, request, said};
use specter_core::testkit::{root_path, true_program};
use specter_core::{
    ChildEntry, ClassSet, Departure, DetachReason, Diagnostic, DirChild, EffectCompletion,
    EffectOutcome, EffectScope, FsEvent, Holder, LossyPath, MintEntry, ProbeRead, ResourceKind,
    Sample, SpawnSpec, StateAccount, StateLabel, UnwatchableKind, WatchId, WatchRef, WatchRequest,
};
use specter_engine::testkit::{DEFAULT_EVENTS, Harness, MAX_SETTLE, PRESSURE, discovery_request};
use specter_engine::{Baseline, Input, ReactionAccount, StepOutput, TreeSnapshot, WatchAccount};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The names of the watches `template` minted, in name order.
fn minted<'h>(harness: &'h Harness, template: &str) -> Vec<&'h str> {
    let template = harness.watch(template).id();
    let mut names: Vec<&str> = harness
        .engine()
        .watches()
        .filter(|watch| watch.minted_by() == Some(template))
        .map(WatchAccount::name)
        .collect();
    names.sort_unstable();
    names
}

/// What each `DiscoveryMinted` line `out` says: the dynamic watch, the match's path, and how the
/// match entered.
fn mints(out: &StepOutput) -> Vec<(WatchId, LossyPath, MintEntry)> {
    out.diagnostics
        .iter()
        .filter_map(|line| match line {
            Diagnostic::DiscoveryMinted { watch, path, entry, .. } => {
                Some((watch.id, path.clone(), *entry))
            }
            _ => None,
        })
        .collect()
}

/// What each `DiscoveryUnsupportedAnchorKind` line `out` says: the dynamic watch, the match's path,
/// and what holds its name.
fn unsupported(out: &StepOutput) -> Vec<(WatchId, LossyPath, UnwatchableKind)> {
    out.diagnostics
        .iter()
        .filter_map(|line| match line {
            Diagnostic::DiscoveryUnsupportedAnchorKind { watch, path, kind } => {
                Some((watch.id, path.clone(), *kind))
            }
            _ => None,
        })
        .collect()
}

/// `name`'s burst driven to its end over directories its walk may not read, which it asks for until
/// its deadline, where [`Harness::conclude`] allows three reads: each answer's step, the one that
/// ends the burst last. Panics on a watch that holds no burst, and on a read sent past the deadline.
fn conclude_by_the_deadline(harness: &mut Harness, name: &str) -> Vec<StepOutput> {
    let deadline = match harness.watch(name).state(harness.now()) {
        StateAccount::Batching { burst, .. } | StateAccount::Verifying { burst, .. } => {
            harness.now() + Duration::from_millis(burst.deadline_in_ms)
        }
        other => panic!("{name} holds no burst: {other:?}"),
    };
    let mut steps = Vec::new();
    loop {
        harness.advance_to_read(name);
        assert!(harness.now() <= deadline, "{name}'s burst reads past its deadline");
        steps.push(harness.read(name));
        if !matches!(harness.watch(name).label(), StateLabel::Batching | StateLabel::Verifying) {
            return steps;
        }
    }
}

/// The lines `steps` say of a directory a read could not read, by tag, in the order they say them.
fn said_of_reads(steps: &[StepOutput]) -> Vec<&'static str> {
    steps
        .iter()
        .flat_map(|out| &out.diagnostics)
        .filter(|line| {
            matches!(
                line,
                Diagnostic::DiscoveryDenied { .. }
                    | Diagnostic::QuiescenceUnreadable { .. }
                    | Diagnostic::QuiescenceCeilingUnreadable { .. }
            )
        })
        .map(|line| line.tag().as_str())
        .collect()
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
    let StateAccount::Verifying { burst, .. } = harness.watch("disc").state(harness.now()) else {
        panic!("its look reads: {:?}", harness.watch("disc").state(harness.now()))
    };
    harness.advance(Duration::from_millis(burst.deadline_in_ms));
    assert!(harness.watch("disc").is_probing(), "fixture: the look is in flight at the deadline");
    harness
}

/// `name`, a match's watch, run to rest over the disk: its burst concluded, its run ended well, and
/// the read after the run answered.
fn run_to_rest(harness: &mut Harness, name: &str) {
    harness.conclude(name);
    harness.end_run(name, EffectOutcome::Ok);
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
    assert!(out.effects.is_empty(), "a dynamic watch runs nothing");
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
        matches!(line, Diagnostic::WatchAttached { watch } if watch.minted_by == Some(template))
    });
    assert_eq!(attached.count(), 2, "each match's attach line names its dynamic watch");
    for name in matches {
        let watch = harness.watch(name);
        assert!(matches!(watch.reaction(), ReactionAccount::Spawn { .. }), "{name} runs a program");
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

/// A match is minted on its listing's word and takes no look: its watch claims the terminus, and
/// holds it at that watch's answer. One that refuses is never held, so no claim of its is purged,
/// and it rests on the refusal standing on the prefix, whose watch stood: nothing is asked twice.
/// The next pass, which mints a match made since, mints nothing for the one that rests: its watch
/// is anchored at the match's slot, whatever it holds there.
#[test]
fn a_minted_watch_holds_its_terminus_at_its_answer_and_takes_no_look() {
    let mut harness = Harness::new(["/data/x/", "/data/y/"]);
    harness.attach(discovery_request("disc", "/data/*"));
    harness.watcher_mut().refuse("/data/y", PRESSURE);
    let (asked, looked) = (harness.watcher().asks().len(), harness.watcher().looks().len());

    let pass = harness.read("disc");

    assert_eq!(harness.watcher().asks()[asked..], ["/data/x", "/data/y"]);
    assert_eq!(harness.watcher().looks()[looked..], [""; 0], "a listing is a finding");
    assert_eq!(said(&pass), ["kernel_watch_refused", "watch_parked"], "{:?}", pass.diagnostics);
    assert!(harness.watch("disc@/data/x").is_probing(), "held at its answer, its Seed reads");
    let parked = StateAccount::Parked { resumes_at: Some(path("/data")) };
    assert_eq!(harness.watch("disc@/data/y").state(harness.now()), parked);

    harness.disk_mut().create("/data/z/");
    harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
    let again = harness.conclude("disc");

    let template = harness.watch("disc").id();
    assert_eq!(mints(&again), [(template, path("/data/z"), MintEntry::Appeared)]);
    assert_eq!(harness.watch("disc@/data/y").state(harness.now()), parked);
}

/// Two engines driven alike mint alike: the same lines in the same order, and each watch under the
/// same number.
#[test]
fn identically_driven_engines_mint_identically() {
    let drive = || {
        let mut harness = Harness::new(["/data/x/", "/data/y/"]);
        for name in ["alpha", "beta"] {
            harness.attach(discovery_request(name, "/data/*"));
        }
        let minted: Vec<_> =
            ["alpha", "beta"].iter().flat_map(|name| mints(&harness.read(name))).collect();
        let watches: Vec<(String, WatchId)> =
            harness.engine().watches().map(|watch| (watch.name().to_owned(), watch.id())).collect();
        (minted, watches)
    };
    assert_eq!(drive(), drive());
}

/// A pattern under `/` anchors its walk at `/` itself: its Seed reads at once, with no look before
/// it, and it watches its anchor alone, `/` having no parent. A match's path joins `/` with one
/// separator.
#[test]
fn a_pattern_under_the_root_watches_no_parent() {
    let mut harness = Harness::new(["/x/"]);
    harness.attach(discovery_request("disc", "/*"));
    assert_eq!(harness.watch("disc").label(), StateLabel::Verifying, "its Seed reads at once");
    assert_eq!(harness.watcher().asks(), ["/"], "its anchor's watch alone");

    let out = harness.read("disc");

    let template = harness.watch("disc").id();
    assert_eq!(mints(&out), [(template, path("/x"), MintEntry::Enumerated)]);
    assert_eq!(minted(&harness, "disc"), ["disc@/x"]);
}

/// A prefix found at its attach is enumerated cold: a presence no absence preceded is no appearance.
/// The first pass mints each match cold, and the match's Seed pins.
#[test]
fn a_prefix_found_at_once_enumerates_cold() {
    let mut harness = Harness::new(["/data/x/"]);
    harness.attach(discovery_request("disc", "/data/*"));

    let out = harness.conclude("disc");

    assert!(out.effects.is_empty(), "a dynamic watch runs nothing");
    let template = harness.watch("disc").id();
    assert_eq!(mints(&out), [(template, path("/data/x"), MintEntry::Enumerated)]);
    let pinned = harness.read("disc@/data/x");
    assert!(pinned.effects.is_empty(), "a first enumeration's Seed pins");
    assert_eq!(harness.watch("disc@/data/x").label(), StateLabel::Idle);
}

/// A file at the prefix holds no match: the dynamic watch reads it, and its pass mints nothing and
/// says nothing.
#[test]
fn a_file_at_the_prefix_mints_nothing_and_says_nothing() {
    let mut harness = Harness::new(["/srv"]);
    harness.attach(discovery_request("disc", "/srv/*"));

    let pass = harness.read("disc");

    let disc = harness.watch("disc");
    assert_eq!(disc.label(), StateLabel::Idle);
    assert_eq!(pass.diagnostics[..], []);
    assert!(minted(&harness, "disc").is_empty(), "{:?}", minted(&harness, "disc"));
    let attached_over = disc.baseline();
    assert!(
        matches!(attached_over, Baseline::Snapshot(TreeSnapshot::File(_))),
        "{attached_over:?}"
    );
}

/// A file that takes the prefix's name answers for no match, there or gone: the pass over it reaps
/// nothing, and the watch minted under the directory stands, waiting for its path; and what was read
/// of the directory stands, for its return.
#[test]
fn a_file_in_the_prefixs_place_reaps_nothing() {
    let mut harness = Harness::new(["/srv/a/"]);
    harness.attach(discovery_request("disc", "/srv/*"));
    harness.read("disc");
    harness.read("disc@/srv/a");
    let a = harness.watch("disc@/srv/a").id();
    let read = harness.watch("disc").baseline().clone();

    harness.disk_mut().remove("/srv");
    harness.disk_mut().create("/srv");
    for gone in ["/srv/a", "/srv"] {
        harness.inject(gone, FsEvent::Gone(Departure::Removed));
    }
    let pass = harness.conclude("disc");

    let view = harness.watch("disc").view();
    assert!(matches!(view, Some(TreeSnapshot::File(_))), "fixture: it read the file: {view:?}");
    assert!(detached(&pass).is_empty(), "{:?}", pass.diagnostics);
    assert_eq!(harness.watch("disc").baseline(), &read);
    assert_eq!(harness.watch("disc@/srv/a").id(), a);
    assert_eq!(harness.watch("disc@/srv/a").label(), StateLabel::Pending);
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
    assert_eq!(fired.effects.len(), 1, "the appearance runs its watch, nothing heard after it");
}

/// A prefix a look saw absent arrives with a match in it (`mv staging/in /data/in`): what came with
/// it appeared under watch. The dynamic watch mints the match an appearance, and the match's watch
/// runs for it.
#[test]
fn a_prefix_seen_absent_delivers_what_it_holds_as_appearances() {
    let mut harness = Harness::new(["/data/", "/staging/in/a/"]);
    // Its look finds no `in` under `/data`: it waits there.
    harness.attach(discovery_request("disc", "/data/in/*"));

    harness.disk_mut().rename("/staging/in", "/data/in");
    harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
    let out = harness.conclude("disc");

    let template = harness.watch("disc").id();
    assert_eq!(mints(&out), [(template, path("/data/in/a"), MintEntry::Appeared)]);
    let fired = harness.conclude("disc@/data/in/a");
    let ran: Vec<&str> = fired.effects.iter().map(|effect| &*effect.watch_name).collect();
    assert_eq!(ran, ["disc@/data/in/a"], "the delivered match runs");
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

/// A directory made again with its `log` each 100 ms, past the walk's ceiling of two seconds, on
/// the pattern's chain or its very prefix: the walk's burst goes on across each, and the pass at
/// its ceiling mints the match.
#[test]
fn a_directory_replaced_past_the_walks_ceiling_has_its_match_minted_there() {
    for pattern in ["/srv/*/log", "/srv/app/*"] {
        let mut harness = Harness::new(["/srv/app/"]);
        harness.attach(discovery_request("disc", pattern));
        harness.read("disc");

        for _ in 0..=20 {
            harness.disk_mut().remove("/srv/app");
            harness.disk_mut().create("/srv/app/");
            harness.disk_mut().create("/srv/app/log");
            harness.inject("/srv/app", FsEvent::Gone(Departure::Removed));
            harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
            harness.advance(Duration::ZERO);
            while harness.watch("disc").is_probing() {
                harness.read("disc");
            }
            harness.advance(Duration::from_millis(100));
        }

        assert_eq!(minted(&harness, "disc"), ["disc@/srv/app/log"], "{pattern}");
    }
}

/// A look is never a burst's last, so its answer at the ceiling is not lowered: a look that could
/// not read a directory names nothing, and the closing read sent at once after it, which could not
/// either, names the directory, once, as the pass goes on without it.
#[test]
fn a_look_at_the_ceiling_is_not_lowered_and_the_closing_read_is() {
    let mut harness = looking_at_the_deadline(["/srv/x/"]);
    harness.disk_mut().close("/srv/x");
    let named = |out: &StepOutput| {
        out.diagnostics
            .iter()
            .filter(|line| matches!(line, Diagnostic::DiscoveryDenied { .. }))
            .count()
    };

    let look = harness.read("disc");
    assert_eq!(named(&look), 0, "a look's answer is not lowered");
    let close = harness.read("disc");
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

    let StateAccount::Verifying { burst, .. } = harness.watch("disc@/data/x").state(harness.now())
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
    assert_eq!(fired.effects.len(), 1, "a file in a link's place runs, a change witnessed");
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
    let template = harness.watch("disc").id();
    let degraded = harness.watch("disc@/srv/s").reference();

    harness.disk_mut().remove("/srv/s");
    harness.disk_mut().symlink("/srv/s");
    harness.inject("/srv/s", FsEvent::Gone(Departure::Removed));
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    let out = harness.conclude("disc");

    assert_eq!(detached(&out), [(degraded, DetachReason::MatchVanished, None)]);
    assert_eq!(
        unsupported(&out),
        [(template, path("/srv/s"), UnwatchableKind::Symlink)],
        "the match the pass went on without is named",
    );
    assert_eq!(minted(&harness, "disc"), ["disc@/srv/a"], "the match beside it keeps its watch");
}

/// The fan-out counts the watches a pass leaves its dynamic watch, so one that mints a match where
/// another vanished takes it no further. A pass that takes it past a thousand says so once in the
/// dynamic watch's life, and a later pass past it says nothing.
#[test]
fn fanout_threshold_warns_exactly_once() {
    let mut harness = Harness::new(["/big/"]);
    for i in 0..1000 {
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
    assert_eq!(mints(&out).len(), 1000);
    assert!(warned(&out).is_empty(), "a thousand is the threshold, not past it");

    harness.disk_mut().rename("/big/d0000", "/big/e");
    harness.inject("/big/d0000", FsEvent::Gone(Departure::Renamed));
    harness.inject("/big", FsEvent::Changed(ClassSet::STRUCTURE));
    let swapped = harness.conclude("disc");
    assert_eq!((mints(&swapped).len(), detached(&swapped).len()), (1, 1));
    assert!(warned(&swapped).is_empty(), "what vanished counts no more");

    let mut make = |entry| {
        harness.disk_mut().create(entry);
        harness.inject("/big", FsEvent::Changed(ClassSet::STRUCTURE));
        let out = harness.conclude("disc");
        assert_eq!(mints(&out).len(), 1, "{entry}");
        warned(&out)
    };
    assert_eq!(make("/big/f/"), [1001], "said once, with the count");
    assert_eq!(make("/big/g/"), [], "and never again");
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
    harness.disk_mut().close("/big/held");
    harness.inject("/big/held", FsEvent::Gone(Departure::Renamed));
    harness.inject("/big", FsEvent::Changed(ClassSet::STRUCTURE));
    let steps = conclude_by_the_deadline(&mut harness, "disc");

    assert_eq!(steps.iter().flat_map(mints).count(), 1, "one new match mints");
    let warnings = steps.iter().filter(|out| warned(out)).count();
    assert_eq!(warnings, 1, "the thousand it keeps and the new one take it past a thousand, once");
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
    let log = harness.watch("disc@/srv/b/log").reference();

    // `b` moved out of the tree, the match with it, and another made in its place.
    harness.disk_mut().rename("/srv/b", "/attic/b");
    harness.disk_mut().create("/srv/b/");
    harness.disk_mut().close("/srv/b");
    harness.inject("/srv/b", FsEvent::Gone(Departure::Renamed));
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    let steps = conclude_by_the_deadline(&mut harness, "disc");
    assert!(
        steps.iter().all(|out| detached(out).is_empty()),
        "nothing is certified beneath a directory the walk could not read"
    );
    assert_eq!(harness.watch("disc@/srv/b/log").id(), log.id, "its watch stands");

    // The new `b` can be read, and holds no `log`; an entry made beside it wakes the walk.
    harness.disk_mut().open("/srv/b");
    harness.disk_mut().create("/srv/c/");
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    let read = harness.conclude("disc");
    assert_eq!(
        detached(&read),
        [(log, DetachReason::MatchVanished, None)],
        "a listing that lacks the match reaps its watch"
    );
    assert!(harness.engine().watch("disc@/srv/b/log").is_none());
}

/// The directories its walk may not read hold nobody else up: what a pattern's first answer lists
/// beside them is minted there, cold. They are held as the walk found them, denied, and asked for
/// again until the ceiling, where the dynamic watch names each, in path order, and goes on without
/// it.
#[test]
fn a_pattern_names_what_it_was_denied_at_its_ceiling_and_goes_on() {
    let mut harness = Harness::new(["/srv/a/log/", "/srv/x/", "/srv/y/"]);
    let closed = ["/srv/x", "/srv/y"];
    for dir in closed {
        harness.disk_mut().close(dir);
    }
    let attached = harness.now();
    harness.attach(discovery_request("disc", "/srv/*/log"));

    let first = harness.read("disc");
    let steps = conclude_by_the_deadline(&mut harness, "disc");

    let template = harness.watch("disc").id();
    assert_eq!(mints(&first), [(template, path("/srv/a/log"), MintEntry::Enumerated)]);
    assert!(steps.iter().all(|out| mints(out).is_empty()), "minted once");
    assert_eq!(harness.now() - attached, Duration::from_secs(2), "the walk's ceiling");
    let ceiling = steps.last().expect("a burst reads");
    let named: Vec<(WatchId, LossyPath)> = ceiling
        .diagnostics
        .iter()
        .filter_map(|line| match line {
            Diagnostic::DiscoveryDenied { watch, path } => Some((watch.id, path.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(named, closed.map(|dir| (template, path(dir))), "in path order");
    assert_eq!(said_of_reads(&[first]), [""; 0], "nothing is said of them before");
    assert_eq!(said_of_reads(&steps), ["discovery_denied"; 2], "and nothing else is");
    let Some(TreeSnapshot::Dir(view)) = harness.watch("disc").view() else {
        panic!("a walk's view: {:?}", harness.watch("disc").view())
    };
    for name in ["x", "y"] {
        let held = view.entries().get(name);
        assert!(matches!(held, Some(ChildEntry::Dir(DirChild::Denied(_)))), "{name}: {held:?}");
    }
}

/// An overflow's reseed keeps the view the ceiling left, the directories it held denied among it.
/// Where the reseed's walk reads one of them, the same directory, opened, its match is minted at
/// that answer, cold, and a match new beside it once nothing moves, an appearance. One it still
/// cannot read, which its view holds denied already, holds the burst no longer and is named no more.
#[test]
fn a_branch_denied_at_the_ceiling_opens_cold_through_an_overflow_reseed() {
    let mut harness = Harness::new(["/srv/a/log/", "/srv/x/log/", "/srv/y/"]);
    for closed in ["/srv/x", "/srv/y"] {
        harness.disk_mut().close(closed);
    }
    harness.attach(discovery_request("disc", "/srv/*/log"));
    conclude_by_the_deadline(&mut harness, "disc");
    harness.read("disc@/srv/a/log");
    // `x` opens, and `b` is made, holding a match, in an overflow's window, its notes lost.
    for entry in ["/srv/b/", "/srv/b/log/"] {
        harness.disk_mut().create(entry);
    }
    harness.disk_mut().open("/srv/x");
    harness.overflow();

    let steps = conclude_by_the_deadline(&mut harness, "disc");

    let [reseed, close] = &steps[..] else { panic!("two reads: {}", steps.len()) };
    let template = harness.watch("disc").id();
    assert_eq!(mints(reseed), [(template, path("/srv/x/log"), MintEntry::Enumerated)]);
    assert_eq!(mints(close), [(template, path("/srv/b/log"), MintEntry::Appeared)]);
    assert_eq!(said_of_reads(&steps), [""; 0]);
}

/// A branch that opens mints cold. The walk's ceiling held `b` and `d` denied; a later walk, a look,
/// reads `b`, the same directory, and `d`, another directory now, beside `c`, new under `/srv`.
/// `b/log` was first seen when its branch opened, so it is minted at that look, an enumeration, its
/// Seed cold; `c/log` and `d/log` appeared under watch, each minted by the pass an appearance, its
/// Seed's window open.
#[test]
fn opened_branch_mints_cold_beside_appearances() {
    let mut harness = Harness::new(["/srv/a/log/", "/srv/b/log/", "/srv/d/"]);
    for closed in ["/srv/b", "/srv/d"] {
        harness.disk_mut().close(closed);
    }
    harness.attach(discovery_request("disc", "/srv/*/log"));
    conclude_by_the_deadline(&mut harness, "disc");
    harness.read("disc@/srv/a/log");

    harness.disk_mut().open("/srv/b");
    harness.disk_mut().remove("/srv/d");
    for entry in ["/srv/c/", "/srv/c/log/", "/srv/d/", "/srv/d/log/"] {
        harness.disk_mut().create(entry);
    }
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance_to_read("disc");
    let look = harness.read("disc");
    let pass = harness.conclude("disc");

    let template = harness.watch("disc").id();
    assert_eq!(mints(&look), [(template, path("/srv/b/log"), MintEntry::Enumerated)]);
    assert_eq!(
        mints(&pass),
        [
            (template, path("/srv/c/log"), MintEntry::Appeared),
            (template, path("/srv/d/log"), MintEntry::Appeared),
        ],
        "a new and a replaced branch",
    );
    let opened = |name| match harness.watch(name).state(harness.now()) {
        StateAccount::Batching { burst, .. } | StateAccount::Verifying { burst, .. } => {
            burst.opened.is_some()
        }
        other => panic!("{name}'s Seed: {other:?}"),
    };
    assert!(!opened("disc@/srv/b/log"), "an enumeration's Seed is cold");
    for name in ["disc@/srv/c/log", "disc@/srv/d/log"] {
        assert!(opened(name), "an appearance opens {name}'s Seed's window");
    }
}

/// What stood there as a pattern's watch attached is what its first walk lists, and a match made
/// while that walk is out appeared. `a`, which the walk lists, is minted at its answer, cold, though
/// the change heard meanwhile holds the window open; `b`, which it does not, is minted once nothing
/// moves, and runs, as what comes while a static watch's first read is out runs it.
#[test]
fn a_match_made_while_the_first_walk_is_out_appeared() {
    let mut harness = Harness::new(["/srv/a/"]);
    harness.attach(discovery_request("disc", "/srv/*"));
    let listed = harness.disk().probe(harness.request("disc"));
    harness.disk_mut().create("/srv/b/");
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));

    let first = harness.answer("disc", listed);
    let pass = harness.conclude("disc");

    let template = harness.watch("disc").id();
    assert_eq!(mints(&first), [(template, path("/srv/a"), MintEntry::Enumerated)]);
    assert_eq!(mints(&pass), [(template, path("/srv/b"), MintEntry::Appeared)]);
    assert_eq!(harness.conclude("disc@/srv/b").effects.len(), 1, "the appearance runs its watch");
}

/// What stood in a closed branch is what its first listing shows, whichever read that is. `b`, closed
/// as the watch attached, opens holding `old`, and a look lists it: `old` is minted there, cold,
/// and `new`, made in `b` after that look, appeared, though the burst that listed `b` goes on.
#[test]
fn a_match_made_in_a_branch_read_since_it_opened_appeared() {
    let mut harness = Harness::new(["/srv/b/old"]);
    harness.disk_mut().close("/srv/b");
    harness.attach(discovery_request("disc", "/srv/*/*"));
    conclude_by_the_deadline(&mut harness, "disc");
    harness.disk_mut().open("/srv/b");
    harness.disk_mut().create("/srv/c/");
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance_to_read("disc");
    let look = harness.read("disc");

    harness.disk_mut().create("/srv/b/new");
    harness.inject("/srv/b", FsEvent::Changed(ClassSet::STRUCTURE));
    let pass = harness.conclude("disc");

    let template = harness.watch("disc").id();
    assert_eq!(mints(&look), [(template, path("/srv/b/old"), MintEntry::Enumerated)]);
    assert_eq!(mints(&pass), [(template, path("/srv/b/new"), MintEntry::Appeared)]);
}

/// A closed directory enters as a match does, whenever it opens: past the ceiling, and past a burst
/// that met it closed still. Where it stood as the watch attached, what it holds is cold, and so is
/// what a directory closed inside it holds, which no read saw until it was open itself. Where it
/// came closed, as `cp -a` makes one and keeps it until it is full, both appeared, and run.
#[test]
fn a_directory_that_opens_enters_by_whether_it_stood_or_came() {
    for (stood, entry) in [(true, MintEntry::Enumerated), (false, MintEntry::Appeared)] {
        let mut harness = Harness::new(["/srv/"]);
        // `e`, delivered with `o` and before it in path order, stays closed.
        let deliver = |harness: &mut Harness| {
            for made in ["/srv/e/", "/srv/o/", "/srv/o/i/", "/srv/o/i/log/"] {
                harness.disk_mut().create(made);
            }
            for closed in ["/srv/e", "/srv/o/i", "/srv/o"] {
                harness.disk_mut().close(closed);
            }
        };
        // An entry made in `dir` has a burst read what is beside it.
        let wake = |harness: &mut Harness, dir: &str, made: &str| {
            harness.disk_mut().create(made);
            harness.inject(dir, FsEvent::Changed(ClassSet::STRUCTURE));
            conclude_by_the_deadline(harness, "disc")
        };
        if stood {
            deliver(&mut harness);
        }
        harness.attach(discovery_request("disc", "/srv/*/*/log"));
        conclude_by_the_deadline(&mut harness, "disc");
        if !stood {
            deliver(&mut harness);
            harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
            conclude_by_the_deadline(&mut harness, "disc");
        }
        let between = wake(&mut harness, "/srv", "/srv/y/");
        assert_eq!(said_of_reads(&between), [""; 0], "premise: a burst that names it no more");

        harness.disk_mut().open("/srv/o");
        wake(&mut harness, "/srv", "/srv/z/");
        harness.disk_mut().open("/srv/o/i");
        let opened = wake(&mut harness, "/srv/o", "/srv/o/z/");

        let template = harness.watch("disc").id();
        let minted: Vec<_> = opened.iter().flat_map(mints).collect();
        assert_eq!(minted, [(template, path("/srv/o/i/log"), entry)], "stood: {stood}");
        let ran = harness.conclude("disc@/srv/o/i/log").effects.len();
        assert_eq!(ran, usize::from(!stood), "stood: {stood}");
    }
}

/// A directory asked for again is no motion. Beside one, a match that appears is minted, and one
/// that is gone reaped, once nothing moves: a discovery settle from the last change, and not at the
/// ceiling the directory is asked for until. Nor does it hold a look back: `c`, made beside it, is
/// watched from the look that lists it, and what is made in `c` is looked at as it is heard.
#[test]
fn a_closed_directory_holds_up_neither_what_came_nor_what_went() {
    let mut harness = Harness::new(["/srv/a/log/"]);
    harness.attach(discovery_request("disc", "/srv/*/log"));
    harness.read("disc");
    harness.read("disc@/srv/a/log");
    let gone = harness.watch("disc@/srv/a/log").reference();
    for made in ["/srv/b/", "/srv/c/"] {
        harness.disk_mut().create(made);
    }
    harness.disk_mut().close("/srv/b");
    harness.disk_mut().remove("/srv/a");
    harness.inject("/srv/a", FsEvent::Gone(Departure::Removed));
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance_to_read("disc");
    let mut looks = vec![harness.read("disc")];

    harness.advance(Duration::from_millis(10));
    harness.disk_mut().create("/srv/c/log/");
    let changed = harness.now();
    harness.inject("/srv/c", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance_to_read("disc");
    assert_eq!(harness.now(), changed, "it is looked at as it is heard");
    looks.push(harness.read("disc"));
    harness.advance_to_read("disc");
    let close = harness.read("disc");

    assert!(looks.iter().all(|out| mints(out).is_empty() && detached(out).is_empty()), "{looks:?}");
    let template = harness.watch("disc").id();
    assert_eq!(mints(&close), [(template, path("/srv/c/log"), MintEntry::Appeared)]);
    assert_eq!(detached(&close), [(gone, DetachReason::MatchVanished, None)]);
    assert_eq!(harness.now() - changed, Duration::from_millis(150));
    assert_eq!(harness.watch("disc").label(), StateLabel::Batching, "`b` is asked for still");
}

/// A match no event announced, first listed by an answer short of a closed directory beside it, opens
/// the window as one listed by an answer that read all: the read a settle on mints it.
#[test]
fn an_unannounced_match_beside_a_closed_directory_waits_for_quiet() {
    let mut harness = Harness::new(["/srv/a/"]);
    harness.attach(discovery_request("disc", "/srv/*/log"));
    harness.read("disc");
    // Made in an overflow's window, their notes lost.
    for made in ["/srv/b/", "/srv/c/", "/srv/c/log/"] {
        harness.disk_mut().create(made);
    }
    harness.disk_mut().close("/srv/b");
    harness.overflow();

    let reseed = harness.read("disc");
    harness.advance_to_read("disc");
    let close = harness.read("disc");

    assert!(mints(&reseed).is_empty(), "{:?}", mints(&reseed));
    let template = harness.watch("disc").id();
    assert_eq!(mints(&close), [(template, path("/srv/c/log"), MintEntry::Appeared)]);
}

/// A directory closed to the walk is asked for again, a settle on, with nothing heard. One that opens
/// before the ceiling is read then, and the burst ends short of the ceiling and says nothing of it;
/// what it holds stood there as the watch attached, and enters cold.
#[test]
fn a_branch_that_stood_closed_and_opens_before_the_ceiling_enters_cold() {
    let mut harness = Harness::new(["/srv/b/log/"]);
    harness.disk_mut().close("/srv/b");
    let attached = harness.now();
    harness.attach(discovery_request("disc", "/srv/*/log"));
    harness.read("disc");
    let StateAccount::Batching { burst, reads_in_ms } = harness.watch("disc").state(harness.now())
    else {
        panic!("it asks again: {:?}", harness.watch("disc").state(harness.now()))
    };
    assert_eq!(burst.unread, Sample { count: 1, first: vec![path("/srv/b")] });
    assert_eq!(reads_in_ms, 150, "a discovery settle on");

    harness.disk_mut().open("/srv/b");
    let steps = conclude_by_the_deadline(&mut harness, "disc");

    let template = harness.watch("disc").id();
    let minted: Vec<_> = steps.iter().flat_map(mints).collect();
    assert_eq!(minted, [(template, path("/srv/b/log"), MintEntry::Enumerated)]);
    assert!(harness.now() - attached < Duration::from_secs(2), "{:?}", harness.now() - attached);
    assert_eq!(said_of_reads(&steps), [""; 0]);
    assert!(harness.read("disc@/srv/b/log").effects.is_empty(), "what stood runs nothing");
}

/// A closed directory is asked for again though the one that holds it is as new to the view as it
/// is. The answer that first lists `p` takes its stamp in, and nothing is heard of it since, so
/// nothing but the closed `p/b` itself sends a walk there. What `p/b` delivers, opened before the
/// ceiling, is found, and runs.
#[test]
fn a_closed_directory_as_new_as_its_parent_is_asked_for_again() {
    let mut harness = Harness::new(["/srv/"]);
    harness.attach(discovery_request("disc", "/srv/*/*/log"));
    harness.read("disc");
    for made in ["/srv/p/", "/srv/p/b/", "/srv/p/b/log/"] {
        harness.disk_mut().create(made);
    }
    harness.disk_mut().close("/srv/p/b");
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance_to_read("disc");
    harness.read("disc");

    harness.disk_mut().open("/srv/p/b");
    let steps = conclude_by_the_deadline(&mut harness, "disc");

    let template = harness.watch("disc").id();
    let minted: Vec<_> = steps.iter().flat_map(mints).collect();
    assert_eq!(minted, [(template, path("/srv/p/b/log"), MintEntry::Appeared)]);
    assert_eq!(harness.conclude("disc@/srv/p/b/log").effects.len(), 1, "what it delivers runs");
}

/// What was heard below a directory read before and closed since is read once that one opens, as
/// long as it is asked for. The entry made at the top has each read take `x` too, whose earlier
/// listing stands in: it names `x` alone, and no stamp on the way to `z` moved. So nothing but the
/// change heard there sends a walk past `x` and `y`.
#[test]
fn a_match_heard_below_a_directory_that_closed_is_found_once_it_opens() {
    let mut harness = Harness::new(["/srv/x/y/z/"]);
    harness.attach(discovery_request("disc", "/srv/*/*/*/log"));
    harness.read("disc");
    for made in ["/srv/x/y/z/log/", "/srv/w/"] {
        harness.disk_mut().create(made);
    }
    harness.disk_mut().close("/srv/x");
    for heard in ["/srv/x/y/z", "/srv"] {
        harness.inject(heard, FsEvent::Changed(ClassSet::STRUCTURE));
    }
    for read in ["the look", "the closing read", "one that asks again"] {
        harness.advance_to_read("disc");
        assert!(mints(&harness.read("disc")).is_empty(), "{read}");
    }

    harness.disk_mut().open("/srv/x");
    let steps = conclude_by_the_deadline(&mut harness, "disc");

    let template = harness.watch("disc").id();
    let minted: Vec<_> = steps.iter().flat_map(mints).collect();
    assert_eq!(minted, [(template, path("/srv/x/y/z/log"), MintEntry::Appeared)]);
}

/// What an overflow puts in doubt at or below a directory that closed is asked for by the answer
/// that reads it, and by none before: refused on a way that is closed, no commit would ask for it
/// again. What lies beside it is asked for at once.
#[test]
fn an_entry_in_doubt_below_a_closed_directory_is_watched_again_once_it_opens() {
    let mut harness = Harness::new(["/srv/a/b/", "/srv/x/y/"]);
    harness.attach(discovery_request("disc", "/srv/*/*/log"));
    harness.read("disc");
    harness.disk_mut().close("/srv/x");
    harness.overflow();
    let settled = harness.watcher().asks().len();

    harness.read("disc");
    let first = harness.watcher().asks().len();
    harness.disk_mut().open("/srv/x");
    conclude_by_the_deadline(&mut harness, "disc");

    let asks = harness.watcher().asks();
    assert_eq!(asks[settled..first], ["/srv/a", "/srv/a/b"].map(Path::new));
    assert_eq!(asks[first..], ["/srv/x", "/srv/x/y"].map(Path::new));
    assert_eq!(harness.watch("disc").unwatched().entries.count, 0, "each holds its watch");
}

/// A walk rooted at a directory it cannot even look up, one above it closed, is short of that one
/// as of any it meets on its way: asked for again, it is found where it opens in time, and at the
/// ceiling it is named once, by its own path, and gone on without.
#[test]
fn a_walk_whose_root_may_not_be_read_goes_on_without_it() {
    for opens in [true, false] {
        let mut harness = Harness::new(["/srv/x/y/"]);
        harness.attach(discovery_request("disc", "/srv/*/*/log"));
        harness.read("disc");
        // Made by a process that holds `y` open.
        harness.disk_mut().create("/srv/x/y/log/");
        harness.disk_mut().close("/srv/x");
        harness.inject("/srv/x/y", FsEvent::Changed(ClassSet::STRUCTURE));
        harness.advance_to_read("disc");
        assert_eq!(root_path(harness.request("disc")), Path::new("/srv/x/y"));

        let look = harness.read("disc");
        if opens {
            harness.disk_mut().open("/srv/x");
        }
        let steps = conclude_by_the_deadline(&mut harness, "disc");

        assert_eq!(said_of_reads(&[look]), [""; 0], "opens: {opens}");
        let template = harness.watch("disc").id();
        let minted: Vec<_> = steps.iter().flat_map(mints).collect();
        let named = Diagnostic::DiscoveryDenied {
            watch: harness.watch("disc").reference(),
            path: path("/srv/x/y"),
        };
        if opens {
            assert_eq!(minted, [(template, path("/srv/x/y/log"), MintEntry::Appeared)]);
            assert_eq!(said_of_reads(&steps), [""; 0]);
        } else {
            assert!(minted.is_empty(), "{minted:?}");
            assert_eq!(said_of_reads(&steps), ["discovery_denied"]);
            assert!(steps.iter().any(|out| out.diagnostics.contains(&named)));
        }
    }
}

/// Two dynamic watches on one pattern each walk it, and each one's pass mints its own watch at the
/// match, on a tree of its own; a match made later is minted once by each one's next pass.
#[test]
fn two_dynamic_watches_on_one_pattern_each_walk_it_and_mint_their_own() {
    let mut harness = Harness::new(["/data/x/"]);
    for name in ["disc1", "disc2"] {
        harness.attach(discovery_request(name, "/data/*"));
    }
    assert_ne!(harness.watch("disc2").id(), harness.watch("disc1").id(), "two walks");

    let (disc1, disc2) = (harness.watch("disc1").id(), harness.watch("disc2").id());
    assert_eq!(mints(&harness.read("disc1")), [(disc1, path("/data/x"), MintEntry::Enumerated)]);
    assert_eq!(mints(&harness.read("disc2")), [(disc2, path("/data/x"), MintEntry::Enumerated)]);
    let tree = |name| harness.watch(name).id();
    assert_ne!(tree("disc1@/data/x"), tree("disc2@/data/x"), "a tree for each match's watch");

    harness.disk_mut().create("/data/y/");
    harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
    assert_eq!(mints(&harness.conclude("disc1")), [(disc1, path("/data/y"), MintEntry::Appeared)]);
    assert_eq!(mints(&harness.conclude("disc2")), [(disc2, path("/data/y"), MintEntry::Appeared)]);
}

/// A mint founds its tree on what the walk lists, wherever the match's slot came from: here one a
/// reap took and the pass makes anew, whose watch's first read stats the regular file the walk
/// listed.
#[test]
fn a_mint_where_a_reap_took_the_slot_reads_the_match_as_listed() {
    let mut harness = Harness::new(["/data/a"]);
    harness.attach(discovery_request("alpha", "/data/*"));
    harness.read("alpha");
    harness.read("alpha@/data/a");
    harness.attach(discovery_request("beta", "/data/*"));
    let alpha_tree = harness.watch("alpha@/data/a").reference();
    let detach = harness.detach("alpha");
    assert!(
        detached(&detach).contains(&(alpha_tree, DetachReason::TemplateDetached, None)),
        "premise: the match's tree reaped, its slot with it"
    );

    let out = harness.read("beta");

    let beta = harness.watch("beta").id();
    let kinds: Vec<ResourceKind> = out
        .diagnostics
        .iter()
        .filter_map(|line| match line {
            Diagnostic::DiscoveryMinted { watch, kind, .. } if watch.id == beta => Some(*kind),
            _ => None,
        })
        .collect();
    assert_eq!(kinds, [ResourceKind::File], "the line says the kind the walk listed");
    let request = harness.request("beta@/data/a");
    assert!(matches!(request.read, ProbeRead::AnchorFile), "its Seed stats a file: {request:?}");
}

/// Churn inside a match is no change of the set: the dynamic watch's tree ends at the match, so the
/// note there is outside what its walk proves, and the dynamic watch stays at rest, while the match's
/// own watch, whose anchor it is, runs on it. Nothing is minted again.
#[test]
fn terminus_churn_drops_for_discovery_and_drives_only_the_minted_watch() {
    let mut harness = Harness::new(["/srv/a/log/"]);
    // The matches hear their tree's listings, so a change in one wakes it.
    harness
        .attach(WatchRequest { events: DEFAULT_EVENTS, ..discovery_request("disc", "/srv/*/log") });
    harness.read("disc");
    harness.read("disc@/srv/a/log");

    harness.disk_mut().create("/srv/a/log/f");
    let out = harness.inject("/srv/a/log", FsEvent::Changed(ClassSet::STRUCTURE));

    let walk = harness.watch("disc").id();
    assert!(
        out.diagnostics.iter().any(|line| matches!(
            line,
            Diagnostic::EventOutsideProofObject { watch, .. } if watch.id == walk
        )),
        "the dynamic watch's tree drops the note at its bound: {:?}",
        out.diagnostics,
    );
    assert_eq!(harness.watch("disc").label(), StateLabel::Idle, "the dynamic watch stays at rest");
    assert_eq!(harness.watch("disc@/srv/a/log").label(), StateLabel::Batching, "the match's wakes");
    let fired = harness.conclude("disc@/srv/a/log");
    assert_eq!(fired.effects.len(), 1, "the match's watch runs on its own tree's change");
    assert_eq!(harness.watch("disc").label(), StateLabel::Idle);
    assert_eq!(minted(&harness, "disc"), ["disc@/srv/a/log"], "nothing minted again");
}

/// A matched file's bytes are no part of the set: one written as its pattern settles, which no event
/// says to the dynamic watch, holds back no mint of what appeared beside it.
#[test]
fn a_matched_file_written_as_its_pattern_settles_holds_no_mint_back() {
    let mut harness = Harness::new(["/srv/a.log"]);
    harness.attach(discovery_request("disc", "/srv/*.log"));
    harness.read("disc");
    harness.disk_mut().create("/srv/b.log");
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.advance_to_read("disc");
    let look = harness.read("disc");
    assert!(mints(&look).is_empty(), "premise: a look, which mints nothing");

    harness.disk_mut().write("/srv/a.log", 1);
    harness.advance_to_read("disc");
    let out = harness.read("disc");

    let template = harness.watch("disc").id();
    assert_eq!(mints(&out), [(template, path("/srv/b.log"), MintEntry::Appeared)]);
}

/// A match's watch's run, per file, and a completion of its Effect the engine no longer waits for,
/// each name the dynamic watch that minted it; a completion that comes once the match's anchor is
/// gone as one that comes while it holds it.
#[test]
fn a_minted_watchs_per_file_fire_and_unawaited_completion_name_its_template() {
    let mut harness = Harness::new(["/data/x/"]);
    let mut per_file =
        WatchRequest { events: DEFAULT_EVENTS, ..discovery_request("disc", "/data/*") };
    per_file.parameters.spawn = SpawnSpec::new(true_program(), EffectScope::PerStableFile);
    harness.attach(per_file);
    harness.read("disc");
    harness.read("disc@/data/x");

    harness.disk_mut().create("/data/x/f");
    harness.inject("/data/x", FsEvent::Changed(ClassSet::STRUCTURE));
    let fired = harness.conclude("disc@/data/x");

    let x = harness.watch("disc@/data/x").id();
    // Spelled out, not taken off the door: the door's reference is built as the line's is.
    let watch = WatchRef {
        id: x,
        name: "disc@/data/x".into(),
        minted_by: Some(harness.watch("disc").id()),
    };
    let line =
        Diagnostic::WatchFired { watch: watch.clone(), count: NonZeroU32::MIN, forced: None };
    assert!(fired.diagnostics.contains(&line), "{:?}", fired.diagnostics);
    let [effect] = &fired.effects[..] else { panic!("one Effect: {:?}", fired.effects) };
    let completion = || Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok));
    harness.step(completion());
    let at_rest = harness.step(completion());
    harness.disk_mut().remove("/data/x");
    harness.inject("/data/x", FsEvent::Gone(Departure::Removed));
    assert_eq!(harness.watch("disc@/data/x").label(), StateLabel::Pending, "its anchor is gone");
    let without_its_anchor = harness.step(completion());

    let unawaited = [Diagnostic::EffectCompleteUnawaited {
        watch,
        correlation: effect.correlation,
        outcome: EffectOutcome::Ok,
    }];
    for late in [at_rest, without_its_anchor] {
        assert_eq!(late.diagnostics[..], unawaited);
    }
}

/// An `absorb` armed on a dynamic watch arms a window on each match's tree, in the order of their
/// watches, and none on its walk, whose pass mints; a match's next burst then folds where it would
/// have run.
#[test]
fn absorbing_a_template_arms_its_matches_and_never_its_own_tree() {
    let mut harness = Harness::new(["/data/a/", "/data/b/", "/data/c/"]);
    // The matches hear their tree's listings, so a change in one wakes it.
    harness.attach(WatchRequest { events: DEFAULT_EVENTS, ..discovery_request("disc", "/data/*") });
    harness.read("disc");
    let matches = ["disc@/data/a", "disc@/data/b", "disc@/data/c"];
    for name in matches {
        harness.read(name);
    }

    let duration = Some(Duration::from_mins(1));
    let armed = harness.step(Input::ArmAbsorb { watch: harness.watch("disc").id(), duration });

    let windows: Vec<_> = armed
        .diagnostics
        .iter()
        .filter_map(|line| match line {
            Diagnostic::AbsorbArmed { watch, .. } => Some(watch.id),
            _ => None,
        })
        .collect();
    assert_eq!(windows, matches.map(|name| harness.watch(name).id()), "a window a match's tree");
    harness.disk_mut().create("/data/a/f");
    harness.inject("/data/a", FsEvent::Changed(ClassSet::STRUCTURE));
    let folded = harness.conclude("disc@/data/a");
    assert!(folded.effects.is_empty(), "the match's burst folds, not runs");
    let a = harness.watch("disc@/data/a").reference();
    let fold = Diagnostic::QuiescenceAbsorbed { watch: a };
    assert!(folded.diagnostics.contains(&fold), "{:?}", folded.diagnostics);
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
    assert_eq!(fired.effects.len(), 1, "the outer watch runs past the walk");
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
        WatchRequest { events: DEFAULT_EVENTS, ..discovery_request("disc", "/srv/apps/*/log") };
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

    assert!(out.effects.is_empty(), "held back, not run");
    let StateAccount::Draining { held_by, .. } = harness.watch("outer").state(harness.now()) else {
        panic!("the outer watch drains: {:?}", harness.watch("outer").state(harness.now()))
    };
    let holder = Holder::Watch("disc@/srv/apps/a/log".into());
    assert_eq!(held_by, Sample { count: 1, first: vec![holder] }, "held by the match's watch");
}

/// The match's own departure, at the bound of the dynamic watch's tree, is a change of the set: the
/// match's watch waits for it, and the dynamic watch's burst reads the deepest directory its view
/// lists on the way, the match's parent, whose listing answers for the match's absence: its watch
/// is reaped, and the burst ends.
#[test]
fn terminus_delete_drives_clamped_reconcile_and_reaps_minted() {
    let mut harness = Harness::new(["/srv/a/log/"]);
    harness.attach(discovery_request("disc", "/srv/*/log"));
    harness.read("disc");
    harness.read("disc@/srv/a/log");
    let log = harness.watch("disc@/srv/a/log").reference();

    harness.disk_mut().remove("/srv/a/log");
    harness.inject("/srv/a/log", FsEvent::Gone(Departure::Removed));
    let waiting =
        StateAccount::Pending { awaits: "log".into(), under: path("/srv/a"), unwatchable: None };
    assert_eq!(harness.watch("disc@/srv/a/log").state(harness.now()), waiting);
    harness.advance(Duration::ZERO);
    let request = harness.request("disc");
    assert_eq!(root_path(request), Path::new("/srv/a"), "the departure's look reads its parent");
    harness.inject("/srv/a", FsEvent::Changed(ClassSet::STRUCTURE));
    let out = harness.conclude("disc");

    assert_eq!(
        detached(&out),
        [(log, DetachReason::MatchVanished, None)],
        "its waiting tree reaped"
    );
    assert!(harness.engine().watch("disc@/srv/a/log").is_none());
    assert_eq!(harness.watch("disc").label(), StateLabel::Idle);
}

/// Matches removed are reaped by the pass their directory's listing wakes, each of them, never at
/// their own watches' losses, which leave each watch waiting for its anchor; a match made again is
/// minted afresh, under the same name, another watch, and runs: a new drop owes a run.
#[test]
fn terminus_vanish_reaps_minted_and_reappearance_remints_fresh() {
    let files = ["/data/x.log", "/data/y.log"];
    let mut harness = Harness::new(files);
    harness.attach(discovery_request("disc", "/data/*"));
    harness.read("disc");
    let template = harness.watch("disc").id();
    let matches = files.map(|file| {
        let name = format!("disc@{file}");
        harness.read(&name);
        harness.watch(&name).reference()
    });

    for (file, watch) in files.iter().zip(&matches) {
        harness.disk_mut().remove(file);
        let loss = harness.inject(file, FsEvent::Gone(Departure::Removed));
        assert_eq!(harness.watch(&watch.name).label(), StateLabel::Pending, "it looks");
        assert!(detached(&loss).is_empty(), "no reap at the loss: {:?}", loss.diagnostics);
    }
    harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
    let gone = harness.conclude("disc");

    let [old, _] = &matches;
    let detaches = matches.clone().map(|watch| Diagnostic::WatchDetached {
        watch,
        reason: DetachReason::MatchVanished,
        running: None,
    });
    assert_eq!(gone.diagnostics[..], detaches, "the matches' removals alone");
    assert_eq!(harness.watcher().held(), ["/", "/data"], "no watch is left on either name");

    harness.disk_mut().create("/data/x.log");
    harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
    let back = harness.conclude("disc");

    assert_eq!(mints(&back), [(template, path("/data/x.log"), MintEntry::Appeared)]);
    assert_ne!(harness.watch("disc@/data/x.log").id(), old.id, "another watch, under the name");
    let fired = harness.conclude("disc@/data/x.log");
    assert_eq!(fired.effects.len(), 1, "a new drop owes a run");
}

/// An atomic save over a match is its watch's to hold: it finds the replacement in the step the last
/// file leaves in and runs it, the replacement differing from its baseline; the pass the parent's
/// listing wakes finds the match standing and its watch the same, reaping nothing and minting
/// nothing. Each read is answered where it is sent: the match's burst closes a settle on, before
/// the dynamic watch's walk closes, a discovery settle on.
#[test]
fn terminus_replace_keeps_minted_watch_and_re_fires() {
    let mut harness = Harness::new(["/data/x.log"]);
    // The matches hear their files' content, so a write wakes one.
    harness.attach(WatchRequest { events: DEFAULT_EVENTS, ..discovery_request("disc", "/data/*") });
    harness.read("disc");
    harness.read("disc@/data/x.log");
    harness.disk_mut().write("/data/x.log", 1);
    harness.inject("/data/x.log", FsEvent::Changed(ClassSet::CONTENT));
    harness.conclude("disc@/data/x.log");
    harness.end_run("disc@/data/x.log", EffectOutcome::Ok);
    let match_watch = harness.watch("disc@/data/x.log").id();

    harness.disk_mut().replace("/data/x.log");
    let loss = harness.inject("/data/x.log", FsEvent::Gone(Departure::Removed));
    assert!(loss.effects.is_empty());
    assert!(detached(&loss).is_empty(), "the pass, not the loss, reaps: {:?}", loss.diagnostics);
    assert_eq!(harness.watch("disc@/data/x.log").label(), StateLabel::Verifying, "found at once");
    harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.read("disc@/data/x.log");
    harness.advance(Duration::ZERO);
    harness.read("disc");
    let fired = harness.conclude("disc@/data/x.log");
    let pass = harness.conclude("disc");

    assert_eq!(fired.effects.len(), 1, "the replacement runs through the watch that stood");
    assert!(
        detached(&pass).is_empty() && mints(&pass).is_empty(),
        "the replaced match stands: {:?}",
        pass.diagnostics,
    );
    assert_eq!(harness.watch("disc@/data/x.log").id(), match_watch, "the same watch");
}

/// A rename of a directory above a match moves the match with no note at its own watch, which is on
/// the same object still, so the pass alone sees the move: it reaps the watch at the old path, named
/// by that path, and mints the new one, an appearance. A rename that takes the match out of the
/// pattern reaps alone.
#[test]
fn ancestor_rename_reaps_old_minted_and_mints_new() {
    let mut harness = Harness::new(["/srv/a/log/", "/attic/"]);
    harness.attach(discovery_request("disc", "/srv/*/log"));
    harness.read("disc");
    harness.read("disc@/srv/a/log");
    let template = harness.watch("disc").id();
    let old = harness.watch("disc@/srv/a/log").reference();

    harness.disk_mut().rename("/srv/a", "/srv/b");
    harness.inject("/srv/a", FsEvent::Gone(Departure::Renamed));
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    let moved = harness.conclude("disc");

    assert_eq!(
        detached(&moved),
        [(old.clone(), DetachReason::MatchVanished, None)],
        "named by the old path"
    );
    assert_eq!(mints(&moved), [(template, path("/srv/b/log"), MintEntry::Appeared)]);
    assert!(
        harness.engine().watch("disc@/srv/a/log").is_none(),
        "no watch is left on the old path"
    );
    let new = harness.watch("disc@/srv/b/log").reference();
    assert_ne!(new.id, old.id, "the path moved: another watch");
    run_to_rest(&mut harness, "disc@/srv/b/log");

    harness.disk_mut().rename("/srv/b", "/attic/b");
    harness.inject("/srv/b", FsEvent::Gone(Departure::Renamed));
    harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    let gone = harness.conclude("disc");

    assert_eq!(
        detached(&gone),
        [(new, DetachReason::MatchVanished, None)],
        "out of the pattern: reaped"
    );
    assert!(mints(&gone).is_empty(), "and nothing minted");
    assert!(minted(&harness, "disc").is_empty(), "{:?}", minted(&harness, "disc"));
}

/// `rm -rf` of a dynamic watch's prefix: each watch it held waits for its anchor, the dynamic watch
/// for its prefix under `/` and the match's under `/` too, its watch standing; made again, each finds
/// its anchor at once, and the dynamic watch's pass reaps and mints nothing.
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
    let waiting =
        StateAccount::Pending { awaits: "data".into(), under: path("/"), unwatchable: None };
    assert_eq!(harness.watch("disc").state(harness.now()), waiting);
    assert_eq!(harness.watch("disc@/data/x").state(harness.now()), waiting);
    assert_eq!(harness.watch("disc@/data/x").id(), match_watch, "its watch stands");

    for entry in ["/data/", "/data/x/"] {
        harness.disk_mut().create(entry);
    }
    harness.inject("/", FsEvent::Changed(ClassSet::STRUCTURE));
    let recovered = harness.conclude("disc");

    assert!(mints(&recovered).is_empty(), "the match's watch stands: nothing minted");
    assert!(
        detached(&recovered).is_empty(),
        "a standing match is reaped by no pass: {:?}",
        recovered.diagnostics,
    );
    assert_eq!(harness.watch("disc@/data/x").id(), match_watch, "the same watch");
}

/// `rm -rf` above the anchor: its own departure sends each watch down its path, which stops under
/// `/`, so it comes to wait there in that step, saying where it rests once and no line a level; the
/// tree made again, one look a name finds each anchor, and the recovery's pass finds the match's
/// watch standing.
#[test]
fn a_tree_removed_above_the_anchor_is_waited_for_where_its_path_stops() {
    let mut harness = Harness::new(["/a/b/c/x/"]);
    harness.attach(discovery_request("disc", "/a/b/c/*"));
    harness.read("disc");
    harness.read("disc@/a/b/c/x");
    let match_watch = harness.watch("disc@/a/b/c/x").id();
    let waiting = StateAccount::Pending { awaits: "a".into(), under: path("/"), unwatchable: None };

    harness.disk_mut().remove("/a");
    for gone in ["/a/b/c/x", "/a/b/c"] {
        let lost = harness.inject(gone, FsEvent::Gone(Departure::Removed));
        assert_eq!(
            said(&lost),
            ["pending_path_awaiting_segment"],
            "{gone}: {:?}",
            lost.diagnostics
        );
    }

    for name in ["disc", "disc@/a/b/c/x"] {
        assert_eq!(harness.watch(name).state(harness.now()), waiting, "{name}");
    }
    assert_eq!(harness.watcher().held(), ["/"]);

    for entry in ["/a/", "/a/b/", "/a/b/c/", "/a/b/c/x/"] {
        harness.disk_mut().create(entry);
    }
    let looked = harness.watcher().looks().len();
    harness.inject("/", FsEvent::Changed(ClassSet::STRUCTURE));

    let down = ["/a", "/a/b", "/a/b/c", "/a/b/c/x"];
    assert_eq!(harness.watcher().looks()[looked..], down, "a look a name, for both");
    let recovered = harness.conclude("disc");
    assert!(mints(&recovered).is_empty(), "the match's watch stands: nothing minted");
    assert_eq!(harness.watch("disc@/a/b/c/x").id(), match_watch, "the same watch");
}

/// A pattern's prefix removed with its matches, the prefix's departure heard last: each match's loss
/// sends it down its path, which stops at the prefix's name, so it comes to wait in the directory
/// above, where the dynamic watch stands; the prefix's own departure leaves the dynamic watch waiting
/// beside them. Each takes a look a name and says where it rests, once.
#[test]
fn a_prefix_lost_with_its_matches_leaves_each_waiting_under_the_directory_above() {
    let mut harness = Harness::new(["/p/w/a/", "/p/w/b/", "/p/w/c/"]);
    harness.attach(discovery_request("disc", "/p/w/*"));
    harness.read("disc");
    let matches = ["disc@/p/w/a", "disc@/p/w/b", "disc@/p/w/c"];
    for name in matches {
        harness.read(name);
    }
    let looked = harness.watcher().looks().len();

    harness.disk_mut().remove("/p/w");
    for gone in ["/p/w/a", "/p/w/b", "/p/w/c", "/p/w"] {
        let lost = harness.inject(gone, FsEvent::Gone(Departure::Removed));
        assert_eq!(
            said(&lost),
            ["pending_path_awaiting_segment"],
            "{gone}: {:?}",
            lost.diagnostics
        );
    }

    assert_eq!(harness.watcher().looks()[looked..], ["/p", "/p/w"].repeat(4), "a descent each");
    let waiting =
        StateAccount::Pending { awaits: "w".into(), under: path("/p"), unwatchable: None };
    for name in std::iter::once("disc").chain(matches) {
        assert_eq!(harness.watch(name).state(harness.now()), waiting, "{name}");
    }
}

/// Loss and recovery, three times over, leave the kernel holding what one leaves it holding, each
/// watch registered as before: no recovery leaks a watch or lets one go twice. The match's watch
/// finds its own anchor each time.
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
        // Each finds its anchor, and its Seed reads at once; the match's watch runs to rest, its
        // Seed closing before the walk's.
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
    harness.overflow();
    assert!(harness.watch("disc").is_probing(), "the overflow reseeds the walk at rest at once");
    let out = harness.conclude("disc");
    assert_eq!(mints(&out), [(template, path("/data/y"), MintEntry::Appeared)]);

    // Resting: `z` made and heard, and an overflow before the burst reads.
    harness.disk_mut().create("/data/z/");
    harness.inject("/data", FsEvent::Changed(ClassSet::STRUCTURE));
    harness.overflow();
    assert!(harness.watch("disc").is_probing(), "the overflow reseeds the resting burst at once");
    let out = harness.conclude("disc");
    assert_eq!(mints(&out), [(template, path("/data/z"), MintEntry::Appeared)]);
    assert_eq!(minted(&harness, "disc"), ["disc@/data/x", "disc@/data/y", "disc@/data/z"]);

    let fired = harness.conclude("disc@/data/z");
    assert_eq!(fired.effects.len(), 1, "a match made in the blind window runs on the reseed");
}

/// A dynamic watch's tree is paths, which a look an operator asks for reads whole; where all is well
/// it says nothing, and mints and reaps none. Each match is asked after too: here another directory
/// stands at the name of one, as where a volume was mounted on it, and it is held in that step, and
/// run on.
#[test]
fn a_look_reads_a_patterns_tree_and_asks_after_each_match() {
    let mut harness = Harness::new(["/data/x/", "/data/y/"]);
    harness.attach(discovery_request("disc", "/data/*"));
    for name in ["disc", "disc@/data/x", "disc@/data/y"] {
        harness.read(name);
    }

    let looked = harness.step(Input::LookAgain);

    assert!(looked.diagnostics.is_empty(), "{:?}", looked.diagnostics);
    assert!(reads_whole(&harness, "disc"), "{:?}", harness.request("disc"));
    let read = harness.read("disc");
    assert!(read.diagnostics.is_empty() && read.probe_ops.is_empty(), "{read:?}");
    assert_eq!(minted(&harness, "disc"), ["disc@/data/x", "disc@/data/y"]);
    for name in ["disc", "disc@/data/x", "disc@/data/y"] {
        assert_eq!(harness.watch(name).label(), StateLabel::Idle, "{name}");
    }

    harness.disk_mut().rename("/data/x", "/covered");
    for made in ["/data/x/", "/data/x/f"] {
        harness.disk_mut().create(made);
    }
    harness.step(Input::LookAgain);
    assert_eq!(harness.watch("disc@/data/x").label(), StateLabel::Verifying);
    let fired = harness.conclude("disc@/data/x");
    assert_eq!(fired.effects.len(), 1, "{:?}", fired.diagnostics);
}

/// A directory a pattern named at its ceiling and went on without is told by nothing as it opens,
/// and a look reads it, and has it watched: what stood there as the watch attached is cold; what a
/// directory that came closed holds appeared, and so did what was made, and heard, in one before it
/// closed.
#[test]
fn a_directory_opened_since_a_patterns_ceiling_is_read_at_a_look() {
    let stood: fn(&mut Harness) = |harness| {
        harness.disk_mut().create("/srv/o/");
        harness.disk_mut().create("/srv/o/log/");
        harness.disk_mut().close("/srv/o");
        harness.attach(discovery_request("disc", "/srv/*/log"));
    };
    let came: fn(&mut Harness) = |harness| {
        harness.attach(discovery_request("disc", "/srv/*/log"));
        harness.read("disc");
        harness.disk_mut().create("/srv/o/");
        harness.disk_mut().create("/srv/o/log/");
        harness.disk_mut().close("/srv/o");
        harness.inject("/srv", FsEvent::Changed(ClassSet::STRUCTURE));
    };
    let heard: fn(&mut Harness) = |harness| {
        harness.disk_mut().create("/srv/o/");
        harness.attach(discovery_request("disc", "/srv/*/log"));
        harness.read("disc");
        harness.disk_mut().create("/srv/o/log/");
        harness.disk_mut().close("/srv/o");
        harness.inject("/srv/o", FsEvent::Changed(ClassSet::STRUCTURE));
    };
    for (close, entry) in
        [(stood, MintEntry::Enumerated), (came, MintEntry::Appeared), (heard, MintEntry::Appeared)]
    {
        let mut harness = Harness::new(["/srv/"]);
        close(&mut harness);
        let named = conclude_by_the_deadline(&mut harness, "disc");
        assert_eq!(said_of_reads(&named), ["discovery_denied"], "fixture: gone on without");
        harness.disk_mut().open("/srv/o");

        harness.step(Input::LookAgain);

        let opened = conclude_by_the_deadline(&mut harness, "disc");
        let template = harness.watch("disc").id();
        let minted: Vec<_> = opened.iter().flat_map(mints).collect();
        assert_eq!(minted, [(template, path("/srv/o/log"), entry)]);
        assert!(harness.watcher().watched("/srv/o").is_some(), "{entry:?}: heard from now on");
        let ran = harness.conclude("disc@/srv/o/log").effects.len();
        assert_eq!(ran, usize::from(entry == MintEntry::Appeared), "{entry:?}");
    }
}

/// A look over a pattern whose directory closed since it was read asks for that directory until the
/// ceiling, and names it, once a look. The match beneath it, whose own path the disk will not look
/// up, is left as it is: asked for, it would park, and be deaf once the directory opened.
#[test]
fn a_match_below_a_directory_closed_since_runs_on_through_a_look() {
    let mut harness = Harness::new(["/srv/o/log/"]);
    harness.attach(discovery_request("disc", "/srv/*/log"));
    for name in ["disc", "disc@/srv/o/log"] {
        harness.read(name);
    }
    harness.disk_mut().close("/srv/o");

    for _ in 0..2 {
        let asked = harness.watcher().asks().len();
        harness.step(Input::LookAgain);
        assert_eq!(harness.watcher().asks()[asked..], ["/", "/srv"]);
        let steps = conclude_by_the_deadline(&mut harness, "disc");

        assert_eq!(said_of_reads(&steps), ["discovery_denied"]);
        assert_eq!(harness.watch("disc@/srv/o/log").label(), StateLabel::Idle);
    }
}
