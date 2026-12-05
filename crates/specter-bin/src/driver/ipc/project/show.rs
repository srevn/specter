//! `specter show <name>` projection — the block of a watch the engine holds, with what its state
//! waits for, or why the name holds none: runtime-disabled, TOML-disabled, or Unknown.
//!
//! An `Active` answer names any watch the engine holds by the name `list` gives it, a match of a
//! dynamic watch among them; `disable` and `absorb` take a watch's own name alone
//! ([`crate::driver::ipc`]).

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use compact_str::CompactString;
use specter_config::Config;
use specter_core::{
    AbsorbWindow, ActiveBurst, ClassSet, Owed, PostFirePhase, PreFireBurst, PreFirePhase, Profile,
    ProfileId, ProfileState, Reaction, Sub, SubId, SubParams,
};
use specter_engine::{Engine, Unwatched};

use crate::driver::DriverState;
use crate::ipc::protocol::{
    DisabledSource, ShowResponse, SubDetails, WireId, WireReaction, WireState,
};
use crate::ipc::wire::{
    WireAbsorbMode, WireAbsorbWindow, WireBurst, WireClassSet, WireEffectScope, WireHolder,
    WireMintedAbsorbing, WireOpened, WireOwed, WirePath, WireSome, WireUnsettled,
    WireUnwatchableKind, WireUnwatched,
};

use super::{millis, program, project_last_run, project_wall};

/// Resolve `name` and emit the matching [`ShowResponse`] arm.
///
/// Resolution is total:
/// 1. `engine.subs().find_by_name(name)` resolves to a Sub — a declared watch, a template, or a match
///    one minted → `Active`.
/// 2. `disabled_runtime.contains(name)?`  → `Disabled { Runtime }`
/// 3. `config.watches[*].name == name && !enabled` → `Disabled { Toml }`
/// 4. otherwise → `Unknown`
pub(crate) fn show(
    engine: &Engine, ds: &DriverState, disabled_runtime: &BTreeSet<CompactString>, config: &Config,
    name: &str, now: Instant,
) -> ShowResponse {
    if let Some(sid) = engine.subs().find_by_name(name) {
        let sub = engine
            .subs()
            .get(sid)
            .expect("by_name resolves to live SubId — registry lockstep invariant");
        return ShowResponse::Active(Box::new(project_details(sid, sub, engine, ds, now)));
    }

    if disabled_runtime.contains(name) {
        return ShowResponse::Disabled { name: name.to_string(), source: DisabledSource::Runtime };
    }

    if config.watches.iter().any(|s| s.name == name && !s.enabled) {
        return ShowResponse::Disabled { name: name.to_string(), source: DisabledSource::Toml };
    }

    ShowResponse::Unknown { name: name.to_string() }
}

/// Project a registry-attached `(SubId, &Sub)` into a [`SubDetails`].
///
/// Profile-lookup verdict: graceful, mirroring `super::list::project_attached`. Every attached Sub
/// has a Profile by engine construction (`SubRegistry::insert` runs in the same engine step as
/// `ProfileMap::attach`), but the IPC projection layer never panics on engine-invariant breach — it
/// surfaces `state: None` / `anchor: None` so the operator's introspection lifeline keeps serving
/// every other concurrent session during incidents. The engine's own panic discipline (the
/// `ProbeSlot` tripwire, the registry `debug_assert!`s) catches the breach loudly engine-side.
fn project_details(
    sid: SubId, sub: &Sub, engine: &Engine, ds: &DriverState, now: Instant,
) -> SubDetails {
    let profile = engine.profiles().get(sub.profile());
    let state = profile.and_then(|p| project_state(engine, sub.profile(), p, now));
    let anchor =
        profile.and_then(|p| engine.tree().path_of(p.resource())).map(|arc| WirePath::from(&arc));
    let reaction = match sub.reaction() {
        Reaction::Spawn { params: SubParams { spawn, .. }, history, .. } => WireReaction::Spawn {
            scope: WireEffectScope::from(spawn.scope()),
            max_settle_ms: profile.map_or(0, |p| millis(p.max_settle())),
            events: WireClassSet(profile.map_or(ClassSet::EMPTY, Profile::events)),
            unwatched: unwatched(engine, sub.profile()),
            program: program::render(spawn.program()),
            last_fired_at: history.last_fired_at.map(|t| project_wall(ds, t)),
            last_run: history.last_run.map(|run| project_last_run(ds, run)),
            fire_count: history.fire_count,
            dedup_suppressed_count: profile.map_or(0, Profile::suppressed_count),
            absorb: profile.and_then(|p| p.absorb_window_if_live(now)).map(|w| wire_window(ds, w)),
            absorb_count: profile.map_or(0, Profile::absorb_count),
        },
        Reaction::Mint { spec, .. } => WireReaction::Mint {
            minted_settle_ms: millis(spec.params().settle),
            minted_max_settle_ms: millis(spec.identity().max_settle()),
            minted_scope: WireEffectScope::from(spec.params().spawn.scope()),
            minted_events: WireClassSet(spec.identity().events()),
            minted_program: program::render(spec.params().spawn.program()),
            minted_live: engine.subs().minted(sid).len(),
            minted_absorbing: minted_absorbing(engine, sid, ds, now),
        },
    };
    SubDetails {
        name: sub.name.to_string(),
        sub: WireId::from(sid),
        profile: WireId::from(sub.profile()),
        state,
        anchor,
        settle_ms: millis(sub.settle()),
        minted_by: sub.minted_by().map(WireId::from),
        reaction,
    }
}

/// What `profile`'s state waits for, each duration counted from `now`; `None` where the engine no
/// longer holds what the state names — a path, a settle floor — a breach surfaced as a gone Profile's
/// is.
fn project_state(
    engine: &Engine, id: ProfileId, profile: &Profile, now: Instant,
) -> Option<WireState> {
    let path = |resource| engine.tree().path_of(resource).map(|path| WirePath::from(&path));
    Some(match profile.state() {
        ProfileState::Idle => {
            WireState::Idle { left_unread: left_unread(profile.standing_obligation()) }
        }
        ProfileState::Parked => WireState::Parked {
            resumes_at: match profile.watch_root_parent() {
                Some(parent) => Some(path(parent)?),
                None => None,
            },
        },
        ProfileState::Pending(descent) => WireState::Pending {
            awaits: descent.remaining_components().head().clone(),
            under: path(descent.current_prefix())?,
            unwatchable: descent.unwatchable().map(WireUnwatchableKind::from),
        },
        ProfileState::Active(ActiveBurst::PreFire(pre), _) => {
            let settle = engine.settle_floor(id)?;
            let burst = wire_burst(engine, id, pre, settle, now);
            match &pre.phase {
                PreFirePhase::Batching { .. } => WireState::Batching {
                    burst,
                    reads_in_ms: millis(pre.rest(settle).1.saturating_duration_since(now)),
                },
                PreFirePhase::Verifying { sent, .. } => WireState::Verifying {
                    burst,
                    read_ms: millis(now.saturating_duration_since(*sent)),
                },
                PreFirePhase::Draining => {
                    WireState::Draining { burst, held_by: held_by(engine, id) }
                }
            }
        }
        ProfileState::Active(ActiveBurst::PostFire(post), _) => match &post.phase {
            PostFirePhase::Awaiting(run) => WireState::Awaiting {
                commands: run.len(),
                ended: run.len().get().saturating_sub(run.outstanding()),
            },
            PostFirePhase::Rebasing { sent, .. } => {
                WireState::Rebasing { read_ms: millis(now.saturating_duration_since(*sent)) }
            }
        },
    })
}

/// What a read that could not be taken left `owed`, which the next change's burst reads; `None` where
/// nothing is owed.
fn left_unread(owed: &Owed) -> Option<WireOwed> {
    match owed {
        Owed::Whole => Some(WireOwed::Whole),
        Owed::Paths(paths) => (!paths.is_empty())
            .then(|| WireOwed::Paths { paths: WireSome::of(paths.iter(), WirePath::from) }),
    }
}

/// What `pre`, `id`'s burst before its run, holds, at `now`: its window, the `settle` it opens for,
/// its deadline and the directories it could not read.
fn wire_burst(
    engine: &Engine, id: ProfileId, pre: &PreFireBurst, settle: Duration, now: Instant,
) -> WireBurst {
    WireBurst {
        opened: pre.opened.as_ref().map(|opened| WireOpened {
            quiet_ms: millis(now.saturating_duration_since(opened.at)),
            opened_by: WireUnsettled::from(opened.by),
            opened_path: opened.path.as_ref().map(WirePath::from),
        }),
        window_ms: millis(settle),
        deadline_in_ms: engine
            .burst_deadline(id)
            .map_or(0, |deadline| millis(deadline.saturating_duration_since(now))),
        unread: WireSome::of(pre.unread.iter(), WirePath::from),
    }
}

/// The watches that hold `id`'s run back ([`Engine::holders`]), by name: each holder's Subs, or,
/// where its last Sub left while its run's commands still run, the run's, removed. One that left
/// while it reads after its run is named by no one: it holds for that read alone.
fn held_by(engine: &Engine, id: ProfileId) -> WireSome<WireHolder> {
    let (subs, profiles) = (engine.subs(), engine.profiles());
    let names = engine.holders(id).flat_map(|holder| {
        let held = subs.at(holder);
        let removed = profiles
            .get(holder)
            .filter(|_| held.is_empty())
            .and_then(Profile::post_fire_burst)
            .and_then(|post| match &post.phase {
                PostFirePhase::Awaiting(run) => Some(run.subs()),
                PostFirePhase::Rebasing { .. } => None,
            });
        held.iter()
            .filter_map(|&sub| subs.get(sub))
            .map(|sub| WireHolder::Watch(sub.name.clone()))
            .chain(removed.into_iter().flatten().map(|sub| WireHolder::Removed(sub.name.clone())))
    });
    WireSome::of(names, std::convert::identity)
}

/// What no kernel watch speaks for on `id`'s tree ([`Engine::unwatched`]): the classes no event
/// announces, and the entries that hold no kernel watch, counted, the first few named.
fn unwatched(engine: &Engine, id: ProfileId) -> WireUnwatched {
    let Unwatched { unannounced, entries } = engine.unwatched(id);
    WireUnwatched {
        unannounced: WireClassSet(unannounced),
        entries: WireSome::of(entries, WirePath::from),
    }
}

/// How many of `template`'s matches hold a live `absorb` window
/// ([`specter_core::SubRegistry::firing_profiles`]), and the window that lapses last; `None` while
/// none does.
fn minted_absorbing(
    engine: &Engine, template: SubId, ds: &DriverState, now: Instant,
) -> Option<WireMintedAbsorbing> {
    let live = || {
        engine
            .subs()
            .firing_profiles(template)
            .filter_map(|p| engine.profiles().get(p)?.absorb_window_if_live(now))
    };
    let last = live().max_by_key(|w| w.expiry)?;
    Some(WireMintedAbsorbing { armed: live().count(), last: wire_window(ds, last) })
}

fn wire_window(ds: &DriverState, window: &AbsorbWindow) -> WireAbsorbWindow {
    WireAbsorbWindow {
        expiry: project_wall(ds, window.expiry),
        mode: WireAbsorbMode::from(window.mode),
    }
}

#[cfg(test)]
mod tests {
    use super::{project_wall, show};
    use crate::ipc::protocol::{DisabledSource, ShowResponse, WireId, WireReaction, WireState};
    use crate::ipc::wire::{
        WireAbsorbMode, WireAbsorbWindow, WireBurst, WireClassSet, WireFailures, WireHolder,
        WireLastRun, WireOpened, WireOwed, WirePath, WireSome, WireTermination, WireUnsettled,
        WireUnwatchableKind, WireUnwatched,
    };
    use crate::testkit::{
        EngineGuard, config_from_watches, engine_with, fresh_state, mint, ran,
        woken_over_its_baseline,
    };
    use compact_str::CompactString;
    use specter_config::Config;
    use specter_core::testkit::{covered_at, dir_snap, dir_snap_nested, proven, segment_observed};
    use specter_core::{
        ChildEntry, ClassSet, ContribKey, EffectOutcome, EntryKind, FsEvent, FsIdentity, Input,
        LeafEntry, ProbeFailure, ProbeOutcome, ProbeResponse, ProofAuthority, SubAttachAnchor,
        SubtreeScan, Termination, WatchFailure, WatchOutcome, WatchResponse,
    };
    use specter_engine::Engine;
    use specter_engine::testkit::{
        MAX_SETTLE, SETTLE, answer_probe, attach_seeded, complete_effect_to_rebasing,
        conclude_with, drain_due, pid_of, pre_place_dir, seed_to_idle,
    };
    use std::collections::BTreeSet;
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, Instant, UNIX_EPOCH};

    /// What `show` says of `name`'s state at `now`.
    fn state_of(engine: &Engine, config: &Config, name: &str, now: Instant) -> Option<WireState> {
        match show(engine, &fresh_state(), &BTreeSet::new(), config, name, now) {
            ShowResponse::Active(details) => details.state,
            other => panic!("expected {name} active, got {other:?}"),
        }
    }

    /// Attach each watch of `config` over its directory, pre-placed, and read it as `tree` holds
    /// it: each rests idle, its baseline pinned. Returns the instant the reads answered.
    fn seeded(engine: &mut Engine, config: &Config, tree: &[&[&str]], now: Instant) -> Instant {
        for segments in tree {
            pre_place_dir(engine, segments);
        }
        let mut at = now;
        for spec in config.active_watches() {
            let out = engine.step(Input::AttachSub(spec.to_attach_request()), now);
            let sub = specter_core::testkit::first_attached_sub(&out).expect("the watch attaches");
            at = seed_to_idle(
                engine,
                pid_of(engine, sub),
                &dir_snap(&[("a", EntryKind::File, 1)]),
                now,
            );
        }
        at
    }

    fn path(p: &str) -> WirePath {
        WirePath::from(Path::new(p))
    }

    /// A watch walked from rest through a run says, at each state, the wait that governs it: a burst
    /// before its run its window, its deadline and its next read; a read in flight how long; a run
    /// how many of its commands ended; and, where the read after it could not be taken, what that
    /// read left for the next change.
    #[test]
    fn show_says_what_each_state_of_a_run_waits_for() {
        let config = config_from_watches(&[("w", "/w", true)]);
        let mut engine = Engine::new();
        let rested = seeded(&mut engine, &config, &[&["w"]], Instant::now());
        assert_eq!(
            state_of(&engine, &config, "w", rested),
            Some(WireState::Idle { left_unread: None }),
        );

        let anchor =
            engine.tree().lookup(None, "/").and_then(|root| engine.tree().lookup(Some(root), "w"));
        let anchor = anchor.expect("the anchor's slot");
        let a = engine.tree().lookup(Some(anchor), "a").expect("the file's slot");
        let pid = pid_of(&engine, engine.subs().find_by_name("w").expect("w"));
        let t0 = rested + Duration::from_millis(10);
        let _ = engine
            .step(Input::FsEvent { resource: a, event: FsEvent::Changed(ClassSet::CONTENT) }, t0);
        let window = |quiet| WireBurst {
            opened: Some(WireOpened {
                quiet_ms: quiet,
                opened_by: WireUnsettled::Event,
                opened_path: Some(path("/w/a")),
            }),
            window_ms: 200,
            deadline_in_ms: 3_600_000 - quiet,
            unread: WireSome { count: 0, first: vec![] },
        };
        assert_eq!(
            state_of(&engine, &config, "w", t0 + Duration::from_millis(50)),
            Some(WireState::Batching { burst: window(50), reads_in_ms: 150 }),
        );

        let sent = t0 + Duration::from_millis(200);
        let _ = drain_due(&mut engine, sent);
        assert_eq!(
            state_of(&engine, &config, "w", sent + Duration::from_millis(30)),
            Some(WireState::Verifying { burst: window(230), read_ms: 30 }),
        );

        let grown =
            LeafEntry::synthetic(EntryKind::File, 5, UNIX_EPOCH, FsIdentity::synthetic(1, 0));
        let correlation = engine.pending_probe_for(pid).expect("the closing read in flight");
        let fired = engine.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: proven(dir_snap_nested(&[("a", ChildEntry::Leaf(grown))])),
            }),
            sent,
        );
        let effect = fired.effects().first().expect("the grown file runs the watch").clone();
        assert_eq!(
            state_of(&engine, &config, "w", sent),
            Some(WireState::Awaiting { commands: NonZeroU32::MIN, ended: 0 }),
        );

        let ended = sent + Duration::from_secs(1);
        let _ = complete_effect_to_rebasing(&mut engine, &effect, ended);
        assert_eq!(
            state_of(&engine, &config, "w", ended + Duration::from_millis(7)),
            Some(WireState::Rebasing { read_ms: 7 }),
        );

        let correlation = engine.pending_probe_for(pid).expect("the rebase in flight");
        let locked: Arc<Path> = Arc::from(Path::new("/w/locked"));
        let _ = engine.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: dir_snap(&[("a", EntryKind::File, 1)]),
                    authority: ProofAuthority::certify(BTreeSet::from([locked])),
                },
            }),
            ended,
        );
        assert_eq!(
            state_of(&engine, &config, "w", ended),
            Some(WireState::Idle {
                left_unread: Some(WireOwed::Paths {
                    paths: WireSome { count: 1, first: vec![path("/w")] },
                }),
            }),
            "what the run absorbed, left unread by the read after it",
        );
    }

    /// A watch whose path is not there yet waits for its next name under the deepest directory that
    /// is, and says what holds the name where a look found what no watch is put on.
    #[test]
    fn show_says_what_a_pending_watch_waits_for() {
        let config = config_from_watches(&[("w", "/w", true)]);
        let mut engine = engine_with(&config);
        let pid = pid_of(&engine, engine.subs().find_by_name("w").expect("w"));
        let now = Instant::now();
        let pending = |unwatchable| {
            Some(WireState::Pending {
                awaits: CompactString::const_new("w"),
                under: path("/"),
                unwatchable,
            })
        };
        assert_eq!(state_of(&engine, &config, "w", now), pending(None));
        let _ = answer_probe(&mut engine, pid, segment_observed(Some(EntryKind::Symlink)), now);
        assert_eq!(
            state_of(&engine, &config, "w", now),
            pending(Some(WireUnwatchableKind::Symlink)),
        );
    }

    /// A watch whose anchor refused its read rests parked until a change in the anchor's parent.
    #[test]
    fn show_says_where_a_parked_watch_resumes() {
        let config = config_from_watches(&[("w", "/w", true)]);
        let mut engine = Engine::new();
        let rested = seeded(&mut engine, &config, &[&["w"]], Instant::now());
        let pid = pid_of(&engine, engine.subs().find_by_name("w").expect("w"));
        let anchor = engine.profiles().get(pid).expect("w's Profile").resource();
        let t0 = rested + Duration::from_millis(10);
        let _ = engine.step(
            Input::FsEvent { resource: anchor, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            t0,
        );
        let _ = drain_due(&mut engine, t0);
        let correlation = engine.pending_probe_for(pid).expect("the look in flight");
        let _ = engine.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }),
            }),
            t0,
        );
        assert_eq!(
            state_of(&engine, &config, "w", t0),
            Some(WireState::Parked { resumes_at: Some(path("/")) }),
        );
    }

    /// A watch settled while a nested watch's burst may run a command is held by it, named; once
    /// the nested watch is removed while its command runs, by its name still, said removed.
    #[test]
    fn show_says_which_nested_watch_holds_a_draining_one() {
        let mut engine = Engine::new();
        let now = Instant::now();
        let outer = pre_place_dir(&mut engine, &["src"]);
        let inner = pre_place_dir(&mut engine, &["src", "in"]);
        let scan = || SubtreeScan::builder().build();
        // The outer hears its own anchor's metadata alone and the inner its content, so each event
        // below drives one of them.
        let (_, pid_outer, outer_done) = attach_seeded(
            &mut engine,
            "outer",
            SubAttachAnchor::Resource(outer),
            scan(),
            ClassSet::METADATA,
            MAX_SETTLE,
            &dir_snap(&[]),
            now,
        );
        let (sid_inner, pid_inner, inner_done) = attach_seeded(
            &mut engine,
            "inner",
            SubAttachAnchor::Resource(inner),
            scan(),
            ClassSet::CONTENT,
            MAX_SETTLE,
            &dir_snap(&[("a", EntryKind::File, 1)]),
            outer_done,
        );
        let t1 = inner_done + Duration::from_millis(10);
        let _ = engine.step(
            Input::FsEvent { resource: inner, event: FsEvent::Changed(ClassSet::CONTENT) },
            t1,
        );
        let _ = engine.step(
            Input::FsEvent { resource: outer, event: FsEvent::Changed(ClassSet::METADATA) },
            t1,
        );
        let t2 = t1 + SETTLE * 2;
        let _ = drain_due(&mut engine, t2);
        let grown = dir_snap(&[("b", EntryKind::File, 2)]);
        let settled = conclude_with(&mut engine, pid_outer, || proven(Arc::clone(&grown)), t2).at;

        let empty = Config::from_str("").expect("empty");
        let held_by = |engine: &Engine| match state_of(engine, &empty, "outer", settled) {
            Some(WireState::Draining { held_by, .. }) => held_by,
            other => panic!("expected the outer draining, got {other:?}"),
        };
        assert_eq!(
            held_by(&engine),
            WireSome {
                count: 1,
                first: vec![WireHolder::Watch(CompactString::const_new("inner"))]
            },
        );

        let changed = dir_snap(&[("a", EntryKind::File, 1), ("c", EntryKind::File, 3)]);
        let ran = conclude_with(&mut engine, pid_inner, || proven(Arc::clone(&changed)), t2).at;
        assert_eq!(
            held_by(&engine),
            WireSome {
                count: 1,
                first: vec![WireHolder::Watch(CompactString::const_new("inner"))]
            },
            "a run the watch still holds names it once",
        );
        let _ = engine.step(Input::DetachSub(sid_inner), ran);
        assert_eq!(
            held_by(&engine),
            WireSome {
                count: 1,
                first: vec![WireHolder::Removed(CompactString::const_new("inner"))],
            },
            "its run holds the outer as it runs on",
        );
        let _ = engine.cancel_all_in_flight_probes();
    }

    /// A watch says what its mask wakes it for and what holds no kernel watch on its tree: on a mask
    /// that hears both classes, each entry whose watch was refused; on one without `content`, the
    /// class no event announces at any entry, and still each directory whose watch was refused.
    #[test]
    fn show_says_what_a_mask_wakes_for_and_what_holds_no_kernel_watch() {
        let mut engine = Engine::new();
        let now = Instant::now();
        let scan = || SubtreeScan::builder().build();
        for (name, events, seen, entry) in [
            ("both", ClassSet::SUBTREE_CHANGES, dir_snap(&[("a", EntryKind::File, 1)]), "a"),
            ("dirs", ClassSet::STRUCTURE, dir_snap_nested(&[("d", covered_at(7, &[]))]), "d"),
        ] {
            let anchor = pre_place_dir(&mut engine, &[name]);
            let (_, pid, _) = attach_seeded(
                &mut engine,
                name,
                SubAttachAnchor::Resource(anchor),
                scan(),
                events,
                MAX_SETTLE,
                &seen,
                now,
            );
            let resource = engine.tree().lookup(Some(anchor), entry).expect("the seen entry");
            let _ = engine.step(
                Input::WatchResponse(WatchResponse {
                    resource,
                    asker: Some(ContribKey::ProfileDescendant(pid)),
                    outcome: WatchOutcome::Failed(WatchFailure::Pressure { errno: 24 }),
                }),
                now,
            );
        }

        let empty = Config::from_str("").expect("empty");
        let mask = |name| match show(&engine, &fresh_state(), &BTreeSet::new(), &empty, name, now) {
            ShowResponse::Active(d) => match d.reaction {
                WireReaction::Spawn { max_settle_ms, events, unwatched, .. } => {
                    (max_settle_ms, events, unwatched)
                }
                other @ WireReaction::Mint { .. } => panic!("a watch projects Spawn: {other:?}"),
            },
            other => panic!("expected {name} active, got {other:?}"),
        };
        let max_settle_ms = u64::try_from(MAX_SETTLE.as_millis()).expect("fits");
        let holds_none = |unannounced, entry| WireUnwatched {
            unannounced: WireClassSet(unannounced),
            entries: WireSome { count: 1, first: vec![path(entry)] },
        };
        assert_eq!(
            mask("both"),
            (
                max_settle_ms,
                WireClassSet(ClassSet::SUBTREE_CHANGES),
                holds_none(ClassSet::EMPTY, "/both/a"),
            ),
        );
        assert_eq!(
            mask("dirs"),
            (
                max_settle_ms,
                WireClassSet(ClassSet::STRUCTURE),
                holds_none(ClassSet::CONTENT, "/dirs/d")
            ),
            "the class no event announces, and the directory a whole read reads anyway",
        );
    }

    /// An engine-attached name returns `Active` with a populated `SubDetails`. Anchor is `Some(path)`
    /// for a freshly attached Sub (the engine descends synchronously when the path exists);
    /// `last_fired_at` is `None` until first fire.
    #[test]
    fn show_active_returns_full_details() {
        let tmp = tempfile::TempDir::new().unwrap();
        let config = config_from_watches(&[("watched", tmp.path().to_str().unwrap(), true)]);
        let guard = EngineGuard::wrap(engine_with(&config));

        let r = show(
            guard.engine(),
            &fresh_state(),
            &BTreeSet::new(),
            &config,
            "watched",
            Instant::now(),
        );
        match r {
            ShowResponse::Active(d) => {
                assert_eq!(d.name, "watched");
                assert!(d.state.is_some(), "attached Sub's Profile lookup populates state");
                assert!(d.anchor.is_some(), "attached Sub has resolved anchor path");
                assert!(d.minted_by.is_none(), "static Sub has no minted_by");
                match d.reaction {
                    WireReaction::Spawn { program, last_fired_at, fire_count, .. } => {
                        assert_eq!(fire_count, 0, "never fired");
                        assert!(last_fired_at.is_none(), "never fired ⇒ None");
                        assert!(!program.is_empty(), "program renders ≥1 line");
                    }
                    other @ WireReaction::Mint { .. } => {
                        panic!("static watch projects Spawn, got {other:?}")
                    }
                }
            }
            other => panic!("expected Active, got {other:?}"),
        }
    }

    /// A burst a change woke that settled on the baseline is counted suppressed on the Sub's line,
    /// from its Profile's count.
    #[test]
    fn show_counts_a_woken_burst_that_ran_nothing_suppressed() {
        let (engine, config) = woken_over_its_baseline();
        let guard = EngineGuard::wrap(engine);
        let r =
            show(guard.engine(), &fresh_state(), &BTreeSet::new(), &config, "w", Instant::now());
        let ShowResponse::Active(d) = r else { panic!("expected Active, got {r:?}") };
        let WireReaction::Spawn { fire_count, dedup_suppressed_count, .. } = d.reaction else {
            panic!("a static watch projects Spawn")
        };
        assert_eq!((fire_count, dedup_suppressed_count), (0, 1));
    }

    /// A watch whose run ended shows when, and how: its commands, how many failed, and how the last
    /// of those ended.
    #[test]
    fn show_says_how_the_last_run_ended() {
        let (engine, config, at) = ran(EffectOutcome::Failed(Termination::Exit(3)));
        let guard = EngineGuard::wrap(engine);
        let ds = fresh_state();
        let r = show(guard.engine(), &ds, &BTreeSet::new(), &config, "w", Instant::now());
        let ShowResponse::Active(d) = r else { panic!("expected Active, got {r:?}") };
        let WireReaction::Spawn { last_run, .. } = d.reaction else {
            panic!("a static watch projects Spawn")
        };
        let last = WireTermination::Exit { code: 3 };
        let failures = Some(WireFailures { failed: NonZeroU32::MIN, last });
        let at = project_wall(&ds, at);
        assert_eq!(last_run, Some(WireLastRun { at, commands: NonZeroU32::MIN, failures }));
    }

    /// A name in the runtime-disabled set returns `Disabled { Runtime }`. The Sub is not in the
    /// engine; the config may or may not also list it (this test omits the TOML entry to pin the
    /// runtime branch in isolation).
    #[test]
    fn show_runtime_disabled() {
        let engine = Engine::new();
        let mut disabled = BTreeSet::new();
        disabled.insert(CompactString::const_new("paused"));
        let r = show(
            &engine,
            &fresh_state(),
            &disabled,
            &Config::from_str("").expect("empty"),
            "paused",
            Instant::now(),
        );
        match r {
            ShowResponse::Disabled { name, source } => {
                assert_eq!(name, "paused");
                assert_eq!(source, DisabledSource::Runtime);
            }
            other => panic!("expected Disabled(Runtime), got {other:?}"),
        }
    }

    /// A name with `enabled = false` in the TOML returns `Disabled { Toml }`. The runtime set is
    /// empty here so the TOML branch is reached in isolation.
    #[test]
    fn show_toml_disabled() {
        let config = config_from_watches(&[("off_by_toml", "/tmp/foo", false)]);
        let guard = EngineGuard::wrap(engine_with(&config)); // disabled ⇒ not attached
        let r = show(
            guard.engine(),
            &fresh_state(),
            &BTreeSet::new(),
            &config,
            "off_by_toml",
            Instant::now(),
        );
        match r {
            ShowResponse::Disabled { name, source } => {
                assert_eq!(name, "off_by_toml");
                assert_eq!(source, DisabledSource::Toml);
            }
            other => panic!("expected Disabled(Toml), got {other:?}"),
        }
    }

    /// A name that appears nowhere returns `Unknown`. Operators chain `specter show foo && do-thing`
    /// to gate on this.
    #[test]
    fn show_unknown_for_typo() {
        let engine = Engine::new();
        let r = show(
            &engine,
            &fresh_state(),
            &BTreeSet::new(),
            &Config::from_str("").expect("empty"),
            "ghost",
            Instant::now(),
        );
        match r {
            ShowResponse::Unknown { name } => assert_eq!(name, "ghost"),
            other => panic!("expected Unknown, got {other:?}"),
        }
    }

    /// With a name present in the engine AND the runtime-disabled set AND TOML-disabled, resolution
    /// returns Active — engine wins the precedence ladder. Pins the resolution order.
    #[test]
    fn show_engine_wins_over_disabled_sources_on_name_conflict() {
        let tmp = tempfile::TempDir::new().unwrap();
        // The TOML carries `engaged` enabled, so engine attaches it.
        let config = config_from_watches(&[("engaged", tmp.path().to_str().unwrap(), true)]);
        let guard = EngineGuard::wrap(engine_with(&config));
        let mut disabled = BTreeSet::new();
        // Hypothetical race: operator pushed `disable engaged` and the projection raced ahead of
        // the engine's detach.
        disabled.insert(CompactString::const_new("engaged"));

        let r = show(guard.engine(), &fresh_state(), &disabled, &config, "engaged", Instant::now());
        assert!(
            matches!(r, ShowResponse::Active(_)),
            "engine row wins precedence over the runtime-disabled set",
        );
    }

    /// An armed-and-live `absorb` window projects to the spawn payload's `absorb = Some(..)` with
    /// the matching mode, and an inert (expired) window projects to `None` — the projection's
    /// `expiry > now` live-gate. `absorb_count` projects independently (0 here — arming does not
    /// fold). Arming with `Some(duration)` yields `PersistUntil`; the window's `expiry` is `arm_now +
    /// duration`, so a `now` before it is live and a `now` past it is inert.
    #[test]
    fn show_absorb_window_live_gated_by_now() {
        let tmp = tempfile::TempDir::new().unwrap();
        let config = config_from_watches(&[("watched", tmp.path().to_str().unwrap(), true)]);
        let mut engine = engine_with(&config);
        let sid = engine.subs().find_by_name("watched").expect("watched attached");

        let arm_now = Instant::now();
        let window = Duration::from_mins(1);
        let _ = engine.step(Input::ArmAbsorb { sub: sid, duration: Some(window) }, arm_now);

        let guard = EngineGuard::wrap(engine);
        let spawn_absorb = |now| match show(
            guard.engine(),
            &fresh_state(),
            &BTreeSet::new(),
            &config,
            "watched",
            now,
        ) {
            ShowResponse::Active(d) => match d.reaction {
                WireReaction::Spawn { absorb, absorb_count, .. } => (absorb, absorb_count),
                other @ WireReaction::Mint { .. } => panic!("expected a spawn row, got {other:?}"),
            },
            other => panic!("expected Active, got {other:?}"),
        };

        // Before expiry ⇒ Some(PersistUntil).
        let (absorb, absorb_count) = spawn_absorb(arm_now);
        assert_eq!(
            absorb.expect("live window projects Some").mode,
            WireAbsorbMode::PersistUntil,
            "Some(duration) ⇒ PersistUntil",
        );
        assert_eq!(absorb_count, 0, "arming folds nothing");

        // Past expiry ⇒ None (the projection drops the inert window).
        let (inert, _) = spawn_absorb(arm_now + window + Duration::from_secs(1));
        assert!(inert.is_none(), "inert window (expiry <= now) projects None: {inert:?}");
    }

    /// A template's row sums up the live windows across its matches: of three windows, one past its
    /// expiry, two are counted and the one that lapses last is shown; past every expiry there is no
    /// summary.
    #[test]
    fn show_template_sums_up_its_matches_live_windows() {
        let mut engine = Engine::new();
        let [a, b, c] = mint(&mut engine, ["a", "b", "c"]);
        let armed_at = Instant::now();
        for (sub, window) in
            [(a, Duration::from_mins(1)), (b, Duration::from_mins(2)), (c, Duration::from_secs(1))]
        {
            let _ = engine.step(Input::ArmAbsorb { sub, duration: Some(window) }, armed_at);
        }
        let guard = EngineGuard::wrap(engine);
        let ds = fresh_state();
        let empty = Config::from_str("").expect("empty");
        let minted_absorbing =
            |now| match show(guard.engine(), &ds, &BTreeSet::new(), &empty, "disc", now) {
                ShowResponse::Active(d) => match d.reaction {
                    WireReaction::Mint { minted_absorbing, .. } => minted_absorbing,
                    other @ WireReaction::Spawn { .. } => {
                        panic!("expected a mint row, got {other:?}")
                    }
                },
                other => panic!("expected Active, got {other:?}"),
            };

        let summary = minted_absorbing(armed_at + Duration::from_secs(2)).expect("two are live");
        assert_eq!(summary.armed, 2, "a window past its expiry is not counted");
        assert_eq!(
            summary.last,
            WireAbsorbWindow {
                expiry: project_wall(&ds, armed_at + Duration::from_mins(2)),
                mode: WireAbsorbMode::PersistUntil,
            },
            "the window that lapses last",
        );
        assert!(
            minted_absorbing(armed_at + Duration::from_mins(3)).is_none(),
            "no summary once every window has lapsed",
        );
    }

    /// A match of a dynamic watch is shown as any watch is, by the name `list` gives it: its own
    /// state, its own run, and the dynamic watch that minted it.
    #[test]
    fn show_answers_a_match_as_any_watch() {
        let mut engine = Engine::new();
        let [minted] = mint(&mut engine, ["a"]);
        let template = engine.subs().find_by_name("disc").expect("the dynamic watch");
        let guard = EngineGuard::wrap(engine);

        let r = show(
            guard.engine(),
            &fresh_state(),
            &BTreeSet::new(),
            &Config::from_str("").expect("empty"),
            "disc@/srv/a",
            Instant::now(),
        );
        let ShowResponse::Active(d) = r else { panic!("expected Active, got {r:?}") };
        assert_eq!((d.sub, d.minted_by), (WireId::from(minted), Some(WireId::from(template))));
        assert!(
            matches!(d.state, Some(WireState::Verifying { .. })),
            "its own Seed reads: {:?}",
            d.state,
        );
        assert!(matches!(d.reaction, WireReaction::Spawn { .. }), "it runs the template's actions");
    }

    /// A discovery **template** is operator-declared (no `minted_by`), so `show` resolves it `Active`
    /// like any static watch, with what its matches take. The fixture goes through the real config
    /// lowering: a glob-bearing path lowers to a template.
    #[test]
    fn show_discovery_template_returns_active() {
        let tmp = tempfile::TempDir::new().unwrap();
        let pattern = format!("{}/{{a,b}}/access.log", tmp.path().display());
        let config = config_from_watches(&[("disc", &pattern, true)]);
        let guard = EngineGuard::wrap(engine_with(&config));
        let sid = guard.engine().subs().find_by_name("disc").expect("template attached");
        assert!(
            guard.engine().subs().get(sid).expect("live sub").is_template(),
            "fixture lowered to a template (load-bearing precondition)",
        );

        let r =
            show(guard.engine(), &fresh_state(), &BTreeSet::new(), &config, "disc", Instant::now());
        match r {
            ShowResponse::Active(d) => {
                assert_eq!(d.name, "disc");
                assert!(d.minted_by.is_none(), "a template is operator-declared, not minted");
                match d.reaction {
                    WireReaction::Mint {
                        minted_live,
                        minted_program,
                        minted_max_settle_ms,
                        minted_events,
                        ..
                    } => {
                        assert_eq!(minted_live, 0, "nothing minted yet");
                        assert_eq!(
                            (minted_max_settle_ms, minted_events),
                            (3_600_000, WireClassSet(ClassSet::DEFAULT_SUBTREE_ROOT)),
                            "what each match takes, not the template's own walk's",
                        );
                        assert!(
                            !minted_program.is_empty(),
                            "template's minted program renders ≥1 line",
                        );
                    }
                    other @ WireReaction::Spawn { .. } => {
                        panic!("template projects Mint, got {other:?}")
                    }
                }
            }
            other => panic!("expected Active for a discovery template, got {other:?}"),
        }
    }

    /// `minted_live` is the length of the template's minted set.
    #[test]
    fn show_template_minted_live_counts_its_minted_subs() {
        let mut engine = Engine::new();
        let _ = mint(&mut engine, ["a"]);
        let guard = EngineGuard::wrap(engine);

        let r = show(
            guard.engine(),
            &fresh_state(),
            &BTreeSet::new(),
            &Config::from_str("").expect("empty"),
            "disc",
            Instant::now(),
        );
        match r {
            ShowResponse::Active(d) => match d.reaction {
                WireReaction::Mint { minted_live, .. } => {
                    assert_eq!(minted_live, 1, "one live minted Sub attributes to disc");
                }
                other @ WireReaction::Spawn { .. } => {
                    panic!("template projects Mint, got {other:?}")
                }
            },
            other => panic!("expected Active for a discovery template, got {other:?}"),
        }
    }
}
