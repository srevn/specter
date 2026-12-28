//! `specter show <name>` projection — a watch the engine holds, by what it says of itself, or a block
//! that is off, by whose word; and the block of either, given back.

use std::cmp::max_by_key;
use std::sync::Arc;
use std::time::Instant;

use specter_core::{SettleSpec, SpawnSpec, WatchName, WatchParameters, WatchRequest, millis};
use specter_engine::{ReactionAccount, WatchAccount};

use crate::ipc::protocol::{
    DisabledSource, ShowResponse, WatchDetails, WatchStatus, WireBlock, WireLastRun,
    WireMatchesAbsorb, WireReaction,
};
use crate::ipc::wire::WireTime;

use super::watch_kind;

/// What `show` answers of `watch` at `now`.
pub(crate) fn show_attached(watch: WatchAccount<'_>, now: Instant) -> ShowResponse {
    show(watch.name(), watch.request(), WatchStatus::Attached(Box::new(details(watch, now))))
}

/// What `show` answers of the block that asks for `request`, off by `disabled`'s word.
pub(crate) fn show_disabled(request: &WatchRequest, disabled: DisabledSource) -> ShowResponse {
    show(&request.name, request, WatchStatus::Disabled { disabled })
}

fn show(name: &WatchName, request: &WatchRequest, status: WatchStatus) -> ShowResponse {
    let watch_kind = watch_kind(name, request);
    ShowResponse { name: name.clone(), watch_kind, status, block: block(request) }
}

/// What `watch` says of itself at `now`.
fn details(watch: WatchAccount<'_>, now: Instant) -> WatchDetails {
    let reaction = match watch.reaction() {
        ReactionAccount::Spawn { history, suppressed_count, absorb_count } => WireReaction::Spawn {
            last_fired_at: history.last_fired_at.map(WireTime::from),
            last_run: history.last_run.map(WireLastRun::from),
            fire_count: history.fire_count,
            suppressed_count,
            absorb_count,
            absorb: watch.absorb_windows(now).next(),
        },
        ReactionAccount::Mint { minted_count } => {
            WireReaction::Mint { matches: minted_count, absorb: matches_absorb(watch, now) }
        }
    };
    WatchDetails {
        state: watch.state(now),
        anchor: watch.anchor().into(),
        unwatched: watch.unwatched(),
        reaction,
    }
}

/// The `absorb` windows across a dynamic watch's matches: how many, and the one that ends last;
/// `None` where there is none.
fn matches_absorb(watch: WatchAccount<'_>, now: Instant) -> Option<WireMatchesAbsorb> {
    watch.absorb_windows(now).map(|last| WireMatchesAbsorb { armed: 1, last }).reduce(|sum, one| {
        WireMatchesAbsorb {
            armed: sum.armed + one.armed,
            last: max_by_key(sum.last, one.last, |window| window.left_ms),
        }
    })
}

/// The block that asks for `request`, in the file's keys.
fn block(request: &WatchRequest) -> WireBlock {
    // Whole, so a field a request gains is sorted before it compiles.
    let WatchRequest { name: _, target, scan, events, parameters } = request;
    let WatchParameters { settle, spawn: SpawnSpec { actions, scope } } = parameters;
    let &SettleSpec { settle, max_settle } = settle;
    WireBlock {
        path: target.to_string(),
        scope: *scope,
        events: *events,
        scan: scan.clone(),
        settle_ms: millis(settle),
        max_settle_ms: millis(max_settle),
        actions: Arc::clone(actions),
    }
}

#[cfg(test)]
mod tests {
    use super::{block, details, show_attached, show_disabled};
    use crate::ipc::protocol::{
        DisabledSource, WireLastRun, WireMatchesAbsorb, WireReaction, WireWatchKind,
    };
    use crate::ipc::wire::WireTime;
    use crate::testkit::{idle, minted, ran};
    use serde_json::json;
    use specter_config::Config;
    use specter_core::testkit::watch_name;
    use specter_core::{
        AbsorbAccount, AbsorbMode, EffectOutcome, Failures, StateAccount, Termination,
    };
    use specter_engine::Input;
    use std::num::NonZeroU32;
    use std::str::FromStr;
    use std::time::{Duration, Instant};

    /// The static watch `build`, the dynamic `logs`, and `held`, which the file holds off: the block
    /// of each writes every key there is, at no default.
    fn every_key_written() -> Config {
        let block = |name, path, enabled| {
            format!(
                r#"
[[watch]]
name       = "{name}"
path       = "{path}"
enabled    = {enabled}
scope      = "per-stable-file"
events     = ["content"]
include    = ["*.log", "*.gz", "*.log"]
exclude    = ["cache/**", "*.tmp"]
hidden     = true
recursive  = true
max_depth  = 2
settle     = "700ms"
max_settle = "10m"
actions    = [
  {{ exec = ["gzip", "${{specter.path}}"], timeout = "5m" }},
  {{ when = {{ exec = ["test", "-d", "out"] }},
     then = [{{ pipe = [{{ exec = ["tar"] }}, {{ exec = ["ssh"], timeout = "30s" }}] }}],
     else = [{{ exec = ["mkdir", "out"] }}] }},
]
"#
            )
        };
        let blocks = [
            block("build", "/srv/app", true),
            block("logs", "/var/*/logs", true),
            block("held", "/none/*", false),
        ];
        Config::from_str(&blocks.concat()).expect("a config that writes every key")
    }

    /// A block is given back in the file's keys, each as it runs, whatever watch runs it: a path's,
    /// a pattern's, a match's, which is its dynamic watch's, and none, where it is off. Its lists
    /// of globs are sorted, each once, and an `exec` that sets no `timeout` has four of the
    /// `max_settle`.
    #[test]
    fn show_gives_a_block_back_in_the_files_keys() {
        let config = every_key_written();
        let harness = idle(&config, ["/srv/app/", "/var/a/logs/"]);
        let held = &config.blocks()["held"].request;
        let attached = |name| show_attached(harness.watch(name), harness.now());
        for (answer, name, watch_kind, path) in [
            (attached("build"), "build", WireWatchKind::Static, "/srv/app"),
            (attached("logs"), "logs", WireWatchKind::Dynamic, "/var/*/logs"),
            (attached("logs@/var/a/logs"), "logs@/var/a/logs", WireWatchKind::Match, "/var/*/logs"),
            (show_disabled(held, DisabledSource::Toml), "held", WireWatchKind::Dynamic, "/none/*"),
        ] {
            assert_eq!((&*answer.name, answer.watch_kind), (name, watch_kind));
            assert_eq!(
                serde_json::to_value(answer.block).expect("a block is JSON"),
                json!({
                    "path": path, "scope": "per-stable-file", "events": ["content"],
                    "include": ["*.gz", "*.log"], "exclude": ["*.tmp", "cache/**"],
                    "hidden": true, "max_depth": 2, "settle_ms": 700, "max_settle_ms": 600_000,
                    "actions": [
                        {"exec": ["gzip", "${specter.path}"], "timeout_ms": 300_000},
                        {
                            "when": {"exec": ["test", "-d", "out"], "timeout_ms": 2_400_000},
                            "then": [{"pipe": [
                                {"exec": ["tar"], "timeout_ms": 2_400_000},
                                {"exec": ["ssh"], "timeout_ms": 30_000},
                            ]}],
                            "else": [{"exec": ["mkdir", "out"], "timeout_ms": 2_400_000}],
                        },
                    ],
                }),
                "{name}",
            );
        }
    }

    /// A dynamic watch's state is told by its walk's pace, beside the `settle` its block gives its
    /// matches.
    #[test]
    fn a_dynamic_watch_rests_at_its_walks_pace_beside_its_blocks_settle() {
        let mut harness = idle(&every_key_written(), ["/var/a/logs/"]);
        harness.edit(|disk| disk.create("/var/b/"));

        let logs = harness.watch("logs");

        let state = details(logs, harness.now()).state;
        let StateAccount::Batching { burst, .. } = state else {
            panic!("a directory that comes has the walk rest: {state:?}")
        };
        assert_eq!((burst.window_ms, block(logs.request()).settle_ms), (150, 700));
    }

    /// A watch whose run ended shows what it handed out, when the run ended, and how: its commands,
    /// how many failed, and how the last of those ended.
    #[test]
    fn show_says_how_the_last_run_ended() {
        let (harness, _, _) = ran(EffectOutcome::Failed(Termination::Exit { code: 3 }));

        let WireReaction::Spawn { last_run, fire_count, suppressed_count, absorb_count, .. } =
            details(harness.watch("w"), Instant::now()).reaction
        else {
            panic!("a static watch projects Spawn")
        };

        let last = Termination::Exit { code: 3 };
        let failures = Some(Failures { count: NonZeroU32::MIN, last });
        let at = WireTime::from(harness.moment().wall);
        assert_eq!(last_run, Some(WireLastRun { at, commands: NonZeroU32::MIN, failures }));
        assert_eq!((fire_count, suppressed_count, absorb_count), (1, 0, 0));
    }

    /// A watch that fired and holds an `absorb` window says when it fired, on the wall clock, and
    /// how long the window goes on.
    #[test]
    fn show_says_when_a_watch_fired_and_how_long_its_window_goes_on() {
        let (mut harness, _, fired) = ran(EffectOutcome::Ok);
        let duration = Some(Duration::from_mins(1));
        harness.step(Input::ArmAbsorb { watch: watch_name("w"), duration });

        let asked = harness.now() + Duration::from_secs(2);
        let WireReaction::Spawn { last_fired_at, absorb, .. } =
            details(harness.watch("w"), asked).reaction
        else {
            panic!("a static watch projects Spawn")
        };

        assert_eq!(last_fired_at, Some(WireTime::from(fired)));
        let mode = AbsorbMode::PersistUntil;
        assert_eq!(absorb, Some(AbsorbAccount { left_ms: 58_000, mode }));
    }

    /// A dynamic watch sums up the windows across its matches, each at rest: of three, one past its
    /// end, two are counted and the one that ends last is shown; past every end there is no summary.
    #[test]
    fn show_sums_up_the_windows_of_a_dynamic_watchs_matches() {
        let mut harness = minted(["a", "b", "c"]);
        let armed_at = harness.now();
        for (name, window) in [
            ("disc@/srv/a", Duration::from_mins(1)),
            ("disc@/srv/b", Duration::from_mins(2)),
            ("disc@/srv/c", Duration::from_secs(1)),
        ] {
            harness.read(name);
            harness.step(Input::ArmAbsorb { watch: watch_name(name), duration: Some(window) });
        }
        let absorb = |now| match details(harness.watch("disc"), now).reaction {
            WireReaction::Mint { matches: 3, absorb } => absorb,
            other => panic!("a dynamic watch holds its three matches: {other:?}"),
        };

        let last = AbsorbAccount { left_ms: 118_000, mode: AbsorbMode::PersistUntil };
        assert_eq!(
            absorb(armed_at + Duration::from_secs(2)),
            Some(WireMatchesAbsorb { armed: 2, last }),
            "one past its end is not counted, and the last to end is shown",
        );
        assert_eq!(
            absorb(armed_at + Duration::from_mins(3)),
            None,
            "no summary once every window has ended",
        );
    }
}
