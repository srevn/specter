//! `specter show <name>` projection — the block of an operator's watch the engine holds, with what
//! its state waits for, or why the name holds none: runtime-disabled, TOML-disabled, or Unknown.
//!
//! An `Active` answer names any of the operator's watches by the name `list` gives it, a match of a
//! dynamic watch among them; `disable` and `absorb` take a watch's own name alone
//! ([`crate::driver::ipc`]).

use std::time::Instant;

use specter_core::{SettleSpec, millis};
use specter_engine::{AbsorbWindow, Engine, ReactionAccount, WatchAccount};

use crate::driver::DriverState;
use crate::ipc::protocol::{
    DisabledSource, ShowResponse, WatchDetails, WireAbsorbWindow, WireMintedAbsorbing, WireReaction,
};
use crate::ipc::render::show::action_lines;
use crate::loader::Loader;

use super::{project_last_run, project_wall, watch};

/// Resolve `name` into the matching [`ShowResponse`] arm: the operator's watch by it ([`watch`]: a
/// declared watch, a dynamic one, or a match one minted), or why it holds none — held off by
/// `disable`, then by the file, so a name both hold off answers the override's — or `Unknown`.
pub(crate) fn show(
    engine: &Engine, driver_state: &DriverState, loader: &Loader, name: &str, now: Instant,
) -> ShowResponse {
    if let Some(watch) = watch(engine, name) {
        return ShowResponse::Active(Box::new(details(watch, driver_state, now)));
    }

    if loader.disabled_runtime().contains(name) {
        return ShowResponse::Disabled { name: name.to_string(), source: DisabledSource::Runtime };
    }

    if loader.current_config().disabled().contains(name) {
        return ShowResponse::Disabled { name: name.to_string(), source: DisabledSource::Toml };
    }

    ShowResponse::Unknown { name: name.to_string() }
}

/// The block of `watch` at `now`: what it says of itself, with what the engine cannot say — an
/// instant on the wall clock, and what it runs in the config's keys.
fn details(watch: WatchAccount<'_>, driver_state: &DriverState, now: Instant) -> WatchDetails {
    let reaction = match watch.reaction() {
        ReactionAccount::Spawn { parameters, events, history, suppressed_count, absorb_count } => {
            WireReaction::Spawn {
                scope: parameters.spawn.scope,
                events,
                program: action_lines(&parameters.spawn.actions),
                last_fired_at: history.last_fired_at.map(|at| project_wall(driver_state, at)),
                last_run: history.last_run.map(|run| project_last_run(driver_state, run)),
                fire_count: history.fire_count,
                dedup_suppressed_count: suppressed_count,
                absorb: watch
                    .absorb_windows(now)
                    .max_by_key(|window| window.expiry)
                    .map(|window| wire_window(driver_state, window)),
                absorb_count,
            }
        }
        ReactionAccount::Mint { parameters, events, minted_count } => WireReaction::Mint {
            minted_settle_ms: millis(parameters.settle.settle),
            minted_max_settle_ms: millis(parameters.settle.max_settle),
            minted_scope: parameters.spawn.scope,
            minted_events: events,
            minted_program: action_lines(&parameters.spawn.actions),
            minted_live: minted_count,
            minted_absorbing: minted_absorbing(watch, driver_state, now),
        },
    };
    let SettleSpec { settle, max_settle } = watch.settle_spec();
    WatchDetails {
        name: watch.name().to_string(),
        id: watch.id(),
        state: watch.state(now),
        anchor: watch.anchor().into(),
        unwatched: watch.unwatched(),
        settle_ms: millis(settle),
        max_settle_ms: millis(max_settle),
        minted_by: watch.minted_by(),
        reaction,
    }
}

/// How many of a dynamic watch's matches hold a live `absorb` window, and the window that lapses
/// last; `None` while none does.
fn minted_absorbing(
    watch: WatchAccount<'_>, driver_state: &DriverState, now: Instant,
) -> Option<WireMintedAbsorbing> {
    let last = watch.absorb_windows(now).max_by_key(|window| window.expiry)?;
    Some(WireMintedAbsorbing {
        armed: watch.absorb_windows(now).count(),
        last: wire_window(driver_state, last),
    })
}

fn wire_window(driver_state: &DriverState, window: &AbsorbWindow) -> WireAbsorbWindow {
    WireAbsorbWindow { expiry: project_wall(driver_state, window.expiry), mode: window.mode }
}

#[cfg(test)]
mod tests {
    use super::{project_wall, show};
    use crate::ipc::protocol::{
        DisabledSource, ShowResponse, WireAbsorbWindow, WireLastRun, WireReaction,
    };
    use crate::testkit::{attached, config_from_watches, fresh_loader, fresh_state, minted, ran};
    use specter_config::Config;
    use specter_core::{AbsorbMode, ClassSet, EffectOutcome, Failures, StateAccount, Termination};
    use specter_engine::{Engine, Input, ReactionAccount};
    use std::num::NonZeroU32;
    use std::str::FromStr;
    use std::time::{Duration, Instant};

    /// An engine-attached name returns `Active` with a populated `WatchDetails`; `last_fired_at` is
    /// `None` until first fire.
    #[test]
    fn show_active_returns_full_details() {
        let config = config_from_watches(&[("watched", "/w", true)]);
        let harness = attached(&config);

        let response = show(
            harness.engine(),
            &fresh_state(),
            &fresh_loader(config),
            "watched",
            Instant::now(),
        );
        match response {
            ShowResponse::Active(details) => {
                assert_eq!(details.name, "watched");
                assert!(details.minted_by.is_none(), "a static watch has no minted_by");
                assert_eq!(details.max_settle_ms, 3_600_000, "the ceiling a config leaves unsaid");
                match details.reaction {
                    WireReaction::Spawn { program, last_fired_at, fire_count, .. } => {
                        assert_eq!(fire_count, 0, "never fired");
                        assert!(last_fired_at.is_none(), "never fired ⇒ None");
                        assert_eq!(program, ["exec [\"true\"] (timeout 4h)"], "what it runs");
                    }
                    other @ WireReaction::Mint { .. } => {
                        panic!("static watch projects Spawn, got {other:?}")
                    }
                }
            }
            other => panic!("expected Active, got {other:?}"),
        }
    }

    /// A watch whose run ended shows when, and how: its commands, how many failed, and how the last
    /// of those ended.
    #[test]
    fn show_says_how_the_last_run_ended() {
        let (harness, config, _) = ran(EffectOutcome::Failed(Termination::Exit { code: 3 }));
        let driver_state = fresh_state();
        let response =
            show(harness.engine(), &driver_state, &fresh_loader(config), "w", Instant::now());
        let ShowResponse::Active(details) = response else {
            panic!("expected Active, got {response:?}")
        };
        let WireReaction::Spawn { last_run, .. } = details.reaction else {
            panic!("a static watch projects Spawn")
        };
        let last = Termination::Exit { code: 3 };
        let failures = Some(Failures { count: NonZeroU32::MIN, last });
        let at = project_wall(&driver_state, harness.now());
        assert_eq!(last_run, Some(WireLastRun { at, commands: NonZeroU32::MIN, failures }));
    }

    /// A watch that fired and holds a live `absorb` window says when it fired and when the window
    /// lapses, each on the wall clock.
    #[test]
    fn show_says_when_a_watch_fired_and_when_its_window_lapses() {
        let (mut harness, config, fired) = ran(EffectOutcome::Ok);
        let (watch, ended) = (harness.watch("w").id(), harness.now());
        let window = Duration::from_mins(1);
        harness.step(Input::ArmAbsorb { watch, duration: Some(window) });
        let driver_state = fresh_state();
        let response = show(harness.engine(), &driver_state, &fresh_loader(config), "w", ended);
        let ShowResponse::Active(details) = response else {
            panic!("expected Active, got {response:?}")
        };
        let WireReaction::Spawn { last_fired_at, absorb, .. } = details.reaction else {
            panic!("a static watch projects Spawn")
        };
        assert_eq!(last_fired_at, Some(project_wall(&driver_state, fired)));
        let expiry = project_wall(&driver_state, ended + window);
        assert_eq!(absorb, Some(WireAbsorbWindow { expiry, mode: AbsorbMode::PersistUntil }));
    }

    /// A name `disable` holds off returns `Disabled { Runtime }`: the engine holds no watch of it,
    /// and the file holds its block enabled, so the runtime branch is reached in isolation.
    #[test]
    fn show_runtime_disabled() {
        let engine = Engine::new();
        let mut loader = fresh_loader(config_from_watches(&[("paused", "/tmp", true)]));
        loader.disable("paused".into());
        let response = show(&engine, &fresh_state(), &loader, "paused", Instant::now());
        match response {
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
        let harness = attached(&config); // disabled ⇒ not attached
        let response = show(
            harness.engine(),
            &fresh_state(),
            &fresh_loader(config),
            "off_by_toml",
            Instant::now(),
        );
        match response {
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
        let response = show(
            &engine,
            &fresh_state(),
            &fresh_loader(Config::from_str("").expect("empty")),
            "ghost",
            Instant::now(),
        );
        match response {
            ShowResponse::Unknown { name } => assert_eq!(name, "ghost"),
            other => panic!("expected Unknown, got {other:?}"),
        }
    }

    /// A watch disabled at runtime whose block a reload then holds off is held off twice, and is
    /// shown as the override's.
    #[test]
    fn show_says_a_name_held_off_twice_is_the_overrides() {
        let config = config_from_watches(&[("twice", "/w", false)]);
        let harness = attached(&config);
        let mut loader = fresh_loader(config);
        loader.disable("twice".into());

        let response = show(harness.engine(), &fresh_state(), &loader, "twice", Instant::now());
        assert!(
            matches!(response, ShowResponse::Disabled { source: DisabledSource::Runtime, .. }),
            "{response:?}",
        );
    }

    /// A template's row sums up the live windows across its matches: of three windows, one past its
    /// expiry, two are counted and the one that lapses last is shown; past every expiry there is no
    /// summary.
    #[test]
    fn show_template_sums_up_its_matches_live_windows() {
        let mut harness = minted(["a", "b", "c"]);
        let armed_at = harness.now();
        for (name, window) in [
            ("disc@/srv/a", Duration::from_mins(1)),
            ("disc@/srv/b", Duration::from_mins(2)),
            ("disc@/srv/c", Duration::from_secs(1)),
        ] {
            let watch = harness.watch(name).id();
            harness.step(Input::ArmAbsorb { watch, duration: Some(window) });
        }
        let driver_state = fresh_state();
        let loader = fresh_loader(Config::from_str("").expect("empty"));
        let minted_absorbing =
            |now| match show(harness.engine(), &driver_state, &loader, "disc", now) {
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
                expiry: project_wall(&driver_state, armed_at + Duration::from_mins(2)),
                mode: AbsorbMode::PersistUntil,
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
        let harness = minted(["a"]);
        let (template, a) = (harness.watch("disc").id(), harness.watch("disc@/srv/a").id());

        let response = show(
            harness.engine(),
            &fresh_state(),
            &fresh_loader(Config::from_str("").expect("empty")),
            "disc@/srv/a",
            Instant::now(),
        );
        let ShowResponse::Active(details) = response else {
            panic!("expected Active, got {response:?}")
        };
        assert_eq!((details.id, details.minted_by), (a, Some(template)));
        assert!(
            matches!(details.state, StateAccount::Verifying { .. }),
            "its own Seed reads: {:?}",
            details.state,
        );
        assert!(
            matches!(details.reaction, WireReaction::Spawn { .. }),
            "it runs the template's actions"
        );
    }

    /// A discovery **template** is operator-declared (no `minted_by`), so `show` resolves it `Active`
    /// like any static watch, with what its own walk is timed by and what its matches take. The
    /// fixture goes through the real config lowering: a glob-bearing path lowers to a template.
    #[test]
    fn show_discovery_template_returns_active() {
        let config = config_from_watches(&[("disc", "/srv/{a,b}/access.log", true)]);
        let harness = attached(&config);
        assert!(
            matches!(harness.watch("disc").reaction(), ReactionAccount::Mint { .. }),
            "fixture lowered to a template (load-bearing precondition)",
        );

        let response =
            show(harness.engine(), &fresh_state(), &fresh_loader(config), "disc", Instant::now());
        match response {
            ShowResponse::Active(details) => {
                assert_eq!(details.name, "disc");
                assert!(details.minted_by.is_none(), "a template is operator-declared, not minted");
                assert_eq!(
                    (details.settle_ms, details.max_settle_ms),
                    (150, 2_000),
                    "what its own walk is timed by",
                );
                match details.reaction {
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
                            (3_600_000, ClassSet::DEFAULT_SUBTREE_ROOT),
                            "what each match takes, not the template's own walk's",
                        );
                        assert_eq!(
                            minted_program,
                            ["exec [\"true\"] (timeout 4h)"],
                            "what each match runs"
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
}
