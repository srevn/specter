//! `specter show <name>` projection — an operator's watch the engine holds, with what its state waits
//! for. Of a block that is off there is nothing to project: the verb says by whose word.

use std::cmp::max_by_key;
use std::time::Instant;

use specter_core::{SettleSpec, millis};
use specter_engine::{ReactionAccount, WatchAccount};

use crate::ipc::protocol::{WatchDetails, WireLastRun, WireMintedAbsorbing, WireReaction};
use crate::ipc::render::show::action_lines;
use crate::ipc::wire::WireTime;

/// The block of `watch` at `now`: what it says of itself, with what the engine cannot say — a time
/// as the wire writes it, and what it runs in the config's keys.
pub(crate) fn details(watch: WatchAccount<'_>, now: Instant) -> WatchDetails {
    let reaction = match watch.reaction() {
        ReactionAccount::Spawn { parameters, events, history, suppressed_count, absorb_count } => {
            WireReaction::Spawn {
                scope: parameters.spawn.scope,
                events,
                program: action_lines(&parameters.spawn.actions),
                last_fired_at: history.last_fired_at.map(WireTime::from),
                last_run: history.last_run.map(WireLastRun::from),
                fire_count: history.fire_count,
                dedup_suppressed_count: suppressed_count,
                absorb: watch.absorb_windows(now).next(),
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
            minted_absorbing: minted_absorbing(watch, now),
        },
    };
    let SettleSpec { settle, max_settle } = watch.settle_spec();
    WatchDetails {
        name: watch.name().clone(),
        state: watch.state(now),
        anchor: watch.anchor().into(),
        unwatched: watch.unwatched(),
        settle_ms: millis(settle),
        max_settle_ms: millis(max_settle),
        reaction,
    }
}

/// The `absorb` windows across a dynamic watch's matches: how many, and the one that ends last;
/// `None` where there is none.
fn minted_absorbing(watch: WatchAccount<'_>, now: Instant) -> Option<WireMintedAbsorbing> {
    watch.absorb_windows(now).map(|last| WireMintedAbsorbing { armed: 1, last }).reduce(
        |sum, one| WireMintedAbsorbing {
            armed: sum.armed + one.armed,
            last: max_by_key(sum.last, one.last, |window| window.left_ms),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::details;
    use crate::ipc::protocol::{WireLastRun, WireMintedAbsorbing, WireReaction};
    use crate::ipc::wire::WireTime;
    use crate::testkit::{attached, config_from_watches, minted, ran};
    use specter_core::testkit::watch_name;
    use specter_core::{
        AbsorbAccount, AbsorbMode, ClassSet, EffectOutcome, Failures, StateAccount, Termination,
    };
    use specter_engine::Input;
    use std::num::NonZeroU32;
    use std::time::{Duration, Instant};

    /// A watch that never fired says what it runs, how it is timed, and no hour.
    #[test]
    fn show_says_what_a_watch_that_never_fired_runs() {
        let harness = attached(&config_from_watches(&[("watched", "/w", true)]));

        let details = details(harness.watch("watched"), Instant::now());

        assert_eq!(details.name, *"watched");
        assert_eq!(details.max_settle_ms, 3_600_000, "the ceiling a config leaves unsaid");
        let WireReaction::Spawn { program, last_fired_at, fire_count, .. } = details.reaction
        else {
            panic!("a static watch projects Spawn: {:?}", details.reaction)
        };
        assert_eq!((fire_count, last_fired_at), (0, None), "never fired");
        assert_eq!(program, ["exec [\"true\"] (timeout 4h)"], "what it runs");
    }

    /// A watch whose run ended shows when, and how: its commands, how many failed, and how the last
    /// of those ended.
    #[test]
    fn show_says_how_the_last_run_ended() {
        let (harness, _, _) = ran(EffectOutcome::Failed(Termination::Exit { code: 3 }));

        let WireReaction::Spawn { last_run, .. } =
            details(harness.watch("w"), Instant::now()).reaction
        else {
            panic!("a static watch projects Spawn")
        };

        let last = Termination::Exit { code: 3 };
        let failures = Some(Failures { count: NonZeroU32::MIN, last });
        let at = WireTime::from(harness.moment().wall);
        assert_eq!(last_run, Some(WireLastRun { at, commands: NonZeroU32::MIN, failures }));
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

    /// A template's row sums up the windows across its matches, each at rest: of three, one past
    /// its end, two are counted and the one that ends last is shown; past every end there is no
    /// summary.
    #[test]
    fn show_template_sums_up_its_matches_windows() {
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
        let minted_absorbing = |now| match details(harness.watch("disc"), now).reaction {
            WireReaction::Mint { minted_absorbing, .. } => minted_absorbing,
            other @ WireReaction::Spawn { .. } => panic!("a template projects Mint: {other:?}"),
        };

        let last = AbsorbAccount { left_ms: 118_000, mode: AbsorbMode::PersistUntil };
        assert_eq!(
            minted_absorbing(armed_at + Duration::from_secs(2)),
            Some(WireMintedAbsorbing { armed: 2, last }),
            "one past its end is not counted, and the last to end is shown",
        );
        assert_eq!(
            minted_absorbing(armed_at + Duration::from_mins(3)),
            None,
            "no summary once every window has ended",
        );
    }

    /// A match of a dynamic watch is shown as any watch is, by the name `list` gives it: its own
    /// state, and its own run.
    #[test]
    fn show_answers_a_match_as_any_watch() {
        let harness = minted(["a"]);

        let details = details(harness.watch("disc@/srv/a"), Instant::now());

        assert_eq!(details.name, *"disc@/srv/a");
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

    /// A discovery **template** is operator-declared, and is shown like any static watch, with what
    /// its own walk is timed by and what its matches take. The fixture goes through the real config
    /// lowering: a glob-bearing path lowers to a template.
    #[test]
    fn show_says_what_a_templates_own_walk_and_its_matches_take() {
        let harness = attached(&config_from_watches(&[("disc", "/srv/{a,b}/access.log", true)]));

        let details = details(harness.watch("disc"), Instant::now());

        assert_eq!(details.name, *"disc");
        assert_eq!(
            (details.settle_ms, details.max_settle_ms),
            (150, 2_000),
            "what its own walk is timed by",
        );
        let WireReaction::Mint {
            minted_live,
            minted_program,
            minted_max_settle_ms,
            minted_events,
            ..
        } = details.reaction
        else {
            panic!("a template projects Mint: {:?}", details.reaction)
        };
        assert_eq!(minted_live, 0, "nothing minted yet");
        assert_eq!(
            (minted_max_settle_ms, minted_events),
            (3_600_000, ClassSet::DEFAULT_SUBTREE_ROOT),
            "what each match takes, not the template's own walk's",
        );
        assert_eq!(minted_program, ["exec [\"true\"] (timeout 4h)"], "what each match runs");
    }
}
