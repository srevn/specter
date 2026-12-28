//! `specter status` projection — the daemon's uptime and reloads, how many watches it holds and how
//! many are at work, its kernel watches, and the config file and socket it runs on, with whether a
//! change of the file reloads it.

use super::watches;
use crate::driver::DriverState;
use crate::ipc::protocol::{StatusResponse, WireConfigWatch, WireLastReload};
use crate::ipc::wire::WireTime;
use crate::loader::{CONFIG_WATCH, ConfigWatch, Loader};
use specter_core::{LossyPath, StateAccount};
use specter_engine::{Engine, Moment, ReactionAccount};
use specter_sensor::WatchCount;
use std::time::Instant;

/// Project the engine and the driver's state into a [`StatusResponse`], its uptime counted to `now`,
/// when the request is answered.
pub(crate) fn status(
    engine: &Engine, driver_state: &DriverState, loader: &Loader, kernel_watches: WatchCount,
    now: Moment,
) -> StatusResponse {
    StatusResponse {
        // By the clock the start is told by, so that the two add up: zero where it was set back past
        // the start.
        uptime_secs: now.wall.duration_since(driver_state.start_wall).unwrap_or_default().as_secs(),
        start_wall: WireTime::from(driver_state.start_wall),
        reload_count: driver_state.reload_count,
        last_reload: driver_state.last_reload.map(WireLastReload::from),
        attached_count: watches(engine).count(),
        watch_disabled_toml: loader.current_config().disabled().len(),
        watch_disabled_runtime: loader.disabled_runtime().len(),
        watch_active: engine.active_count(),
        discovery_attached: watches(engine)
            .filter(|watch| matches!(watch.reaction(), ReactionAccount::Mint { .. }))
            .count(),
        kernel_watch_held: kernel_watches.held,
        kernel_watch_share: kernel_watches.share,
        config_path: LossyPath::from(loader.path()),
        config_watch: config_watch(engine, loader, now.instant),
        socket_path: LossyPath::from(driver_state.socket_path.as_path()),
    }
}

/// How the config file's own watch stands at `now`, or why there is none: the loader says whether
/// it wants one, and the engine how the one it wants stands, found by the name no verb finds
/// ([`super::watch`]).
fn config_watch(engine: &Engine, loader: &Loader, now: Instant) -> WireConfigWatch {
    match loader.config_watch() {
        ConfigWatch::Off => WireConfigWatch::Off,
        ConfigWatch::Unresolved(why) => WireConfigWatch::Unresolved { why: why.clone() },
        ConfigWatch::Wanted(_) => {
            // A take steps the set it wants in the same call, and the start steps it before its first
            // tick: a watch wanted and not held is a breach, loud in a debug build, and said in a
            // release one as none.
            let Some(watch) = engine.watch(CONFIG_WATCH) else {
                debug_assert!(false, "the engine holds the config file's watch the loader wants");
                return WireConfigWatch::Unresolved {
                    why: "the daemon holds no watch on the file".to_owned(),
                };
            };
            match watch.state(now) {
                StateAccount::Pending { awaits, under, unwatchable } => {
                    WireConfigWatch::Pending { awaits, under, unwatchable }
                }
                StateAccount::Parked { resumes_at } => WireConfigWatch::Parked { resumes_at },
                // A burst reads as at rest: the line says whether a change reloads.
                StateAccount::Idle { .. }
                | StateAccount::Batching { .. }
                | StateAccount::Verifying { .. }
                | StateAccount::Draining { .. }
                | StateAccount::Awaiting { .. }
                | StateAccount::Rebasing { .. } => WireConfigWatch::Watched,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::status;
    use crate::driver::{DriverState, now};
    use crate::ipc::protocol::{ReloadTrigger, WireConfigWatch, WireLastReload};
    use crate::ipc::wire::WireTime;
    use crate::loader::{CONFIG_WATCH, ConfigWatch, Loader};
    use crate::testkit::{attached, config_from_watches, fresh_loader, fresh_state};
    use specter_config::Config;
    use specter_core::{LossyPath, ProbeFailure, ProbeOutcome, StateLabel};
    use specter_engine::testkit::{Harness, anchor_request};
    use specter_engine::{Engine, Input, Moment};
    use specter_sensor::WatchCount;
    use std::path::{Path, PathBuf};
    use std::str::FromStr;
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};

    /// What a watcher that holds no watch and keeps no share says.
    const NONE_HELD: WatchCount = WatchCount { held: 0, share: None };

    #[test]
    fn status_empty_engine_zero_counters() {
        let engine = Engine::new();
        let driver_state = fresh_state();
        let loader = fresh_loader(Config::from_str("").expect("empty config parses"));

        let response = status(&engine, &driver_state, &loader, NONE_HELD, now());

        assert_eq!(response.reload_count, 0);
        assert!(
            response.last_reload.is_none(),
            "fresh state has never reloaded ⇒ paired field absent"
        );
        assert_eq!(response.attached_count, 0);
        assert_eq!(response.watch_disabled_toml, 0);
        assert_eq!(response.watch_disabled_runtime, 0);
        assert_eq!(response.watch_active, 0);
        assert_eq!(response.discovery_attached, 0);
        assert_eq!(response.config_path, LossyPath::from(Path::new("/etc/specter.toml")));
        assert_eq!(response.socket_path, LossyPath::from(Path::new("/tmp/specter-test.sock")));
    }

    /// The kernel watches the watcher holds are said as it counts them, of the share it keeps to.
    #[test]
    fn status_says_what_the_watcher_holds_of_its_share() {
        let held = WatchCount { held: 205, share: Some(16_349) };
        let response = status(
            &Engine::new(),
            &fresh_state(),
            &fresh_loader(Config::from_str("").expect("empty config parses")),
            held,
            now(),
        );
        assert_eq!((response.kernel_watch_held, response.kernel_watch_share), (205, Some(16_349)));
    }

    /// The uptime is what the wall clock went by since the start, which is told by it: none where
    /// it was set back past the start.
    #[test]
    fn status_uptime_is_counted_by_the_clock_the_start_is_told_by() {
        let driver_state = fresh_state();
        let loader = fresh_loader(Config::from_str("").expect("empty config parses"));
        for (wall, uptime_secs) in
            [(driver_state.start_wall + Duration::from_secs(90), 90), (UNIX_EPOCH, 0)]
        {
            let asked = Moment { wall, ..now() };
            let response = status(&Engine::new(), &driver_state, &loader, NONE_HELD, asked);
            assert_eq!(response.uptime_secs, uptime_secs, "{wall:?}");
        }
    }

    #[test]
    fn status_post_reload_carries_attribution() {
        let engine = Engine::new();
        let mut driver_state = fresh_state();
        driver_state.record_reload(ReloadTrigger::Sighup, UNIX_EPOCH);
        let loader = fresh_loader(Config::from_str("").expect("empty config parses"));

        let response = status(&engine, &driver_state, &loader, NONE_HELD, now());

        assert_eq!(response.reload_count, 1);
        let last_reload =
            WireLastReload { at: WireTime::from(UNIX_EPOCH), via: ReloadTrigger::Sighup };
        assert_eq!(response.last_reload, Some(last_reload));
    }

    #[test]
    fn status_post_ipc_reload_carries_ipc_trigger() {
        let engine = Engine::new();
        let mut driver_state = fresh_state();
        driver_state.record_reload(ReloadTrigger::Ipc, UNIX_EPOCH);
        let loader = fresh_loader(Config::from_str("").expect("empty config parses"));

        let response = status(&engine, &driver_state, &loader, NONE_HELD, now());
        let last_reload = response.last_reload.expect("record_reload populated the pair");
        assert_eq!(last_reload.via, ReloadTrigger::Ipc);
    }

    #[test]
    fn status_disabled_runtime_count_from_set() {
        let engine = Engine::new();
        let driver_state = fresh_state();
        let mut loader =
            fresh_loader(config_from_watches(&[("foo", "/tmp", true), ("bar", "/tmp", true)]));
        loader.disable("foo".into());
        loader.disable("bar".into());

        let response = status(&engine, &driver_state, &loader, NONE_HELD, now());
        assert_eq!(response.watch_disabled_runtime, 2);
    }

    #[test]
    fn status_disabled_toml_from_config() {
        let engine = Engine::new();
        let driver_state = fresh_state();
        let loader = fresh_loader(config_from_watches(&[
            ("off_one", "/tmp", false),
            ("on_one", "/tmp", true),
        ]));

        let response = status(&engine, &driver_state, &loader, NONE_HELD, now());
        assert_eq!(response.watch_disabled_toml, 1, "one TOML-disabled watch");
    }

    /// `discovery_attached` counts templates — the operator's "how many patterns" view. Two dynamic
    /// blocks and one static watch attach; the count is exactly the template count while
    /// `attached_count` carries all three.
    #[test]
    fn status_discovery_attached_counts_templates() {
        let config = config_from_watches(&[
            ("logs_a", "/srv/a/*/log", true),
            ("logs_b", "/srv/b/*/log", true),
            ("plain", "/srv/plain", true),
        ]);
        let harness = attached(&config);

        let response =
            status(harness.engine(), &fresh_state(), &fresh_loader(config), NONE_HELD, now());
        assert_eq!(response.discovery_attached, 2, "one per template");
        assert_eq!(response.attached_count, 3, "templates count among the attached too");
    }

    /// The `config` line says why the daemon holds no watch on its config file, or how the one it
    /// wants stands: waiting for the file, watched from its first read on, or parked by a refusal.
    #[test]
    fn status_says_how_the_config_files_own_watch_stands() {
        let loader = |config_watch| {
            let config = Config::from_str("").expect("empty config parses");
            Loader::new("/etc/specter.toml".into(), config, config_watch)
        };
        let config_watch = |engine: &Engine, loader: &Loader| {
            status(engine, &fresh_state(), loader, NONE_HELD, now()).config_watch
        };
        let etc = || LossyPath::from(Path::new("/etc"));
        assert_eq!(config_watch(&Engine::new(), &loader(ConfigWatch::Off)), WireConfigWatch::Off);
        let why = "resolves to /srv/\u{fffd}, which is not UTF-8";
        assert_eq!(
            config_watch(&Engine::new(), &loader(ConfigWatch::Unresolved(why.to_owned()))),
            WireConfigWatch::Unresolved { why: why.to_owned() },
        );

        let request = anchor_request(CONFIG_WATCH, "/etc/specter.toml");
        let watching = loader(ConfigWatch::Wanted(Arc::new(request)));
        let mut harness = Harness::new(["/etc/"]);
        harness.step(Input::Watches(watching.wanted()));
        assert_eq!(
            config_watch(harness.engine(), &watching),
            WireConfigWatch::Pending {
                awaits: "specter.toml".into(),
                under: etc(),
                unwatchable: None
            },
        );

        harness.edit(|disk| disk.create("/etc/specter.toml"));
        assert_eq!(harness.watch(CONFIG_WATCH).label(), StateLabel::Verifying, "its first read");
        assert_eq!(config_watch(harness.engine(), &watching), WireConfigWatch::Watched);

        harness.answer(CONFIG_WATCH, ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }));
        assert_eq!(
            config_watch(harness.engine(), &watching),
            WireConfigWatch::Parked { resumes_at: Some(etc()) },
        );
    }

    #[test]
    fn status_socket_path_from_driver_state() {
        let engine = Engine::new();
        let driver_state = DriverState::new(PathBuf::from("/run/user/1000/custom.sock"));
        let loader = fresh_loader(Config::from_str("").expect("empty config parses"));

        let response = status(&engine, &driver_state, &loader, NONE_HELD, now());
        assert_eq!(response.socket_path, LossyPath::from(Path::new("/run/user/1000/custom.sock")));
    }
}
