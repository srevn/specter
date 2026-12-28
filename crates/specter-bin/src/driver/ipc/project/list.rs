//! `specter list` projection — a row a name, in the names' order: each of the operator's watches
//! the engine holds, and each block that is off.

use specter_core::{WatchName, WatchRequest, millis};
use specter_engine::{Engine, ReactionAccount, WatchAccount};

use crate::ipc::protocol::{DisabledSource, ListResponse, ListRow, WireLastRun};
use crate::ipc::wire::WireTime;
use crate::loader::Loader;

use super::{watch_kind, watches};

/// The rows of the operator's watches the engine holds ([`watches`]), a match among them, and of
/// the blocks that are off, each by whose word ([`Loader::disabled_source`]). The engine holds what
/// the loader wants, so no name is in both.
pub(crate) fn list(engine: &Engine, loader: &Loader) -> ListResponse {
    let blocks = loader.current_config().blocks();
    let off = blocks
        .values()
        .filter_map(|block| Some(disabled_row(&block.request, loader.disabled_source(block)?)));
    let mut rows: Vec<ListRow> = watches(engine).map(attached_row).chain(off).collect();
    rows.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    ListResponse { rows }
}

/// The row of a watch the engine holds. A dynamic watch runs nothing, so its fire columns stay
/// `None`, its kind saying why; a watch that runs actions fills them from its runs.
fn attached_row(watch: WatchAccount<'_>) -> ListRow {
    let row = ListRow {
        state: Some(watch.label()),
        anchor: Some(watch.anchor().into()),
        ..block_row(watch.name(), watch.request())
    };
    match watch.reaction() {
        ReactionAccount::Spawn { history, suppressed_count, .. } => ListRow {
            last_fired_at: history.last_fired_at.map(WireTime::from),
            last_run: history.last_run.map(WireLastRun::from),
            fire_count: Some(history.fire_count),
            suppressed_count: Some(suppressed_count),
            ..row
        },
        ReactionAccount::Discovery { .. } => row,
    }
}

/// The row of the block that asks for `request`, off by `disabled`'s word. The engine holds no watch
/// of it, so every field that is a watch's is `None`.
fn disabled_row(request: &WatchRequest, disabled: DisabledSource) -> ListRow {
    ListRow { disabled: Some(disabled), ..block_row(&request.name, request) }
}

/// What the row of the watch `name` says of the block that asks for `request`, and nothing else of
/// it.
fn block_row(name: &WatchName, request: &WatchRequest) -> ListRow {
    ListRow {
        name: name.clone(),
        watch_kind: watch_kind(name, request),
        state: None,
        disabled: None,
        path: request.target.to_string(),
        anchor: None,
        last_fired_at: None,
        last_run: None,
        fire_count: None,
        suppressed_count: None,
        settle_ms: millis(request.parameters.settle.settle),
    }
}

#[cfg(test)]
mod tests {
    use super::list;
    use crate::ipc::protocol::{DisabledSource, WireLastRun, WireWatchKind};
    use crate::ipc::wire::WireTime;
    use crate::testkit::{config_from_watches, fresh_loader, idle, ran, woken_over_its_baseline};
    use specter_config::Config;
    use specter_core::EffectOutcome;
    use specter_core::testkit::watch_name;
    use specter_engine::Input;
    use specter_engine::testkit::Harness;
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::str::FromStr;

    /// A row a name, in the names' order, each by its block's path and kind: a watch the engine holds
    /// says its state, and a block that is off by whose word, `disable`'s where the file holds it
    /// off as well.
    #[test]
    fn list_gives_a_row_a_name_in_the_names_order_on_or_off() {
        let mut loader = fresh_loader(config_from_watches(&[
            ("build", "/tmp/b", true),
            ("held", "/tmp/h/*", false),
            ("later", "/tmp/l", true),
            ("notes", "/tmp/n", true),
            ("twice", "/tmp/t", false),
        ]));
        for name in ["later", "twice"] {
            loader.disable(watch_name(name));
        }
        let mut harness = Harness::new([]);
        harness.step(Input::Watches(loader.wanted()));

        let response = list(harness.engine(), &loader);

        let rows: Vec<_> = response
            .rows
            .iter()
            .map(|row| {
                let on = row.state.is_some() && row.anchor.is_some() && row.fire_count.is_some();
                (&*row.name, row.watch_kind, &*row.path, on, row.disabled)
            })
            .collect();
        let (runtime, toml) = (Some(DisabledSource::Runtime), Some(DisabledSource::Toml));
        let (path, pattern) = (WireWatchKind::Static, WireWatchKind::Dynamic);
        assert_eq!(
            rows,
            [
                ("build", path, "/tmp/b", true, None),
                ("held", pattern, "/tmp/h/*", false, toml),
                ("later", path, "/tmp/l", false, runtime),
                ("notes", path, "/tmp/n", true, None),
                ("twice", path, "/tmp/t", false, runtime),
            ],
        );
    }

    /// A burst a change woke that settled on the baseline is counted suppressed on the watch's row,
    /// from its watch's count.
    #[test]
    fn list_counts_a_woken_burst_that_ran_nothing_suppressed() {
        let (harness, config) = woken_over_its_baseline();
        let response = list(harness.engine(), &fresh_loader(config));
        let row = &response.rows[0];
        assert_eq!((row.fire_count, row.suppressed_count), (Some(0), Some(1)));
    }

    /// A watch whose run ended carries on its row when it fired and when the run ended, on the wall
    /// clock, and how: here all its commands exited Ok.
    #[test]
    fn list_row_says_how_the_last_run_ended() {
        let (harness, config, fired) = ran(EffectOutcome::Ok);
        let response = list(harness.engine(), &fresh_loader(config));
        let at = WireTime::from(harness.moment().wall);
        let ended = WireLastRun { at, commands: NonZeroU32::MIN, failures: None };
        let row = &response.rows[0];
        assert_eq!(row.last_fired_at, Some(WireTime::from(fired)));
        assert_eq!(row.last_run, Some(ended));
    }

    /// A match has a row of its own beside its dynamic watch's, by the path and the `settle` of the
    /// one block they share, and each by its own anchor. The dynamic watch runs nothing, so it counts
    /// no fire, where a match that never fired counts none yet.
    #[test]
    fn list_tells_a_match_by_its_dynamic_watchs_block() {
        let config = Config::from_str(
            r#"
[[watch]]
name    = "logs"
path    = "/var/*/logs"
settle  = "700ms"
actions = [{ exec = ["true"] }]
"#,
        )
        .expect("a dynamic watch's config");
        let harness = idle(&config, ["/var/a/logs/"]);

        let response = list(harness.engine(), &fresh_loader(config));

        let rows: Vec<_> = response
            .rows
            .iter()
            .map(|row| {
                assert_eq!((&*row.path, row.settle_ms), ("/var/*/logs", 700), "{}", row.name);
                let anchor = row.anchor.as_deref().expect("a watch that is on");
                (&*row.name, row.watch_kind, anchor, row.fire_count, row.suppressed_count)
            })
            .collect();
        assert_eq!(
            rows,
            [
                ("logs", WireWatchKind::Dynamic, Path::new("/var"), None, None),
                (
                    "logs@/var/a/logs",
                    WireWatchKind::Match,
                    Path::new("/var/a/logs"),
                    Some(0),
                    Some(0),
                ),
            ],
        );
    }
}
