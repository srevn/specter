//! `specter list` projection — a row a name, in the names' order: each of the operator's watches
//! the engine holds, and each block that is off.

use specter_core::{WatchName, millis};
use specter_engine::{Engine, ReactionAccount, WatchAccount};

use crate::ipc::protocol::{DisabledSource, ListResponse, ListRow, WireLastRun, WireReactionKind};
use crate::ipc::wire::WireTime;
use crate::loader::Loader;

use super::watches;

/// The rows of the operator's watches the engine holds ([`watches`]), a match among them, and of
/// the blocks that are off, each by whose word ([`Loader::disabled_source`]). The engine holds what
/// the loader wants, so no name is in both.
pub(crate) fn list(engine: &Engine, loader: &Loader) -> ListResponse {
    let blocks = loader.current_config().blocks();
    let off = blocks
        .iter()
        .filter_map(|(name, block)| Some(disabled_row(name, loader.disabled_source(block)?)));
    let mut rows: Vec<ListRow> = watches(engine).map(attached_row).chain(off).collect();
    rows.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    ListResponse { rows }
}

/// The row of a watch the engine holds. A dynamic watch runs nothing, so its fire columns stay
/// `None`, its `reaction` saying why; a watch that runs actions fills them from its runs.
fn attached_row(watch: WatchAccount<'_>) -> ListRow {
    let row = ListRow {
        name: watch.name().clone(),
        state: Some(watch.label()),
        anchor: Some(watch.anchor().into()),
        last_fired_at: None,
        last_run: None,
        fire_count: None,
        dedup_suppressed_count: None,
        settle_ms: Some(millis(watch.settle_spec().settle)),
        reaction: Some(WireReactionKind::Mint),
        disabled: None,
    };
    match watch.reaction() {
        ReactionAccount::Spawn { history, suppressed_count, .. } => ListRow {
            last_fired_at: history.last_fired_at.map(WireTime::from),
            last_run: history.last_run.map(WireLastRun::from),
            fire_count: Some(history.fire_count),
            dedup_suppressed_count: Some(suppressed_count),
            reaction: Some(WireReactionKind::Spawn),
            ..row
        },
        ReactionAccount::Mint { .. } => row,
    }
}

/// The row of a block that is off, by `source`'s word. The engine holds no watch of it, so every
/// field that is a watch's is `None`.
fn disabled_row(name: &WatchName, source: DisabledSource) -> ListRow {
    ListRow {
        name: name.clone(),
        state: None,
        anchor: None,
        last_fired_at: None,
        last_run: None,
        fire_count: None,
        dedup_suppressed_count: None,
        settle_ms: None,
        reaction: None,
        disabled: Some(source),
    }
}

#[cfg(test)]
mod tests {
    use super::list;
    use crate::ipc::protocol::{DisabledSource, WireLastRun, WireReactionKind};
    use crate::ipc::wire::WireTime;
    use crate::testkit::{
        attached, config_from_watches, fresh_loader, minted, ran, woken_over_its_baseline,
    };
    use specter_config::Config;
    use specter_core::EffectOutcome;
    use specter_core::testkit::watch_name;
    use specter_engine::Input;
    use specter_engine::testkit::Harness;
    use std::num::NonZeroU32;
    use std::str::FromStr;

    /// A row a name, in the names' order: a watch the engine holds says its state, and a block that
    /// is off by whose word, `disable`'s where the file holds it off as well.
    #[test]
    fn list_gives_a_row_a_name_in_the_names_order_on_or_off() {
        let mut loader = fresh_loader(config_from_watches(&[
            ("build", "/tmp/b", true),
            ("held", "/tmp/h", false),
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
            .map(|row| (&*row.name, row.state.is_some(), row.disabled))
            .collect();
        let (runtime, toml) = (Some(DisabledSource::Runtime), Some(DisabledSource::Toml));
        assert_eq!(
            rows,
            [
                ("build", true, None),
                ("held", false, toml),
                ("later", false, runtime),
                ("notes", true, None),
                ("twice", false, runtime),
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
        assert_eq!((row.fire_count, row.dedup_suppressed_count), (Some(0), Some(1)));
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

    /// Attached row carries every engine-derived field: state, fire counters (`Some(0)` for a
    /// never-fired watch) and settle ms.
    #[test]
    fn list_attached_row_carries_every_engine_field() {
        let config = config_from_watches(&[("only", "/tmp/foo", true)]);
        let harness = attached(&config);
        let response = list(harness.engine(), &fresh_loader(config));
        let row = &response.rows[0];

        assert_eq!(row.name, *"only");
        assert!(row.state.is_some(), "attached row carries state");
        assert_eq!(row.fire_count, Some(0), "a never-fired watch carries Some(0), not None");
        assert_eq!(row.dedup_suppressed_count, Some(0));
        assert!(row.settle_ms.is_some(), "attached row carries settle_ms");
        assert_eq!(
            row.reaction,
            Some(WireReactionKind::Spawn),
            "a static watch discriminates as spawn",
        );
        assert!(row.disabled.is_none(), "attached row's disabled is None");
    }

    /// A discovery template's row discriminates as `mint` and carries `None` fire stats — a template
    /// never fires, so there is no history whose counters could move; the `reaction` column
    /// attributes the n/a (distinguishing it from a non-attached row's `None`s).
    #[test]
    fn list_template_row_discriminates_mint_with_no_fire_stats() {
        let config = config_from_watches(&[("disc", "/srv/{a,b}/access.log", true)]);
        let harness = attached(&config);

        let response = list(harness.engine(), &fresh_loader(config));
        assert_eq!(response.rows.len(), 1);
        let row = &response.rows[0];
        assert_eq!(row.name, *"disc");
        assert_eq!(row.reaction, Some(WireReactionKind::Mint));
        assert_eq!(row.fire_count, None, "a template has no fire count");
        assert_eq!(row.dedup_suppressed_count, None);
        assert!(row.last_fired_at.is_none());
        assert!(row.state.is_some(), "the template row is attached");
    }

    /// A match has a row of its own, by its own name, beside its dynamic watch's: it runs, and that
    /// one mints.
    #[test]
    fn list_gives_a_match_a_row_beside_its_dynamic_watchs() {
        let harness = minted(["a"]);
        let response =
            list(harness.engine(), &fresh_loader(Config::from_str("").expect("empty config")));
        let rows: Vec<_> = response.rows.iter().map(|row| (&*row.name, row.reaction)).collect();
        let (mint, spawn) = (Some(WireReactionKind::Mint), Some(WireReactionKind::Spawn));
        assert_eq!(rows, [("disc", mint), ("disc@/srv/a", spawn)]);
    }
}
