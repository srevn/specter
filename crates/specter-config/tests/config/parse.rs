//! What a config that is taken is read into.

use super::{load, lowered};
use specter_config::{Config, LogConfig, LogLevel};
use specter_core::testkit::exec;
use specter_core::{
    Action, ClassSet, EffectScope, ExecAction, GlobPattern, MultiStage, SubtreeScan,
};
use std::num::NonZeroU32;
use std::str::FromStr;
use std::time::Duration;

#[test]
fn minimal_fixture_round_trips() {
    let config = load("minimal.toml");
    assert!(config.watches().iter().map(|request| &*request.name).eq(["build"]));
}

#[test]
fn full_fixture_round_trips_every_field() {
    let config = load("full.toml");
    assert_eq!(
        config.log,
        LogConfig { level: LogLevel::Debug, path: Some("/var/log/specter.log".into()) },
    );
    assert_eq!(config.watches().len(), 1);
    let request = config.watches().get("build").expect("the fixture enables `build`");
    assert_eq!(request.parameters.spawn.scope, EffectScope::SubtreeRoot);
    assert_eq!(request.parameters.settle.settle, Duration::from_millis(500));
    assert_eq!(request.parameters.settle.max_settle, Duration::from_secs(30));
    let glob = |source| GlobPattern::compile(source).expect("fixture glob compiles");
    assert_eq!(
        request.scan,
        SubtreeScan::builder()
            .pattern(glob("**/*.{c,h,rs}"))
            .excludes([glob("target/**"), glob("**/node_modules/**")])
            .max_depth(NonZeroU32::new(5))
            .build()
    );
    assert_eq!(request.events, ClassSet::STRUCTURE | ClassSet::CONTENT);
    let make = ExecAction {
        timeout: Duration::from_mins(2),
        ..exec(["make", "--input=${specter.path}", "${specter.created}"])
    };
    assert_eq!(request.parameters.spawn.actions[..], [Action::Exec(make)]);
}

/// The file `make install-config` seeds loads as it ships.
#[test]
fn the_example_config_loads() {
    let config = Config::from_str(include_str!("../../../../etc/specter.example.toml")).unwrap();
    assert!(config.watches().iter().map(|request| &*request.name).eq(["example"]));
}

/// The file writes `build`, `lint`, `fmt`; the set holds them in the names' order.
#[test]
fn three_watches_are_held_in_the_names_order() {
    let config = load("three-watches.toml");
    assert!(
        config.watches().iter().map(|request| &*request.name).eq(["build", "fmt", "lint"]),
        "{config:?}",
    );
    let request = |name: &str| config.watches().get(name).expect("the fixture enables each");
    assert_eq!(request("fmt").parameters.spawn.scope, EffectScope::PerStableFile);
    assert_eq!(request("build").events, ClassSet::DEFAULT_SUBTREE_ROOT);
    assert_eq!(request("lint").events, ClassSet::DEFAULT_SUBTREE_ROOT);
    assert_eq!(request("fmt").events, ClassSet::DEFAULT_PER_FILE);
}

#[test]
fn unicode_name_preserved_byte_equal() {
    let config = load("unicode-name.toml");
    assert!(config.watches().iter().map(|request| &*request.name).eq(["build-🚀"]));
}

#[test]
fn all_defaults_fixture_applies_documented_defaults() {
    let config = load("all-defaults.toml");
    let request = config.watches().get("minimal").expect("the fixture enables `minimal`");
    assert_eq!(request.scan, SubtreeScan::builder().build());
    assert_eq!(request.parameters.spawn.scope, EffectScope::SubtreeRoot);
    assert_eq!(request.parameters.settle.settle, Duration::from_millis(200));
    assert_eq!(request.parameters.settle.max_settle, Duration::from_hours(1));
    assert_eq!(request.events, ClassSet::DEFAULT_SUBTREE_ROOT);
}

/// A block's `actions` are read as the file has them: each argument in its own text; each `timeout`
/// its `exec`'s own, a pipe's stage's and a `when`'s too, and four of the block's `max_settle` where
/// one sets none; and no `else` as an `else` of nothing.
#[test]
fn actions_are_read_as_the_file_has_them() {
    let half = Duration::from_millis(500);
    let due = |argv: &[&str], timeout| ExecAction { timeout, ..exec(argv) };
    let run = |argv: &[&str]| Action::Exec(due(argv, Duration::from_secs(8)));
    let when = |timeout, then: &[Action], otherwise: &[Action]| Action::Conditional {
        when: due(&["p"], timeout),
        then: then.into(),
        otherwise: otherwise.into(),
    };
    let default = Duration::from_secs(8);
    let pipe = MultiStage::new(vec![due(&["grep", "x"], half), due(&["sort"], default)]);
    for (toml, actions) in [
        (
            r#"[{ exec = ["a", "$$", "${env.HOME:-/tmp}"] }, { exec = ["b"], timeout = "500ms" }]"#,
            vec![run(&["a", "$$", "${env.HOME:-/tmp}"]), Action::Exec(due(&["b"], half))],
        ),
        (
            r#"[{ pipe = [{ exec = ["grep", "x"], timeout = "500ms" }, { exec = ["sort"] }] }]"#,
            vec![Action::Pipe(pipe.expect("two stages"))],
        ),
        (
            r#"[{ when = { exec = ["p"], timeout = "500ms" }, then = [{ exec = ["t"] }] }]"#,
            vec![when(half, &[run(&["t"])], &[])],
        ),
        (
            r#"[{ when = { exec = ["p"] }, then = [{ exec = ["t"] }], else = [] }]"#,
            vec![when(default, &[run(&["t"])], &[])],
        ),
        (
            r#"[{ when = { exec = ["p"] }, then = [], else = [{ exec = ["e"] }] }]"#,
            vec![when(default, &[], &[run(&["e"])])],
        ),
        (
            r#"[{ when = { exec = ["p"] }, then = [
                { when = { exec = ["p"] }, then = [{ exec = ["t"] }] },
            ] }]"#,
            vec![when(default, &[when(default, &[run(&["t"])], &[])], &[])],
        ),
    ] {
        let block = format!("name = \"w\"\npath = \"/\"\nmax_settle = \"2s\"\nactions = {toml}\n");
        let request = lowered(&format!("[[watch]]\n{block}"));
        assert_eq!(request.parameters.spawn.actions[..], actions[..], "{toml}");
    }
}
