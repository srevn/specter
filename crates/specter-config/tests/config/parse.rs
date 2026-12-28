//! Integration tests: parse + validate against TOML fixtures.

use super::{load, lowered, validation_errors};
use specter_config::{Config, ConfigError, IssueKind, LogConfig, LogLevel};
use specter_core::testkit::exec;
use specter_core::{
    Action, ClassSet, EffectScope, ExecAction, GlobPattern, MultiStage, SubtreeScan,
};
use std::num::NonZeroU32;
use std::str::FromStr;
use std::time::Duration;

#[test]
fn minimal_fixture_round_trips() {
    let config = load("minimal.toml").unwrap();
    assert!(config.watches().iter().map(|request| &*request.name).eq(["build"]));
}

#[test]
fn full_fixture_round_trips_every_field() {
    let config = load("full.toml").unwrap();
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
    let config = load("three-watches.toml").unwrap();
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
    let config = load("unicode-name.toml").unwrap();
    assert!(config.watches().iter().map(|request| &*request.name).eq(["build-🚀"]));
}

#[test]
fn invalid_glob_fixture_yields_validate_error() {
    let error = load("invalid-glob.toml").unwrap_err();
    let errors = validation_errors(error);
    assert!(errors.iter().any(|e| e.kind == IssueKind::InvalidGlob));
}

#[test]
fn unknown_placeholder_fixture_yields_validate_error() {
    let error = load("unknown-placeholder.toml").unwrap_err();
    let errors = validation_errors(error);
    assert!(errors.iter().any(|e| e.kind == IssueKind::UnknownPlaceholder));
}

#[test]
fn unknown_field_fixture_yields_parse_error() {
    let error = load("unknown-field.toml").unwrap_err();
    assert!(matches!(error, ConfigError::Parse { .. }));
}

#[test]
fn duplicate_name_fixture_yields_validate_error() {
    let error = load("duplicate-name.toml").unwrap_err();
    let errors = validation_errors(error);
    assert!(errors.iter().any(|e| e.kind == IssueKind::DuplicateName));
}

#[test]
fn all_defaults_fixture_applies_documented_defaults() {
    let config = load("all-defaults.toml").unwrap();
    let request = config.watches().get("minimal").expect("the fixture enables `minimal`");
    assert_eq!(request.scan, SubtreeScan::builder().build());
    assert_eq!(request.parameters.spawn.scope, EffectScope::SubtreeRoot);
    assert_eq!(request.parameters.settle.settle, Duration::from_millis(200));
    assert_eq!(request.parameters.settle.max_settle, Duration::from_hours(1));
    assert_eq!(request.events, ClassSet::DEFAULT_SUBTREE_ROOT);
}

/// `enabled` is a `bool` in `RawWatch`; toml's standard type-check rejects non-bool values at parse
/// time, so the most common typo (quoting the bool by reflex) surfaces as a parse error rather than
/// a validation issue.
#[test]
fn enabled_string_value_yields_parse_error() {
    let toml = "[[watch]]\nname = \"a\"\npath = \"/\"\n\
                actions = [{ exec = [\"echo\"] }]\nenabled = \"true\"";
    let error = Config::from_str(toml).unwrap_err();
    assert!(matches!(error, ConfigError::Parse { .. }), "got {error:?}");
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

/// Zero-duration timeouts (`"0s"`, `"0ms"`) are a near-certain typo — the SIGTERM would fire before
/// the child can make progress. Surface as [`IssueKind::TimeoutZero`] rather than silently parsing.
#[test]
fn exec_zero_timeout_is_validation_error() {
    let toml = "[[watch]]\nname = \"t\"\npath = \"/\"\n\
                actions = [{ exec = [\"echo\"], timeout = \"0s\" }]";
    let error = Config::from_str(toml).unwrap_err();
    let errors = validation_errors(error);
    assert!(errors.iter().any(|e| e.kind == IssueKind::TimeoutZero), "got {errors:?}");
}

/// Malformed env-var name (`1HOME`) surfaces as a validation issue rather than panicking. The
/// template layer's `InvalidEnvName` is collapsed onto [`IssueKind::UnknownPlaceholder`] so
/// operator-facing output stays consistent across both namespaces; the detail message carries the
/// specific cause.
#[test]
fn exec_env_invalid_name_yields_validation_error() {
    let toml = "[[watch]]\nname = \"e\"\npath = \"/\"\n\
                actions = [{ exec = [\"echo\", \"${env.1HOME}\"] }]";
    let error = Config::from_str(toml).unwrap_err();
    let errors = validation_errors(error);
    assert!(
        errors
            .iter()
            .any(|e| e.kind == IssueKind::UnknownPlaceholder && e.detail.contains("1HOME")),
        "got {errors:?}",
    );
}

// ----- Conditional actions (`when` / `then` / `else`) -----

/// `when` without `then` is rejected at the variant-completeness gate as
/// [`IssueKind::ConditionalIncomplete`]. Operators get a single, clear "you wrote half a conditional"
/// error.
#[test]
fn conditional_when_without_then_is_rejected() {
    let toml = "[[watch]]\nname = \"c\"\npath = \"/\"\n\
                actions = [{ when = { exec = [\"check\"] } }]";
    let error = Config::from_str(toml).unwrap_err();
    let errors = validation_errors(error);
    assert!(errors.iter().any(|e| e.kind == IssueKind::ConditionalIncomplete), "got {errors:?}");
}

/// `then` without `when` is the symmetric case — also flagged as
/// [`IssueKind::ConditionalIncomplete`].
#[test]
fn conditional_then_without_when_is_rejected() {
    let toml = "[[watch]]\nname = \"c\"\npath = \"/\"\n\
                actions = [{ then = [{ exec = [\"y\"] }] }]";
    let error = Config::from_str(toml).unwrap_err();
    let errors = validation_errors(error);
    assert!(errors.iter().any(|e| e.kind == IssueKind::ConditionalIncomplete), "got {errors:?}");
}

/// Conditional with empty `then` and no `else` (or empty `else`) is pointless — the predicate would
/// have no observable effect. Rejected as [`IssueKind::EmptyConditional`].
#[test]
fn conditional_empty_then_and_no_else_is_rejected() {
    let toml = "[[watch]]\nname = \"c\"\npath = \"/\"\n\
                actions = [{ when = { exec = [\"check\"] }, then = [] }]";
    let error = Config::from_str(toml).unwrap_err();
    let errors = validation_errors(error);
    assert!(errors.iter().any(|e| e.kind == IssueKind::EmptyConditional), "got {errors:?}");
}

/// Conditional with both `exec` and `when` set is ambiguous — flagged as
/// [`IssueKind::ActionAmbiguousVariant`]. The exactly-one-variant rule applies across exec / pipe /
/// conditional uniformly.
#[test]
fn exec_and_conditional_together_is_rejected() {
    let toml = "[[watch]]\nname = \"c\"\npath = \"/\"\n\
                actions = [\n\
                  { exec = [\"a\"], when = { exec = [\"b\"] }, then = [{ exec = [\"c\"] }] },\n\
                ]";
    let error = Config::from_str(toml).unwrap_err();
    let errors = validation_errors(error);
    assert!(errors.iter().any(|e| e.kind == IssueKind::ActionAmbiguousVariant), "got {errors:?}");
}

/// Top-level `timeout` on a conditional action is rejected — the predicate carries its own per-step
/// timeout inside the nested `RawExec`. Operators sometimes try `timeout` at the outer scope; the
/// validator catches it as [`IssueKind::TimeoutNotApplicable`].
#[test]
fn conditional_top_level_timeout_is_rejected() {
    let toml = "[[watch]]\nname = \"c\"\npath = \"/\"\n\
                actions = [\n\
                  { when = { exec = [\"check\"] }, \
                    then = [{ exec = [\"y\"] }], timeout = \"5s\" },\n\
                ]";
    let error = Config::from_str(toml).unwrap_err();
    let errors = validation_errors(error);
    assert!(errors.iter().any(|e| e.kind == IssueKind::TimeoutNotApplicable), "got {errors:?}");
}

/// An action that sets no variant is rejected as [`IssueKind::ActionMissingVariant`], and as that
/// alone where it sets a top-level `timeout`: the timeout has no variant to be misplaced on.
#[test]
fn action_without_variant_is_rejected() {
    let toml = "[[watch]]\nname = \"c\"\npath = \"/\"\n\
                actions = [{ timeout = \"5s\" }]";
    let error = Config::from_str(toml).unwrap_err();
    let kinds: Vec<_> = validation_errors(error).iter().map(|e| e.kind).collect();
    assert_eq!(kinds, [IssueKind::ActionMissingVariant]);
}

/// Empty pipe is rejected as `IssueKind::EmptyPipe`.
#[test]
fn pipe_empty_rejected() {
    let toml = "[[watch]]\nname = \"p\"\npath = \"/data\"\n\
                actions = [{ pipe = [] }]";
    let error = Config::from_str(toml).unwrap_err();
    let errors = validation_errors(error);
    assert!(
        errors.iter().any(|e| e.kind == IssueKind::EmptyPipe),
        "expected EmptyPipe; got {errors:?}",
    );
}

/// Single-stage pipe is rejected as `IssueKind::SingleStagePipe` — degenerate, the operator should
/// use top-level `exec` directly.
#[test]
fn pipe_single_stage_rejected() {
    let toml = "[[watch]]\nname = \"p\"\npath = \"/data\"\n\
                actions = [{ pipe = [{ exec = [\"solo\"] }] }]";
    let error = Config::from_str(toml).unwrap_err();
    let errors = validation_errors(error);
    assert!(
        errors.iter().any(|e| e.kind == IssueKind::SingleStagePipe),
        "expected SingleStagePipe; got {errors:?}",
    );
}

/// Top-level `timeout` on a pipe action is rejected — pipe stages each set their own `timeout` on
/// the nested `RawExec`.
#[test]
fn pipe_top_level_timeout_rejected() {
    let toml = "[[watch]]\nname = \"p\"\npath = \"/data\"\n\
                actions = [\n\
                  { pipe = [\n\
                    { exec = [\"a\"] },\n\
                    { exec = [\"b\"] },\n\
                  ], timeout = \"5s\" },\n\
                ]";
    let error = Config::from_str(toml).unwrap_err();
    let errors = validation_errors(error);
    assert!(
        errors.iter().any(|e| e.kind == IssueKind::TimeoutNotApplicable),
        "expected TimeoutNotApplicable; got {errors:?}",
    );
}

/// `exec` and `pipe` set simultaneously is rejected as `IssueKind::ActionAmbiguousVariant`.
#[test]
fn pipe_with_exec_simultaneously_rejected() {
    let toml = "[[watch]]\nname = \"p\"\npath = \"/data\"\n\
                actions = [\n\
                  { exec = [\"a\"], pipe = [\n\
                    { exec = [\"b\"] },\n\
                    { exec = [\"c\"] },\n\
                  ] },\n\
                ]";
    let error = Config::from_str(toml).unwrap_err();
    let errors = validation_errors(error);
    assert!(
        errors.iter().any(|e| e.kind == IssueKind::ActionAmbiguousVariant),
        "expected ActionAmbiguousVariant; got {errors:?}",
    );
}

/// An empty `exec` argv inside a pipe stage surfaces as `IssueKind::EmptyArgv` with a path label
/// that locates the offending stage. The structural pipe check (>=2 stages) still passes — the
/// per-stage validation catches the empty argv.
#[test]
fn pipe_stage_with_empty_argv_rejected() {
    let toml = "[[watch]]\nname = \"p\"\npath = \"/data\"\n\
                actions = [\n\
                  { pipe = [\n\
                    { exec = [\"a\"] },\n\
                    { exec = [] },\n\
                  ] },\n\
                ]";
    let error = Config::from_str(toml).unwrap_err();
    let errors = validation_errors(error);
    assert!(
        errors.iter().any(|e| e.kind == IssueKind::EmptyArgv),
        "expected EmptyArgv on stage 1; got {errors:?}",
    );
}
