//! The validated config: `[log]` and each `[[watch]]`, read off the file a key at a time, each value
//! refused where it is written, and each watch lowered to the request the engine attaches.

use crate::duration::{self, DisplayDuration};
use crate::value::{Refusal, Table, Value, read_text};
use clap::ValueEnum as _;
use specter_core::{
    Action, ArgTemplate, AttachPath, ClassSet, ConfigRefusal, EffectScope, ExecAction, GlobPattern,
    MultiStage, PatternSpec, SettleSpec, SpawnSpec, SubtreeScan, WatchParameters, WatchRequest,
    WatchSet, WatchTarget,
};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

/// Default debounce window when `[[watch]] settle` is omitted.
const DEFAULT_SETTLE: Duration = Duration::from_millis(200);
/// Default forced-fire deadline when `[[watch]] max_settle` is omitted, unless four `settle` are
/// longer ([`validate_settle`]) — if the tree stays active for an hour, the user's workflow is
/// outside Specter's scope; manual triggering is the better answer.
const DEFAULT_MAX_SETTLE: Duration = Duration::from_hours(1);
/// Lower bound on `max_settle` relative to `settle`. Catches the swap typo (`settle = "1h"`,
/// `max_settle = "200ms"`) and the semantic nonsense of `max_settle ≤ settle` (a single settle round
/// would already exceed it).
const MAX_SETTLE_FLOOR_FACTOR: u32 = 4;
/// An `exec` that sets no `timeout` is stopped this many of its watch's `max_settle` after it starts.
const DEFAULT_TIMEOUT_FACTOR: u32 = 4;

/// What a config file says: its `[log]` block, and each `[[watch]]` by its name.
///
/// A block is among the watches the file enables ([`Self::watches`]) or the names it holds off
/// ([`Self::disabled`]), as its `enabled` says. A file's text alone makes a `Config`, and the text
/// names each block once, so no name is in both.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Config {
    pub log: LogConfig,
    watches: WatchSet,
    disabled: BTreeSet<Arc<str>>,
}

/// What the file's `[log]` says of the daemon's log, a key it leaves out at its default. The command
/// line's words stand over it ([`LogArgs::unwrap_or`](crate::LogArgs::unwrap_or)).
#[derive(Debug, Default, Clone, Eq, PartialEq)]
pub struct LogConfig {
    pub level: LogLevel,
    /// The file the log goes to, absolute; none, to stderr.
    pub path: Option<PathBuf>,
}

/// The finest line the log takes. The file's word and `--log-level`'s are read alike, by clap's
/// derive and in any case.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default, clap::ValueEnum)]
pub enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    #[value(alias = "warning")]
    Warn,
    Error,
}

impl Config {
    /// Each `[[watch]]` the file enables, as the request it makes, its path as the file writes it.
    #[must_use]
    pub const fn watches(&self) -> &WatchSet {
        &self.watches
    }

    /// The name of each `[[watch]]` the file holds off (`enabled = false`).
    #[must_use]
    pub const fn disabled(&self) -> &BTreeSet<Arc<str>> {
        &self.disabled
    }

    /// Whether the file holds a `[[watch]]` named `name`, enabled or held off.
    #[must_use]
    pub fn holds(&self, name: &str) -> bool {
        self.watches.get(name).is_some() || self.disabled.contains(name)
    }

    /// How many of the watches the file enables are dynamic.
    #[must_use]
    pub fn dynamic_count(&self) -> usize {
        self.watches
            .iter()
            .filter(|request| matches!(request.target, WatchTarget::Pattern(_)))
            .count()
    }
}

impl FromStr for Config {
    /// Each thing the text is refused for, at its line and in the text's order: one at least. A text
    /// that is no TOML is refused for the first thing toml meets, alone.
    type Err = Vec<ConfigRefusal>;

    fn from_str(text: &str) -> Result<Self, Vec<ConfigRefusal>> {
        read_text(text, validate)
    }
}

/// A `[[watch]]` as the file has it. One held off is read whole all the same, so a typo is refused
/// at the load and not where the block is enabled again.
struct WatchBlock {
    enabled: bool,
    request: WatchRequest,
}

fn validate(config: &mut Table<'_>) -> Result<Config, Refusal> {
    let log = config.read("log", |log| log.read_table(validate_log));
    let watches = config.read("watch", validate_watches);

    let (on, off): (Vec<_>, Vec<_>) =
        watches?.unwrap_or_default().into_iter().partition(|block| block.enabled);
    Ok(Config {
        log: log?.unwrap_or_default(),
        watches: on.into_iter().map(|block| Arc::new(block.request)).collect(),
        disabled: off.into_iter().map(|block| block.request.name).collect(),
    })
}

fn validate_log(log: &mut Table<'_>) -> Result<LogConfig, Refusal> {
    let level = log.read("level", validate_level);
    let path = log.read("path", validate_log_path);
    Ok(LogConfig { level: level?.unwrap_or_default(), path: path? })
}

fn validate_level(level: Value<'_>) -> Result<LogLevel, Refusal> {
    LogLevel::from_str(level.text(), true)
        .or_else(|_| level.refuse("must be `trace`, `debug`, `info`, `warn` or `error`"))
}

fn validate_log_path(path: Value<'_>) -> Result<PathBuf, Refusal> {
    refuse_relative(path.require_text()?.into()).or_else(|why| path.refuse(why))
}

/// `path`, refused where it is relative: it would lead from the directory the daemon starts in, which
/// is its supervisor's to pick.
pub(crate) fn refuse_relative(path: PathBuf) -> Result<PathBuf, &'static str> {
    if path.is_absolute() { Ok(path) } else { Err("must be absolute") }
}

fn validate_watches(watches: Value<'_>) -> Result<Vec<WatchBlock>, Refusal> {
    let mut names = BTreeMap::new();
    let blocks = watches.read_items("a `[[watch]]`", |block| {
        block.read_table(|block| validate_watch(block, &mut names))
    })?;
    match blocks {
        Some(blocks) => Ok(blocks),
        None => watches.refuse("must be a block of its own, under `[[watch]]`"),
    }
}

/// One block. `names` holds the name of each before it, one refused for another key among them.
fn validate_watch<'t>(
    block: &mut Table<'t>, names: &mut BTreeMap<&'t str, Value<'t>>,
) -> Result<WatchBlock, Refusal> {
    let name = block.require("name", |name| validate_name(name, names));
    let target = block.require("path", validate_target);
    let settle = validate_settle(block);
    // Four of the `max_settle` the watch resolves to, an omitted one's floor with it. Where that is
    // refused the actions are read all the same, over the default, for their own refusals.
    let default_timeout = settle
        .map_or(DEFAULT_MAX_SETTLE, |settle| settle.max_settle)
        .saturating_mul(DEFAULT_TIMEOUT_FACTOR);
    let actions = block.require("actions", |actions| {
        let listed = validate_actions(actions, default_timeout)?;
        if listed.is_empty() {
            return actions.refuse("must hold one action at least");
        }
        Ok(listed)
    });
    let enabled = block.read("enabled", validate_flag);
    let scope = block.read("scope", validate_scope);
    let events = block.read("events", validate_events);
    let scan = validate_scan(block);

    let scope = scope?.unwrap_or_default();
    let events = events?.unwrap_or(match scope {
        EffectScope::SubtreeRoot => ClassSet::DEFAULT_SUBTREE_ROOT,
        EffectScope::PerStableFile => ClassSet::DEFAULT_PER_FILE,
    });
    let spawn = SpawnSpec { actions: actions?, scope };
    let parameters = WatchParameters { settle: settle?, spawn };
    let request = WatchRequest { name: name?, target: target?, scan: scan?, events, parameters };
    Ok(WatchBlock { enabled: enabled?.unwrap_or(true), request })
}

/// A watch's name, by one rule whatever its path's kind, and taken from then on.
fn validate_name<'t>(
    name: Value<'t>, names: &mut BTreeMap<&'t str, Value<'t>>,
) -> Result<Arc<str>, Refusal> {
    let text = name.require_text()?;
    if text.contains('@') {
        return name.refuse(
            "must not contain `@`: a dynamic watch names each of its matches `<watch>@<path>`",
        );
    }
    match names.entry(text) {
        Entry::Occupied(first) => {
            name.refuse(format_args!("is taken at line {}", first.get().line()))
        }
        Entry::Vacant(vacant) => {
            vacant.insert(name);
            Ok(text.into())
        }
    }
}

/// A watch's target: a glob character (`*?[{`) in its `path` makes it a pattern, and then only the
/// pattern's grammar reads it.
fn validate_target(path: Value<'_>) -> Result<WatchTarget, Refusal> {
    let text = path.require_text()?;
    if PatternSpec::is_dynamic(text) {
        PatternSpec::parse(text).map(WatchTarget::Pattern).or_else(|error| path.refuse(error))
    } else {
        AttachPath::parse(text).map(WatchTarget::Path).or_else(|error| path.refuse(error))
    }
}

/// What a watch's bursts are timed by. An omitted `max_settle` is [`DEFAULT_MAX_SETTLE`], or four
/// `settle` where that is longer: every watch that loads meets the floor a written one is held to.
/// It has no ceiling: one no change outlasts, as `999999h`, is how a config says never.
fn validate_settle(block: &mut Table<'_>) -> Result<SettleSpec, Refusal> {
    let settle =
        block.read("settle", validate_duration).map(|settle| settle.unwrap_or(DEFAULT_SETTLE));
    // A `settle` that is refused sets no floor: there is none to know.
    let floor = settle.map(|settle| settle.saturating_mul(MAX_SETTLE_FLOOR_FACTOR));
    let max_settle =
        block.read("max_settle", |max_settle| match (validate_duration(max_settle)?, floor) {
            (duration, Ok(floor)) if duration < floor => max_settle.refuse(format_args!(
                "must be at least {}, four times its settle",
                DisplayDuration(floor),
            )),
            (duration, _) => Ok(duration),
        });
    let max_settle = max_settle?.unwrap_or(DEFAULT_MAX_SETTLE.max(floor?));
    Ok(SettleSpec { settle: settle?, max_settle })
}

/// A duration longer than none: a `settle` of zero waits for nothing, and a `timeout` of zero stops
/// a command before it has begun.
fn validate_duration(duration: Value<'_>) -> Result<Duration, Refusal> {
    match duration::parse(duration.text()) {
        Ok(Duration::ZERO) => duration.refuse("must be longer than 0"),
        Ok(duration) => Ok(duration),
        Err(why) => duration.refuse(why),
    }
}

fn validate_flag(flag: Value<'_>) -> Result<bool, Refusal> {
    match flag.as_bool() {
        Some(flag) => Ok(flag),
        None => flag.refuse("must be `true` or `false`, unquoted"),
    }
}

/// The actions a block, a `then` or an `else` lists, none among them: whether that is right is their
/// owner's to say.
fn validate_actions(
    actions: Value<'_>, default_timeout: Duration,
) -> Result<Arc<[Action]>, Refusal> {
    let listed = actions.read_items("an action", |action| {
        action.read_table(|action| validate_action(action, default_timeout))
    })?;
    match listed {
        Some(listed) => Ok(listed.into()),
        None => actions.refuse("must be a list of tables: `[{ … }]`, or a `[[…]]` for each"),
    }
}

/// One action: an `exec`, a `pipe`, or a `when` with its `then`. Each key is read whatever stands
/// beside it, so what is wrong inside one is told with what is wrong of the action; and a branch as
/// deep as the file nests it, which toml bounds.
fn validate_action(action: &mut Table<'_>, default_timeout: Duration) -> Result<Action, Refusal> {
    let exec = action.get("exec").map(validate_argv);
    let timeout = action.read("timeout", |timeout| match exec {
        Some(_) => validate_duration(timeout),
        None => timeout
            .refuse("must stand beside an `exec`: a `when` and a pipe's stage each set their own"),
    });
    let pipe = action.get("pipe").map(|pipe| validate_pipe(pipe, default_timeout));
    let when =
        action.get("when").map(|when| when.read_table(|when| validate_exec(when, default_timeout)));
    let then = action.get("then").map(|then| validate_actions(then, default_timeout));
    let otherwise =
        action.get("else").map(|otherwise| validate_actions(otherwise, default_timeout));

    match (exec, pipe, when, then, otherwise) {
        (Some(argv), None, None, None, None) => {
            let timeout = timeout?.unwrap_or(default_timeout);
            Ok(Action::Exec(ExecAction { argv: argv?, timeout }))
        }
        (None, Some(pipe), None, None, None) => pipe.map(Action::Pipe),
        (None, None, Some(when), Some(then), otherwise) => {
            let (then, otherwise) = (then?, otherwise.transpose()?.unwrap_or_default());
            // An empty `then` beside an `else` is a predicate turned over.
            if then.is_empty() && otherwise.is_empty() {
                return action.refuse("must run something: neither its `then` nor its `else` does");
            }
            Ok(Action::Conditional { when: when?, then, otherwise })
        }
        (None, None, None, None, None) => {
            action.refuse("must set `exec`, `pipe`, or `when` and `then`")
        }
        (None, None, ..) => action.refuse("must set both `when` and `then`"),
        _ => action.refuse("must set one alone of `exec`, `pipe`, and `when` with `then`"),
    }
}

/// A pipe's stages. Too few are refused once each is valid, by the type's own rule: one alone that
/// is itself refused is told of that first.
fn validate_pipe(pipe: Value<'_>, default_timeout: Duration) -> Result<MultiStage, Refusal> {
    let stages = pipe.read_items("a stage", |stage| {
        stage.read_table(|stage| validate_exec(stage, default_timeout))
    })?;
    match stages.and_then(MultiStage::new) {
        Some(stages) => Ok(stages),
        None => pipe.refuse("must be a list of two stages at least: one alone is an `exec`"),
    }
}

/// The process a `when` or a pipe's stage sets, and what it is stopped after.
fn validate_exec(table: &mut Table<'_>, default_timeout: Duration) -> Result<ExecAction, Refusal> {
    let argv = table.require("exec", validate_argv);
    let timeout = table.read("timeout", validate_duration);
    Ok(ExecAction { argv: argv?, timeout: timeout?.unwrap_or(default_timeout) })
}

fn validate_argv(exec: Value<'_>) -> Result<Arc<[ArgTemplate]>, Refusal> {
    match exec.read_items("an argument", validate_argument)? {
        Some(argv) if !argv.is_empty() => Ok(argv.into()),
        _ => exec.refuse("must be a list of one argument at least"),
    }
}

fn validate_argument(argument: Value<'_>) -> Result<ArgTemplate, Refusal> {
    ArgTemplate::parse(argument.require_text()?).or_else(|error| argument.refuse(error))
}

/// What a watch reads below its anchor, whatever its path's kind.
fn validate_scan(block: &mut Table<'_>) -> Result<SubtreeScan, Refusal> {
    let pattern = block.read("pattern", validate_glob);
    let exclude = block.read("exclude", validate_globs);
    let hidden = block.read("hidden", validate_flag);
    let max_depth = validate_depth(block);

    let mut scan = SubtreeScan::builder()
        .excludes(exclude?.unwrap_or_default())
        .hidden(hidden?.unwrap_or_default())
        .max_depth(max_depth?);
    if let Some(pattern) = pattern? {
        scan = scan.pattern(pattern);
    }
    Ok(scan.build())
}

fn validate_globs(globs: Value<'_>) -> Result<Vec<GlobPattern>, Refusal> {
    match globs.read_items("an exclude", validate_glob)? {
        Some(globs) => Ok(globs),
        None => globs.refuse("must be a list of globs"),
    }
}

fn validate_glob(glob: Value<'_>) -> Result<GlobPattern, Refusal> {
    GlobPattern::compile(glob.require_text()?).or_else(|error| glob.refuse(error))
}

/// The bound a watch lists to. `recursive = false` is the TOML's other spelling of one level, so a
/// deeper `max_depth` beside it would say two bounds for one walk.
fn validate_depth(block: &mut Table<'_>) -> Result<Option<NonZeroU32>, Refusal> {
    const ONE_LEVEL: NonZeroU32 = NonZeroU32::MIN;
    let recursive =
        block.read("recursive", validate_flag).map(|recursive| recursive.unwrap_or(true));
    let max_depth = block.read("max_depth", |max_depth| {
        match (max_depth.as_u32().and_then(NonZeroU32::new), recursive) {
            (None, _) => {
                max_depth.refuse("must be a whole number ≥ 1, unquoted, or left out for no bound")
            }
            (Some(bound), Ok(false)) if bound > ONE_LEVEL => max_depth.refuse(
                "must be 1 beside `recursive = false`, which lists one level: drop one of the two",
            ),
            (Some(bound), _) => Ok(bound),
        }
    })?;
    Ok(if recursive? { max_depth } else { Some(ONE_LEVEL) })
}

fn validate_scope(scope: Value<'_>) -> Result<EffectScope, Refusal> {
    match scope.text() {
        "subtree-root" => Ok(EffectScope::SubtreeRoot),
        "per-stable-file" => Ok(EffectScope::PerStableFile),
        _ => scope.refuse("must be `subtree-root` or `per-stable-file`"),
    }
}

/// The classes `events` names, each once. None at all can only be a typo: a watch is held off by
/// `enabled = false`.
fn validate_events(events: Value<'_>) -> Result<ClassSet, Refusal> {
    let [(_, structure), (_, content), (_, metadata)] = ClassSet::WORDS;
    let mut classes = ClassSet::EMPTY;
    events.read_items("an event class", |word| match ClassSet::named(word.text()) {
        None => word.refuse(format_args!("must be `{structure}`, `{content}` or `{metadata}`")),
        Some(class) if classes.intersects(class) => word.refuse("is named twice"),
        Some(class) => {
            classes |= class;
            Ok(())
        }
    })?;
    if classes.is_empty() {
        return events
            .refuse("must be a list of one class at least: leave it out for the scope's own");
    }
    Ok(classes)
}

#[cfg(test)]
mod tests {
    use super::{Config, LogConfig, LogLevel, WatchTarget};
    use specter_core::testkit::exec;
    use specter_core::{
        Action, AttachPath, ClassSet, EffectScope, ExecAction, GlobPattern, PatternSpec,
        SubtreeScan, WatchRequest,
    };
    use std::num::NonZeroU32;
    use std::str::FromStr;
    use std::sync::Arc;
    use std::time::Duration;

    const ROOT: &str = "/";

    fn minimal_toml(extra: &str) -> String {
        format!(
            "[[watch]]\nname = \"build\"\npath = \"{ROOT}\"\nactions = [{{ exec = [\"echo\"] }}]\n{extra}"
        )
    }

    /// The request the one `[[watch]]` of `toml` lowers to.
    fn lowered(toml: &str) -> Arc<WatchRequest> {
        let config = Config::from_str(toml).expect("a valid config");
        let requests: Vec<_> = config.watches().iter().collect();
        let [request] = requests[..] else { panic!("one block, enabled: {config:?}") };
        Arc::clone(request)
    }

    #[test]
    fn empty_input_yields_default_log_config_and_no_watches() {
        let config = Config::from_str("").unwrap();
        assert_eq!(config.log, LogConfig { level: LogLevel::Info, path: None });
        assert!(config.watches().is_empty() && config.disabled().is_empty(), "{config:?}");
    }

    #[test]
    fn minimal_valid_watch_round_trips_with_defaults() {
        let request = lowered(&minimal_toml(""));
        assert_eq!(&*request.name, "build");
        assert_eq!(request.parameters.spawn.scope, EffectScope::SubtreeRoot);
        assert_eq!(request.parameters.settle.settle, Duration::from_millis(200));
        assert_eq!(request.parameters.settle.max_settle, Duration::from_hours(1));
        assert_eq!(request.scan, SubtreeScan::builder().build());
        let echo = ExecAction { timeout: Duration::from_hours(4), ..exec(["echo"]) };
        assert_eq!(request.parameters.spawn.actions[..], [Action::Exec(echo)]);
    }

    /// A file's blocks part by `enabled`, static and dynamic alike, whatever the order they are
    /// written in: the set holds each one the file enables and the names each one it holds off, each
    /// in the names' order, and the config holds each name and no other.
    #[test]
    fn a_files_blocks_part_into_the_set_and_the_names_by_enabled() {
        let block = |name: &str, path: &str, enabled: bool| {
            format!(
                "[[watch]]\nname = \"{name}\"\npath = \"{path}\"\n\
                 actions = [{{ exec = [\"echo\"] }}]\nenabled = {enabled}\n"
            )
        };
        let toml = [
            block("f", "/srv/*", true),
            block("e", "/srv/*", false),
            block("d", ROOT, false),
            block("c", ROOT, true),
            block("b", ROOT, false),
            block("a", ROOT, true),
        ]
        .concat();
        let config = Config::from_str(&toml).unwrap();
        assert!(
            config.watches().iter().map(|request| &*request.name).eq(["a", "c", "f"]),
            "{config:?}",
        );
        assert!(config.disabled().iter().map(|name| &**name).eq(["b", "d", "e"]), "{config:?}");
        for name in ["a", "b", "c", "d", "e", "f"] {
            assert!(config.holds(name), "the file holds {name}");
        }
        assert!(!config.holds("g"), "and no other name");
    }

    #[test]
    fn a_config_counts_the_dynamic_watches_its_file_enables() {
        let toml = "\
            [[watch]]\nname = \"site\"\npath = \"/srv/site\"\nactions = [{ exec = [\"echo\"] }]\n\
            [[watch]]\nname = \"logs\"\npath = \"/srv/*/log\"\nactions = [{ exec = [\"echo\"] }]\n\
            [[watch]]\nname = \"docs\"\npath = \"/srv/*/doc\"\nactions = [{ exec = [\"echo\"] }]\n\
            enabled = false\n\
        ";
        assert_eq!(Config::from_str(toml).unwrap().dynamic_count(), 1);
    }

    #[test]
    fn uppercase_env_var_passes_through_for_shell_expansion() {
        // Env vars (`$SPECTER_PATH`) and conventional shell vars (`$HOME`, `$USER`) must reach the
        // spawned shell unchanged.
        for command in [
            "[\"sh\", \"-c\", \"echo $SPECTER_PATH\"]",
            "[\"sh\", \"-c\", \"cd $HOME\"]",
            "[\"sh\", \"-c\", \"echo hi $User\"]",
        ] {
            let toml = format!(
                "[[watch]]\nname = \"a\"\npath = \"{ROOT}\"\nactions = [{{ exec = {command} }}]"
            );
            let config =
                Config::from_str(&toml).expect("config should accept uppercase shell vars");
            assert_eq!(config.watches().len(), 1);
        }
    }

    #[test]
    fn max_settle_at_floor_accepted() {
        // Boundary: exactly 4 × settle passes. Catches off-by-one in the floor comparison.
        let request = lowered(&minimal_toml("settle = \"100ms\"\nmax_settle = \"400ms\"\n"));
        assert_eq!(request.parameters.settle.max_settle, Duration::from_millis(400));
    }

    #[test]
    fn an_omitted_max_settle_is_an_hour_or_four_settle_whichever_is_longer() {
        for settle in ["1ms", "200ms", "5s", "1m", "15m"] {
            let request = lowered(&minimal_toml(&format!("settle = \"{settle}\"\n")));
            assert_eq!(
                request.parameters.settle.max_settle,
                Duration::from_hours(1),
                "settle = {settle:?}"
            );
        }
        // Past a quarter of the hour the floor raises it, and an exec that sets no timeout follows.
        let request = lowered(&minimal_toml("settle = \"2h\"\n"));
        assert_eq!(request.parameters.settle.max_settle, Duration::from_hours(8));
        let echo = ExecAction { timeout: Duration::from_hours(32), ..exec(["echo"]) };
        assert_eq!(request.parameters.spawn.actions[..], [Action::Exec(echo)]);
    }

    #[test]
    fn max_settle_above_one_hour_accepted() {
        // No ceiling: an operator who means never writes a `max_settle` no change outlasts.
        let request = lowered(&minimal_toml("settle = \"200ms\"\nmax_settle = \"999999h\"\n"));
        assert_eq!(request.parameters.settle.max_settle, Duration::from_hours(999_999));
    }

    #[test]
    fn compound_settle_accepted() {
        // The duration grammar accepts compound forms (`"1m 30s"`); pin the semantics so a parser
        // swap doesn't regress silently.
        let request = lowered(&minimal_toml("settle = \"1m 30s\"\nmax_settle = \"10m\"\n"));
        assert_eq!(request.parameters.settle.settle, Duration::from_secs(90));
        assert_eq!(request.parameters.settle.max_settle, Duration::from_mins(10));
    }

    /// `recursive = false` is the TOML's other spelling of `max_depth = 1`: either, or both, lower
    /// to one request, so an edit between them moves no watch.
    #[test]
    fn recursive_false_lowers_as_max_depth_one() {
        let one_level = lowered(&minimal_toml("max_depth = 1\n"));
        assert_eq!(one_level.scan, SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        assert_eq!(lowered(&minimal_toml("recursive = false\n")), one_level);
        assert_eq!(lowered(&minimal_toml("recursive = false\nmax_depth = 1\n")), one_level);
    }

    #[test]
    fn a_max_depth_is_read_in_the_radix_it_is_written_in() {
        let request = lowered(&minimal_toml("max_depth = 0x10\n"));
        assert_eq!(request.scan, SubtreeScan::builder().max_depth(NonZeroU32::new(16)).build());
    }

    #[test]
    fn brace_expansion_pattern_compiles() {
        let request = lowered(&minimal_toml("pattern = \"**/*.{c,h,rs}\"\n"));
        let pattern = GlobPattern::compile("**/*.{c,h,rs}").expect("valid glob");
        assert_eq!(request.scan, SubtreeScan::builder().pattern(pattern).build());
    }

    #[test]
    fn excludes_sorted_by_source_after_validate() {
        let request = lowered(&minimal_toml("exclude = [\"z/**\", \"a/**\", \"m/**\"]\n"));
        let sources: Vec<&str> =
            request.scan.exclude_globs().iter().map(GlobPattern::source).collect();
        assert_eq!(sources, vec!["a/**", "m/**", "z/**"]);
    }

    #[test]
    fn events_default_for_subtree_root_scope_is_structure_plus_content() {
        let request = lowered(&minimal_toml("scope = \"subtree-root\"\n"));
        assert_eq!(request.events, ClassSet::DEFAULT_SUBTREE_ROOT);
    }

    #[test]
    fn events_default_for_subtree_root_when_scope_omitted() {
        let request = lowered(&minimal_toml(""));
        assert_eq!(request.parameters.spawn.scope, EffectScope::SubtreeRoot);
        assert_eq!(request.events, ClassSet::DEFAULT_SUBTREE_ROOT);
    }

    #[test]
    fn events_default_for_per_stable_file_scope_is_structure_plus_content_plus_metadata() {
        let request = lowered(&minimal_toml("scope = \"per-stable-file\"\n"));
        assert_eq!(request.events, ClassSet::DEFAULT_PER_FILE);
    }

    #[test]
    fn explicit_events_overrides_default() {
        let request = lowered(&minimal_toml("events = [\"structure\"]\n"));
        assert_eq!(request.events, ClassSet::STRUCTURE);
    }

    #[test]
    fn explicit_events_accepts_all_three_classes() {
        let request =
            lowered(&minimal_toml("events = [\"structure\", \"content\", \"metadata\"]\n"));
        assert_eq!(request.events, ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA);
    }

    #[test]
    fn events_explicit_overrides_per_stable_file_default() {
        let request =
            lowered(&minimal_toml("scope = \"per-stable-file\"\nevents = [\"metadata\"]\n"));
        assert_eq!(request.events, ClassSet::METADATA);
    }

    #[test]
    fn explicit_events_does_not_alter_other_defaults() {
        let request = lowered(&minimal_toml("events = [\"structure\"]\n"));
        assert_eq!(request.parameters.spawn.scope, EffectScope::SubtreeRoot);
        assert_eq!(request.parameters.settle.settle, Duration::from_millis(200));
        assert_eq!(request.parameters.settle.max_settle, Duration::from_hours(1));
        assert_eq!(request.scan, SubtreeScan::builder().build());
    }

    // ---- Auto-detect dispatch ----

    /// Pure-literal absolute path → static dispatch → a static target, at the path as written: here
    /// one that macOS leads through a link, `/var`.
    #[test]
    fn pure_literal_path_dispatches_to_static() {
        let toml = "[[watch]]\nname = \"static\"\npath = \"/var/log/myapp\"\nactions = [{ exec = [\"echo\"] }]";
        let request = lowered(toml);
        assert_eq!(&*request.name, "static");
        let written = AttachPath::parse("/var/log/myapp").expect("absolute");
        assert_eq!(request.target, WatchTarget::Path(written));
    }

    /// Path with the glob character `*` → dynamic dispatch → a target that carries the pattern.
    #[test]
    fn glob_star_path_dispatches_to_dynamic() {
        let toml =
            "[[watch]]\nname = \"dyn\"\npath = \"/srv/log/*\"\nactions = [{ exec = [\"echo\"] }]";
        let request = lowered(toml);
        assert_eq!(&*request.name, "dyn");
        let WatchTarget::Pattern(pattern) = &request.target else {
            panic!("a glob path is a dynamic target, got {:?}", request.target);
        };
        assert_eq!(*pattern, PatternSpec::parse("/srv/log/*").expect("a pattern"));
    }

    /// Path with `?` → dynamic.
    #[test]
    fn question_mark_path_dispatches_to_dynamic() {
        let toml =
            "[[watch]]\nname = \"dyn\"\npath = \"/srv/?/data\"\nactions = [{ exec = [\"echo\"] }]";
        assert!(matches!(lowered(toml).target, WatchTarget::Pattern(_)));
    }

    /// Path with `[…]` → dynamic.
    #[test]
    fn bracket_path_dispatches_to_dynamic() {
        let toml = "[[watch]]\nname = \"dyn\"\npath = \"/srv/[a-z]/data\"\nactions = [{ exec = [\"echo\"] }]";
        assert!(matches!(lowered(toml).target, WatchTarget::Pattern(_)));
    }

    /// Path with `{a,b}` (brace expansion) → dynamic; the brace stays one glob component, so the
    /// anchor is the literal prefix in front of it.
    #[test]
    fn brace_path_dispatches_to_dynamic() {
        let toml = "[[watch]]\nname = \"dyn\"\npath = \"/srv/log/{app,system}/access.log\"\n\
                    actions = [{ exec = [\"echo\"] }]";
        let request = lowered(toml);
        let WatchTarget::Pattern(pattern) = &request.target else {
            panic!("a glob path is a dynamic target, got {:?}", request.target);
        };
        assert_eq!(pattern.prefix.as_str(), "/srv/log");
    }

    /// Mixed config — both kinds land in the one set; the kind difference is the target.
    #[test]
    fn mixed_static_and_dynamic_routes_each_correctly() {
        let toml = "\
            [[watch]]\nname = \"a\"\npath = \"/foo\"\nactions = [{ exec = [\"echo\"] }]\n\
            [[watch]]\nname = \"b\"\npath = \"/bar/*\"\nactions = [{ exec = [\"echo\"] }]\n\
            [[watch]]\nname = \"c\"\npath = \"/baz\"\nactions = [{ exec = [\"echo\"] }]\n\
            [[watch]]\nname = \"d\"\npath = \"/qux/{a,b}\"\nactions = [{ exec = [\"echo\"] }]\n\
        ";
        let config = Config::from_str(toml).unwrap();
        let kinds: Vec<(&str, bool)> = config
            .watches()
            .iter()
            .map(|w| (&*w.name, matches!(w.target, WatchTarget::Pattern(_))))
            .collect();
        assert_eq!(kinds, vec![("a", false), ("b", true), ("c", false), ("d", true)]);
    }

    // ---- Discovery lowering ----

    /// A minimal dynamic watch takes the defaults a static one does (settle = 200ms, `max_settle` =
    /// 1h, the default scan, the scope's mask): its knobs are its request's, never the discovery
    /// constants.
    #[test]
    fn minimal_dynamic_watch_round_trips_with_defaults() {
        let toml =
            "[[watch]]\nname = \"logs\"\npath = \"/srv/log/*\"\nactions = [{ exec = [\"echo\"] }]";
        let request = lowered(toml);
        assert_eq!(&*request.name, "logs");
        assert!(matches!(request.target, WatchTarget::Pattern(_)));
        assert_eq!(request.parameters.spawn.scope, EffectScope::SubtreeRoot);
        assert_eq!(request.parameters.settle.settle, Duration::from_millis(200));
        assert_eq!(request.parameters.settle.max_settle, Duration::from_hours(1));
        assert_eq!(request.events, ClassSet::DEFAULT_SUBTREE_ROOT);
        assert_eq!(request.scan, SubtreeScan::builder().build());
    }

    /// The full lowering grid: a dynamic block's request is addressed to its parsed pattern and
    /// carries each knob as the block writes it, as a static block's does.
    #[test]
    fn a_dynamic_block_lowers_each_knob_onto_its_request() {
        let toml = "[[watch]]\nname = \"logs\"\npath = \"/srv/log/*\"\n\
                    actions = [{ exec = [\"fmt\", \"${specter.path}\"] }]\n\
                    settle = \"300ms\"\nmax_settle = \"1200ms\"\n\
                    scope = \"per-stable-file\"\n\
                    events = [\"content\"]\n\
                    pattern = \"*.log\"\n\
                    recursive = false\nhidden = true\n";
        let request = lowered(toml);

        let WatchTarget::Pattern(pattern) = &request.target else {
            panic!("a glob path is a dynamic target, got {:?}", request.target);
        };
        assert_eq!(*pattern, PatternSpec::parse("/srv/log/*").expect("a pattern"));
        assert_eq!(request.parameters.spawn.scope, EffectScope::PerStableFile);
        assert_eq!(request.parameters.settle.settle, Duration::from_millis(300));
        assert_eq!(request.parameters.settle.max_settle, Duration::from_millis(1200));
        assert_eq!(request.events, ClassSet::CONTENT);
        assert_eq!(
            request.scan,
            SubtreeScan::builder()
                .hidden(true)
                .pattern(GlobPattern::compile("*.log").expect("valid glob"))
                .max_depth(NonZeroU32::new(1))
                .build()
        );
    }

    /// Dynamic watches accept `pattern` (an include filter) and `exclude` (an exclude list) the same
    /// way static watches do — they're orthogonal to the path-pattern dispatch and scope the *minted*
    /// watches.
    #[test]
    fn dynamic_watch_carries_scan_pattern_and_excludes() {
        let toml = "[[watch]]\nname = \"logs\"\npath = \"/srv/log/*\"\n\
                    actions = [{ exec = [\"echo\"] }]\n\
                    pattern = \"*.log\"\n\
                    exclude = [\"*.gz\"]\n";
        let glob = |source| GlobPattern::compile(source).expect("valid glob");
        assert_eq!(
            lowered(toml).scan,
            SubtreeScan::builder().pattern(glob("*.log")).exclude(glob("*.gz")).build()
        );
    }

    /// FS-root pattern `/*` lowers to a template anchored at `/` — the bare-root anchor with no
    /// parent edge.
    #[test]
    fn fs_root_glob_pattern_accepted() {
        let toml = "[[watch]]\nname = \"root\"\npath = \"/*\"\nactions = [{ exec = [\"echo\"] }]";
        let request = lowered(toml);
        let WatchTarget::Pattern(pattern) = &request.target else {
            panic!("a glob path is a dynamic target, got {:?}", request.target);
        };
        assert_eq!(pattern.prefix.as_str(), "/");
    }
}
