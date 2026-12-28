//! `specter show -o human` renderer — key/value lines in two parts: what the daemon knows of the
//! watch, its state first, then, under a blank line, its block in the file's keys. A watch that is
//! off has both, its state saying by whose word. `each_kind_of_watch_is_told_whole` holds a screen
//! of each.
//!
//! Labels align through the shared [`super::label_cell`] primitive, so operators reading `status`
//! and `show` see the same vertical anchor for the value column. Labels paint [`style::LABEL`]; the
//! `state` value carries its phase hue, or [`style::OFF`] where the watch is off.

use serde_json::Value;
use specter_config::DisplayDuration;
use specter_core::{
    AbsorbAccount, AbsorbMode, Action, BurstAccount, ExecAction, Failures, GlobPattern, Holder,
    Sample, ScopeAccount, StateAccount, SubtreeScan, Termination, UnwatchedAccount, WindowTrigger,
};
use std::fmt::{self, Display, Write as _};
use std::iter;
use std::time::Duration;

use crate::escape::escaped;
use crate::ipc::protocol::{
    ShowResponse, WatchDetails, WatchStatus, WireBlock, WireLastRun, WireMatchesAbsorb,
    WireReaction,
};
use crate::ipc::render::style::{self, Rule, Styler};
use crate::ipc::render::{
    configured, continued_line, counted, disabled, label_cell, sample_lines, unwatchable_kind,
    value_line,
};

/// Render the response as one operator-readable screen into the caller's buffer. `styler` gates ANSI
/// styling on the resolved stdout stream.
pub(crate) fn render(out: &mut String, response: &ShowResponse, styler: Styler) {
    let ShowResponse { name, watch_kind: _, status, block } = response;
    out.reserve(1024);
    let name = escaped(name).to_string();
    let _ = writeln!(out, "{}", styler.paint(style::LABEL, name.as_str()));
    let _ = writeln!(out, "{}", styler.paint(style::DELIMITER, Rule(name.len().max(40))));
    match status {
        WatchStatus::Attached(details) => details_lines(out, styler, details, &block.path),
        WatchStatus::Disabled { disabled: by } => {
            let _ = writeln!(
                out,
                "{}{}",
                label_cell(styler, "state"),
                styler.paint(style::OFF, format_args!("{}", disabled(*by))),
            );
        }
    }
    out.push('\n');
    block_lines(out, styler, block);
}

/// Write what the daemon knows of a watch it holds: its state, what of its tree goes unwatched, its
/// runs, or the matches it holds, and its anchor, where `path`, its block's, does not say it.
fn details_lines(out: &mut String, styler: Styler, details: &WatchDetails, path: &str) {
    let WatchDetails { state, anchor, unwatched, reaction } = details;
    match reaction {
        WireReaction::Spawn {
            last_fired_at,
            last_run,
            fire_count,
            suppressed_count,
            absorb_count,
            absorb,
        } => {
            state_lines(out, styler, "", state);
            unwatched_lines(out, styler, unwatched);
            let fires = format_args!(
                "{fire_count} (suppressed: {suppressed_count}, absorbed: {absorb_count})"
            );
            value_line(out, styler, "fires", fires);
            match last_fired_at {
                Some(at) => value_line(out, styler, "last fired", at),
                None => missing_line(out, styler, "last fired"),
            }
            match last_run {
                Some(run) => last_run_line(out, styler, run),
                None => missing_line(out, styler, "last run"),
            }
            if let Some(window) = absorb {
                absorbing_line(out, styler, "", *window);
            }
        }
        WireReaction::Discovery { matches, absorb } => {
            // Its state is its walk's, at a pace of the daemon's own: said as nobody's, it would
            // read as the `settle` its block prints, which is its matches'.
            state_lines(out, styler, "looking for matches: ", state);
            unwatched_lines(out, styler, unwatched);
            value_line(out, styler, "matches", matches);
            if let Some(WireMatchesAbsorb { armed, last }) = absorb {
                let matches = counted(*matches, "match", "matches");
                absorbing_line(out, styler, format_args!("{armed} of {matches}, "), *last);
            }
        }
    }
    if anchor.as_os_str() != path {
        value_line(out, styler, "anchor", anchor);
    }
}

/// Write `block` a line a key, in the file's words: a knob of its scan where it narrows the scan,
/// and every other key whatever it holds.
fn block_lines(out: &mut String, styler: Styler, block: &WireBlock) {
    // Whole, so a key a block gains is written before it compiles.
    let WireBlock { path, scope, events, scan, settle_ms, max_settle_ms, actions } = block;
    let SubtreeScan { include, exclude, hidden, max_depth } = scan;
    value_line(out, styler, "path", path);
    value_line(out, styler, "scope", scope);
    value_line(out, styler, "events", events.words().collect::<Vec<_>>().join(", "));
    for (label, globs) in [("include", include), ("exclude", exclude)] {
        if !globs.is_empty() {
            let globs: Vec<&str> = globs.iter().map(GlobPattern::source).collect();
            value_line(out, styler, label, globs.join(", "));
        }
    }
    if let Some(max_depth) = max_depth {
        value_line(out, styler, "max_depth", max_depth);
    }
    if *hidden {
        value_line(out, styler, "hidden", hidden);
    }
    value_line(out, styler, "settle", configured(*settle_ms));
    value_line(out, styler, "max_settle", configured(*max_settle_ms));
    if let [first, rest @ ..] = &action_lines(actions)[..] {
        value_line(out, styler, "actions", first);
        for line in rest {
            continued_line(out, line);
        }
    }
}

/// Write the `state` line, the one wait that governs the state beside its label, and, under a burst
/// before its run, what else bounds the wait: its deadline, what last opened its window, and the
/// directories it cannot read. A wait that has a pace stands behind `lead`.
fn state_lines(out: &mut String, styler: Styler, lead: &str, state: &StateAccount) {
    let label = state.label();
    let _ =
        write!(out, "{}{}", label_cell(styler, "state"), styler.paint(style::state(label), label));
    match state {
        StateAccount::Idle { left_unread: None } | StateAccount::Parked { resumes_at: None } => {
            out.push('\n');
        }
        StateAccount::Idle { left_unread: Some(ScopeAccount::Whole) } => {
            reason(out, "the whole tree left unread: read at the next change");
        }
        StateAccount::Idle { left_unread: Some(ScopeAccount::Paths(paths)) } => {
            let count = counted(paths.count, "path", "paths");
            reason(out, format_args!("{count} left unread: read at the next change"));
            sample_lines(out, &paths.first, paths.unnamed());
        }
        StateAccount::Parked { resumes_at: Some(parent) } => {
            reason(out, format_args!("resumes at a change in {parent}"));
        }
        StateAccount::Pending { awaits, under, unwatchable } => {
            reason(out, format_args!("waiting for {awaits} under {under}"));
            if let Some(kind) = unwatchable {
                continued_line(out, format_args!("{} holds the name", unwatchable_kind(*kind)));
            }
        }
        // The window governs a read due by its close; a read held past it, or a burst no window
        // holds, waits on the read alone.
        StateAccount::Batching { burst, reads_in_ms } => {
            match &burst.opened {
                Some(opened) if opened.quiet_ms.saturating_add(*reads_in_ms) <= burst.window_ms => {
                    let (quiet, window) = (measured(opened.quiet_ms), configured(burst.window_ms));
                    reason(out, format_args!("{lead}quiet {quiet} of {window}"));
                }
                _ => reason(out, format_args!("{lead}reads again in {}", measured(*reads_in_ms))),
            }
            burst_lines(out, styler, burst);
        }
        StateAccount::Verifying { burst, read_ms } => {
            reason(out, format_args!("{lead}reading for {}", measured(*read_ms)));
            burst_lines(out, styler, burst);
        }
        StateAccount::Draining { burst, held_by } => {
            reason(out, format_args!("held by {}", holders(held_by)));
            burst_lines(out, styler, burst);
        }
        StateAccount::Awaiting { commands, ended } => {
            let commands = counted(commands.get() as usize, "command", "commands");
            reason(out, format_args!("{ended} of {commands} ended"));
        }
        StateAccount::Rebasing { read_ms } => {
            reason(out, format_args!("reading for {}", measured(*read_ms)));
        }
    }
}

/// Write the `unwatched` line where any entry was refused its kernel watch: how many were, then the
/// first few, each on a line of its own.
fn unwatched_lines(out: &mut String, styler: Styler, unwatched: &UnwatchedAccount) {
    let entries = &unwatched.entries;
    if entries.count > 0 {
        let count = counted(entries.count, "entry holds", "entries hold");
        value_line(out, styler, "unwatched", format_args!("{count} no kernel watch"));
        sample_lines(out, &entries.first, entries.unnamed());
    }
}

/// End the `state` line with what the state waits for, [`escaped`].
fn reason(out: &mut String, text: impl Display) {
    let _ = writeln!(out, "   {}", escaped(text));
}

/// What a burst before its run waits on besides the state's own wait: its deadline, what last opened
/// its window, and the directories it had cause to read and could not.
fn burst_lines(out: &mut String, styler: Styler, burst: &BurstAccount) {
    match burst.deadline_in_ms {
        0 => continued_line(out, "deadline reached"),
        millis => continued_line(out, format_args!("deadline in {}", measured(millis))),
    }
    if let Some(opened) = &burst.opened {
        let what = match (opened.opened_by, &opened.opened_path) {
            (WindowTrigger::Event, Some(_)) => "an event announced a change",
            (WindowTrigger::Surprise, Some(_)) => "a read found a change no event announced",
            (WindowTrigger::Event, None) => "changes were announced",
            (WindowTrigger::Surprise, None) => "what an earlier read left is read again",
        };
        value_line(out, styler, "last", what);
        if let Some(path) = &opened.opened_path {
            continued_line(out, path);
        }
    }
    if let [first, rest @ ..] = &burst.unread.first[..] {
        value_line(out, styler, "cannot read", first);
        sample_lines(out, rest, burst.unread.unnamed());
    }
}

/// The watches `held_by` names, a removed one said so, then how many more it counts.
fn holders(held_by: &Sample<Holder>) -> impl Display + '_ {
    fmt::from_fn(move |formatter| {
        let mut joiner = "";
        for holder in &held_by.first {
            match holder {
                Holder::Watch(name) => write!(formatter, "{joiner}{name}")?,
                Holder::Removed(name) => {
                    write!(formatter, "{joiner}{name} (removed; its commands still run)")?;
                }
            }
            joiner = ", ";
        }
        match held_by.unnamed() {
            0 => Ok(()),
            unnamed => write!(formatter, " and {unnamed} more"),
        }
    })
}

/// `millis`, a time the daemon measured, in the grammar a `[[watch]]` takes: milliseconds under a
/// second, whole seconds from one.
const fn measured(millis: u64) -> DisplayDuration {
    let duration = Duration::from_millis(millis);
    DisplayDuration(if millis < 1_000 { duration } else { Duration::from_secs(duration.as_secs()) })
}

/// Write the `last run` line: when the run ended, and how many of its commands failed, or that none
/// did.
fn last_run_line(out: &mut String, styler: Styler, run: &WireLastRun) {
    let WireLastRun { at, commands, failures } = run;
    let label = label_cell(styler, "last run");
    let commands = counted(commands.get() as usize, "command", "commands");
    let _ = match failures {
        Some(Failures { count, last }) => writeln!(
            out,
            "{label}{at}  {}: {count} of {commands} ({})",
            styler.paint(style::ERROR, "failed"),
            ending(*last),
        ),
        None => writeln!(out, "{label}{at}  ok: {commands}"),
    };
}

/// Write the `absorbing` line: `lead`, a dynamic watch's count of its matches, then how long `window`
/// goes on and how it retires, or, once it has ended, that what came inside it has still to settle.
fn absorbing_line(out: &mut String, styler: Styler, lead: impl Display, window: AbsorbAccount) {
    let AbsorbAccount { left_ms, mode } = window;
    match left_ms {
        0 => value_line(out, styler, "absorbing", format_args!("{lead}until settled")),
        left => {
            let (left, mode) = (measured(left), absorb_mode_str(mode));
            value_line(out, styler, "absorbing", format_args!("{lead}for {left} more ({mode})"));
        }
    }
}

/// Write a `label   -` line for a value the projection surfaced as `None` — the `-` painted
/// [`style::MISSING`].
fn missing_line(out: &mut String, styler: Styler, label: &str) {
    let _ = writeln!(out, "{}{}", label_cell(styler, label), styler.paint(style::MISSING, "-"));
}

/// How a command ended, as the `last run` line says it: `could not start: errno 2`, `exit 1`, `signal
/// 15`, `stopped` or `internal`. A `tail` field carries the wire's own token (`exit(1)`).
fn ending(ended: Termination) -> impl Display {
    fmt::from_fn(move |f| match ended {
        Termination::Unstarted { errno: Some(errno) } => {
            write!(f, "could not start: errno {errno}")
        }
        Termination::Unstarted { errno: None } => f.write_str("could not start"),
        Termination::Internal => f.write_str("internal"),
        Termination::Exit { code } => write!(f, "exit {code}"),
        Termination::Signal { signal } => write!(f, "signal {signal}"),
        Termination::Stopped => f.write_str("stopped"),
    })
}

/// How an `absorb` window retires, as the `absorbing` line says it: `persist` alone, for how long
/// the window goes on stands beside it. A `tail` field carries the wire's own word (`persist_until`).
const fn absorb_mode_str(mode: AbsorbMode) -> &'static str {
    match mode {
        AbsorbMode::ConsumeOnFirst => "consume-on-first",
        AbsorbMode::PersistUntil => "persist",
    }
}

/// `actions` in the config's keys, a line a process. A branch that runs nothing has no line.
fn action_lines(actions: &[Action]) -> Vec<String> {
    actions
        .iter()
        .flat_map(|action| match action {
            Action::Exec(exec) => vec![exec_line(exec)],
            Action::Pipe(pipe) => keyed("pipe", pipe.stages().iter().map(exec_line)),
            Action::Conditional { when, then, otherwise } => {
                let when = keyed("when", [exec_line(when)]);
                let then = keyed("then", action_lines(then));
                let otherwise = keyed("else", action_lines(otherwise));
                [when, then, otherwise].into_iter().flatten().collect()
            }
        })
        .collect()
}

/// `lines` behind `key`, which the first alone says. The keys are four letters wide, so what each
/// holds stands in one column.
fn keyed(key: &str, lines: impl IntoIterator<Item = String>) -> Vec<String> {
    let keys = iter::once(key).chain(iter::repeat(""));
    keys.zip(lines).map(|(key, line)| format!("{key:4} {line}")).collect()
}

/// `exec` as the config writes one, each argument a string of its own, so that where one ends is
/// told whatever it holds; then its deadline, a default one as one the config writes.
fn exec_line(exec: &ExecAction) -> String {
    // A JSON string reads as a TOML one, but for a DEL, which TOML wants escaped and its line's
    // writer escapes.
    let argv: Vec<String> =
        exec.argv.iter().map(|arg| Value::from(arg.source()).to_string()).collect();
    format!("exec [{}] (timeout {})", argv.join(", "), DisplayDuration(exec.timeout))
}

#[cfg(test)]
mod tests {
    use super::{action_lines, render};
    use crate::ipc::protocol::{
        DisabledSource, ShowResponse, WatchDetails, WatchStatus, WireBlock, WireLastRun,
        WireMatchesAbsorb, WireReaction, WireWatchKind,
    };
    use crate::ipc::render::style::Styler;
    use crate::ipc::wire::WireTime;
    use crate::testkit::strip_ansi;
    use specter_core::testkit::{exec, globs, watch_name};
    use specter_core::{
        AbsorbAccount, AbsorbMode, Action, BurstAccount, ClassSet, EffectScope, ExecAction,
        Failures, Holder, LossyPath, MultiStage, Sample, ScopeAccount, StateAccount, SubtreeScan,
        Termination, UnwatchableKind, UnwatchedAccount, WindowAccount, WindowTrigger,
    };
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::time::{Duration, UNIX_EPOCH};

    const IDLE: StateAccount = StateAccount::Idle { left_unread: None };

    fn path(text: &str) -> LossyPath {
        LossyPath::from(Path::new(text))
    }

    fn paths(count: usize, first: &[&str]) -> Sample<LossyPath> {
        Sample { count, first: first.iter().map(|text| path(text)).collect() }
    }

    fn at(secs: u64) -> WireTime {
        WireTime::from(UNIX_EPOCH + Duration::from_secs(secs))
    }

    /// An `exec` of `argv` that is stopped after four hours, as one a default block leaves unsaid.
    fn due(argv: &[&str]) -> ExecAction {
        ExecAction { timeout: Duration::from_hours(4), ..exec(argv) }
    }

    /// The block that writes a `path` and one action, `true`.
    fn bare(path: &str) -> WireBlock {
        WireBlock {
            path: path.to_owned(),
            scope: EffectScope::SubtreeRoot,
            events: ClassSet::DEFAULT_SUBTREE_ROOT,
            scan: SubtreeScan::default(),
            settle_ms: 200,
            max_settle_ms: 3_600_000,
            actions: [Action::Exec(due(&["true"]))].into(),
        }
    }

    /// What a watch that never fired has left.
    const fn unfired() -> WireReaction {
        WireReaction::Spawn {
            last_fired_at: None,
            last_run: None,
            fire_count: 0,
            suppressed_count: 0,
            absorb_count: 0,
            absorb: None,
        }
    }

    /// The watch at `/w` in `state`, of whose tree nothing goes unwatched.
    fn attached(state: StateAccount, reaction: WireReaction) -> WatchDetails {
        let unwatched = UnwatchedAccount { unannounced: ClassSet::EMPTY, entries: paths(0, &[]) };
        WatchDetails { state, anchor: path("/w"), unwatched, reaction }
    }

    /// What `show` answers of `name`, whose kind no line says.
    fn answer(name: &str, status: WatchStatus, block: WireBlock) -> ShowResponse {
        ShowResponse { name: watch_name(name), watch_kind: WireWatchKind::Static, status, block }
    }

    fn rendered(answer: &ShowResponse, styler: Styler) -> String {
        let mut out = String::new();
        render(&mut out, answer, styler);
        out
    }

    /// The lines that say what the daemon knows of `details`: those under the title's rule, down to
    /// the blank one over the block.
    fn known(details: WatchDetails) -> Vec<String> {
        let status = WatchStatus::Attached(Box::new(details));
        let screen = rendered(&answer("w", status, bare("/w")), Styler::Plain);
        screen.lines().skip(2).take_while(|line| !line.is_empty()).map(str::to_owned).collect()
    }

    /// Of [`known`], the line under `label`: what it says, where there is one.
    fn said(details: WatchDetails, label: &str) -> Option<String> {
        let lines = known(details);
        lines.iter().find_map(|line| Some(line.strip_prefix(label)?.trim_start().to_owned()))
    }

    /// A watch is told whole, whatever its kind: what the daemon knows of it, its anchor where the
    /// path of its block does not say it, then its block, in the file's keys, a scan knob at its
    /// default left out. The first is a static watch whose block writes every key, the second a
    /// dynamic one, the third runs through a link, and the fourth is off. Painted, and stripped of
    /// its paint, a screen is the plain one.
    #[test]
    fn each_kind_of_watch_is_told_whole() {
        let build = WatchDetails {
            state: IDLE,
            anchor: path("/srv/repo"),
            unwatched: UnwatchedAccount {
                unannounced: ClassSet::CONTENT,
                entries: paths(181, &["/srv/repo/a", "/srv/repo/b", "/srv/repo/c"]),
            },
            reaction: WireReaction::Spawn {
                last_fired_at: Some(at(60)),
                last_run: Some(WireLastRun {
                    at: at(65),
                    commands: NonZeroU32::new(2).expect("two"),
                    failures: None,
                }),
                fire_count: 7,
                suppressed_count: 2,
                absorb_count: 4,
                absorb: Some(AbsorbAccount { left_ms: 28_900, mode: AbsorbMode::PersistUntil }),
            },
        };
        let every_key = WireBlock {
            path: "/srv/repo".to_owned(),
            scope: EffectScope::PerStableFile,
            events: ClassSet::DEFAULT_PER_FILE,
            scan: SubtreeScan {
                include: globs(["**/*.{c,h}", "Makefile"]),
                exclude: globs(["target/**", "*.tmp"]),
                hidden: true,
                max_depth: NonZeroU32::new(4),
            },
            settle_ms: 1_500,
            max_settle_ms: 7_200_500,
            actions: [
                Action::Exec(ExecAction {
                    timeout: Duration::from_mins(10),
                    ..exec(["make", "all"])
                }),
                Action::Conditional {
                    when: due(&["test", "-s", "err"]),
                    then: [Action::Exec(due(&["notify", "failed"]))].into(),
                    otherwise: [].into(),
                },
            ]
            .into(),
        };
        let logs = WatchDetails {
            state: IDLE,
            anchor: path("/srv"),
            unwatched: UnwatchedAccount {
                unannounced: ClassSet::EMPTY,
                entries: paths(1, &["/srv/private"]),
            },
            reaction: WireReaction::Discovery {
                matches: 3,
                absorb: Some(WireMatchesAbsorb {
                    armed: 2,
                    last: AbsorbAccount { left_ms: 0, mode: AbsorbMode::ConsumeOnFirst },
                }),
            },
        };
        let linked = WatchDetails { anchor: path("/disk1/in"), ..attached(IDLE, unfired()) };
        let on = |details| WatchStatus::Attached(Box::new(details));
        let off = WatchStatus::Disabled { disabled: DisabledSource::Toml };
        for (answer, screen) in [
            (
                answer("build", on(build), every_key),
                r#"build
────────────────────────────────────────
state               idle
unwatched           181 entries hold no kernel watch
                    /srv/repo/a
                    /srv/repo/b
                    /srv/repo/c
                    and 178 more
fires               7 (suppressed: 2, absorbed: 4)
last fired          1970-01-01T00:01:00Z
last run            1970-01-01T00:01:05Z  ok: 2 commands
absorbing           for 28s more (persist)

path                /srv/repo
scope               per-stable-file
events              structure, content, metadata
include             **/*.{c,h}, Makefile
exclude             *.tmp, target/**
max_depth           4
hidden              true
settle              1s 500ms
max_settle          2h 500ms
actions             exec ["make", "all"] (timeout 10m)
                    when exec ["test", "-s", "err"] (timeout 4h)
                    then exec ["notify", "failed"] (timeout 4h)
"#,
            ),
            (
                answer("logs", on(logs), bare("/srv/*/logs")),
                r#"logs
────────────────────────────────────────
state               idle
unwatched           1 entry holds no kernel watch
                    /srv/private
matches             3
absorbing           2 of 3 matches, until settled
anchor              /srv

path                /srv/*/logs
scope               subtree-root
events              structure, content
settle              200ms
max_settle          1h
actions             exec ["true"] (timeout 4h)
"#,
            ),
            (
                answer("linked", on(linked), bare("/data/in")),
                r#"linked
────────────────────────────────────────
state               idle
fires               0 (suppressed: 0, absorbed: 0)
last fired          -
last run            -
anchor              /disk1/in

path                /data/in
scope               subtree-root
events              structure, content
settle              200ms
max_settle          1h
actions             exec ["true"] (timeout 4h)
"#,
            ),
            (
                answer("held", off, bare("/srv/spool")),
                r#"held
────────────────────────────────────────
state               disabled (toml)

path                /srv/spool
scope               subtree-root
events              structure, content
settle              200ms
max_settle          1h
actions             exec ["true"] (timeout 4h)
"#,
            ),
        ] {
            assert_eq!(rendered(&answer, Styler::Plain), screen);
            let painted = rendered(&answer, Styler::Active);
            assert_ne!(painted, screen, "a terminal's screen is painted");
            assert_eq!(strip_ansi(&painted), screen);
        }
    }

    /// Actions are written in the config's keys, a line a process: what a key holds stands in one
    /// column behind it, a key inside another a column on, and a branch that runs nothing has no
    /// line. An argument is quoted, and is the config's own text.
    #[test]
    fn actions_are_written_in_the_configs_keys() {
        let run = |argv: &[&str]| Action::Exec(due(argv));
        let when = |program, then: &[Action], otherwise: &[Action]| Action::Conditional {
            when: due(&[program]),
            then: then.into(),
            otherwise: otherwise.into(),
        };
        let make = ExecAction { timeout: Duration::from_mins(10), ..exec(["make", "a b"]) };
        let pipe = MultiStage::new(vec![due(&["tar"]), due(&["ssh", "it's \"x\"\n"])]);
        let pipe = Action::Pipe(pipe.expect("two stages"));
        let actions = [
            Action::Exec(make),
            when("p", &[pipe, when("q", &[run(&["t"])], &[])], &[run(&["e"]), run(&["f"])]),
            when("n", &[], &[run(&["rm", "$$x ${specter.path}"])]),
        ];
        assert_eq!(
            action_lines(&actions),
            [
                r#"exec ["make", "a b"] (timeout 10m)"#,
                r#"when exec ["p"] (timeout 4h)"#,
                r#"then pipe exec ["tar"] (timeout 4h)"#,
                r#"          exec ["ssh", "it's \"x\"\n"] (timeout 4h)"#,
                r#"     when exec ["q"] (timeout 4h)"#,
                r#"     then exec ["t"] (timeout 4h)"#,
                r#"else exec ["e"] (timeout 4h)"#,
                r#"     exec ["f"] (timeout 4h)"#,
                r#"when exec ["n"] (timeout 4h)"#,
                r#"else exec ["rm", "$$x ${specter.path}"] (timeout 4h)"#,
            ],
        );
    }

    /// The `last run` line says when the watch's last run ended and how: how many of its commands
    /// failed, and the last one's ending in prose, or `ok`.
    #[test]
    fn the_last_run_says_how_it_ended() {
        let line = |commands, failures| {
            let commands = NonZeroU32::new(commands).expect("a run");
            let mut details = attached(IDLE, unfired());
            let WireReaction::Spawn { last_run, .. } = &mut details.reaction else {
                unreachable!("a watch that never fired runs actions")
            };
            *last_run = Some(WireLastRun { at: at(65), commands, failures });
            said(details, "last run").expect("its line")
        };
        let two = NonZeroU32::new(2).expect("two");
        for (last, prose) in [
            (Termination::Unstarted { errno: Some(2) }, "could not start: errno 2"),
            (Termination::Unstarted { errno: None }, "could not start"),
            (Termination::Internal, "internal"),
            (Termination::Exit { code: 1 }, "exit 1"),
            (Termination::Signal { signal: 15 }, "signal 15"),
            (Termination::Stopped, "stopped"),
        ] {
            assert_eq!(
                line(4, Some(Failures { count: two, last })),
                format!("1970-01-01T00:01:05Z  failed: 2 of 4 commands ({prose})"),
            );
        }
        assert_eq!(line(1, None), "1970-01-01T00:01:05Z  ok: 1 command");
    }

    /// The `state` line says the one wait that governs the state, and under a burst before its run
    /// its deadline, what last opened its window and what it cannot read: a window open with the
    /// read due by its close says the quiet, and a read held past the close, or a burst no window
    /// holds, says the read. Each duration is in the grammar a `[[watch]]` takes, a measured one in
    /// whole seconds from one.
    ///
    /// A dynamic watch's says of a wait that has a pace what it is for, a look for matches; of any
    /// other what any watch's does.
    #[test]
    fn the_state_says_what_it_waits_for() {
        let opened = |quiet_millis, opened_by, opened_path: Option<&str>| {
            Some(WindowAccount {
                quiet_ms: quiet_millis,
                opened_by,
                opened_path: opened_path.map(path),
            })
        };
        let burst = |opened, window_millis, deadline_in_millis, unread| BurstAccount {
            opened,
            window_ms: window_millis,
            deadline_in_ms: deadline_in_millis,
            unread,
        };
        let quiet = || StateAccount::Batching {
            burst: burst(
                opened(37_123, WindowTrigger::Event, Some("/srv/media/new")),
                120_000,
                2_472_345,
                paths(0, &[]),
            ),
            reads_in_ms: 82_877,
        };
        let held_past_its_window = || StateAccount::Batching {
            burst: burst(opened(150, WindowTrigger::Surprise, None), 200, 0, paths(4, &["/w/p"])),
            reads_in_ms: 190,
        };
        let reading = || StateAccount::Verifying {
            burst: burst(
                opened(300, WindowTrigger::Surprise, Some("/w/a")),
                200,
                9_000,
                paths(0, &[]),
            ),
            read_ms: 3_456,
        };
        let rows = [
            (StateAccount::Idle { left_unread: None }, "state               idle"),
            (
                StateAccount::Idle { left_unread: Some(ScopeAccount::Whole) },
                "state               idle   the whole tree left unread: read at the next change",
            ),
            (
                StateAccount::Idle {
                    left_unread: Some(ScopeAccount::Paths(paths(5, &["/w/a", "/w/b", "/w/c"]))),
                },
                "state               idle   5 paths left unread: read at the next change\n\
                 \x20                   /w/a\n\
                 \x20                   /w/b\n\
                 \x20                   /w/c\n\
                 \x20                   and 2 more",
            ),
            (StateAccount::Parked { resumes_at: None }, "state               parked"),
            (
                StateAccount::Parked { resumes_at: Some(path("/srv")) },
                "state               parked   resumes at a change in /srv",
            ),
            (
                StateAccount::Pending {
                    awaits: "incoming".into(),
                    under: path("/srv/data"),
                    unwatchable: Some(UnwatchableKind::Symlink),
                },
                "state               pending   waiting for incoming under /srv/data\n\
                 \x20                   a symlink holds the name",
            ),
            (
                quiet(),
                "state               batching   quiet 37s of 2m\n\
                 \x20                   deadline in 41m 12s\n\
                 last                an event announced a change\n\
                 \x20                   /srv/media/new",
            ),
            (
                held_past_its_window(),
                "state               batching   reads again in 190ms\n\
                 \x20                   deadline reached\n\
                 last                what an earlier read left is read again\n\
                 cannot read         /w/p\n\
                 \x20                   and 3 more",
            ),
            (
                StateAccount::Batching {
                    burst: burst(None, 200, 5_000, paths(0, &[])),
                    reads_in_ms: 0,
                },
                "state               batching   reads again in 0s\n\
                 \x20                   deadline in 5s",
            ),
            (
                reading(),
                "state               verifying   reading for 3s\n\
                 \x20                   deadline in 9s\n\
                 last                a read found a change no event announced\n\
                 \x20                   /w/a",
            ),
            (
                StateAccount::Draining {
                    burst: burst(
                        opened(300, WindowTrigger::Event, None),
                        200,
                        9_000,
                        paths(0, &[]),
                    ),
                    held_by: Sample {
                        count: 1000,
                        first: vec![
                            Holder::Watch(watch_name("a")),
                            Holder::Removed(watch_name("old")),
                            Holder::Watch(watch_name("c")),
                        ],
                    },
                },
                "state               draining   held by a, old (removed; its commands still run), \
                 c and 997 more\n\
                 \x20                   deadline in 9s\n\
                 last                changes were announced",
            ),
            (
                StateAccount::Awaiting { commands: NonZeroU32::new(5).expect("five"), ended: 2 },
                "state               awaiting   2 of 5 commands ended",
            ),
            (
                StateAccount::Awaiting { commands: NonZeroU32::MIN, ended: 0 },
                "state               awaiting   0 of 1 command ended",
            ),
            (
                StateAccount::Rebasing { read_ms: 12 },
                "state               rebasing   reading for 12ms",
            ),
        ];
        for (state, expected) in rows {
            let lines = known(attached(state, unfired()));
            let state: Vec<_> =
                lines.into_iter().take_while(|line| !line.starts_with("fires")).collect();
            assert_eq!(state.join("\n"), expected);
        }

        let looking = |state| {
            let discovery = WireReaction::Discovery { matches: 0, absorb: None };
            said(attached(state, discovery), "state").expect("its line")
        };
        assert_eq!(looking(quiet()), "batching   looking for matches: quiet 37s of 2m");
        assert_eq!(
            looking(held_past_its_window()),
            "batching   looking for matches: reads again in 190ms",
        );
        assert_eq!(looking(reading()), "verifying   looking for matches: reading for 3s");
        assert_eq!(looking(IDLE), "idle");
        let pending =
            StateAccount::Pending { awaits: "srv".into(), under: path("/"), unwatchable: None };
        assert_eq!(looking(pending), "pending   waiting for srv under /");
    }

    /// The `absorbing` line says how long a window goes on and how it retires, or, once it has ended,
    /// that what came inside it has still to settle; on a dynamic watch's screen, behind how many
    /// of its matches hold one. Where there is no window there is no line.
    #[test]
    fn a_window_says_how_long_it_goes_on() {
        let runs = |window| {
            let mut details = attached(IDLE, unfired());
            let WireReaction::Spawn { absorb, .. } = &mut details.reaction else {
                unreachable!("a watch that never fired runs actions")
            };
            *absorb = window;
            details
        };
        let holds = |matches, absorb| attached(IDLE, WireReaction::Discovery { matches, absorb });
        let once = |left_ms| AbsorbAccount { left_ms, mode: AbsorbMode::ConsumeOnFirst };
        let persist = |left_ms| AbsorbAccount { left_ms, mode: AbsorbMode::PersistUntil };
        let armed = |armed, last| Some(WireMatchesAbsorb { armed, last });
        for (details, expected) in [
            (runs(None), None),
            (runs(Some(once(585))), Some("for 585ms more (consume-on-first)")),
            (runs(Some(persist(28_900))), Some("for 28s more (persist)")),
            (runs(Some(persist(0))), Some("until settled")),
            (holds(3, None), None),
            (holds(3, armed(2, persist(28_000))), Some("2 of 3 matches, for 28s more (persist)")),
            (holds(1, armed(1, once(0))), Some("1 of 1 match, until settled")),
        ] {
            assert_eq!(said(details, "absorbing").as_deref(), expected);
        }
    }

    /// A name read off a watched tree starts no line and acts on no terminal, wherever it stands:
    /// in the title, whose rule is as long as what it prints, beside the state, under another line
    /// or behind a label of its own.
    #[test]
    fn a_names_control_characters_are_written_as_their_escapes() {
        let forged = "logs@/srv/\x1b[31m\nstate               idle";
        let place = path(forged.strip_prefix("logs@").expect("a match's name"));
        let burst = BurstAccount {
            opened: Some(WindowAccount {
                quiet_ms: 300,
                opened_by: WindowTrigger::Event,
                opened_path: Some(place.clone()),
            }),
            window_ms: 200,
            deadline_in_ms: 9_000,
            unread: paths(0, &[]),
        };
        let held_by = Sample { count: 1, first: vec![Holder::Watch(watch_name(forged))] };
        let details = WatchDetails {
            anchor: place,
            ..attached(StateAccount::Draining { burst, held_by }, unfired())
        };
        let status = WatchStatus::Attached(Box::new(details));
        let screen = rendered(&answer(forged, status, bare("/srv/*")), Styler::Plain);
        assert_eq!(
            screen.split("\n\n").next().expect("its first part"),
            r"logs@/srv/\x1b[31m\x0astate               idle
──────────────────────────────────────────────
state               draining   held by logs@/srv/\x1b[31m\x0astate               idle
                    deadline in 9s
last                an event announced a change
                    /srv/\x1b[31m\x0astate               idle
fires               0 (suppressed: 0, absorbed: 0)
last fired          -
last run            -
anchor              /srv/\x1b[31m\x0astate               idle",
        );
    }
}
