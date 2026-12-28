//! `specter show -o human` renderer — key/value block layout with an indented `program` sub-block.
//!
//! Three response arms map to three layouts:
//!
//! - [`ShowResponse::Active`] — full key/value table plus program list.
//! - [`ShowResponse::Disabled`] — one line, `<name>: disabled (source)`.
//! - [`ShowResponse::Unknown`] — one line; operator hint.
//!
//! Labels align through the shared [`super::label_cell`] primitive, so operators reading `status`
//! and `show` see the same vertical anchor for the value column. Labels paint [`style::LABEL`]; the
//! `state` value carries its phase hue; the `Disabled` keyword is [`style::OFF`] and the `Unknown`
//! arm is [`style::ERROR`].

use specter_core::{
    AbsorbMode, Action, BurstAccount, ClassSet, EffectScope, ExecAction, Holder, LossyPath, Sample,
    ScopeAccount, StateAccount, UnwatchedAccount, WindowTrigger,
};
use std::fmt::{self, Display, Write as _};
use std::iter;
use std::time::Duration;

use serde_json::Value;
use specter_config::DisplayDuration;
use specter_core::{Failures, Termination};

use crate::ipc::protocol::{
    ShowResponse, WatchDetails, WireAbsorbWindow, WireLastRun, WireReaction,
};
use crate::ipc::render::style::{self, Rule, Styler};
use crate::ipc::render::{LABEL_WIDTH, counted, label_cell, unwatchable_kind};

/// Render the response as one operator-readable block into the caller's buffer. `styler` gates ANSI
/// styling on the resolved stdout stream.
pub(crate) fn render(out: &mut String, response: &ShowResponse, styler: Styler) {
    match response {
        ShowResponse::Active(d) => render_active(out, d, styler),
        ShowResponse::Disabled { name, source } => {
            let _ = writeln!(out, "{name}: {} ({source})", styler.paint(style::OFF, "disabled"));
        }
        ShowResponse::Unknown { name } => {
            let _ = writeln!(
                out,
                "{}: {} {}",
                styler.paint(style::ERROR, name),
                styler.paint(style::ERROR, "unknown"),
                styler.paint(style::SECONDARY, "— not in config, not runtime-disabled"),
            );
        }
    }
}

/// Layout for `Active`, `spawn` reaction:
///
/// ```text
/// foo
/// ────────────────────────────────────────
/// state               batching   quiet 37s of 2m
///                     deadline in 41m 12s
/// last                an event announced a change
///                     /etc/specter/conf.d/a.toml
/// anchor              /etc/specter
/// reaction            spawn
/// scope               subtree-root
/// settle              2m
/// max_settle          1h
/// events              structure, content
/// unwatched           2 entries hold no kernel watch
///                     /etc/specter/conf.d/b.toml
///                     /etc/specter/conf.d/c.toml
/// fires               7 (suppressed: 2, absorbed: 1)
/// last fired          2026-05-23T11:43:00Z
/// last run            2026-05-23T11:43:05Z  failed: 1 of 2 commands (exit 1)
/// absorbing           until 2026-05-23T11:50:00Z (persist)
/// id                  1234
///
/// program:
///   exec ["/bin/build", "all"] (timeout 10m)
///   when exec ["test", "-s", "${specter.anchor}/err"] (timeout 4h)
///   then exec ["/bin/notify", "failed"] (timeout 4h)
/// ```
///
/// The `state` line says the one wait that governs the state ([`state_lines`]). A `mint` reaction
/// (discovery template) swaps the spawn-only lines for the template's knobs — no `fires` / `last
/// fired` (a template never fires, so there are no counters to report), and every match's value
/// labelled as such:
///
/// ```text
/// disc
/// ────────────────────────────────────────
/// state               idle
/// anchor              /srv/logs
/// reaction            mint
/// settle              150ms
/// max_settle          2s
/// unwatched           1 entry holds no kernel watch
///                     /srv/logs/archive
/// minted live         3
/// minted settle       500ms
/// minted max_settle   1h
/// minted scope        subtree-root
/// minted events       structure, content
/// absorbing           2 of 3 matches, until 2026-05-23T11:50:00Z (persist)
/// id                  1234
///
/// minted program:
///   exec ["/bin/rotate"] (timeout 4h)
/// ```
fn render_active(out: &mut String, details: &WatchDetails, styler: Styler) {
    out.reserve(512);
    let _ = writeln!(out, "{}", styler.paint(style::LABEL, details.name.as_str()));
    let _ = writeln!(out, "{}", styler.paint(style::DELIMITER, Rule(details.name.len().max(40))));
    state_lines(out, &details.state, styler);
    let _ = writeln!(out, "{}{}", label_cell(styler, "anchor"), details.anchor);
    // The reaction token shares `WireReactionKind`'s wire vocabulary, so the human view and `list`'s
    // REACTION column read identically.
    let _ = writeln!(out, "{}{}", label_cell(styler, "reaction"), details.reaction.kind());
    let (program, program_header) = match &details.reaction {
        WireReaction::Spawn {
            scope,
            events,
            program,
            last_fired_at,
            last_run,
            fire_count,
            dedup_suppressed_count,
            absorb,
            absorb_count,
        } => {
            let _ = writeln!(out, "{}{}", label_cell(styler, "scope"), effect_scope_str(*scope));
            let _ =
                writeln!(out, "{}{}", label_cell(styler, "settle"), configured(details.settle_ms));
            let _ = writeln!(
                out,
                "{}{}",
                label_cell(styler, "max_settle"),
                configured(details.max_settle_ms),
            );
            events_line(out, styler, "events", *events);
            unwatched_lines(out, styler, &details.unwatched);
            let _ = writeln!(
                out,
                "{}{} (suppressed: {}, absorbed: {})",
                label_cell(styler, "fires"),
                fire_count,
                dedup_suppressed_count,
                absorb_count,
            );
            match last_fired_at.as_ref() {
                Some(at) => {
                    let _ = writeln!(out, "{}{}", label_cell(styler, "last fired"), at);
                }
                None => missing_line(out, styler, "last fired"),
            }
            match last_run {
                Some(WireLastRun { at, commands, failures }) => {
                    let commands = counted(commands.get() as usize, "command", "commands");
                    let label = label_cell(styler, "last run");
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
                None => missing_line(out, styler, "last run"),
            }
            if let Some(window) = absorb {
                absorbing_line(out, styler, "", window);
            }
            (program, "program")
        }
        WireReaction::Mint {
            minted_settle_ms,
            minted_max_settle_ms,
            minted_scope,
            minted_events,
            minted_program,
            minted_live,
            minted_absorbing,
        } => {
            let _ =
                writeln!(out, "{}{}", label_cell(styler, "settle"), configured(details.settle_ms));
            let _ = writeln!(
                out,
                "{}{}",
                label_cell(styler, "max_settle"),
                configured(details.max_settle_ms),
            );
            unwatched_lines(out, styler, &details.unwatched);
            let _ = writeln!(out, "{}{}", label_cell(styler, "minted live"), minted_live);
            let _ = writeln!(
                out,
                "{}{}",
                label_cell(styler, "minted settle"),
                configured(*minted_settle_ms),
            );
            let _ = writeln!(
                out,
                "{}{}",
                label_cell(styler, "minted max_settle"),
                configured(*minted_max_settle_ms),
            );
            let _ = writeln!(
                out,
                "{}{}",
                label_cell(styler, "minted scope"),
                effect_scope_str(*minted_scope),
            );
            events_line(out, styler, "minted events", *minted_events);
            if let Some(absorbing) = minted_absorbing {
                let matches = counted(*minted_live, "match", "matches");
                let lead = format_args!("{} of {matches}, ", absorbing.armed);
                absorbing_line(out, styler, lead, &absorbing.last);
            }
            (minted_program, "minted program")
        }
    };
    // Label matches the wire key, so an operator correlating `-o human` with `-o json` reads one
    // vocabulary.
    if let Some(template) = details.minted_by {
        let _ = writeln!(out, "{}{}", label_cell(styler, "minted_by"), template);
    }
    let _ = writeln!(out, "{}{}", label_cell(styler, "id"), details.id);
    out.push('\n');
    // The program header is a section label, painted `LABEL` like the others; the lines below it
    // stay plain — the daemon renders each ([`action_lines`]), an opaque string here.
    let _ = writeln!(out, "{}", styler.paint(style::LABEL, format_args!("{program_header}:")));
    for line in program {
        let _ = writeln!(out, "  {line}");
    }
}

/// Write the `state` line, the one wait that governs the state beside its label, and, under a burst
/// before its run, what else bounds the wait: its deadline, what last opened its window, and the
/// directories it cannot read.
fn state_lines(out: &mut String, state: &StateAccount, styler: Styler) {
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
            path_lines(out, &paths.first, paths.unnamed());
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
                    reason(out, format_args!("quiet {quiet} of {window}"));
                }
                _ => reason(out, format_args!("reads again in {}", measured(*reads_in_ms))),
            }
            burst_lines(out, styler, burst);
        }
        StateAccount::Verifying { burst, read_ms } => {
            reason(out, format_args!("reading for {}", measured(*read_ms)));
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

/// Write the `label` line: the classes of `events`, as a `[[watch]]` names them.
fn events_line(out: &mut String, styler: Styler, label: &str, events: ClassSet) {
    let _ = write!(out, "{}", label_cell(styler, label));
    let mut joiner = "";
    for word in events.words() {
        let _ = write!(out, "{joiner}{word}");
        joiner = ", ";
    }
    out.push('\n');
}

/// Write the `unwatched` line where any entry was refused its kernel watch: how many were, then the
/// first few, each on a line of its own.
fn unwatched_lines(out: &mut String, styler: Styler, unwatched: &UnwatchedAccount) {
    let entries = &unwatched.entries;
    if entries.count > 0 {
        let count = counted(entries.count, "entry holds", "entries hold");
        let _ = writeln!(out, "{}{count} no kernel watch", label_cell(styler, "unwatched"));
        path_lines(out, &entries.first, entries.unnamed());
    }
}

/// End the `state` line with what the state waits for.
fn reason(out: &mut String, text: impl Display) {
    let _ = writeln!(out, "   {text}");
}

/// A line under the one before it, in the value column.
fn continued_line(out: &mut String, text: impl Display) {
    let _ = writeln!(out, "{:LABEL_WIDTH$}{text}", "");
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
        let _ = writeln!(out, "{}{what}", label_cell(styler, "last"));
        if let Some(path) = &opened.opened_path {
            continued_line(out, path);
        }
    }
    if let [first, rest @ ..] = &burst.unread.first[..] {
        let _ = writeln!(out, "{}{first}", label_cell(styler, "cannot read"));
        path_lines(out, rest, burst.unread.unnamed());
    }
}

/// Each of `paths` on a line of its own in the value column, then how many more there are.
fn path_lines(out: &mut String, paths: &[LossyPath], unnamed: usize) {
    for path in paths {
        continued_line(out, path);
    }
    if unnamed > 0 {
        continued_line(out, format_args!("and {unnamed} more"));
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

/// `millis`, a duration a `[[watch]]` set, in the grammar it is set in, exactly.
const fn configured(millis: u64) -> DisplayDuration {
    DisplayDuration(Duration::from_millis(millis))
}

/// `millis`, a time the daemon measured, in the grammar a `[[watch]]` takes: milliseconds under a
/// second, whole seconds from one.
const fn measured(millis: u64) -> DisplayDuration {
    let duration = Duration::from_millis(millis);
    DisplayDuration(if millis < 1_000 { duration } else { Duration::from_secs(duration.as_secs()) })
}

/// Write the `absorbing` line for a live window — the projection drops an inert one: `lead` (a mint
/// row's count of its matches), then when the window ends and how it retires.
fn absorbing_line(out: &mut String, styler: Styler, lead: impl Display, window: &WireAbsorbWindow) {
    let _ = writeln!(
        out,
        "{}{lead}until {} ({})",
        label_cell(styler, "absorbing"),
        window.expiry,
        absorb_mode_str(window.mode),
    );
}

/// Write a `label   -` line for a value the projection surfaced as `None` — the `-` painted
/// [`style::MISSING`]. Shared by the optional `Active` fields (`last fired` / `last run`).
fn missing_line(out: &mut String, styler: Styler, label: &str) {
    let _ = writeln!(out, "{}{}", label_cell(styler, label), styler.paint(style::MISSING, "-"));
}

/// View-local label for an [`EffectScope`] — hyphenated form already familiar from the config TOML
/// (`scope = "subtree-root"`). The wire's own word is [`EffectScope::as_str`]'s; `show.rs` chooses
/// to diverge for the detail block.
const fn effect_scope_str(scope: EffectScope) -> &'static str {
    match scope {
        EffectScope::SubtreeRoot => "subtree-root",
        EffectScope::PerStableFile => "per-stable-file",
    }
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

/// View-local mode label for the `absorbing until …` line. Hyphenated to match this view's label
/// table (`subtree-root`, `per-stable-file`); `persist` is the bare form since the expiry instant
/// already sits on the same line. The wire's own word is [`AbsorbMode::as_str`]'s, which `diagnostic`
/// and `tail` print through `Display`.
const fn absorb_mode_str(mode: AbsorbMode) -> &'static str {
    match mode {
        AbsorbMode::ConsumeOnFirst => "consume-on-first",
        AbsorbMode::PersistUntil => "persist",
    }
}

/// `actions` in the config's keys, a line a process, as the `program` keys of an answer hold them.
/// A branch that runs nothing has no line.
pub(crate) fn action_lines(actions: &[Action]) -> Vec<String> {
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
    // A JSON string reads as a TOML one, but for a DEL, which TOML wants escaped.
    let argv: Vec<String> =
        exec.argv.iter().map(|arg| Value::from(arg.source()).to_string()).collect();
    format!("exec [{}] (timeout {})", argv.join(", "), DisplayDuration(exec.timeout))
}

#[cfg(test)]
mod tests {
    use super::{action_lines, render};
    use crate::ipc::protocol::{
        DisabledSource, ShowResponse, WatchDetails, WireAbsorbWindow, WireLastRun,
        WireMintedAbsorbing, WireReaction,
    };
    use crate::ipc::render::style::Styler;
    use crate::ipc::wire::WireTime;
    use specter_core::testkit::{exec, key};
    use specter_core::{
        AbsorbMode, Action, BurstAccount, ClassSet, EffectScope, ExecAction, Failures, Holder,
        LossyPath, MultiStage, Sample, ScopeAccount, StateAccount, Termination, UnwatchableKind,
        UnwatchedAccount, WindowAccount, WindowTrigger,
    };
    use std::num::NonZeroU32;
    use std::time::{Duration, UNIX_EPOCH};

    fn details(name: &str, program: Vec<String>) -> WatchDetails {
        details_full(name, program, None, 0)
    }

    /// `details` with explicit `absorb` window + `absorb_count` — the fold-surface fields the
    /// absorb-render tests exercise; the zero-arg `details` threads `None, 0` for every other test.
    /// The reaction is a never-fired `Spawn`; mint-arm tests build their payload through
    /// [`mint_details`].
    fn details_full(
        name: &str, program: Vec<String>, absorb: Option<WireAbsorbWindow>, absorb_count: u64,
    ) -> WatchDetails {
        WatchDetails {
            name: name.to_string(),
            id: key(1),
            state: StateAccount::Idle { left_unread: None },
            anchor: LossyPath::from(std::path::Path::new("/etc/specter")),
            unwatched: UnwatchedAccount {
                unannounced: ClassSet::EMPTY,
                entries: Sample { count: 0, first: vec![] },
            },
            settle_ms: 500,
            max_settle_ms: 3_600_000,
            minted_by: None,
            reaction: WireReaction::Spawn {
                scope: EffectScope::SubtreeRoot,
                events: ClassSet::DEFAULT_SUBTREE_ROOT,
                program,
                last_fired_at: None,
                last_run: None,
                fire_count: 0,
                dedup_suppressed_count: 0,
                absorb,
                absorb_count,
            },
        }
    }

    /// A template's detail block over three matches, none absorbing — the `mint` payload the
    /// honest-render tests read.
    fn mint_details(name: &str, minted_program: Vec<String>) -> WatchDetails {
        WatchDetails {
            name: name.to_string(),
            id: key(1),
            state: StateAccount::Idle { left_unread: None },
            anchor: LossyPath::from(std::path::Path::new("/srv/logs")),
            unwatched: UnwatchedAccount {
                unannounced: ClassSet::EMPTY,
                entries: Sample { count: 0, first: vec![] },
            },
            settle_ms: 150,
            max_settle_ms: 2_000,
            minted_by: None,
            reaction: WireReaction::Mint {
                minted_settle_ms: 500,
                minted_max_settle_ms: 3_600_000,
                minted_scope: EffectScope::SubtreeRoot,
                minted_events: ClassSet::DEFAULT_SUBTREE_ROOT,
                minted_program,
                minted_live: 3,
                minted_absorbing: None,
            },
        }
    }

    /// Actions are written in the config's keys, a line a process: what a key holds stands in one
    /// column behind it, a key inside another a column on, and a branch that runs nothing has no
    /// line. An argument is quoted, and is the config's own text.
    #[test]
    fn actions_are_written_in_the_configs_keys() {
        let due = |argv: &[&str]| ExecAction { timeout: Duration::from_hours(4), ..exec(argv) };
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

    /// The program block renders as `program:` followed by each line of the answer indented by two
    /// spaces.
    #[test]
    fn show_human_active_renders_program_lines_indented() {
        let program = ["pipe exec [\"a\"] (timeout 4h)", "     exec [\"b\"] (timeout 4h)"];
        let details = details("foo", program.map(str::to_owned).into());
        let mut out = String::new();
        render(&mut out, &ShowResponse::Active(Box::new(details)), Styler::Plain);
        assert!(
            out.ends_with(
                "\nprogram:\n  pipe exec [\"a\"] (timeout 4h)\n       exec [\"b\"] (timeout 4h)\n"
            ),
            "the program closes the block, two spaces in: {out}",
        );
        assert!(
            out.lines().any(|l| l.starts_with("reaction") && l.ends_with("spawn")),
            "spawn arm carries the reaction line: {out}",
        );
    }

    /// A `mint` reaction renders the template knobs under minted-prefixed labels and a `minted
    /// program` header, with no `fires` / `last fired` lines — the honest swap for a watch that never
    /// fires an Effect.
    #[test]
    fn show_human_mint_renders_template_block_without_fire_lines() {
        let details =
            mint_details("disc", vec![r#"exec ["/bin/rotate"] (timeout 4h)"#.to_string()]);
        let mut out = String::new();
        render(&mut out, &ShowResponse::Active(Box::new(details)), Styler::Plain);
        assert!(
            out.lines().any(|l| l.starts_with("reaction") && l.ends_with("mint")),
            "mint arm carries the reaction line: {out}",
        );
        assert!(
            out.lines().any(|l| l.starts_with("minted live") && l.ends_with('3')),
            "minted live count renders: {out}",
        );
        assert!(
            out.lines().any(|l| l.starts_with("minted settle") && l.ends_with("500ms")),
            "template settle knob renders under the minted label: {out}",
        );
        assert!(
            out.lines().any(|l| l.starts_with("minted scope") && l.ends_with("subtree-root")),
            "minted scope renders hyphenated like the spawn arm's: {out}",
        );
        assert!(
            out.contains("\nminted program:\n  exec "),
            "program header attributes the minted program: {out}",
        );
        assert!(
            !out.lines().any(|l| l.starts_with("fires") || l.starts_with("last fired")),
            "a template renders no fire lines at all: {out}",
        );
    }

    /// A template whose matches hold live windows renders one `absorbing` line: how many of its
    /// matches, then when the last window ends and its mode — the noun counted in the number its
    /// matches call for.
    #[test]
    fn show_human_mint_renders_its_matches_absorbing() {
        let absorbing = |live: usize, armed: usize| {
            let mut details = mint_details("disc", vec![]);
            let WireReaction::Mint { minted_live, minted_absorbing, .. } = &mut details.reaction
            else {
                unreachable!("mint_details builds a mint row")
            };
            *minted_live = live;
            *minted_absorbing = Some(WireMintedAbsorbing {
                armed,
                last: WireAbsorbWindow {
                    expiry: WireTime::from(UNIX_EPOCH),
                    mode: AbsorbMode::PersistUntil,
                },
            });
            let mut out = String::new();
            render(&mut out, &ShowResponse::Active(Box::new(details)), Styler::Plain);
            out.lines().find(|l| l.starts_with("absorbing")).map(str::to_owned)
        };
        assert_eq!(
            absorbing(3, 2).as_deref(),
            Some("absorbing           2 of 3 matches, until 1970-01-01T00:00:00Z (persist)"),
        );
        assert!(
            absorbing(1, 1).is_some_and(|l| l.contains("1 of 1 match, until")),
            "one match is counted as one",
        );
    }

    /// The `last run` line says when the watch's last run ended and how: how many of its commands
    /// failed, the last one's ending in prose, or `ok`; and `-` before a first run has ended.
    #[test]
    fn show_human_says_how_the_last_run_ended() {
        let line = |last_run| {
            let mut details = details("foo", vec![]);
            let WireReaction::Spawn { last_run: shown, .. } = &mut details.reaction else {
                unreachable!("details builds a spawn row")
            };
            *shown = last_run;
            let mut out = String::new();
            render(&mut out, &ShowResponse::Active(Box::new(details)), Styler::Plain);
            out.lines().find(|l| l.starts_with("last run")).map(str::to_owned)
        };
        let ended = |commands, failures| {
            let at = WireTime::from(UNIX_EPOCH);
            Some(WireLastRun { at, commands: NonZeroU32::new(commands).expect("a run"), failures })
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
                line(ended(4, Some(Failures { count: two, last }))),
                Some(format!(
                    "last run            1970-01-01T00:00:00Z  failed: 2 of 4 commands ({prose})"
                )),
            );
        }
        assert_eq!(
            line(ended(1, None)).as_deref(),
            Some("last run            1970-01-01T00:00:00Z  ok: 1 command"),
        );
        assert_eq!(line(None).as_deref(), Some("last run            -"));
    }

    /// The `state` line says the one wait that governs the state, and under a burst before its run
    /// its deadline, what last opened its window and what it cannot read: a window open with the
    /// read due by its close says the quiet, and a read held past the close, or a burst no window
    /// holds, says the read. Each duration is in the grammar a `[[watch]]` takes, a measured one in
    /// whole seconds from one.
    #[test]
    fn show_human_says_what_each_state_waits_for() {
        let path = |p: &str| LossyPath::from(std::path::Path::new(p));
        let sample = |count, first: &[&str]| Sample {
            count,
            first: first.iter().map(|p| path(p)).collect(),
        };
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
        let lines = |state| {
            let mut details = details("foo", vec![]);
            details.state = state;
            let mut out = String::new();
            render(&mut out, &ShowResponse::Active(Box::new(details)), Styler::Plain);
            let block: Vec<&str> =
                out.lines().skip(2).take_while(|line| !line.starts_with("anchor")).collect();
            block.join("\n")
        };
        let rows = [
            (StateAccount::Idle { left_unread: None }, "state               idle"),
            (
                StateAccount::Idle { left_unread: Some(ScopeAccount::Whole) },
                "state               idle   the whole tree left unread: read at the next change",
            ),
            (
                StateAccount::Idle {
                    left_unread: Some(ScopeAccount::Paths(sample(5, &["/w/a", "/w/b", "/w/c"]))),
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
                StateAccount::Batching {
                    burst: burst(
                        opened(37_123, WindowTrigger::Event, Some("/srv/media/new")),
                        120_000,
                        2_472_345,
                        sample(0, &[]),
                    ),
                    reads_in_ms: 82_877,
                },
                "state               batching   quiet 37s of 2m\n\
                 \x20                   deadline in 41m 12s\n\
                 last                an event announced a change\n\
                 \x20                   /srv/media/new",
            ),
            (
                StateAccount::Batching {
                    burst: burst(
                        opened(150, WindowTrigger::Surprise, None),
                        200,
                        0,
                        sample(4, &["/w/p"]),
                    ),
                    reads_in_ms: 190,
                },
                "state               batching   reads again in 190ms\n\
                 \x20                   deadline reached\n\
                 last                what an earlier read left is read again\n\
                 cannot read         /w/p\n\
                 \x20                   and 3 more",
            ),
            (
                StateAccount::Batching {
                    burst: burst(None, 200, 5_000, sample(0, &[])),
                    reads_in_ms: 0,
                },
                "state               batching   reads again in 0s\n\
                 \x20                   deadline in 5s",
            ),
            (
                StateAccount::Verifying {
                    burst: burst(
                        opened(300, WindowTrigger::Surprise, Some("/w/a")),
                        200,
                        9_000,
                        sample(0, &[]),
                    ),
                    read_ms: 3_456,
                },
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
                        sample(0, &[]),
                    ),
                    held_by: Sample {
                        count: 1000,
                        first: vec![
                            Holder::Watch("a".into()),
                            Holder::Removed("old".into()),
                            Holder::Watch("c".into()),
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
            assert_eq!(lines(state), expected);
        }
    }

    /// A watch's block says its mask in the words a `[[watch]]` takes, and the entries that hold no
    /// kernel watch, three named; `max_settle` as it is set. A dynamic watch's says its walk's
    /// `settle`, `max_settle` and unwatched entries.
    #[test]
    fn show_human_says_a_mask_and_what_holds_no_kernel_watch() {
        let path = |p: &str| LossyPath::from(std::path::Path::new(p));
        let unwatched = |unannounced, count, first: &[&str]| UnwatchedAccount {
            unannounced,
            entries: Sample { count, first: first.iter().map(|p| path(p)).collect() },
        };
        let lines = |details, from: &str, to: &str| {
            let mut out = String::new();
            render(&mut out, &ShowResponse::Active(Box::new(details)), Styler::Plain);
            let block: Vec<&str> = out
                .lines()
                .skip_while(|line| !line.starts_with(from))
                .take_while(|line| !line.starts_with(to))
                .collect();
            block.join("\n")
        };
        let spawn = |max_settle_millis, events, unannounced, count, first: &[&str]| {
            let mut details = details("foo", vec![]);
            details.unwatched = unwatched(unannounced, count, first);
            details.max_settle_ms = max_settle_millis;
            details.reaction = WireReaction::Spawn {
                scope: EffectScope::SubtreeRoot,
                events,
                program: vec![],
                last_fired_at: None,
                last_run: None,
                fire_count: 0,
                dedup_suppressed_count: 0,
                absorb: None,
                absorb_count: 0,
            };
            lines(details, "max_settle", "fires")
        };
        assert_eq!(
            spawn(3_600_000, ClassSet::SUBTREE_CHANGES, ClassSet::EMPTY, 0, &[]),
            "max_settle          1h\n\
             events              structure, content",
        );
        assert_eq!(
            spawn(
                7_200_000,
                ClassSet::STRUCTURE,
                ClassSet::CONTENT,
                181,
                &["/w/a", "/w/b", "/w/c"]
            ),
            "max_settle          2h\n\
             events              structure\n\
             unwatched           181 entries hold no kernel watch\n\
             \x20                   /w/a\n\
             \x20                   /w/b\n\
             \x20                   /w/c\n\
             \x20                   and 178 more",
        );
        assert_eq!(
            spawn(1_500, ClassSet::DEFAULT_PER_FILE, ClassSet::EMPTY, 1, &["/w/a"]),
            "max_settle          1s 500ms\n\
             events              structure, content, metadata\n\
             unwatched           1 entry holds no kernel watch\n\
             \x20                   /w/a",
        );
        let mut mint = mint_details("disc", vec![]);
        mint.unwatched = unwatched(ClassSet::EMPTY, 1, &["/srv/logs/archive"]);
        assert_eq!(
            lines(mint, "settle", "minted live"),
            "settle              150ms\n\
             max_settle          2s\n\
             unwatched           1 entry holds no kernel watch\n\
             \x20                   /srv/logs/archive",
        );
    }

    /// A dynamic watch's block says the `max_settle` and the mask each of its matches takes, as a
    /// watch's says its own.
    #[test]
    fn show_human_mint_says_the_mask_its_matches_take() {
        let mut details = mint_details("disc", vec![]);
        let WireReaction::Mint { minted_max_settle_ms, minted_events, .. } = &mut details.reaction
        else {
            unreachable!("mint_details builds a mint row")
        };
        (*minted_max_settle_ms, *minted_events) = (60_000, ClassSet::CONTENT);
        let mut out = String::new();
        render(&mut out, &ShowResponse::Active(Box::new(details)), Styler::Plain);
        let block: Vec<&str> = out
            .lines()
            .filter(|line| {
                line.starts_with("minted max_settle") || line.starts_with("minted events")
            })
            .collect();
        assert_eq!(block, ["minted max_settle   1m", "minted events       content"]);
    }

    /// A settle is printed in the grammar it is set in, exactly: the watch's own and the one its
    /// matches take.
    #[test]
    fn show_human_prints_a_settle_as_it_is_set() {
        let line = |details: WatchDetails, label: &str| {
            let mut out = String::new();
            render(&mut out, &ShowResponse::Active(Box::new(details)), Styler::Plain);
            out.lines().find(|line| line.starts_with(label)).map(str::to_owned)
        };
        let mut spawn = details("foo", vec![]);
        spawn.settle_ms = 120_000;
        assert_eq!(line(spawn, "settle").as_deref(), Some("settle              2m"));
        let mut mint = mint_details("disc", vec![]);
        let WireReaction::Mint { minted_settle_ms, .. } = &mut mint.reaction else {
            unreachable!("mint_details builds a mint row")
        };
        *minted_settle_ms = 1_500;
        assert_eq!(line(mint, "minted settle").as_deref(), Some("minted settle       1s 500ms"));
    }

    /// An armed `absorb` window renders an `absorbing   until <T> (mode)` line with the hyphenated
    /// mode label, and the `fires` line always carries the `absorbed: <n>` fold counter. A `None`
    /// window omits the `absorbing` line entirely (the projection already dropped an inert window,
    /// so a present `Some` is always operator-meaningful).
    #[test]
    fn show_human_active_renders_absorb_window_and_count() {
        let details = details_full(
            "foo",
            vec![],
            Some(WireAbsorbWindow {
                expiry: WireTime::from(UNIX_EPOCH),
                mode: AbsorbMode::ConsumeOnFirst,
            }),
            4,
        );
        let mut out = String::new();
        render(&mut out, &ShowResponse::Active(Box::new(details)), Styler::Plain);
        let absorbing = out
            .lines()
            .find(|l| l.starts_with("absorbing"))
            .expect("absorbing line present when window is Some");
        assert!(
            absorbing.contains("until 1970-01-01T00:00:00Z"),
            "absorbing line carries the expiry: {absorbing:?}",
        );
        assert!(
            absorbing.contains("(consume-on-first)"),
            "absorbing line carries the hyphenated mode label: {absorbing:?}",
        );
        let fires = out.lines().find(|l| l.starts_with("fires")).expect("fires line present");
        assert!(fires.contains("absorbed: 4"), "fires line carries the fold counter: {fires:?}");
    }

    /// `PersistUntil` renders the bare `persist` mode label (the expiry instant already sits on the
    /// same line), and a `None` window omits the `absorbing` line.
    #[test]
    fn show_human_active_persist_label_and_absent_window() {
        let with = details_full(
            "foo",
            vec![],
            Some(WireAbsorbWindow {
                expiry: WireTime::from(UNIX_EPOCH),
                mode: AbsorbMode::PersistUntil,
            }),
            0,
        );
        let mut out = String::new();
        render(&mut out, &ShowResponse::Active(Box::new(with)), Styler::Plain);
        assert!(
            out.lines().any(|l| l.starts_with("absorbing") && l.contains("(persist)")),
            "PersistUntil renders the bare `persist` label: {out}",
        );

        let without = details("foo", vec![]);
        let mut out = String::new();
        render(&mut out, &ShowResponse::Active(Box::new(without)), Styler::Plain);
        assert!(
            !out.lines().any(|l| l.starts_with("absorbing")),
            "None window omits the absorbing line entirely: {out}",
        );
    }

    /// `Disabled` arm renders a one-liner naming the source.
    #[test]
    fn show_human_disabled_renders_source() {
        let response =
            ShowResponse::Disabled { name: "paused".into(), source: DisabledSource::Runtime };
        let mut out = String::new();
        render(&mut out, &response, Styler::Plain);
        assert_eq!(out, "paused: disabled (runtime)\n");

        let response = ShowResponse::Disabled { name: "off".into(), source: DisabledSource::Toml };
        let mut buf = String::new();
        render(&mut buf, &response, Styler::Plain);
        assert_eq!(buf, "off: disabled (toml)\n");
    }

    /// `Unknown` arm renders a helpful hint that locates the resolution failure (typo vs runtime vs
    /// TOML) for the operator.
    #[test]
    fn show_human_unknown_renders_helpful_message() {
        let response = ShowResponse::Unknown { name: "ghost".into() };
        let mut out = String::new();
        render(&mut out, &response, Styler::Plain);
        assert!(out.contains("ghost"));
        assert!(out.contains("unknown"), "Unknown arm carries the 'unknown' keyword: {out}");
        assert!(
            out.contains("not in config"),
            "Unknown arm tells the operator where to look: {out}",
        );
    }

    /// Color is purely additive across all three `show` arms: an `Active` render stripped of every
    /// SGR escape equals the `Plain` render byte-for-byte, and each arm does carry escapes (the
    /// Active table, the `disabled` keyword, the `unknown` report).
    #[test]
    fn show_active_strips_to_plain_across_arms() {
        use crate::testkit::strip_ansi;

        let active_arm = ShowResponse::Active(Box::new(details(
            "foo",
            vec![r#"exec ["/bin/build"] (timeout 4h)"#.to_string()],
        )));
        let mint_arm = ShowResponse::Active(Box::new(mint_details(
            "disc",
            vec![r#"exec ["/bin/rotate"] (timeout 4h)"#.to_string()],
        )));
        let disabled_arm =
            ShowResponse::Disabled { name: "paused".into(), source: DisabledSource::Runtime };
        let unknown_arm = ShowResponse::Unknown { name: "ghost".into() };
        for response in [&active_arm, &mint_arm, &disabled_arm, &unknown_arm] {
            let mut active = String::new();
            render(&mut active, response, Styler::Active);
            let mut plain = String::new();
            render(&mut plain, response, Styler::Plain);
            assert!(active.contains('\x1b'), "Active emits SGR: {active:?}");
            assert_eq!(strip_ansi(&active), plain, "stripping Active yields Plain");
        }
    }
}
