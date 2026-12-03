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
//! arm is [`style::ERR`]. Under `Styler::Plain` the output is byte-identical to the pre-color view.

use std::fmt::{self, Display, Write as _};
use std::time::Duration;

use specter_config::DisplayDuration;
use specter_core::ClassSet;

use crate::ipc::protocol::{ShowResponse, SubDetails, WireReaction, WireState};
use crate::ipc::render::style::{self, Rule, Styler};
use crate::ipc::render::{LABEL_WIDTH, counted, label_cell};
use crate::ipc::wire::{
    WireAbsorbMode, WireAbsorbWindow, WireBurst, WireClassSet, WireEffectScope, WireFailures,
    WireHolder, WireLastRun, WireOwed, WirePath, WireReactionKind, WireSome, WireStateLabel,
    WireTermination, WireUnsettled, WireUnwatchableKind,
};

/// Render the response as one operator-readable block into the caller's buffer. `sty` gates ANSI
/// styling on the resolved stdout stream.
pub(crate) fn render(out: &mut String, resp: &ShowResponse, sty: Styler) {
    match resp {
        ShowResponse::Active(d) => render_active(out, d, sty),
        ShowResponse::Disabled { name, source } => {
            let _ = writeln!(out, "{name}: {} ({source})", sty.paint(style::OFF, "disabled"));
        }
        ShowResponse::Unknown { name } => {
            let _ = writeln!(
                out,
                "{}: {} {}",
                sty.paint(style::ERR, name),
                sty.paint(style::ERR, "unknown"),
                sty.paint(style::SECONDARY, "— not in config, not runtime-disabled"),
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
///                     not woken by: a change to a file's attributes
/// unwatched           2 entries hold no kernel watch: a change in one alone wakes nothing
///                     /etc/specter/conf.d/b.toml
///                     /etc/specter/conf.d/c.toml
/// fires               7 (suppressed: 2, absorbed: 1)
/// last fired          2026-05-23T11:43:00Z
/// last run            2026-05-23T11:43:05Z  failed: 1 of 2 commands (exit 1)
/// absorbing           until 2026-05-23T11:50:00Z (persist)
/// sub_id              1234
/// profile_id          4321
///
/// program (2 ops):
///   [0] exec /bin/build (timeout 4h)  ok→#1 fail→terminate
///   [1] exec /bin/notify (timeout 4h)  ok→escape fail→terminate
/// ```
///
/// The `state` line says the one wait that governs the state ([`state_lines`]), and the `events`
/// line what the mask wakes the watch for ([`events_lines`]); on a mask that leaves a class
/// unannounced it adds that the watch reads its whole tree each time it settles and after each run.
/// A `mint` reaction (discovery template) swaps the spawn-only lines for the template's knobs — no
/// `fires` / `last fired` (a template never fires, so there are no counters to report), and every
/// minted-Sub value labelled as such:
///
/// ```text
/// disc
/// ────────────────────────────────────────
/// state               idle
/// anchor              /srv/logs
/// reaction            mint
/// settle              150ms
/// minted live         3
/// minted settle       500ms
/// minted max_settle   1h
/// minted scope        subtree-root
/// minted events       structure, content
///                     not woken by: a change to a file's attributes
/// absorbing           2 of 3 matches, until 2026-05-23T11:50:00Z (persist)
/// sub_id              1234
/// profile_id          4321
///
/// minted program (1 op):
///   [0] exec /bin/rotate (timeout 4h)  ok→escape fail→terminate
/// ```
fn render_active(out: &mut String, d: &SubDetails, sty: Styler) {
    out.reserve(512);
    let _ = writeln!(out, "{}", sty.paint(style::LABEL, d.name.as_str()));
    let _ = writeln!(out, "{}", sty.paint(style::DELIM, Rule(d.name.len().max(40))));
    state_lines(out, d.state.as_ref(), sty);
    match d.anchor.as_ref() {
        Some(p) => {
            let _ = writeln!(out, "{}{}", label_cell(sty, "anchor"), p);
        }
        None => missing_line(out, sty, "anchor"),
    }
    // The reaction token shares `WireReactionKind`'s wire vocabulary, so the human view and `list`'s
    // REACTION column read identically.
    let _ = writeln!(out, "{}{}", label_cell(sty, "reaction"), WireReactionKind::from(&d.reaction));
    // Per-variant block, then the shared tail; the program section renders last under a
    // variant-attributed header.
    let (program, program_header) = match &d.reaction {
        WireReaction::Spawn {
            scope,
            max_settle_ms,
            events,
            unwatched,
            program,
            last_fired_at,
            last_run,
            fire_count,
            dedup_suppressed_count,
            absorb,
            absorb_count,
        } => {
            let _ = writeln!(out, "{}{}", label_cell(sty, "scope"), effect_scope_str(*scope));
            let _ = writeln!(out, "{}{}", label_cell(sty, "settle"), configured(d.settle_ms));
            let _ =
                writeln!(out, "{}{}", label_cell(sty, "max_settle"), configured(*max_settle_ms));
            events_lines(out, sty, "events", *events);
            if !unwatched.unannounced.0.is_empty() {
                continued(out, "reads its whole tree each time it settles and after each run");
            }
            let entries = &unwatched.entries;
            if entries.count > 0 {
                let count = counted(entries.count, "entry holds", "entries hold");
                let _ = writeln!(
                    out,
                    "{}{count} no kernel watch: a change in one alone wakes nothing",
                    label_cell(sty, "unwatched"),
                );
                path_lines(out, &entries.first, entries.unnamed());
            }
            let _ = writeln!(
                out,
                "{}{} (suppressed: {}, absorbed: {})",
                label_cell(sty, "fires"),
                fire_count,
                dedup_suppressed_count,
                absorb_count,
            );
            match last_fired_at.as_ref() {
                Some(t) => {
                    let _ = writeln!(out, "{}{}", label_cell(sty, "last fired"), t);
                }
                None => missing_line(out, sty, "last fired"),
            }
            match last_run {
                Some(WireLastRun { at, commands, failures }) => {
                    let commands = counted(commands.get() as usize, "command", "commands");
                    let label = label_cell(sty, "last run");
                    let _ = match failures {
                        Some(WireFailures { failed, last }) => writeln!(
                            out,
                            "{label}{at}  {}: {failed} of {commands} ({})",
                            sty.paint(style::ERR, "failed"),
                            ending(*last),
                        ),
                        None => writeln!(out, "{label}{at}  ok: {commands}"),
                    };
                }
                None => missing_line(out, sty, "last run"),
            }
            if let Some(window) = absorb {
                absorbing_line(out, sty, "", window);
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
            let _ = writeln!(out, "{}{}", label_cell(sty, "settle"), configured(d.settle_ms));
            let _ = writeln!(out, "{}{}", label_cell(sty, "minted live"), minted_live);
            let _ = writeln!(
                out,
                "{}{}",
                label_cell(sty, "minted settle"),
                configured(*minted_settle_ms),
            );
            let _ = writeln!(
                out,
                "{}{}",
                label_cell(sty, "minted max_settle"),
                configured(*minted_max_settle_ms),
            );
            let _ = writeln!(
                out,
                "{}{}",
                label_cell(sty, "minted scope"),
                effect_scope_str(*minted_scope),
            );
            events_lines(out, sty, "minted events", *minted_events);
            if let Some(absorbing) = minted_absorbing {
                let matches = counted(*minted_live, "match", "matches");
                let lead = format_args!("{} of {matches}, ", absorbing.armed);
                absorbing_line(out, sty, lead, &absorbing.last);
            }
            (minted_program, "minted program")
        }
    };
    // Label matches the wire key, so an operator correlating `-o human` with `-o json` reads one
    // vocabulary.
    if let Some(src) = d.minted_by {
        let _ = writeln!(out, "{}{}", label_cell(sty, "minted_by"), src.0);
    }
    let _ = writeln!(out, "{}{}", label_cell(sty, "sub_id"), d.sub.0);
    let _ = writeln!(out, "{}{}", label_cell(sty, "profile_id"), d.profile.0);
    out.push('\n');
    // The program header is a section label, painted `LABEL` like the others; the lines below it
    // stay plain — the daemon pre-renders each as an opaque string the renderer does not re-tokenize.
    let _ = writeln!(
        out,
        "{}",
        sty.paint(
            style::LABEL,
            format_args!("{program_header} ({}):", counted(program.len(), "op", "ops"))
        ),
    );
    for line in program {
        let _ = writeln!(out, "  {line}");
    }
}

/// Write the `state` line, the one wait that governs the state beside its label, and, under a burst
/// before its run, what else bounds the wait: its deadline, what last opened its window, and the
/// directories it cannot read. A missing state — the projection surfaces a gone Profile rather than
/// panicking the daemon — is `-`, as `list`'s `STATE` has it.
fn state_lines(out: &mut String, state: Option<&WireState>, sty: Styler) {
    let Some(state) = state else {
        return missing_line(out, sty, "state");
    };
    let label = WireStateLabel::from(state);
    let _ = write!(out, "{}{}", label_cell(sty, "state"), sty.paint(style::state(label), label));
    match state {
        WireState::Idle { left_unread: None } | WireState::Parked { resumes_at: None } => {
            out.push('\n');
        }
        WireState::Idle { left_unread: Some(WireOwed::Whole) } => {
            reason(out, "the whole tree left unread: read at the next change");
        }
        WireState::Idle { left_unread: Some(WireOwed::Paths { paths }) } => {
            let count = counted(paths.count, "path", "paths");
            reason(out, format_args!("{count} left unread: read at the next change"));
            path_lines(out, &paths.first, paths.unnamed());
        }
        WireState::Parked { resumes_at: Some(parent) } => {
            reason(out, format_args!("resumes at a change in {parent}"));
        }
        WireState::Pending { awaits, under, unwatchable } => {
            reason(out, format_args!("waiting for {awaits} under {under}"));
            if let Some(kind) = unwatchable {
                continued(out, format_args!("{} holds the name", unwatchable_kind(*kind)));
            }
        }
        // The window governs a read due by its close; a read held past it, or a burst no window
        // holds, waits on the read alone.
        WireState::Batching { burst, reads_in_ms } => {
            match &burst.opened {
                Some(opened) if opened.quiet_ms.saturating_add(*reads_in_ms) <= burst.window_ms => {
                    let (quiet, of) = (measured(opened.quiet_ms), configured(burst.window_ms));
                    reason(out, format_args!("quiet {quiet} of {of}"));
                }
                _ => reason(out, format_args!("reads again in {}", measured(*reads_in_ms))),
            }
            burst_lines(out, sty, burst);
        }
        WireState::Verifying { burst, read_ms } => {
            reason(out, format_args!("reading for {}", measured(*read_ms)));
            burst_lines(out, sty, burst);
        }
        WireState::Draining { burst, held_by } => {
            if held_by.count == 0 {
                reason(out, "waits for a nested watch to settle");
            } else {
                reason(out, format_args!("held by {}", holders(held_by)));
            }
            burst_lines(out, sty, burst);
        }
        WireState::Awaiting { commands, ended } => {
            let commands = counted(commands.get() as usize, "command", "commands");
            reason(out, format_args!("{ended} of {commands} ended"));
        }
        WireState::Rebasing { read_ms } => {
            reason(out, format_args!("reading for {}", measured(*read_ms)));
        }
    }
}

/// The change a mask without each class is not woken by: the one no other class hears. A mask without
/// `structure` is not woken by a directory renamed or emptied out either, though `content` hears a
/// file's own removal and rename: a departure is `structure`'s where a directory leaves.
const NOT_WOKEN_BY: [(ClassSet, &str); 3] = [
    (ClassSet::STRUCTURE, "an entry created"),
    (ClassSet::CONTENT, "a write to a file"),
    (ClassSet::METADATA, "a change to a file's attributes"),
];

/// Write the `label` line, the classes of `events` as a `[[watch]]` names them, and under it what
/// the mask is not woken by. An empty mask, which no `[[watch]]` can set, is the projection's word
/// for a gone Profile: `-`, as its `state` is.
fn events_lines(out: &mut String, sty: Styler, label: &str, events: WireClassSet) {
    if events.0.is_empty() {
        return missing_line(out, sty, label);
    }
    let _ = writeln!(out, "{}{}", label_cell(sty, label), listed(events.words()));
    let unheard = NOT_WOKEN_BY
        .iter()
        .filter(move |(class, _)| !events.0.contains(*class))
        .map(|&(_, change)| change);
    if unheard.clone().next().is_some() {
        continued(out, format_args!("not woken by: {}", listed(unheard)));
    }
}

/// `items`, joined by commas.
fn listed<'a>(items: impl Iterator<Item = &'a str> + Clone) -> impl Display {
    fmt::from_fn(move |f| {
        let mut joiner = "";
        for item in items.clone() {
            write!(f, "{joiner}{item}")?;
            joiner = ", ";
        }
        Ok(())
    })
}

/// End the `state` line with what the state waits for.
fn reason(out: &mut String, text: impl Display) {
    let _ = writeln!(out, "   {text}");
}

/// A line under the one before it, in the value column.
fn continued(out: &mut String, text: impl Display) {
    let _ = writeln!(out, "{:LABEL_WIDTH$}{text}", "");
}

/// What a burst before its run waits on besides the state's own wait: its deadline, what last opened
/// its window, and the directories it had cause to read and could not.
fn burst_lines(out: &mut String, sty: Styler, burst: &WireBurst) {
    match burst.deadline_in_ms {
        0 => continued(out, "deadline reached"),
        ms => continued(out, format_args!("deadline in {}", measured(ms))),
    }
    if let Some(opened) = &burst.opened {
        let what = match (opened.opened_by, &opened.opened_path) {
            (WireUnsettled::Event, Some(_)) => "an event announced a change",
            (WireUnsettled::Surprise, Some(_)) => "a read found a change no event announced",
            (WireUnsettled::Event, None) => "changes were announced",
            (WireUnsettled::Surprise, None) => "what an earlier read left is read again",
        };
        let _ = writeln!(out, "{}{what}", label_cell(sty, "last"));
        if let Some(path) = &opened.opened_path {
            continued(out, path);
        }
    }
    if let [first, rest @ ..] = &burst.unread.first[..] {
        let _ = writeln!(out, "{}{first}", label_cell(sty, "cannot read"));
        path_lines(out, rest, burst.unread.unnamed());
    }
}

/// Each of `paths` on a line of its own in the value column, then how many more there are.
fn path_lines(out: &mut String, paths: &[WirePath], unnamed: usize) {
    for path in paths {
        continued(out, path);
    }
    if unnamed > 0 {
        continued(out, format_args!("and {unnamed} more"));
    }
}

/// The watches `held_by` names, a removed one said so, then how many more it counts.
fn holders(held_by: &WireSome<WireHolder>) -> impl Display + '_ {
    fmt::from_fn(move |f| {
        for (i, holder) in held_by.first.iter().enumerate() {
            let sep = if i == 0 { "" } else { ", " };
            match holder {
                WireHolder::Watch(name) => write!(f, "{sep}{name}")?,
                WireHolder::Removed(name) => {
                    write!(f, "{sep}{name} (removed; its commands still run)")?;
                }
            }
        }
        match held_by.unnamed() {
            0 => Ok(()),
            unnamed => write!(f, " and {unnamed} more"),
        }
    })
}

/// What holds a pending watch's name that no watch is put on.
const fn unwatchable_kind(kind: WireUnwatchableKind) -> &'static str {
    match kind {
        WireUnwatchableKind::Symlink => "a symlink",
        WireUnwatchableKind::Special => "a special file",
    }
}

/// `ms`, a duration a `[[watch]]` set, in the grammar it is set in, exactly.
const fn configured(ms: u64) -> DisplayDuration {
    DisplayDuration(Duration::from_millis(ms))
}

/// `ms`, a time the daemon measured, in the grammar a `[[watch]]` takes: milliseconds under a second,
/// whole seconds from one.
const fn measured(ms: u64) -> DisplayDuration {
    let duration = Duration::from_millis(ms);
    DisplayDuration(if ms < 1_000 { duration } else { Duration::from_secs(duration.as_secs()) })
}

/// Write the `absorbing` line for a live window — the projection drops an inert one: `lead` (a mint
/// row's count of its matches), then when the window ends and how it retires.
fn absorbing_line(out: &mut String, sty: Styler, lead: impl Display, window: &WireAbsorbWindow) {
    let _ = writeln!(
        out,
        "{}{lead}until {} ({})",
        label_cell(sty, "absorbing"),
        window.expiry,
        absorb_mode_str(window.mode),
    );
}

/// Write a `label   -` line for a value the projection surfaced as `None` — the `-` painted
/// [`style::MISSING`]. Shared by the optional `Active` fields (`state` / `anchor` / `last fired` /
/// `last run`).
fn missing_line(out: &mut String, sty: Styler, label: &str) {
    let _ = writeln!(out, "{}{}", label_cell(sty, label), sty.paint(style::MISSING, "-"));
}

/// View-local label for a [`WireEffectScope`] — hyphenated form already familiar from the config
/// TOML (`scope = "subtree-root"`). The wire's own snake-case projection lives on
/// [`WireEffectScope::as_str`]; `show.rs` chooses to diverge for the detail block.
const fn effect_scope_str(s: WireEffectScope) -> &'static str {
    match s {
        WireEffectScope::SubtreeRoot => "subtree-root",
        WireEffectScope::PerStableFile => "per-stable-file",
    }
}

/// How a command ended, as the `last run` line says it: `exit 1`, `signal 15`, `stopped` or
/// `internal`. A `tail` field carries the wire's own token (`exit(1)`).
fn ending(ended: WireTermination) -> impl Display {
    fmt::from_fn(move |f| match ended {
        WireTermination::Internal => f.write_str("internal"),
        WireTermination::Exit { code } => write!(f, "exit {code}"),
        WireTermination::Signal { signal } => write!(f, "signal {signal}"),
        WireTermination::Stopped => f.write_str("stopped"),
    })
}

/// View-local mode label for the `absorbing until …` line. Hyphenated to match this view's label
/// table (`subtree-root`, `per-stable-file`); `persist` is the bare form since the expiry instant
/// already sits on the same line. The wire's own snake-case projection lives on
/// [`WireAbsorbMode::as_str`]; `diag`/`tail` reach it through `Display`.
const fn absorb_mode_str(m: WireAbsorbMode) -> &'static str {
    match m {
        WireAbsorbMode::ConsumeOnFirst => "consume-on-first",
        WireAbsorbMode::PersistUntil => "persist",
    }
}

#[cfg(test)]
mod tests {
    use super::render;
    use crate::ipc::protocol::{
        DisabledSource, ShowResponse, SubDetails, WireId, WireReaction, WireState,
    };
    use crate::ipc::render::style::Styler;
    use crate::ipc::wire::{
        WireAbsorbMode, WireAbsorbWindow, WireBurst, WireClassSet, WireEffectScope, WireFailures,
        WireHolder, WireLastRun, WireMintedAbsorbing, WireOpened, WireOwed, WirePath, WireSome,
        WireTermination, WireTime, WireUnsettled, WireUnwatchableKind, WireUnwatched,
    };
    use specter_core::ClassSet;
    use std::num::NonZeroU32;
    use std::time::UNIX_EPOCH;

    fn details(name: &str, anchor: Option<WirePath>, program: Vec<String>) -> SubDetails {
        details_full(name, anchor, program, None, 0)
    }

    /// `details` with explicit `absorb` window + `absorb_count` — the fold-surface fields the
    /// absorb-render tests exercise; the zero-arg `details` threads `None, 0` for every other test.
    /// The reaction is a never-fired `Spawn`; mint-arm tests build their payload through
    /// [`mint_details`].
    fn details_full(
        name: &str, anchor: Option<WirePath>, program: Vec<String>,
        absorb: Option<WireAbsorbWindow>, absorb_count: u64,
    ) -> SubDetails {
        SubDetails {
            name: name.to_string(),
            sub: WireId(1),
            profile: WireId(2),
            state: Some(WireState::Idle { left_unread: None }),
            anchor,
            settle_ms: 500,
            minted_by: None,
            reaction: WireReaction::Spawn {
                scope: WireEffectScope::SubtreeRoot,
                max_settle_ms: 3_600_000,
                events: WireClassSet(ClassSet::DEFAULT_SUBTREE_ROOT),
                unwatched: WireUnwatched {
                    unannounced: WireClassSet(ClassSet::EMPTY),
                    entries: WireSome { count: 0, first: vec![] },
                },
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
    fn mint_details(name: &str, minted_program: Vec<String>) -> SubDetails {
        SubDetails {
            name: name.to_string(),
            sub: WireId(1),
            profile: WireId(2),
            state: Some(WireState::Idle { left_unread: None }),
            anchor: None,
            settle_ms: 150,
            minted_by: None,
            reaction: WireReaction::Mint {
                minted_settle_ms: 500,
                minted_max_settle_ms: 3_600_000,
                minted_scope: WireEffectScope::SubtreeRoot,
                minted_events: WireClassSet(ClassSet::DEFAULT_SUBTREE_ROOT),
                minted_program,
                minted_live: 3,
                minted_absorbing: None,
            },
        }
    }

    /// The program block renders as `program (N ops):` followed by each pre-rendered line indented
    /// by two spaces.
    #[test]
    fn show_human_active_renders_program_lines_indented() {
        let d = details(
            "foo",
            Some(WirePath::from(std::path::Path::new("/etc/specter"))),
            vec![
                "[0] exec /bin/build  ok→#1 fail→terminate".to_string(),
                "[1] exec /bin/notify  ok→escape fail→terminate".to_string(),
            ],
        );
        let mut out = String::new();
        render(&mut out, &ShowResponse::Active(Box::new(d)), Styler::Plain);
        assert!(out.contains("program (2 ops):"), "program header missing: {out}");
        assert!(
            out.contains("\n  [0] exec /bin/build"),
            "first program line not two-space indented: {out}",
        );
        assert!(
            out.contains("\n  [1] exec /bin/notify"),
            "second program line not two-space indented: {out}",
        );
        assert!(
            out.lines().any(|l| l.starts_with("reaction") && l.ends_with("spawn")),
            "spawn arm carries the reaction line: {out}",
        );
    }

    /// A `mint` reaction renders the template knobs under minted-prefixed labels and a `minted
    /// program` header, with no `fires` / `last fired` lines — the honest swap for a Sub that never
    /// fires an Effect.
    #[test]
    fn show_human_mint_renders_template_block_without_fire_lines() {
        let d = mint_details(
            "disc",
            vec!["[0] exec /bin/rotate  ok→escape fail→terminate".to_string()],
        );
        let mut out = String::new();
        render(&mut out, &ShowResponse::Active(Box::new(d)), Styler::Plain);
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
            out.contains("minted program (1 op):"),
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
            let mut d = mint_details("disc", vec![]);
            let WireReaction::Mint { minted_live, minted_absorbing, .. } = &mut d.reaction else {
                unreachable!("mint_details builds a mint row")
            };
            *minted_live = live;
            *minted_absorbing = Some(WireMintedAbsorbing {
                armed,
                last: WireAbsorbWindow {
                    expiry: WireTime::from(UNIX_EPOCH),
                    mode: WireAbsorbMode::PersistUntil,
                },
            });
            let mut out = String::new();
            render(&mut out, &ShowResponse::Active(Box::new(d)), Styler::Plain);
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
            let mut d = details("foo", None, vec![]);
            let WireReaction::Spawn { last_run: shown, .. } = &mut d.reaction else {
                unreachable!("details builds a spawn row")
            };
            *shown = last_run;
            let mut out = String::new();
            render(&mut out, &ShowResponse::Active(Box::new(d)), Styler::Plain);
            out.lines().find(|l| l.starts_with("last run")).map(str::to_owned)
        };
        let ended = |commands, failures| {
            let at = WireTime::from(UNIX_EPOCH);
            Some(WireLastRun { at, commands: NonZeroU32::new(commands).expect("a run"), failures })
        };
        let two = NonZeroU32::new(2).expect("two");
        for (last, prose) in [
            (WireTermination::Internal, "internal"),
            (WireTermination::Exit { code: 1 }, "exit 1"),
            (WireTermination::Signal { signal: 15 }, "signal 15"),
            (WireTermination::Stopped, "stopped"),
        ] {
            assert_eq!(
                line(ended(4, Some(WireFailures { failed: two, last }))),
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
        let path = |p: &str| WirePath::from(std::path::Path::new(p));
        let some = |count, first: &[&str]| WireSome {
            count,
            first: first.iter().map(|p| path(p)).collect(),
        };
        let opened = |quiet_ms, opened_by, opened_path: Option<&str>| {
            Some(WireOpened { quiet_ms, opened_by, opened_path: opened_path.map(path) })
        };
        let burst = |opened, window_ms, deadline_in_ms, unread| WireBurst {
            opened,
            window_ms,
            deadline_in_ms,
            unread,
        };
        let lines = |state| {
            let mut d = details("foo", None, vec![]);
            d.state = Some(state);
            let mut out = String::new();
            render(&mut out, &ShowResponse::Active(Box::new(d)), Styler::Plain);
            let block: Vec<&str> =
                out.lines().skip(2).take_while(|line| !line.starts_with("anchor")).collect();
            block.join("\n")
        };
        let rows = [
            (WireState::Idle { left_unread: None }, "state               idle"),
            (
                WireState::Idle { left_unread: Some(WireOwed::Whole) },
                "state               idle   the whole tree left unread: read at the next change",
            ),
            (
                WireState::Idle {
                    left_unread: Some(WireOwed::Paths {
                        paths: some(5, &["/w/a", "/w/b", "/w/c"]),
                    }),
                },
                "state               idle   5 paths left unread: read at the next change\n\
                 \x20                   /w/a\n\
                 \x20                   /w/b\n\
                 \x20                   /w/c\n\
                 \x20                   and 2 more",
            ),
            (WireState::Parked { resumes_at: None }, "state               parked"),
            (
                WireState::Parked { resumes_at: Some(path("/srv")) },
                "state               parked   resumes at a change in /srv",
            ),
            (
                WireState::Pending {
                    awaits: "incoming".into(),
                    under: path("/srv/data"),
                    unwatchable: Some(WireUnwatchableKind::Symlink),
                },
                "state               pending   waiting for incoming under /srv/data\n\
                 \x20                   a symlink holds the name",
            ),
            (
                WireState::Batching {
                    burst: burst(
                        opened(37_123, WireUnsettled::Event, Some("/srv/media/new")),
                        120_000,
                        2_472_345,
                        some(0, &[]),
                    ),
                    reads_in_ms: 82_877,
                },
                "state               batching   quiet 37s of 2m\n\
                 \x20                   deadline in 41m 12s\n\
                 last                an event announced a change\n\
                 \x20                   /srv/media/new",
            ),
            (
                WireState::Batching {
                    burst: burst(
                        opened(150, WireUnsettled::Surprise, None),
                        200,
                        0,
                        some(4, &["/w/p"]),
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
                WireState::Batching {
                    burst: burst(None, 200, 5_000, some(0, &[])),
                    reads_in_ms: 0,
                },
                "state               batching   reads again in 0s\n\
                 \x20                   deadline in 5s",
            ),
            (
                WireState::Verifying {
                    burst: burst(
                        opened(300, WireUnsettled::Surprise, Some("/w/a")),
                        200,
                        9_000,
                        some(0, &[]),
                    ),
                    read_ms: 3_456,
                },
                "state               verifying   reading for 3s\n\
                 \x20                   deadline in 9s\n\
                 last                a read found a change no event announced\n\
                 \x20                   /w/a",
            ),
            (
                WireState::Draining {
                    burst: burst(opened(300, WireUnsettled::Event, None), 200, 9_000, some(0, &[])),
                    held_by: WireSome {
                        count: 1000,
                        first: vec![
                            WireHolder::Watch("a".into()),
                            WireHolder::Removed("old".into()),
                            WireHolder::Watch("c".into()),
                        ],
                    },
                },
                "state               draining   held by a, old (removed; its commands still run), \
                 c and 997 more\n\
                 \x20                   deadline in 9s\n\
                 last                changes were announced",
            ),
            (
                WireState::Draining {
                    burst: burst(None, 200, 9_000, some(0, &[])),
                    held_by: WireSome { count: 0, first: vec![] },
                },
                "state               draining   waits for a nested watch to settle\n\
                 \x20                   deadline in 9s",
            ),
            (
                WireState::Awaiting { commands: NonZeroU32::new(5).expect("five"), ended: 2 },
                "state               awaiting   2 of 5 commands ended",
            ),
            (
                WireState::Awaiting { commands: NonZeroU32::MIN, ended: 0 },
                "state               awaiting   0 of 1 command ended",
            ),
            (
                WireState::Rebasing { read_ms: 12 },
                "state               rebasing   reading for 12ms",
            ),
        ];
        for (state, expected) in rows {
            assert_eq!(lines(state), expected);
        }
    }

    /// A watch's block says its mask in the words a `[[watch]]` takes, the change each class it lacks
    /// would have woken it for, that it reads its whole tree where a class goes unannounced, and
    /// the entries that hold no kernel watch, three named; `max_settle` as it is set. An empty mask
    /// is a gone Profile's: `-`.
    #[test]
    fn show_human_says_what_a_mask_wakes_for_and_what_holds_no_kernel_watch() {
        let path = |p: &str| WirePath::from(std::path::Path::new(p));
        let lines = |max_settle_ms, events, unannounced, count, first: &[&str]| {
            let mut d = details("foo", None, vec![]);
            d.reaction = WireReaction::Spawn {
                scope: WireEffectScope::SubtreeRoot,
                max_settle_ms,
                events: WireClassSet(events),
                unwatched: WireUnwatched {
                    unannounced: WireClassSet(unannounced),
                    entries: WireSome { count, first: first.iter().map(|p| path(p)).collect() },
                },
                program: vec![],
                last_fired_at: None,
                last_run: None,
                fire_count: 0,
                dedup_suppressed_count: 0,
                absorb: None,
                absorb_count: 0,
            };
            let mut out = String::new();
            render(&mut out, &ShowResponse::Active(Box::new(d)), Styler::Plain);
            let block: Vec<&str> = out
                .lines()
                .skip_while(|line| !line.starts_with("max_settle"))
                .take_while(|line| !line.starts_with("fires"))
                .collect();
            block.join("\n")
        };
        assert_eq!(
            lines(3_600_000, ClassSet::SUBTREE_CHANGES, ClassSet::EMPTY, 0, &[]),
            "max_settle          1h\n\
             events              structure, content\n\
             \x20                   not woken by: a change to a file's attributes",
        );
        assert_eq!(
            lines(
                7_200_000,
                ClassSet::STRUCTURE,
                ClassSet::CONTENT,
                181,
                &["/w/a", "/w/b", "/w/c"]
            ),
            "max_settle          2h\n\
             events              structure\n\
             \x20                   not woken by: a write to a file, a change to a file's \
             attributes\n\
             \x20                   reads its whole tree each time it settles and after each run\n\
             unwatched           181 entries hold no kernel watch: a change in one alone wakes \
             nothing\n\
             \x20                   /w/a\n\
             \x20                   /w/b\n\
             \x20                   /w/c\n\
             \x20                   and 178 more",
        );
        assert_eq!(
            lines(1_500, ClassSet::DEFAULT_PER_FILE, ClassSet::EMPTY, 1, &["/w/a"],),
            "max_settle          1s 500ms\n\
             events              structure, content, metadata\n\
             unwatched           1 entry holds no kernel watch: a change in one alone wakes \
             nothing\n\
             \x20                   /w/a",
        );
        assert_eq!(
            lines(0, ClassSet::EMPTY, ClassSet::EMPTY, 0, &[]),
            "max_settle          0s\n\
             events              -",
        );
    }

    /// A dynamic watch's block says what each of its matches takes of the mask, as a watch's says
    /// its own.
    #[test]
    fn show_human_mint_says_what_its_matches_wake_for() {
        let mut d = mint_details("disc", vec![]);
        let WireReaction::Mint { minted_max_settle_ms, minted_events, .. } = &mut d.reaction else {
            unreachable!("mint_details builds a mint row")
        };
        (*minted_max_settle_ms, *minted_events) = (60_000, WireClassSet(ClassSet::CONTENT));
        let mut out = String::new();
        render(&mut out, &ShowResponse::Active(Box::new(d)), Styler::Plain);
        let block: Vec<&str> = out
            .lines()
            .filter(|line| {
                line.starts_with("minted max_settle") || line.starts_with("minted events")
            })
            .chain(out.lines().filter(|line| line.contains("not woken by")))
            .collect();
        assert_eq!(
            block,
            [
                "minted max_settle   1m",
                "minted events       content",
                "                    not woken by: an entry created, a change to a file's \
                 attributes",
            ],
        );
    }

    /// A settle is printed in the grammar it is set in, exactly: the watch's own and the one its
    /// matches take.
    #[test]
    fn show_human_prints_a_settle_as_it_is_set() {
        let line = |d: SubDetails, label: &str| {
            let mut out = String::new();
            render(&mut out, &ShowResponse::Active(Box::new(d)), Styler::Plain);
            out.lines().find(|line| line.starts_with(label)).map(str::to_owned)
        };
        let mut spawn = details("foo", None, vec![]);
        spawn.settle_ms = 120_000;
        assert_eq!(line(spawn, "settle").as_deref(), Some("settle              2m"));
        let mut mint = mint_details("disc", vec![]);
        let WireReaction::Mint { minted_settle_ms, .. } = &mut mint.reaction else {
            unreachable!("mint_details builds a mint row")
        };
        *minted_settle_ms = 1_500;
        assert_eq!(line(mint, "minted settle").as_deref(), Some("minted settle       1s 500ms"));
    }

    /// Anchor-vanish (`None`) renders as `-` rather than an empty-string sentinel — list and show
    /// carry the same `Option<WirePath>` semantics on the wire.
    #[test]
    fn show_human_active_anchor_none_renders_dash() {
        let d = details("foo", None, vec![]);
        let mut out = String::new();
        render(&mut out, &ShowResponse::Active(Box::new(d)), Styler::Plain);
        let anchor_line =
            out.lines().find(|l| l.starts_with("anchor")).expect("anchor line present");
        assert!(anchor_line.contains('-'), "anchor=None must render as '-': {anchor_line:?}");
    }

    /// `state: None` renders as `-` — the operator-visible signal for the engine-invariant breach
    /// the projection surfaces gracefully instead of panicking. Mirrors `list -o human`'s `col_state`
    /// `None → "-"` arm; pinning it on `show` keeps the two verbs' vocabulary aligned.
    #[test]
    fn show_human_active_state_none_renders_dash() {
        let mut d = details("foo", None, vec![]);
        d.state = None;
        let mut out = String::new();
        render(&mut out, &ShowResponse::Active(Box::new(d)), Styler::Plain);
        let state_line = out.lines().find(|l| l.starts_with("state")).expect("state line present");
        assert!(state_line.contains('-'), "state=None must render as '-': {state_line:?}");
    }

    /// An armed `absorb` window renders an `absorbing   until <T> (mode)` line with the hyphenated
    /// mode label, and the `fires` line always carries the `absorbed: <n>` fold counter. A `None`
    /// window omits the `absorbing` line entirely (the projection already dropped an inert window,
    /// so a present `Some` is always operator-meaningful).
    #[test]
    fn show_human_active_renders_absorb_window_and_count() {
        let d = details_full(
            "foo",
            None,
            vec![],
            Some(WireAbsorbWindow {
                expiry: WireTime::from(UNIX_EPOCH),
                mode: WireAbsorbMode::ConsumeOnFirst,
            }),
            4,
        );
        let mut out = String::new();
        render(&mut out, &ShowResponse::Active(Box::new(d)), Styler::Plain);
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
            None,
            vec![],
            Some(WireAbsorbWindow {
                expiry: WireTime::from(UNIX_EPOCH),
                mode: WireAbsorbMode::PersistUntil,
            }),
            0,
        );
        let mut out = String::new();
        render(&mut out, &ShowResponse::Active(Box::new(with)), Styler::Plain);
        assert!(
            out.lines().any(|l| l.starts_with("absorbing") && l.contains("(persist)")),
            "PersistUntil renders the bare `persist` label: {out}",
        );

        let without = details("foo", None, vec![]);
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
        let r = ShowResponse::Disabled { name: "paused".into(), source: DisabledSource::Runtime };
        let mut out = String::new();
        render(&mut out, &r, Styler::Plain);
        assert_eq!(out, "paused: disabled (runtime)\n");

        let r2 = ShowResponse::Disabled { name: "off".into(), source: DisabledSource::Toml };
        let mut buf = String::new();
        render(&mut buf, &r2, Styler::Plain);
        assert_eq!(buf, "off: disabled (toml)\n");
    }

    /// `Unknown` arm renders a helpful hint that locates the resolution failure (typo vs runtime vs
    /// TOML) for the operator.
    #[test]
    fn show_human_unknown_renders_helpful_message() {
        let r = ShowResponse::Unknown { name: "ghost".into() };
        let mut out = String::new();
        render(&mut out, &r, Styler::Plain);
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
            Some(WirePath::from(std::path::Path::new("/etc/specter"))),
            vec!["[0] exec /bin/build  ok→#1 fail→terminate".to_string()],
        )));
        let mint_arm = ShowResponse::Active(Box::new(mint_details(
            "disc",
            vec!["[0] exec /bin/rotate  ok→escape fail→terminate".to_string()],
        )));
        let disabled_arm =
            ShowResponse::Disabled { name: "paused".into(), source: DisabledSource::Runtime };
        let unknown_arm = ShowResponse::Unknown { name: "ghost".into() };
        for resp in [&active_arm, &mint_arm, &disabled_arm, &unknown_arm] {
            let mut active = String::new();
            render(&mut active, resp, Styler::Active);
            let mut plain = String::new();
            render(&mut plain, resp, Styler::Plain);
            assert!(active.contains('\x1b'), "Active emits SGR: {active:?}");
            assert_eq!(strip_ansi(&active), plain, "stripping Active yields Plain");
        }
    }
}
