//! Human-readable rendering of operator-IPC responses.
//!
//! Every renderer is a pure writer: it appends a response's human-readable projection into a
//! caller-owned `String` and does no I/O. The caller owns the buffer — one-shot verbs (`status` /
//! `list` / `show`) hand over a fresh `String`; `specter tail` reuses one buffer across the event
//! stream, so the steady-state per-event path is allocation-free.
//!
//! Renderers paint semantic tokens via a [`style::Styler`] threaded as their trailing argument:
//! `Styler::Active` brackets tokens with ANSI, `Styler::Plain` is a byte-identical passthrough. The
//! Styler is resolved once per output stream by [`style::resolve`]; `-o json` output is never styled.
//!
//! - [`status`] — `specter status` key/value block.
//! - [`list`] — `specter list` padded table.
//! - [`show`] — `specter show <name>` detail block.
//! - [`diagnostic`] — per-event line for `specter tail` / `specter wait`.
//! - [`style`] — the semantic color vocabulary (palette, `Styler`, gating) shared across all four.
//!
//! # Visibility
//!
//! Every export is `pub(crate)`. The client verb handlers reach `status::render` etc. directly;
//! nothing here is part of a published API surface.

use std::fmt::{self, Display, Write as _};
use std::time::Duration;

use specter_config::DisplayDuration;
use specter_core::UnwatchableKind;

use self::style::{PadRight, Styler};
use crate::ipc::protocol::DisabledSource;

pub(crate) mod diagnostic;
pub(crate) mod list;
pub(crate) mod show;
pub(crate) mod status;
pub(crate) mod style;

/// The width of the label column of `status` and `show`: the two key/value screens put their values
/// on one column.
const LABEL_WIDTH: usize = 20;

/// A left-aligned label cell painted with [`style::LABEL`] — the shared key-column primitive for
/// `status` and `show`, where a label is padded to [`LABEL_WIDTH`] and the value follows on the same
/// line. The padding is applied to the plain text ([`PadRight`]) and the paint wraps the padded
/// result, so column alignment survives styling.
#[must_use]
pub(crate) fn label_cell(styler: Styler, label: &str) -> impl Display + '_ {
    styler.paint(style::LABEL, PadRight(label, LABEL_WIDTH))
}

/// `count`, then the noun for it: `one` for exactly one, `many` otherwise — `1 match`, `3 matches`.
#[must_use]
pub(crate) fn counted(count: usize, one: &'static str, many: &'static str) -> impl Display {
    fmt::from_fn(move |f| write!(f, "{count} {}", if count == 1 { one } else { many }))
}

/// A line of a key/value screen: `label`, then `value`, which is not painted.
fn value_line(out: &mut String, styler: Styler, label: &str, value: impl Display) {
    let _ = writeln!(out, "{}{value}", label_cell(styler, label));
}

/// A line under the one before it, in the value column.
fn continued_line(out: &mut String, value: impl Display) {
    let _ = writeln!(out, "{:LABEL_WIDTH$}{value}", "");
}

/// Each of `named` on a line of its own in the value column, then how many more there are.
fn sample_lines(out: &mut String, named: impl IntoIterator<Item = impl Display>, unnamed: usize) {
    for item in named {
        continued_line(out, item);
    }
    if unnamed > 0 {
        continued_line(out, format_args!("and {unnamed} more"));
    }
}

/// `value`, each control character in it written as its escape: a C0 control and DEL as `\x1b`, a
/// C1 control as `\u{9b}`, as the log writes the ones it escapes in a message, so an escaped ESC
/// reads alike in both. So what a file or a watched tree holds acts on no terminal and starts no
/// line. A backslash is written as it is: the escape is no encoding a reader inverts, and `-o json`
/// is the form read back.
fn escaped(value: impl Display) -> impl Display {
    fmt::from_fn(move |f| write!(EscapeWriter(f), "{value}"))
}

/// [`escaped`]'s writer.
struct EscapeWriter<'a, 'f>(&'a mut fmt::Formatter<'f>);

impl fmt::Write for EscapeWriter<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        s.chars().try_for_each(|character| match character {
            '\0'..='\x1f' | '\x7f' => write!(self.0, "\\x{:02x}", u32::from(character)),
            '\u{80}'..='\u{9f}' => write!(self.0, "\\u{{{:x}}}", u32::from(character)),
            _ => self.0.write_char(character),
        })
    }
}

/// `millis`, a duration a `[[watch]]` set, in the grammar it is set in, exactly.
const fn configured(millis: u64) -> DisplayDuration {
    DisplayDuration(Duration::from_millis(millis))
}

/// A watch that is off, as a screen says it: by whose word.
fn disabled(by: DisabledSource) -> impl Display {
    fmt::from_fn(move |f| write!(f, "disabled ({by})"))
}

/// What holds a pending watch's name that no watch is put on, as a screen says it.
const fn unwatchable_kind(kind: UnwatchableKind) -> &'static str {
    match kind {
        UnwatchableKind::Symlink => "a symlink",
        UnwatchableKind::Special => "a special file",
    }
}
