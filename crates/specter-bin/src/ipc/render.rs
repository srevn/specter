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

use std::fmt::{self, Display};

use specter_core::UnwatchableKind;

use self::style::{PadRight, Styler};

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

/// What holds a pending watch's name that no watch is put on, as a screen says it.
const fn unwatchable_kind(kind: UnwatchableKind) -> &'static str {
    match kind {
        UnwatchableKind::Symlink => "a symlink",
        UnwatchableKind::Special => "a special file",
    }
}
