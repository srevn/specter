//! `specter list -o human` renderer — column-padded table.
//!
//! `&[Column]` of `fn` pointers is the dispatch — no trait, no generics, no `Box`. Adding a column
//! is one `Column { header, render }` literal, in [`COLUMNS`] or, for `--wide` alone, in
//! [`WIDE_COLUMNS`]: both are `const`, so the layout is data, not control flow.
//!
//! Each cell renders once per row into a [`Vec`] grid as a [`Cell`] — its plain text plus the
//! [`anstyle::Style`] to paint it with. Column widths derive from the plain `text.len()`, so the
//! SGR bytes a `Styler::Active` paint adds never shift a column: stripping the ANSI from a styled
//! render reproduces the plain layout byte-for-byte.

use std::fmt::{Display, Write as _};

use anstyle::Style;

use crate::escape::escaped;
use crate::ipc::protocol::{ListResponse, ListRow};
use crate::ipc::render::style::{self, PadRight, Rule, Styler};
use crate::ipc::render::{configured, disabled};

/// Render the response as one operator-readable block into the caller's buffer.
///
/// `wide = true` adds the [`WIDE_COLUMNS`]. Writes `no watches declared\n` for an empty response so
/// the operator sees a definite signal, not blank output. `styler` gates ANSI styling on the resolved
/// stdout stream.
pub(crate) fn render(out: &mut String, response: &ListResponse, wide: bool, styler: Styler) {
    if response.rows.is_empty() {
        out.push_str("no watches declared\n");
        return;
    }
    let columns: Vec<&Column> =
        COLUMNS.iter().chain(if wide { WIDE_COLUMNS } else { &[] }).collect();

    // Render every cell once into a `cols × rows` grid. Indexed by `[col][row]` so the width fold
    // is a single linear pass per column.
    let grid: Vec<Vec<Cell>> =
        columns.iter().map(|col| response.rows.iter().map(col.render).collect()).collect();

    let widths: Vec<usize> = columns
        .iter()
        .zip(&grid)
        .map(|(col, cells)| {
            cells.iter().map(|c| c.text.len()).max().unwrap_or(0).max(col.header.len())
        })
        .collect();

    out.reserve(256 + 64 * response.rows.len());
    write_header(out, &columns, &widths, styler);
    write_separator(out, &widths, styler);
    for row_index in 0..response.rows.len() {
        write_row(out, &grid, &widths, row_index, styler);
    }
}

/// One column's header label and per-row cell renderer. `fn` pointer (not `dyn Fn`) — every renderer
/// is a static free function with no captured state, so the indirection is one pointer load, no Box.
struct Column {
    header: &'static str,
    render: fn(&ListRow) -> Cell,
}

/// One rendered table cell — its plain text plus the [`Style`] to paint it with. Widths fold over
/// `text.len()` (plain bytes), so a styled cell occupies the same columns as its plain twin.
///
/// The paint wraps the right-padded cell ([`write_row`]), so the style covers the trailing pad: cell
/// styles must be glyph-only (foreground hue or `dimmed`) — never background / underline / reverse,
/// which would render on the pad spaces and break column alignment to the eye (the same constraint
/// [`style::LABEL`] documents).
struct Cell {
    text: String,
    style: Style,
}

impl Cell {
    /// A value cell painted with an explicit style: `value`, [`escaped`] as the cell is made, for
    /// the widths fold over the text a row prints.
    fn styled(value: impl Display, style: Style) -> Self {
        Self { text: escaped(value).to_string(), style }
    }

    /// An unstyled value cell.
    fn data(value: impl Display) -> Self {
        Self::styled(value, Style::new())
    }

    /// The `-` placeholder for an absent value, painted [`style::MISSING`].
    fn missing() -> Self {
        Self::styled("-", style::MISSING)
    }
}

/// Map an `Option` to a cell: `Some` through `present`, `None` to the shared [`Cell::missing`]
/// marker. Collapses the `Option → "-"` arm every optional column would otherwise restate — including
/// the styled present-arm (`state`), since `present` returns any [`Cell`].
fn present_or_missing<T>(value: Option<T>, present: impl FnOnce(T) -> Cell) -> Cell {
    value.map_or_else(Cell::missing, present)
}

const COLUMNS: &[Column] = &[
    Column { header: "NAME", render: col_name },
    Column { header: "STATE", render: col_state },
    Column { header: "PATH", render: col_path },
    Column { header: "LAST_FIRED", render: col_last_fired },
    Column { header: "FIRES", render: col_fires },
    Column { header: "LAST_RUN", render: col_last_run },
    Column { header: "KIND", render: col_kind },
];

/// What `--wide` adds behind [`COLUMNS`].
const WIDE_COLUMNS: &[Column] = &[
    Column { header: "SUPPRESSED", render: col_suppressed },
    Column { header: "SETTLE", render: col_settle },
];

/// Two-space inter-column padding. The header and data rows carry it after their last column too —
/// invisible in fixed-width terminals; the separator row only joins its rules with it.
const COL_GAP: &str = "  ";

fn write_header(out: &mut String, columns: &[&Column], widths: &[usize], styler: Styler) {
    for (col, &width) in columns.iter().zip(widths) {
        let _ = write!(out, "{}{COL_GAP}", styler.paint(style::LABEL, PadRight(col.header, width)));
    }
    out.push('\n');
}

/// One box-drawing dash per column-width cell, joined by [`COL_GAP`]. Each column's dash row matches
/// the header / data widths exactly, so the separator lines up under the labels regardless of cell
/// length. The dash run is a [`Rule`] per column painted [`style::DELIMITER`] — the
/// N-rules-joined-by-gap shape, not one rule.
fn write_separator(out: &mut String, widths: &[usize], styler: Styler) {
    let mut joiner = "";
    for &width in widths {
        let _ = write!(out, "{joiner}{}", styler.paint(style::DELIMITER, Rule(width)));
        joiner = COL_GAP;
    }
    out.push('\n');
}

fn write_row(
    out: &mut String, grid: &[Vec<Cell>], widths: &[usize], row_index: usize, styler: Styler,
) {
    for (col_index, &width) in widths.iter().enumerate() {
        let cell = &grid[col_index][row_index];
        let _ = write!(out, "{}{COL_GAP}", styler.paint(cell.style, PadRight(&cell.text, width)));
    }
    out.push('\n');
}

// --- Per-column renderers. Each returns a [`Cell`]; `-` (painted [`style::MISSING`]) is the
// operator-visible "missing" marker shared with `show`'s vocabulary. A state carries its phase hue,
// a watch that is off [`style::OFF`], a failed last run [`style::ERROR`]; every other value is
// unstyled data.

fn col_name(row: &ListRow) -> Cell {
    Cell::data(&row.name)
}

/// The watch's state, or, where it is off, by whose word.
fn col_state(row: &ListRow) -> Cell {
    match row.disabled {
        Some(by) => Cell::styled(disabled(by), style::OFF),
        None => present_or_missing(row.state, |state| Cell::styled(state, style::state(state))),
    }
}

fn col_path(row: &ListRow) -> Cell {
    Cell::data(&row.path)
}

fn col_last_fired(row: &ListRow) -> Cell {
    present_or_missing(row.last_fired_at.as_ref(), Cell::data)
}

fn col_fires(row: &ListRow) -> Cell {
    present_or_missing(row.fire_count, Cell::data)
}

/// `ok`, or `failed`, painted [`style::ERROR`], where a command of the watch's last run failed.
fn col_last_run(row: &ListRow) -> Cell {
    present_or_missing(row.last_run.as_ref(), |run| match run.failures {
        Some(_) => Cell::styled("failed", style::ERROR),
        None => Cell::data("ok"),
    })
}

/// It attributes the fire-stat `-`s of a dynamic watch's row: a watch that runs nothing itself, and
/// not one that never fired.
fn col_kind(row: &ListRow) -> Cell {
    Cell::data(row.watch_kind)
}

fn col_suppressed(row: &ListRow) -> Cell {
    present_or_missing(row.suppressed_count, Cell::data)
}

fn col_settle(row: &ListRow) -> Cell {
    Cell::data(configured(row.settle_ms))
}

#[cfg(test)]
mod tests {
    use super::render;
    use crate::ipc::protocol::{DisabledSource, ListResponse, ListRow, WireLastRun, WireWatchKind};
    use crate::ipc::render::style::Styler;
    use crate::ipc::wire::WireTime;
    use crate::testkit::strip_ansi;
    use specter_core::testkit::watch_name;
    use specter_core::{Failures, LossyPath, StateLabel, Termination};
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::time::{Duration, UNIX_EPOCH};

    /// The row of a static watch at rest that never fired.
    fn row(name: &str, path: &str) -> ListRow {
        ListRow {
            name: watch_name(name),
            watch_kind: WireWatchKind::Static,
            state: Some(StateLabel::Idle),
            disabled: None,
            path: path.to_owned(),
            anchor: Some(LossyPath::from(Path::new("/tmp/anchor"))),
            last_fired_at: None,
            last_run: None,
            fire_count: Some(0),
            suppressed_count: Some(0),
            settle_ms: 200,
        }
    }

    /// Empty rows render as a definite "no watches declared" signal instead of a blank string, so
    /// the operator is not left guessing whether the request succeeded.
    #[test]
    fn list_table_renders_empty_rows_as_no_watches() {
        let response = ListResponse { rows: vec![] };
        let mut buf = String::new();
        render(&mut buf, &response, false, Styler::Plain);
        assert_eq!(buf, "no watches declared\n");
        let mut buf = String::new();
        render(&mut buf, &response, true, Styler::Plain);
        assert_eq!(buf, "no watches declared\n", "wide mode also surfaces the no-watches signal");
    }

    /// A row says a watch by its state, or by whose word it is off, by its block's path and `settle`,
    /// and by what its runs came to, `-` where there is nothing to say; `--wide` adds two columns
    /// behind the others. A column is as wide as its longest cell: painted, and stripped of its
    /// paint, the table is the plain one.
    #[test]
    fn each_watch_has_its_row_on_or_off() {
        let at = |secs| WireTime::from(UNIX_EPOCH + Duration::from_secs(secs));
        let ran = |failures| {
            Some(WireLastRun { at: at(65), commands: NonZeroU32::new(2).expect("two"), failures })
        };
        let failed = Failures { count: NonZeroU32::MIN, last: Termination::Exit { code: 3 } };
        let silent = |row| ListRow { fire_count: None, suppressed_count: None, ..row };
        let off = |by, row| ListRow { state: None, disabled: Some(by), ..silent(row) };
        let response = ListResponse {
            rows: vec![
                ListRow {
                    state: Some(StateLabel::Batching),
                    last_fired_at: Some(at(60)),
                    last_run: ran(Some(failed)),
                    fire_count: Some(7),
                    suppressed_count: Some(12),
                    settle_ms: 120_000,
                    ..row("build", "/srv/repo")
                },
                off(DisabledSource::Toml, row("held", "/srv/spool")),
                off(DisabledSource::Runtime, row("later", "/srv/spool")),
                ListRow {
                    watch_kind: WireWatchKind::Dynamic,
                    ..silent(row("logs", "/srv/*/logs"))
                },
                ListRow {
                    watch_kind: WireWatchKind::Match,
                    last_fired_at: Some(at(60)),
                    last_run: ran(None),
                    fire_count: Some(2),
                    ..row("logs@/srv/a/logs", "/srv/*/logs")
                },
                row("notes", "/srv/notes"),
            ],
        };
        let drawn = |wide, styler| {
            let mut out = String::new();
            render(&mut out, &response, wide, styler);
            out
        };

        let (narrow, wide) = (drawn(false, Styler::Plain), drawn(true, Styler::Plain));
        // The pad and the gap go on behind a row's last cell, where no eye meets them.
        let table: Vec<&str> = narrow.lines().map(str::trim_end).collect();
        assert_eq!(
            table.join("\n"),
            "\
NAME              STATE               PATH         LAST_FIRED            FIRES  LAST_RUN  KIND
────────────────  ──────────────────  ───────────  ────────────────────  ─────  ────────  ───────
build             batching            /srv/repo    1970-01-01T00:01:00Z  7      failed    static
held              disabled (toml)     /srv/spool   -                     -      -         static
later             disabled (runtime)  /srv/spool   -                     -      -         static
logs              idle                /srv/*/logs  -                     -      -         dynamic
logs@/srv/a/logs  idle                /srv/*/logs  1970-01-01T00:01:00Z  2      ok        match
notes             idle                /srv/notes   -                     0      -         static",
        );
        let added: Vec<&str> = narrow
            .lines()
            .zip(wide.lines())
            .map(|(narrow, wide)| wide.strip_prefix(narrow).expect("the others come first").trim())
            .collect();
        assert_eq!(
            added.join("\n"),
            "\
SUPPRESSED  SETTLE
──────────  ──────
12          2m
-           200ms
-           200ms
-           200ms
0           200ms
0           200ms",
        );
        for (is_wide, plain) in [(false, narrow), (true, wide)] {
            let painted = drawn(is_wide, Styler::Active);
            assert_ne!(painted, plain, "a terminal's table is painted");
            assert_eq!(strip_ansi(&painted), plain);
        }
    }

    /// A name read off a watched tree starts no row and acts on no terminal: its control characters
    /// are written as their escapes, and its column is as wide as what it prints.
    #[test]
    fn a_names_control_characters_are_written_as_their_escapes() {
        let rows = vec![row("logs@/srv/\x1b[31m\nheld", "/srv/*"), row("notes", "/srv/notes")];
        let mut out = String::new();
        render(&mut out, &ListResponse { rows }, false, Styler::Plain);
        let table: Vec<&str> = out.lines().map(str::trim_end).collect();
        assert_eq!(
            table.join("\n"),
            r"NAME                        STATE  PATH        LAST_FIRED  FIRES  LAST_RUN  KIND
──────────────────────────  ─────  ──────────  ──────────  ─────  ────────  ──────
logs@/srv/\x1b[31m\x0aheld  idle   /srv/*      -           0      -         static
notes                       idle   /srv/notes  -           0      -         static",
        );
    }
}
