//! `specter list -o human` renderer — column-padded table.
//!
//! Default columns: `NAME STATE ANCHOR LAST_FIRED FIRES LAST_RUN REACTION DISABLED`. `--wide` adds:
//! `PROFILE_ID SUB_ID DEDUP_SUPPRESSED SETTLE`.
//!
//! `&[Column]` of `fn` pointers is the dispatch — no trait, no generics, no `Box`. Adding a column
//! is one `Column { header, render }` literal. The two column sets are `const &[Column]` so the
//! layout is data, not control flow.
//!
//! Each cell renders once per row into a [`Vec`] grid as a [`Cell`] — its plain text plus the
//! [`anstyle::Style`] to paint it with. Column widths derive from the plain `text.len()`, so the
//! SGR bytes a `Styler::Active` paint adds never shift a column: stripping the ANSI from a styled
//! render reproduces the plain layout byte-for-byte.

use std::fmt::Write as _;

use anstyle::Style;

use crate::ipc::protocol::{ListResponse, ListRow};
use crate::ipc::render::style::{self, PadRight, Rule, Styler};

/// Render the response as one operator-readable block into the caller's buffer.
///
/// `wide = true` includes the four extra columns. Writes `no watches declared\n` for an empty
/// response so the operator sees a definite signal, not blank output. `styler` gates ANSI styling
/// on the resolved stdout stream.
pub(crate) fn render(out: &mut String, response: &ListResponse, wide: bool, styler: Styler) {
    if response.rows.is_empty() {
        out.push_str("no watches declared\n");
        return;
    }
    let columns = if wide { ALL_COLUMNS } else { DEFAULT_COLUMNS };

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
    write_header(out, columns, &widths, styler);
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
    /// An unstyled value cell.
    const fn data(text: String) -> Self {
        Self { text, style: Style::new() }
    }

    /// The `-` placeholder for an absent value, painted [`style::MISSING`].
    fn missing() -> Self {
        Self { text: "-".to_string(), style: style::MISSING }
    }

    /// A value cell painted with an explicit style.
    const fn styled(text: String, style: Style) -> Self {
        Self { text, style }
    }
}

/// Map an `Option` to a cell: `Some` through `present`, `None` to the shared [`Cell::missing`]
/// marker. Collapses the `Option → "-"` arm every optional column would otherwise restate — including
/// the styled present-arms (`state`, `disabled`, the ids), since `present` returns any [`Cell`].
fn present_or_missing<T>(value: Option<T>, present: impl FnOnce(T) -> Cell) -> Cell {
    value.map_or_else(Cell::missing, present)
}

const DEFAULT_COLUMNS: &[Column] = &[
    Column { header: "NAME", render: col_name },
    Column { header: "STATE", render: col_state },
    Column { header: "ANCHOR", render: col_anchor },
    Column { header: "LAST_FIRED", render: col_last_fired },
    Column { header: "FIRES", render: col_fires },
    Column { header: "LAST_RUN", render: col_last_run },
    Column { header: "REACTION", render: col_reaction },
    Column { header: "DISABLED", render: col_disabled },
];

const ALL_COLUMNS: &[Column] = &[
    Column { header: "NAME", render: col_name },
    Column { header: "STATE", render: col_state },
    Column { header: "ANCHOR", render: col_anchor },
    Column { header: "LAST_FIRED", render: col_last_fired },
    Column { header: "FIRES", render: col_fires },
    Column { header: "LAST_RUN", render: col_last_run },
    Column { header: "REACTION", render: col_reaction },
    Column { header: "DISABLED", render: col_disabled },
    Column { header: "PROFILE_ID", render: col_profile_id },
    Column { header: "SUB_ID", render: col_sub_id },
    Column { header: "DEDUP_SUPPRESSED", render: col_dedup },
    Column { header: "SETTLE", render: col_settle },
];

/// Two-space inter-column padding. The header and data rows carry it after their last column too —
/// invisible in fixed-width terminals; the separator row only joins its rules with it.
const COL_GAP: &str = "  ";

fn write_header(out: &mut String, columns: &[Column], widths: &[usize], styler: Styler) {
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
// operator-visible "missing" marker shared with `show`'s vocabulary. `state` carries its phase hue,
// `disabled` is [`style::OFF`], a failed last run [`style::ERROR`], the ids are [`style::SECONDARY`];
// every other value is unstyled data.

fn col_name(row: &ListRow) -> Cell {
    Cell::data(row.name.clone())
}

fn col_state(row: &ListRow) -> Cell {
    present_or_missing(row.state, |s| Cell::styled(s.to_string(), style::state(s)))
}

fn col_anchor(row: &ListRow) -> Cell {
    present_or_missing(row.anchor.as_ref(), |p| Cell::data(p.to_string()))
}

fn col_last_fired(row: &ListRow) -> Cell {
    present_or_missing(row.last_fired_at.as_ref(), |t| Cell::data(t.to_string()))
}

fn col_fires(row: &ListRow) -> Cell {
    present_or_missing(row.fire_count, |n| Cell::data(n.to_string()))
}

/// `ok`, or `failed`, painted [`style::ERROR`], where a command of the watch's last run failed.
fn col_last_run(row: &ListRow) -> Cell {
    present_or_missing(row.last_run.as_ref(), |run| match run.failures {
        Some(_) => Cell::styled("failed".to_string(), style::ERROR),
        None => Cell::data("ok".to_string()),
    })
}

/// `spawn` / `mint` — attributes the fire-stat `-`s on a template row (a `mint` never fires), so
/// the blank cells read as structural rather than mysterious. `-` only on non-attached rows.
fn col_reaction(row: &ListRow) -> Cell {
    present_or_missing(row.reaction, |k| Cell::data(k.to_string()))
}

fn col_disabled(row: &ListRow) -> Cell {
    present_or_missing(row.disabled, |source| Cell::styled(source.to_string(), style::OFF))
}

fn col_profile_id(row: &ListRow) -> Cell {
    present_or_missing(row.profile, |id| Cell::styled(id.0.to_string(), style::SECONDARY))
}

fn col_sub_id(row: &ListRow) -> Cell {
    present_or_missing(row.sub, |id| Cell::styled(id.0.to_string(), style::SECONDARY))
}

fn col_dedup(row: &ListRow) -> Cell {
    present_or_missing(row.dedup_suppressed_count, |n| Cell::data(n.to_string()))
}

fn col_settle(row: &ListRow) -> Cell {
    present_or_missing(row.settle_ms, |millis| Cell::data(format!("{millis}ms")))
}

#[cfg(test)]
mod tests {
    use super::render;
    use crate::ipc::protocol::{DisabledSource, ListResponse, ListRow};
    use crate::ipc::render::style::Styler;
    use crate::ipc::wire::{
        WireFailures, WireLastRun, WirePath, WireReactionKind, WireTermination, WireTime,
    };
    use specter_core::StateLabel;
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::time::UNIX_EPOCH;

    fn attached_row(name: &str) -> ListRow {
        ListRow {
            name: name.to_string(),
            state: Some(StateLabel::Idle),
            anchor: Some(WirePath::from(Path::new("/tmp/anchor"))),
            last_fired_at: None,
            last_run: None,
            fire_count: Some(0),
            dedup_suppressed_count: Some(0),
            settle_ms: Some(500),
            reaction: Some(WireReactionKind::Spawn),
            disabled: None,
            sub: Some(crate::ipc::protocol::WireId(11)),
            profile: Some(crate::ipc::protocol::WireId(22)),
            minted_by: None,
        }
    }

    /// A discovery-template row — `mint` reaction, structurally absent fire stats.
    fn mint_row(name: &str) -> ListRow {
        ListRow {
            name: name.to_string(),
            state: Some(StateLabel::Idle),
            anchor: Some(WirePath::from(Path::new("/tmp/anchor"))),
            last_fired_at: None,
            last_run: None,
            fire_count: None,
            dedup_suppressed_count: None,
            settle_ms: Some(150),
            reaction: Some(WireReactionKind::Mint),
            disabled: None,
            sub: Some(crate::ipc::protocol::WireId(33)),
            profile: Some(crate::ipc::protocol::WireId(44)),
            minted_by: None,
        }
    }

    fn disabled_row(name: &str, source: DisabledSource) -> ListRow {
        ListRow {
            name: name.to_string(),
            state: None,
            anchor: None,
            last_fired_at: None,
            last_run: None,
            fire_count: None,
            dedup_suppressed_count: None,
            settle_ms: None,
            reaction: None,
            disabled: Some(source),
            sub: None,
            profile: None,
            minted_by: None,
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

    /// Default columns include `NAME`, `STATE`, `ANCHOR`, `LAST_FIRED`, `FIRES`, `LAST_RUN`,
    /// `REACTION` and `DISABLED`, and NOT the four wide-only columns (`PROFILE_ID`, `SUB_ID`,
    /// `DEDUP_SUPPRESSED`, `SETTLE`).
    #[test]
    fn list_table_default_columns_excludes_wide_only() {
        let response = ListResponse { rows: vec![attached_row("foo")] };
        let mut out = String::new();
        render(&mut out, &response, false, Styler::Plain);
        for label in
            ["NAME", "STATE", "ANCHOR", "LAST_FIRED", "FIRES", "LAST_RUN", "REACTION", "DISABLED"]
        {
            assert!(out.contains(label), "missing column {label}: {out}");
        }
        for wide in ["PROFILE_ID", "SUB_ID", "DEDUP_SUPPRESSED", "SETTLE"] {
            assert!(!out.contains(wide), "default mode must not include wide column {wide}: {out}");
        }
    }

    /// `--wide` adds the four extra columns. The default columns remain present (wide is additive,
    /// not replacing).
    #[test]
    fn list_table_wide_adds_profile_sub_dedup_settle() {
        let response = ListResponse { rows: vec![attached_row("foo")] };
        let mut out = String::new();
        render(&mut out, &response, true, Styler::Plain);
        for label in [
            "NAME",
            "STATE",
            "ANCHOR",
            "LAST_FIRED",
            "FIRES",
            "REACTION",
            "DISABLED",
            "PROFILE_ID",
            "SUB_ID",
            "DEDUP_SUPPRESSED",
            "SETTLE",
        ] {
            assert!(out.contains(label), "missing column {label}: {out}");
        }
    }

    /// A template row attributes its structural blanks: REACTION renders `mint` while the fire-stat
    /// cells render the shared `-` marker — the operator reads "cannot fire", not "never fired" or
    /// "not attached".
    #[test]
    fn list_table_mint_row_attributes_missing_fire_stats() {
        let response = ListResponse { rows: vec![mint_row("disc"), attached_row("plain")] };
        let mut out = String::new();
        render(&mut out, &response, false, Styler::Plain);
        let disc = out.lines().find(|l| l.starts_with("disc")).expect("template row present");
        assert!(disc.contains("mint"), "REACTION cell carries mint: {disc:?}");
        assert!(disc.contains('-'), "fire-stat cells render the `-` marker: {disc:?}");
        let plain = out.lines().find(|l| l.starts_with("plain")).expect("spawn row present");
        assert!(plain.contains("spawn"), "REACTION cell carries spawn: {plain:?}");
    }

    /// The separator row spans each column's width with the box-drawing dash. The separator is at
    /// least as wide as the corresponding header — never empty (`"─".repeat(0)` would regress this).
    #[test]
    fn list_table_separator_repeats_per_column_width() {
        let response = ListResponse { rows: vec![attached_row("foo")] };
        let mut out = String::new();
        render(&mut out, &response, false, Styler::Plain);
        let mut lines = out.lines();
        let header = lines.next().expect("header line");
        let separator = lines.next().expect("separator line");
        let dash_count = separator.chars().filter(|c| *c == '─').count();
        // NAME (4) + STATE (5) + ANCHOR (6) + LAST_FIRED (10) + FIRES (5) + LAST_RUN (8) + REACTION
        // (8) + DISABLED (8) = 54 — header widths bound the separator from below.
        assert!(
            dash_count >= 54,
            "separator must repeat per-column-width; got {dash_count} dashes from {separator:?}",
        );
        assert!(
            !separator.is_empty(),
            "separator must not be empty (regression guard against `repeat(0)`)",
        );
        assert!(header.contains("NAME"), "header line carries column labels: {header:?}");
    }

    /// `LAST_RUN` says how each watch's last run ended: `ok`, `failed` where a command failed, and
    /// `-` before a first run has ended.
    #[test]
    fn list_table_says_how_each_last_run_ended() {
        let ended = |failures| {
            let at = WireTime::from(UNIX_EPOCH);
            Some(WireLastRun { at, commands: NonZeroU32::MIN, failures })
        };
        let failed =
            WireFailures { failed: NonZeroU32::MIN, last: WireTermination::Exit { code: 3 } };
        let response = ListResponse {
            rows: vec![
                ListRow { last_run: ended(None), ..attached_row("clean") },
                ListRow { last_run: ended(Some(failed)), ..attached_row("failing") },
                attached_row("fresh"),
            ],
        };
        let mut out = String::new();
        render(&mut out, &response, false, Styler::Plain);
        let column = out.lines().next().and_then(|header| header.find("LAST_RUN")).expect("header");
        let cell = |name: &str| {
            let row = out.lines().find(|line| line.starts_with(name)).expect("the watch's row");
            row[column..].split_whitespace().next().map(str::to_owned)
        };
        assert_eq!(
            [cell("clean"), cell("failing"), cell("fresh")],
            [Some("ok".into()), Some("failed".into()), Some("-".into())],
        );
    }

    /// Disabled-source labels render verbatim — `runtime` / `toml` match the `DisabledSource`
    /// `snake_case` serde rename.
    #[test]
    fn list_table_disabled_renders_source_label() {
        let response = ListResponse {
            rows: vec![
                disabled_row("on_runtime", DisabledSource::Runtime),
                disabled_row("on_toml", DisabledSource::Toml),
            ],
        };
        let mut out = String::new();
        render(&mut out, &response, false, Styler::Plain);
        assert!(out.contains("runtime"), "missing 'runtime' label: {out}");
        assert!(out.contains("toml"), "missing 'toml' label: {out}");
    }

    /// Geometry parity: an `Active` render of a multi-row table, stripped of every SGR escape, is
    /// byte-identical to the `Plain` render in both default and wide modes — proving the painted
    /// cells occupy exactly the same columns (widths fold over the plain `text.len()`, never the
    /// SGR bytes a paint adds).
    #[test]
    fn list_active_preserves_column_geometry() {
        use crate::testkit::strip_ansi;

        let response = ListResponse {
            rows: vec![
                attached_row("alpha"),
                disabled_row("bravo", DisabledSource::Runtime),
                attached_row("charlie-longer-name"),
            ],
        };
        for wide in [false, true] {
            let mut active = String::new();
            render(&mut active, &response, wide, Styler::Active);
            let mut plain = String::new();
            render(&mut plain, &response, wide, Styler::Plain);
            assert!(active.contains('\x1b'), "Active emits SGR (wide={wide}): {active:?}");
            assert_eq!(
                strip_ansi(&active),
                plain,
                "stripped Active must equal Plain (wide={wide}) — geometry preserved",
            );
        }
    }
}
