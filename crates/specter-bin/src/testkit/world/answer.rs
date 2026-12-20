//! What a world answers: a tree is `{name=size dir/{…}}`, a diff is `c:[…] d:[…] m:[…] r:[from>to]`,
//! and an instant is milliseconds after the origin. Three or more siblings alike but for a number
//! counting up by one are written once, as `f01..f30=1`. A size follows `=` so that no pin reads as
//! a format string.

use compact_str::CompactString;
use specter_core::{
    ChildEntry, Diff, DirChild, DirSnapshot, EntryKind, EntryPath, Stamp, StateLabel,
};
use specter_engine::TreeSnapshot;
use std::fmt;
use std::fs;
use std::path::Path;

/// The daemon's answer to a scenario: its pin, and the trace that explains it.
///
/// The pin holds, in the order they came, each run — what the tree held, the engine's view where it
/// held otherwise, the diff — each arrival of a watch at rest (`idle`, `pending`, `parked`) a forward
/// ends in, and each detached watch `gone` once it is reaped; then each watch's end: where it rests,
/// `walking` where a walk of its is still out, and its view and its reference against a fresh whole
/// read, `=` where they are that read, `~` where they hold its names and sizes and not its stamps
/// or identities. The trace holds how the engine reaches it — a line a forward, the refusals its
/// loop stepped folded in, every walk and diagnostic — and moves with the engine where a pin does
/// not.
#[derive(Debug)]
pub struct Answer {
    pub(super) lines: Vec<String>,
    pub(super) trace: Vec<String>,
}

impl Answer {
    /// Assert the answer is `pin`, read a line at a time with its indentation and blank lines
    /// dropped. The answer and its trace are printed first, for the harness to show when the assert
    /// fails.
    ///
    /// # Panics
    ///
    /// Where the answer is not `pin`.
    pub fn pins(&self, pin: &str) {
        println!("answer:\n{self}\n\ntrace:\n{}", self.trace.join("\n"));
        let pin: Vec<&str> = pin.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        assert_eq!(self.to_string(), pin.join("\n"), "the world's answer is not its pin");
    }

    #[must_use]
    pub fn trace(&self) -> &[String] {
        &self.trace
    }
}

impl fmt::Display for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.lines.join("\n"))
    }
}

/// One line of the pin before the end states, with its instant.
#[derive(Debug)]
pub(super) enum Event {
    Run {
        name: CompactString,
        nth: u32,
        forced: bool,
        held: String,
        view: Option<String>,
        target: RunTarget,
    },
    Rest {
        name: CompactString,
        label: StateLabel,
    },
    Gone {
        name: CompactString,
    },
}

/// What a run was handed: the subtree's diff, or the files a per-file watch runs on.
#[derive(Debug)]
pub(super) enum RunTarget {
    Subtree(String),
    PerFile(Vec<EntryPath>),
}

/// A watch at the end: where it rests, whether a walk of its is out, and its view and reference
/// against a fresh whole read.
#[derive(Debug)]
pub(super) struct End {
    pub(super) name: CompactString,
    pub(super) label: StateLabel,
    pub(super) walking: bool,
    pub(super) disk: Option<String>,
    pub(super) view: Side,
    pub(super) reference: Side,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Side {
    Unset,
    /// A reference that is the anchor's absence: it was seen to appear, and no run has left it.
    Absent,
    /// The fresh read itself.
    Disk,
    /// The fresh read's names and sizes, not all its stamps or identities.
    Alike,
    Other(String),
}

impl Side {
    /// `snapshot` against the fresh read `disk`, where the anchor still holds something.
    pub(super) fn new(snapshot: Option<&TreeSnapshot>, disk: Option<&TreeSnapshot>) -> Self {
        match (snapshot, disk) {
            (None, _) => Self::Unset,
            (Some(s), Some(d)) if s.hash() == d.hash() => Self::Disk,
            (Some(s), Some(d)) if tree(s) == tree(d) => Self::Alike,
            (Some(s), _) => Self::Other(tree(s)),
        }
    }
}

/// Render the answer: a name before each line where `named`.
pub(super) fn render(events: &[(u64, Event)], ends: &[End], named: bool) -> Vec<String> {
    let who = |name: &str| if named { format!(" {name}") } else { String::new() };
    let mut lines: Vec<String> = events
        .iter()
        .map(|(elapsed, event)| match event {
            Event::Run { name, nth, forced, held, view, target } => {
                let forced = if *forced { " forced" } else { "" };
                let view = view.as_ref().map_or_default(|view| format!(" view {view}"));
                let target = match target {
                    RunTarget::Subtree(diff) => format!(" diff {diff}"),
                    RunTarget::PerFile(files) => {
                        let files: Vec<&str> = files.iter().map(entry).collect();
                        format!(" per-file[{}]", files.join(","))
                    }
                };
                format!("{elapsed}{} #{nth}{forced} held {held}{view}{target}", who(name))
            }
            Event::Rest { name, label } => format!("{elapsed}{} {label}", who(name)),
            Event::Gone { name } => format!("{elapsed}{} gone", who(name)),
        })
        .collect();
    lines.extend(ends.iter().map(|end| {
        let side = |side: &Side| match side {
            Side::Unset => "unset".to_owned(),
            Side::Absent => "absent".to_owned(),
            Side::Disk => "= disk".to_owned(),
            Side::Alike => "~ disk".to_owned(),
            Side::Other(label) => label.clone(),
        };
        let disk = match (&end.disk, &end.view, &end.reference) {
            (Some(disk), view, reference) if *view != Side::Disk || *reference != Side::Disk => {
                format!("; disk {disk}")
            }
            _ => String::new(),
        };
        let walking = if end.walking { ", walking" } else { "" };
        format!(
            "end{}: {}{walking}{disk}; view {}; reference {}",
            who(&end.name),
            end.label,
            side(&end.view),
            side(&end.reference),
        )
    }));
    lines
}

/// A snapshot's label: what the engine holds of a tree.
pub(super) fn tree(snapshot: &TreeSnapshot) -> String {
    match snapshot {
        TreeSnapshot::Dir(dir) => listing(dir),
        TreeSnapshot::File(leaf) => format!("file={}", leaf.stamp().map_or(0, Stamp::size)),
    }
}

fn listing(dir: &DirSnapshot) -> String {
    braced(dir.entries().iter().map(|(name, child)| {
        let rest = match child {
            ChildEntry::Leaf(leaf) => rest(leaf.kind(), leaf.stamp().map_or(0, Stamp::size)),
            ChildEntry::Dir(DirChild::Covered(dir)) => format!("/{}", listing(dir)),
            ChildEntry::Dir(DirChild::Uncovered(_)) => "/(boundary)".to_owned(),
            ChildEntry::Dir(DirChild::Denied(_)) => "/(denied)".to_owned(),
        };
        (name.to_string(), rest)
    }))
}

/// The disk's label at `path`, read now: what a command run there would meet. `-` where nothing is.
pub(super) fn disk(path: &Path) -> String {
    match fs::symlink_metadata(path) {
        Err(_) => "-".to_owned(),
        Ok(metadata) if metadata.is_dir() => disk_listing(path),
        Ok(metadata) if metadata.is_file() => format!("file={}", metadata.len()),
        Ok(metadata) => rest(kind_of(&metadata), 0),
    }
}

fn disk_listing(path: &Path) -> String {
    let Ok(read) = fs::read_dir(path) else { return "(denied)".to_owned() };
    let mut entries: Vec<(String, String)> = read
        .map(|entry| {
            let entry = entry.expect("a listed entry reads");
            let metadata = fs::symlink_metadata(entry.path()).expect("a listed entry stats");
            let rest = if metadata.is_dir() {
                format!("/{}", disk_listing(&entry.path()))
            } else {
                rest(kind_of(&metadata), metadata.len())
            };
            (entry.file_name().to_string_lossy().into_owned(), rest)
        })
        .collect();
    entries.sort();
    braced(entries.into_iter())
}

/// `{…}` around entries in name order, each its name and what follows it.
fn braced(entries: impl Iterator<Item = (String, String)>) -> String {
    format!("{{{}}}", counted(entries).join(" "))
}

/// Entries in name order, each its name and what follows it; a run of three or more whose names count
/// up by one in a number of one width, between one prefix and one suffix, and whose rests are alike,
/// is written `first..last` and the rest once.
fn counted(entries: impl Iterator<Item = (String, String)>) -> Vec<String> {
    let mut runs: Vec<(String, Vec<String>)> = Vec::new();
    for (name, rest) in entries {
        match runs.last_mut() {
            Some((last_rest, names))
                if *last_rest == rest
                    && follows(names.last().expect("a run holds a name"), &name) =>
            {
                names.push(name);
            }
            _ => runs.push((rest, vec![name])),
        }
    }
    runs.into_iter()
        .flat_map(|(rest, names)| match names.as_slice() {
            [first, .., last] if names.len() >= 3 => vec![format!("{first}..{last}{rest}")],
            _ => names.into_iter().map(|name| format!("{name}{rest}")).collect(),
        })
        .collect()
}

/// Whether `next` is `name` with its last number one more, at the same width.
fn follows(name: &str, next: &str) -> bool {
    /// A name's prefix, its last number, and what follows the number.
    fn split(name: &str) -> Option<(&str, &str, &str)> {
        let end = name.rfind(|c: char| c.is_ascii_digit())? + 1;
        let start = name[..end].rfind(|c: char| !c.is_ascii_digit()).map_or(0, |i| i + 1);
        Some((&name[..start], &name[start..end], &name[end..]))
    }
    match (split(name), split(next)) {
        (Some((prefix, digits, suffix)), Some((next_prefix, next_digits, next_suffix))) => {
            prefix == next_prefix
                && suffix == next_suffix
                && digits.len() == next_digits.len()
                && digits.parse::<u64>().ok().and_then(|n| n.checked_add(1))
                    == next_digits.parse().ok()
        }
        _ => false,
    }
}

fn kind_of(metadata: &fs::Metadata) -> EntryKind {
    let kind = metadata.file_type();
    if kind.is_file() {
        EntryKind::File
    } else if kind.is_dir() {
        EntryKind::Dir
    } else if kind.is_symlink() {
        EntryKind::Symlink
    } else {
        EntryKind::Special
    }
}

/// What follows a leaf's name: its size, or what it is where no size says anything.
fn rest(kind: EntryKind, size: u64) -> String {
    match kind {
        EntryKind::File | EntryKind::Dir => format!("={size}"),
        EntryKind::Symlink => "(symlink)".to_owned(),
        EntryKind::Special => "(special)".to_owned(),
    }
}

/// An entry's label: its path under the anchor, `.` at the anchor's own.
pub(super) fn entry(relative: &EntryPath) -> &str {
    if relative.is_base() { "." } else { relative.as_str() }
}

/// A diff's label; `-` where the run was handed none.
pub(super) fn diff(diff: Option<&Diff>) -> String {
    let Some(diff) = diff else { return "-".to_owned() };
    if diff.is_empty() {
        return "∅".to_owned();
    }
    let names = |refs: &[specter_core::EntryRef]| {
        counted(refs.iter().map(|r| (entry(&r.relative).to_owned(), String::new()))).join(",")
    };
    let mut parts = Vec::new();
    for (tag, refs) in [("c", &diff.created), ("d", &diff.deleted), ("m", &diff.modified)] {
        if !refs.is_empty() {
            parts.push(format!("{tag}:[{}]", names(refs)));
        }
    }
    if !diff.renamed.is_empty() {
        let renames: Vec<String> = diff
            .renamed
            .iter()
            .map(|r| format!("{}>{}", entry(&r.from.relative), entry(&r.to.relative)))
            .collect();
        parts.push(format!("r:[{}]", renames.join(",")));
    }
    parts.join(" ")
}
