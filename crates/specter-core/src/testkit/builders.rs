//! Pure fixture constructors shared across engine, sensor, and actuator test suites.
//!
//! These build `core` values only — no `Engine`, no I/O. They are the single canonical shape for
//! fixtures across the test suites, so a fixture's layout cannot silently drift between files.

use crate::testkit::single_exec_program;
use crate::{
    ActionProgram, ArgPart, ArgTemplate, ChildEntry, DirChild, DirMetadata, DirSnapshot, EntryKind,
    FsIdentity, LeafEntry, PathSet, ProbeOutcome, ProofAuthority,
};
use compact_str::CompactString;
use slotmap::KeyData;
use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

/// Build a flat single-level directory snapshot from `(name, kind, inode)` triples.
///
/// Every leaf gets `size = 0`, `mtime = UNIX_EPOCH`, `device = 0`; a `Dir` child is stored
/// `Uncovered` (the walker did not recurse). The root metadata is the zero sentinel. This is the
/// synthetic shape engine tests use to drive verdicts by hash equality — two `dir_snapshot` calls
/// with equal children hash equal.
///
/// Names must be single path components: a `'/'` is a fixture bug (a nested key never round-trips
/// through the `BTreeMap<CompactString, _>`), caught loudly in dev/CI and inert in release — the
/// same discipline as the engine's own tripwires.
#[must_use]
pub fn dir_snapshot(children: &[(&str, EntryKind, u64)]) -> Arc<DirSnapshot> {
    let mut entries: BTreeMap<CompactString, ChildEntry> = BTreeMap::new();
    for &(name, kind, inode) in children {
        debug_assert!(
            !name.contains('/'),
            "dir_snapshot: '{name}' must be a single path component, not a nested path",
        );
        let child = match kind {
            EntryKind::Dir => ChildEntry::Dir(DirChild::Uncovered(FsIdentity::synthetic(inode, 0))),
            _ => ChildEntry::Leaf(LeafEntry::synthetic(
                kind,
                0,
                UNIX_EPOCH,
                FsIdentity::synthetic(inode, 0),
            )),
        };
        entries.insert(CompactString::new(name), child);
    }
    Arc::new(DirSnapshot::new(
        DirMetadata::synthetic(UNIX_EPOCH, FsIdentity::synthetic(0, 0)),
        entries,
    ))
}

/// A synthetic file `LeafEntry` for [`anchor_ok`] / File-anchored quiescence proofs.
///
/// The leaf analogue of [`dir_snapshot`]'s per-child construction (`size = 0`, `mtime = UNIX_EPOCH`,
/// `device = 0`; only `kind` and `inode` identify it). Two equal-arg calls hash equal, so two reads
/// of one leaf agree by construction.
#[must_use]
pub fn file_leaf(kind: EntryKind, inode: u64) -> LeafEntry {
    LeafEntry::synthetic(kind, 0, UNIX_EPOCH, FsIdentity::synthetic(inode, 0))
}

/// A `Covered` Dir child wrapping `snapshot` — the walker-recursed shape [`dir_snapshot`] cannot
/// express.
///
/// Compose with [`dir_snapshot_nested`] to build the chain-shaped snapshots a `MatchChain` walk
/// produces: covered chain dirs down to the terminus, `Uncovered` dirs / `Leaf`s at it.
#[must_use]
pub const fn covered(snapshot: Arc<DirSnapshot>) -> ChildEntry {
    ChildEntry::Dir(DirChild::Covered(snapshot))
}

/// An `Uncovered` Dir child identified by `inode` — the recursion-edge refusal shape.
///
/// A chain terminus dir or a cross-fs boundary; mirrors [`dir_snapshot`]'s Dir-child construction
/// as a standalone entry for [`dir_snapshot_nested`].
#[must_use]
pub const fn uncovered(inode: u64) -> ChildEntry {
    ChildEntry::Dir(DirChild::Uncovered(FsIdentity::synthetic(inode, 0)))
}

/// A `Denied` Dir child identified by `inode` — a directory the shape lists that the walk could not
/// read and holds no earlier listing of. Standalone entry for [`dir_snapshot_nested`].
#[must_use]
pub const fn denied(inode: u64) -> ChildEntry {
    ChildEntry::Dir(DirChild::Denied(FsIdentity::synthetic(inode, 0)))
}

/// A `Leaf` child of `kind` identified by `inode` — [`file_leaf`] wrapped as a [`ChildEntry`] for
/// [`dir_snapshot_nested`].
#[must_use]
pub fn leaf(kind: EntryKind, inode: u64) -> ChildEntry {
    ChildEntry::Leaf(file_leaf(kind, inode))
}

/// A regular file of `size` bytes identified by `inode` — [`leaf`]'s sibling for a listing whose
/// read tells a file grown by its size.
#[must_use]
pub fn file(inode: u64, size: u64) -> ChildEntry {
    let fs_id = FsIdentity::synthetic(inode, 0);
    ChildEntry::Leaf(LeafEntry::synthetic(EntryKind::File, size, UNIX_EPOCH, fs_id))
}

/// Build a directory snapshot from pre-built children — the nested sibling of [`dir_snapshot`].
///
/// For fixtures that need `Covered` Dir chains, which `dir_snapshot`'s flat `(name, kind, inode)`
/// triples cannot express. Children come from [`covered`] / [`covered_at`] / [`uncovered`] /
/// [`denied`] / [`leaf`]; the root metadata is the same zero sentinel as [`dir_snapshot`]'s, so equal
/// children hash equal across calls.
///
/// Names must be single path components — same loud-in-dev discipline as [`dir_snapshot`].
#[must_use]
pub fn dir_snapshot_nested(children: &[(&str, ChildEntry)]) -> Arc<DirSnapshot> {
    dir_snapshot_nested_at(0, children)
}

/// A `Covered` Dir child of identity `inode` listing `children`.
///
/// The read directory a fixture matches by identity, such as the one a [`denied`] entry of the same
/// `inode` opens into; [`covered`] wraps a snapshot whose root carries the zero sentinel instead.
#[must_use]
pub fn covered_at(inode: u64, children: &[(&str, ChildEntry)]) -> ChildEntry {
    covered(dir_snapshot_nested_at(inode, children))
}

/// [`dir_snapshot_nested`] for a directory of identity `inode`, where a fixture tells its listings
/// apart by their roots.
#[must_use]
pub fn dir_snapshot_nested_at(inode: u64, children: &[(&str, ChildEntry)]) -> Arc<DirSnapshot> {
    let mut entries: BTreeMap<CompactString, ChildEntry> = BTreeMap::new();
    for (name, child) in children {
        debug_assert!(
            !name.contains('/'),
            "dir_snapshot_nested: '{name}' must be a single path component, not a nested path",
        );
        entries.insert(CompactString::new(name), child.clone());
    }
    Arc::new(DirSnapshot::new(
        DirMetadata::synthetic(UNIX_EPOCH, FsIdentity::synthetic(inode, 0)),
        entries,
    ))
}

/// The [`PathSet`] of `paths` — the canonical fixture for a set of paths a burst reads, their LCA
/// and the root a walk over them takes.
///
/// Paths must be **absolute**, as production's are (a slot's root-materialised `Arc<Path>`): an LCA
/// is shared from the root down, so a relative path is a fixture bug, caught loudly in dev/CI and
/// inert in release (the same discipline as [`dir_snapshot`]'s single-component-name check).
#[must_use]
pub fn path_set(paths: &[&str]) -> PathSet {
    paths
        .iter()
        .map(|path| {
            debug_assert!(
                path.starts_with('/'),
                "path_set: '{path}' must be an absolute path \
                 (production captures a root-materialised Arc<Path>)",
            );
            Arc::from(Path::new(path))
        })
        .collect()
}

/// A `Subtree` outcome whose walk discharged its obligation.
///
/// The overwhelmingly common engine-test shape (a fully-read, settled subtree): shorthand for the
/// `SubtreeProven { snapshot, authority: ProofAuthority::Authoritative }` literal.
#[must_use]
pub const fn proven(snapshot: Arc<DirSnapshot>) -> ProbeOutcome {
    ProbeOutcome::SubtreeProven { snapshot, authority: ProofAuthority::Authoritative }
}

/// A `Descent` structural answer about the awaited head segment — `Some(kind)` present, `None` absent
/// under a healthy prefix. No proof obligation (structural query, not a quiescence observation).
#[must_use]
pub const fn segment_observed(kind: Option<EntryKind>) -> ProbeOutcome {
    ProbeOutcome::SegmentObserved { kind }
}

/// An `AnchorOk` outcome — a File/Symlink anchor's `lstat` result.
///
/// Completes the success-outcome trio with [`proven`] (`SubtreeProven`) and [`segment_observed`]
/// (`SegmentObserved`); pair with [`file_leaf`] for a File-anchored read.
#[must_use]
pub const fn anchor_ok(leaf: LeafEntry) -> ProbeOutcome {
    ProbeOutcome::AnchorOk(leaf)
}

/// The canonical no-op action program (`/bin/true`, single exec).
///
/// The shape every engine/actuator test that does not assert on argv wants; operationally identical
/// to config-lowering one `exec = ["/bin/true"]`.
#[must_use]
pub fn empty_program() -> Arc<ActionProgram> {
    single_exec_program([ArgTemplate::new([ArgPart::literal("/bin/true")])], Duration::MAX)
}

/// Slot `number`'s first key, of the family its field asks for.
#[must_use]
pub fn key<K: From<KeyData>>(number: u64) -> K {
    K::from(KeyData::from_ffi(number))
}

/// `count` as a concurrency, for a count a test knows is not zero.
#[must_use]
pub const fn non_zero(count: usize) -> NonZeroUsize {
    NonZeroUsize::new(count).expect("a concurrency a test writes is not zero")
}
