//! Hierarchical snapshot — `DirSnapshot`, `LeafEntry`, `DirChild`, `ChildEntry`, `DirMeta`, and the
//! engine-facing `TreeSnapshot` enum (re-exported at the lib root as [`crate::TreeSnapshot`]).
//!
//! ## Identity model
//!
//! - Snapshots are tree-shaped. Each `DirSnapshot` owns one directory's `lstat` triple ([`DirMeta`]),
//!   the `ScanConfig` hash they were captured under (`captured_with`), and a `BTreeMap<CompactString,
//!   ChildEntry>` of direct children (string-keyed — keeps the hash cross-process stable).
//! - Children are either [`LeafEntry`] (file/symlink/other; no recursion) or [`DirChild`] (directory;
//!   a sum type of the three things a walk can truthfully say of one — `Covered(Arc<DirSnapshot>)`,
//!   `Uncovered(FsIdentity)` and `Denied(FsIdentity)`). `Uncovered` means the shape does not list
//!   the directory (beyond `max_depth`, cross-filesystem, a chain terminus); `Denied` that the shape
//!   lists it and the walk could not read it. The sum makes the discrimination structural rather
//!   than `Option`-tagged.
//! - A `DirSnapshot` carries no engine-side identity. The walker speaks paths; the engine speaks
//!   resources; navigation helpers ([`subtree_at_dir`], [`TreeSnapshot::subtree_at`]) take an
//!   explicit `anchor: ResourceId` so the caller's anchor invariant lives at the call site rather
//!   than as a stamp on the wire payload.
//!
//! ## Hashing
//!
//! - [`LeafEntry::leaf_hash`] folds the leaf's kind, its [`Stamp`] where it holds one, and its
//!   `fs_id`.
//! - [`DirSnapshot::dir_hash`] folds `captured_with`, the directory's own `fs_id`, an entry-count
//!   length-prefix, then each `(name, ChildEntry)` pair in lex order, with a per-variant tag
//!   distinguishing the four child shapes: `Leaf` contributes `leaf_hash`, `Dir(Covered)` contributes
//!   the subtree's `dir_hash`, and `Dir(Uncovered)` and `Dir(Denied)` each contribute the raw `fs_id`
//!   under their own tag (the walk holds no observation beyond the directory's identity, and a
//!   boundary and a denied directory of one identity fold apart). `root_meta.mtime` is **not** folded
//!   — `dir_hash` is filter-aware identity ("are these snapshots observably the same to the user?"),
//!   and a directory's mtime bumps on every dirent-block change including filtered-out entries
//!   (`.DS_Store`, hidden files, excluded paths) the user-configured filter would never present.
//!   The walker's mtime-skip optimisation reads `root_meta.mtime` as a struct field on
//!   [`DirSnapshot`] (its own kernel-aware identity); no consumer needs the value composed into the
//!   hash.
//! - Both hashes are computed **eagerly at construction** and stored as plain `u128` fields. The
//!   walker pays SipHash24 on its worker thread (parallel pool); the engine driver reads the field
//!   via a `const fn` accessor. Eager construction collapses the prior `OnceLock<u128>` cache
//!   discipline (manual `Clone` / `PartialEq` / `Debug` impls, `with_cached_hash` poisoning hazard)
//!   into a function-of-data invariant: `leaf_hash(l) == compute_leaf_hash(l.fields)` and
//!   `dir_hash(d) == compute_dir_hash(d.fields)` hold by construction, not by convention.
//! - 128-bit width (`siphasher::sip128`): pair-comparison space at scale (`O(levels × bursts ×
//!   profiles)`) makes 64-bit collision probability uncomfortable; 128 bits is astronomically safe.
//! - `FsIdentity` folds into a digest only via [`crate::fs_id::encode_into`] (`inode` then `device`,
//!   each a little-endian `u64`); nested digests (`leaf_hash`, `dir_hash`) fold through
//!   `StableHasher::put_u128`, an endian-explicit width. Pinned by
//!   `fs_id::tests::encode_into_matches_inode_then_device` plus the snapshot goldens so a field
//!   reorder or encoding change fires at nextest time before goldens silently drift.
//!
//! ## Mutability and concurrency
//!
//! - `DirSnapshot` and `LeafEntry` are fully immutable post-construction — every field is a plain
//!   value or an `Arc<...>`, with no interior mutability. Both types are `Send + Sync` trivially;
//!   pinned by a compile-time `Send + Sync` assertion in tests.
//! - Splice and graft build *new* `Arc<DirSnapshot>`s — never mutate-through-Arc — so engine and
//!   walker can share `Arc<DirSnapshot>` handles without locks.

use crate::burst::PathSet;
use crate::diag::SpliceFailureCause;
use crate::diff::{Diff, EntryRef, Rename};
use crate::fs_id::{FsIdentity, encode_into};
use crate::hash::{hasher_128, put_systemtime_into};
use crate::ids::ResourceId;
use crate::snapshot::EntryKind;
use crate::tree::Tree;
use compact_str::CompactString;
use smallvec::{SmallVec, smallvec};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};
use std::sync::Arc;
use std::time::SystemTime;

// ---------------------------------------------------------------------------
// DirMeta
// ---------------------------------------------------------------------------

/// `lstat` pair of a directory: the load-bearing fields for the V5 walker's mtime-skip plus the
/// kernel identity guarding against the delete-and-recreate-at-same-path case.
///
/// `mtime` drives the skip; `fs_id` defends against the case where the directory was unlinked and
/// recreated at the same path between probes (the recreation gets a fresh inode under POSIX semantics
/// — same name, different identity).
///
/// ## Atomicity invariant
///
/// `mtime` and `fs_id` are meaningful only as the pair read from a *single* `lstat`: across two
/// `lstat`s the kernel can bump the mtime and recycle the inode independently, so a torn `(mtime,
/// fs_id)` assembled from separate observations names no coherent directory state. The fields are
/// private and the sole production constructor, [`DirMeta::from_metadata`], reads both halves from
/// one `&Metadata`. The pair feeds both `compute_dir_hash` (via `fs_id`) and the walker's
/// whole-`DirMeta` mtime-skip compare, so a torn pair is correctness-adjacent, not hygiene — the
/// invariant is discharged by the type, not by caller convention.
///
/// `Ord`/`PartialOrd` are intentionally absent: nothing orders `DirMeta` (the `pair_renames` index
/// keys on `FsIdentity`). `Eq`/ `PartialEq` are load-bearing — the walker's mtime-skip compares the
/// whole pair and [`DirSnapshot`]'s derived `PartialEq` composes it.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DirMeta {
    mtime: SystemTime,
    fs_id: FsIdentity,
}

impl DirMeta {
    /// Construct from a single freshly-`lstat`ed `Metadata`.
    ///
    /// Both halves are read here, inside the constructor, from the *same* `&Metadata` — this is what
    /// discharges the atomicity invariant at the type boundary. `Metadata::modified` and
    /// `MetadataExt::ino`/`dev` read fields the sensor's `lstat` already populated; they are *not*
    /// syscalls, so this stays consistent with `core`'s no-I/O discipline (I1).
    ///
    /// The `UNIX_EPOCH` mtime fallback (platform without a usable modified-time) is centralised here
    /// — the single production source of a `DirMeta` mtime, so the sentinel cannot vary across walker
    /// call sites.
    #[cfg(unix)]
    #[must_use]
    pub fn from_metadata(meta: &std::fs::Metadata) -> Self {
        Self {
            mtime: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
            fs_id: FsIdentity::from_metadata(meta),
        }
    }

    /// The directory mtime observed at `lstat` time — the walker's mtime-skip key.
    #[must_use]
    pub const fn mtime(self) -> SystemTime {
        self.mtime
    }

    /// The directory's kernel identity observed at `lstat` time.
    #[must_use]
    pub const fn fs_id(self) -> FsIdentity {
        self.fs_id
    }

    /// Test-only constructor from explicit halves, bypassing the single-`lstat` provenance
    /// [`DirMeta::from_metadata`] enforces. Compiled only under `cfg(test)` or the `testkit` feature,
    /// mirroring [`FsIdentity::synthetic`].
    #[cfg(any(test, feature = "testkit"))]
    #[must_use]
    pub const fn synthetic(mtime: SystemTime, fs_id: FsIdentity) -> Self {
        Self { mtime, fs_id }
    }
}

// ---------------------------------------------------------------------------
// LeafEntry
// ---------------------------------------------------------------------------

/// Direct child that is *not* a directory: a regular file, a symlink, or a special file.
///
/// Every field is private: every production leaf is built from one `&Metadata` via
/// [`LeafEntry::from_metadata`] / [`LeafEntry::from_metadata_or_inherit`], so what it holds is one
/// `lstat`'s and `leaf_hash == compute_leaf_hash(body, fs_id)` holds by construction. `Clone` /
/// `PartialEq` / `Debug` auto-derive correctly because the hash is a pure function of the data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeafEntry {
    body: LeafBody,
    fs_id: FsIdentity,
    leaf_hash: u128,
}

/// What a leaf is, and what it folds beside its identity. A special file — a FIFO, a socket, a device
/// — folds nothing more: traffic through it moves its size and mtime, and changes nothing in the
/// tree.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum LeafBody {
    File(Stamp),
    Symlink(Stamp),
    Special,
}

/// A regular file's or a symlink's size and mtime, from the `lstat` that read it: what a change to
/// its content moves.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Stamp {
    size: u64,
    mtime: SystemTime,
}

impl LeafEntry {
    /// The single hash-computing constructor: every leaf whose hash is *computed* (rather than
    /// inherited) routes through here, so the eager-hash invariant has exactly one production
    /// enforcement point.
    fn from_parts(body: LeafBody, fs_id: FsIdentity) -> Self {
        Self { body, fs_id, leaf_hash: compute_leaf_hash(body, fs_id) }
    }

    /// Construct from a single freshly-`lstat`ed `Metadata`, computing `leaf_hash` eagerly.
    ///
    /// **Precondition:** `meta` is *not* a directory. There is no `is_dir` arm — a directory would
    /// degrade to a special leaf; the precondition holds by caller contract and is not re-checked
    /// here.
    ///
    /// `Metadata` field reads are not syscalls — consistent with `core`'s no-I/O discipline (I1).
    #[cfg(unix)]
    #[must_use]
    pub fn from_metadata(meta: &std::fs::Metadata) -> Self {
        Self::from_parts(LeafBody::of(meta), FsIdentity::from_metadata(meta))
    }

    /// As [`LeafEntry::from_metadata`], but answers `baseline` itself where it holds what this
    /// `lstat` reads — eliding one SipHash24 fold per unchanged leaf in a dirent-bumped directory.
    /// Equal to recomputation: `baseline` was built through `from_parts`, so its hash is what its
    /// fields fold. Same non-directory precondition as [`LeafEntry::from_metadata`].
    #[cfg(unix)]
    #[must_use]
    pub fn from_metadata_or_inherit(meta: &std::fs::Metadata, baseline: Option<&Self>) -> Self {
        let body = LeafBody::of(meta);
        let fs_id = FsIdentity::from_metadata(meta);
        match baseline {
            Some(baseline) if baseline.body == body && baseline.fs_id == fs_id => baseline.clone(),
            _ => Self::from_parts(body, fs_id),
        }
    }

    /// The leaf's entry kind (file / symlink / other) at `lstat` time.
    #[must_use]
    pub const fn kind(&self) -> EntryKind {
        self.body.kind()
    }

    /// A regular file's or a symlink's [`Stamp`]; `None` for a special file, which holds none.
    #[must_use]
    pub const fn stamp(&self) -> Option<Stamp> {
        self.body.stamp()
    }

    /// The leaf's kernel identity observed at `lstat` time.
    #[must_use]
    pub const fn fs_id(&self) -> FsIdentity {
        self.fs_id
    }

    /// 128-bit fingerprint of the leaf's kind, its stamp where it holds one, and its identity.
    /// Computed at construction time; this accessor is `const fn` and reads the stored field.
    #[must_use]
    pub const fn leaf_hash(&self) -> u128 {
        self.leaf_hash
    }

    /// Test-only constructor from what an `lstat` of a leaf would read, built as
    /// [`LeafEntry::from_metadata`] builds one — a special file's `size` and `mtime` are dropped —
    /// so fixtures uphold the eager-hash invariant too. Bypasses the single-`lstat` provenance;
    /// compiled only under `cfg(test)` or the `testkit` feature, mirroring [`FsIdentity::synthetic`].
    #[cfg(any(test, feature = "testkit"))]
    #[must_use]
    pub fn synthetic(kind: EntryKind, size: u64, mtime: SystemTime, fs_id: FsIdentity) -> Self {
        Self::from_parts(LeafBody::new(kind, Stamp { size, mtime }), fs_id)
    }
}

impl LeafBody {
    /// What a leaf of `kind`, read as `stamp`, holds. A directory read as a leaf is special, as its
    /// flags make it.
    const fn new(kind: EntryKind, stamp: Stamp) -> Self {
        match kind {
            EntryKind::File => Self::File(stamp),
            EntryKind::Symlink => Self::Symlink(stamp),
            EntryKind::Dir | EntryKind::Special => Self::Special,
        }
    }

    /// What one `lstat` says a leaf is.
    #[cfg(unix)]
    fn of(meta: &std::fs::Metadata) -> Self {
        let file_type = meta.file_type();
        Self::new(
            entry_kind_from_flags(file_type.is_file(), file_type.is_symlink()),
            Stamp::from_metadata(meta),
        )
    }

    const fn kind(self) -> EntryKind {
        match self {
            Self::File(_) => EntryKind::File,
            Self::Symlink(_) => EntryKind::Symlink,
            Self::Special => EntryKind::Special,
        }
    }

    const fn stamp(self) -> Option<Stamp> {
        match self {
            Self::File(stamp) | Self::Symlink(stamp) => Some(stamp),
            Self::Special => None,
        }
    }
}

impl Stamp {
    /// The size and mtime one stat read.
    #[cfg(unix)]
    #[must_use]
    pub fn from_metadata(meta: &std::fs::Metadata) -> Self {
        Self { size: meta.len(), mtime: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH) }
    }

    /// The leaf's byte size at `lstat` time.
    #[must_use]
    pub const fn size(self) -> u64 {
        self.size
    }

    /// The leaf's mtime at `lstat` time.
    #[must_use]
    pub const fn mtime(self) -> SystemTime {
        self.mtime
    }

    /// Test-only constructor from explicit halves, bypassing the single-stat provenance. Compiled
    /// only under `cfg(test)` or the `testkit` feature, mirroring [`FsIdentity::synthetic`].
    #[cfg(any(test, feature = "testkit"))]
    #[must_use]
    pub const fn synthetic(size: u64, mtime: SystemTime) -> Self {
        Self { size, mtime }
    }
}

// ---------------------------------------------------------------------------
// EntryStat
// ---------------------------------------------------------------------------

/// What one stat says of an entry a watch can be on: a regular file or a directory.
///
/// A watch op answers with it ([`crate::WatchOutcome`]). Built from one `&Metadata`, as [`DirMeta`]
/// and [`LeafEntry`] are, so its identity and its stamp are one stat's.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum EntryStat {
    File { fs_id: FsIdentity, stamp: Stamp },
    Dir(DirMeta),
}

impl EntryStat {
    /// What `meta` says of its entry, where a watch can be on it: `None` for a symlink or a special
    /// file.
    #[cfg(unix)]
    #[must_use]
    pub fn from_metadata(meta: &std::fs::Metadata) -> Option<Self> {
        let file_type = meta.file_type();
        if file_type.is_file() {
            Some(Self::File {
                fs_id: FsIdentity::from_metadata(meta),
                stamp: Stamp::from_metadata(meta),
            })
        } else if file_type.is_dir() {
            Some(Self::Dir(DirMeta::from_metadata(meta)))
        } else {
            None
        }
    }

    /// The entry's kernel identity.
    #[must_use]
    pub const fn fs_id(self) -> FsIdentity {
        match self {
            Self::File { fs_id, .. } => fs_id,
            Self::Dir(meta) => meta.fs_id(),
        }
    }
}

// ---------------------------------------------------------------------------
// Leaf-kind derivation
// ---------------------------------------------------------------------------

/// The **total** kind classification of one observed filesystem entity — the answer a structural
/// query (the walker's descent `lstat`) reports for whatever it found, directory included. Distinct
/// from a leaf's, whose missing `is_dir` arm is a deliberate contract (leaf construction is never
/// reached for a directory); a structural query has no such precondition, so its classification must
/// cover every kind.
impl From<std::fs::FileType> for EntryKind {
    fn from(ft: std::fs::FileType) -> Self {
        if ft.is_dir() { Self::Dir } else { entry_kind_from_flags(ft.is_file(), ft.is_symlink()) }
    }
}

/// The leaf-kind decision over just the two booleans it depends on: `is_file` ⇒ `File`; else
/// `is_symlink` ⇒ `Symlink`; else `Special` (directory / fifo / socket / block / char all map to
/// `Special`). The signature *structurally* excludes an `is_dir` input, so the "no `is_dir` arm"
/// guarantee is enforced by the type, not by a comment. `const fn` and fs-free, so it is
/// unit-testable in `core` without I/O.
#[must_use]
const fn entry_kind_from_flags(is_file: bool, is_symlink: bool) -> EntryKind {
    if is_file {
        EntryKind::File
    } else if is_symlink {
        EntryKind::Symlink
    } else {
        EntryKind::Special
    }
}

// ---------------------------------------------------------------------------
// DirChild
// ---------------------------------------------------------------------------

/// Direct child that *is* a directory: one of the three things a walk can truthfully say of one.
///
/// - `Covered` — the walk listed it. The recursive `Arc<DirSnapshot>` is the listing; its
///   `root_meta.fs_id` is the kernel identity.
/// - `Uncovered` — the shape does not list it: the scan shape's recursion edge
///   (`ScanConfig::descends_into`) refused the level — `Subtree`'s beyond-`max_depth` or
///   cross-filesystem gates (the child's `fs_id.device` differs from the walk root's), or
///   `MatchChain`'s terminus depth (a matched directory at the chain's end is membership, not
///   content). A boundary: its identity is all the proof folds.
/// - `Denied` — the shape lists it, and the walk could not read it and holds no earlier listing of
///   it: its identity is all that is known. It never stages into a diff ([`diff_dir_pair`],
///   [`Diff::all_created`], [`Diff::all_deleted`]), so its Profile gives it no Tree slot and never
///   asks for a watch the kernel would refuse on a directory the process may not read.
///
/// Within a Profile — whose `config_hash` freezes the scan shape and its depth bounds, and whose
/// cross-fs identity bifurcates through `fs_id` rather than this variant — one identity changes
/// variant one way only: `Denied` → `Covered`, a branch that opened. Between a listed variant and
/// `Uncovered` a change would need a gate the config froze, and `Covered` → `Denied` would be a walk
/// denied a directory it held a listing of, where that listing stands in. An entry the shape filters
/// (`exclude`, a chain's positional match) is absent from the parent's `entries` map — no variant
/// applies.
///
/// Subtree mtime is **not** stored on `DirChild` — the canonical mtime lives at
/// `Covered(_).root_meta.mtime` and is consumed by the walker's mtime-skip directly off the
/// [`DirSnapshot`] struct field. The parent `dir_hash` fold deliberately omits subtree mtime
/// (filter-aware identity is independent of kernel-side dirent-block churn).
///
/// Every variant projects a uniform `fs_id()` (sourced from the subtree's `root_meta.fs_id` on
/// `Covered`, stored directly on the other two); the hash fold tags each variant, so the three shapes
/// contribute distinct payloads even when their identities coincide.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DirChild {
    /// The walk listed it. The kernel identity lives at `arc.root_meta.fs_id`.
    Covered(Arc<DirSnapshot>),
    /// The shape does not list it: a boundary. Its identity is all the proof folds.
    Uncovered(FsIdentity),
    /// The shape lists it, and the walk could not read it and holds no earlier listing of it. Its
    /// identity is all that is known.
    Denied(FsIdentity),
}

impl DirChild {
    /// Kernel identity of the directory. For `Covered`, sourced from the subtree's `root_meta.fs_id`;
    /// for the other two, the stored value. Single source of truth per variant.
    #[must_use]
    pub fn fs_id(&self) -> FsIdentity {
        match self {
            Self::Covered(s) => s.root_meta.fs_id,
            Self::Uncovered(id) | Self::Denied(id) => *id,
        }
    }
}

// ---------------------------------------------------------------------------
// PriorDir
// ---------------------------------------------------------------------------

/// What an earlier snapshot holds for one directory, matched by name *and* identity — how a walk
/// finds a directory's prior, and how a pass tells a branch that opened from one that stood.
///
/// Identity is part of the match because a name outlives its directory: a directory replaced under
/// the same name is a new directory, and inherits neither the old one's listing nor its denial.
#[derive(Clone, Copy, Debug)]
pub enum PriorDir<'a> {
    /// A listing of this very directory.
    Listed(&'a Arc<DirSnapshot>),
    /// This very directory, recorded denied.
    Denied,
    /// Nothing known: no directory under the name, another directory under it, a boundary, or a name
    /// below a directory the earlier snapshot holds no listing of.
    Unseen,
}

impl<'a> PriorDir<'a> {
    /// A snapshot's own root, if it has the identity `fs_id`.
    #[must_use]
    pub fn root(snapshot: Option<&'a Arc<DirSnapshot>>, fs_id: FsIdentity) -> Self {
        match snapshot {
            Some(listing) if listing.root_meta.fs_id == fs_id => Self::Listed(listing),
            _ => Self::Unseen,
        }
    }

    /// The entry under `name`, if it holds a directory of identity `fs_id`. `Denied` and `Unseen`
    /// descend to `Unseen`: an earlier snapshot saw nothing below a directory it could not read.
    #[must_use]
    pub fn child(self, name: &str, fs_id: FsIdentity) -> Self {
        let Self::Listed(listing) = self else {
            return Self::Unseen;
        };
        match listing.entries.get(name) {
            Some(ChildEntry::Dir(DirChild::Covered(sub))) if sub.root_meta.fs_id == fs_id => {
                Self::Listed(sub)
            }
            Some(ChildEntry::Dir(DirChild::Denied(id))) if *id == fs_id => Self::Denied,
            _ => Self::Unseen,
        }
    }

    /// The earlier listing of this directory, if there is one.
    #[must_use]
    pub const fn listing(self) -> Option<&'a Arc<DirSnapshot>> {
        match self {
            Self::Listed(listing) => Some(listing),
            Self::Denied | Self::Unseen => None,
        }
    }
}

// ---------------------------------------------------------------------------
// ChildEntry
// ---------------------------------------------------------------------------

/// One direct child of a `DirSnapshot`: either a leaf or a directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChildEntry {
    Leaf(LeafEntry),
    Dir(DirChild),
}

impl ChildEntry {
    /// Kernel identity of the underlying entry — same accessor for Leaf and Dir. Used by the engine
    /// reconciler for fs_id-stable Dir pairs and by `diff_tree`'s rename pairing.
    #[must_use]
    pub fn fs_id(&self) -> FsIdentity {
        match self {
            Self::Leaf(l) => l.fs_id,
            Self::Dir(d) => d.fs_id(),
        }
    }

    /// `EntryKind` projection for downstream `Diff` emission. Dir always projects to
    /// `EntryKind::Dir`; Leaf preserves its tag.
    #[must_use]
    pub const fn kind(&self) -> EntryKind {
        match self {
            Self::Leaf(l) => l.kind(),
            Self::Dir(_) => EntryKind::Dir,
        }
    }
}

// ---------------------------------------------------------------------------
// DirSnapshot
// ---------------------------------------------------------------------------

/// One directory's snapshot. Recursive via [`DirChild::Covered`]'s `Arc<DirSnapshot>`. The `Arc`
/// discipline lets splice and the walker's mtime-skip share subtrees across snapshots without
/// copying.
///
/// ## Immutability boundary
///
/// All data fields are private and there is no mutator, so **no crate outside this module can desync
/// the eager `dir_hash` or assemble a snapshot from torn observations** — the engine/sensor lifecycle
/// the seal closes. `root_meta` is an atomic-by-construction [`DirMeta`] (one `lstat`, via
/// [`DirMeta::from_metadata`]); the sole constructor [`Self::new`] folds `dir_hash` eagerly from
/// the inputs. Within this module every constructor folds eagerly, so the module — not a caller
/// convention — is the trust boundary: there is no public surface, in any crate, that installs a
/// `dir_hash` disagreeing with the data. `Clone` / `PartialEq` / `Debug` auto-derive correctly
/// because the hash is a pure function of the rest. `Send + Sync` are trivially derived; compile-time
/// pinned in tests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirSnapshot {
    root_meta: DirMeta,
    captured_with: u64,
    entries: BTreeMap<CompactString, ChildEntry>,
    dir_hash: u128,
}

impl DirSnapshot {
    /// Sole constructor. Takes already-built entries; doesn't sort (`BTreeMap` is sorted-by-key by
    /// construction). Folds the 128-bit `dir_hash` over the inputs eagerly — every child
    /// `Arc<DirSnapshot>` in `entries` already carries its own eagerly-computed hash, so the fold
    /// is a pure read.
    #[must_use]
    pub fn new(
        root_meta: DirMeta, captured_with: u64, entries: BTreeMap<CompactString, ChildEntry>,
    ) -> Self {
        let dir_hash = compute_dir_hash(&root_meta, captured_with, &entries);
        Self { root_meta, captured_with, entries, dir_hash }
    }

    /// The directory's atomic `lstat` pair ([`DirMeta`]) at capture time. `DirMeta` is `Copy`; the
    /// walker's mtime-skip compares the whole pair against a fresh `lstat`.
    #[must_use]
    pub const fn root_meta(&self) -> DirMeta {
        self.root_meta
    }

    /// The `ScanConfig` hash this directory was captured under — equal values mean two snapshots
    /// share one filter regime.
    #[must_use]
    pub const fn captured_with(&self) -> u64 {
        self.captured_with
    }

    /// The direct children, string-keyed and lex-ordered by `BTreeMap`. Borrowed read-only — the
    /// map is immutable post-construction.
    #[must_use]
    pub const fn entries(&self) -> &BTreeMap<CompactString, ChildEntry> {
        &self.entries
    }

    /// 128-bit fingerprint of `(captured_with, root_meta.fs_id, entries)`. `root_meta.mtime` is
    /// intentionally absent from the fold — `dir_hash` is filter-aware identity, while the raw
    /// `lstat` mtime lives on the [`DirSnapshot::root_meta`] struct field for kernel-aware
    /// comparisons (the walker's mtime-skip). Computed at construction; this accessor is `const fn`
    /// and reads the stored field.
    #[must_use]
    pub const fn dir_hash(&self) -> u128 {
        self.dir_hash
    }

    /// Look up `name` and return the entry's `LeafEntry` iff present and the entry is a leaf. Returns
    /// `None` for missing entries and for `Dir` entries.
    ///
    /// Sole intended caller is the walker's per-leaf cache-transfer site, which feeds the result
    /// into [`LeafEntry::from_metadata_or_inherit`] to elide the SipHash24 fold on identity-matching
    /// baselines. The identity check that gates the inheritance lives in `from_metadata_or_inherit`,
    /// not here — this primitive returns the raw reference; callers compose the gate.
    #[must_use]
    pub fn lookup_leaf(&self, name: &str) -> Option<&LeafEntry> {
        match self.entries.get(name)? {
            ChildEntry::Leaf(l) => Some(l),
            ChildEntry::Dir(_) => None,
        }
    }

    /// Look up `name` and return the covered subtree iff present and the entry is a
    /// `Dir(Covered(_))`. Returns `None` for missing entries, for `Leaf` entries, and for the
    /// directories the snapshot holds no listing of, `Dir(Uncovered(_))` and `Dir(Denied(_))`.
    ///
    /// It matches by name alone: a walk that must know the listing is of this very directory goes
    /// through [`PriorDir`], which matches identity too.
    #[must_use]
    pub fn lookup_covered_dir(&self, name: &str) -> Option<&Arc<Self>> {
        match self.entries.get(name)? {
            ChildEntry::Dir(DirChild::Covered(s)) => Some(s),
            ChildEntry::Dir(DirChild::Uncovered(_) | DirChild::Denied(_)) | ChildEntry::Leaf(_) => {
                None
            }
        }
    }

    /// The entry at `rel`, a path below this listing, and the listing that holds it. `None` where
    /// `rel` names nothing, or crosses an entry this snapshot holds no listing of.
    #[must_use]
    pub fn entry_at(&self, rel: &str) -> Option<(&Self, &ChildEntry)> {
        let mut segments = rel.split('/').filter(|segment| !segment.is_empty());
        let mut name = segments.next()?;
        let mut listing = self;
        for next in segments {
            listing = listing.lookup_covered_dir(name)?;
            name = next;
        }
        Some((listing, listing.entries.get(name)?))
    }
}

// ---------------------------------------------------------------------------
// TreeSnapshot (engine-facing top-level)
// ---------------------------------------------------------------------------

/// Engine-facing snapshot. File-anchored Profiles carry one [`LeafEntry`]; Dir-anchored Profiles
/// carry an `Arc<DirSnapshot>` (the recursive tree).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TreeSnapshot {
    File(LeafEntry),
    Dir(Arc<DirSnapshot>),
}

impl TreeSnapshot {
    /// Anchor-rooted snapshot hash. Dispatches to the variant's eager digest:
    /// [`DirSnapshot::dir_hash`] for `Dir`, [`LeafEntry::leaf_hash`] for `File`. Both are 128-bit
    /// SipHash-2-4 digests computed once at snapshot construction and stored as plain fields — the
    /// read is a field access, not a lazy-cache fill.
    #[must_use]
    pub fn hash(&self) -> u128 {
        match self {
            Self::Dir(arc) => arc.dir_hash(),
            Self::File(leaf) => leaf.leaf_hash(),
        }
    }

    /// Walk this snapshot down to the directory at `target`, following the segment chain
    /// `tree.parent(target) → ... → anchor`. Returns `None` for any of:
    ///
    /// - `TreeSnapshot::File` (no recursion possible).
    /// - `target` outside `anchor`'s subtree (the parent walk bottoms out before reaching `anchor`).
    /// - The chain crosses a `Leaf`, or a directory the snapshot holds no listing of
    ///   (`DirChild::Uncovered(_)` / `DirChild::Denied(_)`).
    /// - Any segment fails to resolve via `tree.name` (slot reaped).
    ///
    /// `anchor` is the engine-side `ResourceId` the caller knows the snapshot is rooted at — for
    /// [`crate::Profile::current`], this is `profile.resource`. Navigation uses `&Tree` exclusively;
    /// `DirSnapshot` carries no engine identity of its own.
    #[must_use]
    pub fn subtree_at(
        &self, anchor: ResourceId, target: ResourceId, tree: &Tree,
    ) -> Option<Arc<DirSnapshot>> {
        match self {
            Self::Dir(root) => subtree_at_dir(root, anchor, target, tree),
            Self::File(_) => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Hash helpers
// ---------------------------------------------------------------------------

// Per-child variant discriminators folded into `compute_dir_hash` so the encoding is unambiguous
// across variants. `0u8` is reserved (never emitted) — the gap defends against zero-padded inputs
// masquerading as a real tag and leaves room for future variants without renumbering the existing
// ones.

/// Tag for `ChildEntry::Leaf`.
const LEAF_TAG: u8 = 1;

/// Tag for `DirChild::Covered` — a Dir child the snapshot recursed into; its subtree is observable.
const DIR_COVERED_TAG: u8 = 2;

/// Tag for `DirChild::Uncovered` — a Dir child the snapshot did not descend; its subtree is opaque.
const DIR_UNCOVERED_TAG: u8 = 3;

/// Tag for `DirChild::Denied` — a Dir child the shape lists that the walk could not read. Apart from
/// [`DIR_UNCOVERED_TAG`], so a denied directory and a boundary of one identity fold apart.
const DIR_DENIED_TAG: u8 = 4;

fn compute_leaf_hash(body: LeafBody, fs_id: FsIdentity) -> u128 {
    let mut h = hasher_128();
    h.put_u8(body.kind() as u8);
    if let Some(Stamp { size, mtime }) = body.stamp() {
        h.put_u64(size);
        put_systemtime_into(mtime, &mut h);
    }
    encode_into(fs_id, &mut h);
    h.finish_u128()
}

fn compute_dir_hash(
    root_meta: &DirMeta, captured_with: u64, entries: &BTreeMap<CompactString, ChildEntry>,
) -> u128 {
    let mut h = hasher_128();

    // Header: ScanConfig hash + the directory's own kernel identity. `root_meta.mtime` is **not**
    // folded — filter-aware identity is independent of kernel-side dirent-block churn (filtered-out
    // entries bump mtime without changing the user-visible state). The walker reads `root_meta.mtime`
    // directly off the struct field for its mtime-skip; no consumer needs it via the hash.
    h.put_u64(captured_with);
    encode_into(root_meta.fs_id, &mut h);

    // Length prefix: belt-and-suspenders alongside SipHash24's prefix-freeness. Keeps the golden
    // test legible.
    h.put_u64(entries.len() as u64);

    // Sequential lex-order fold (BTreeMap iterates in lex order). XOR was rejected: sequential
    // preserves ordering information and avoids commutative-fold subtleties at no real cost (entries
    // are already sorted by construction).
    //
    // Per-variant tags keep the three child shapes unambiguous at the hash level — without a tag, a
    // `Leaf` with `leaf_hash = X` and a `Dir(Covered)` whose subtree's `dir_hash = X` would fold
    // identically into the parent (vanishingly unlikely under SipHash24, but the tag makes the
    // discrimination structural):
    // - `Leaf`          contributes `leaf_hash` (transitively folds
    //                   its kind, its stamp where held, and its `fs_id`).
    // - `Dir(Covered)`   contributes `dir_hash` (transitively folds
    //                   `(root_meta.fs_id, entries...)`).
    // - `Dir(Uncovered)` contributes the raw `fs_id` — the walker has no observation beyond the
    //   directory's identity.
    // - `Dir(Denied)`    contributes the raw `fs_id` under its own tag — likewise identity alone,
    //   kept apart from a boundary of the same identity.
    for (name, child) in entries {
        h.put_str(name.as_str());
        match child {
            ChildEntry::Leaf(l) => {
                h.put_u8(LEAF_TAG);
                h.put_u128(l.leaf_hash());
            }
            ChildEntry::Dir(DirChild::Covered(s)) => {
                h.put_u8(DIR_COVERED_TAG);
                h.put_u128(s.dir_hash());
            }
            ChildEntry::Dir(DirChild::Uncovered(fs_id)) => {
                h.put_u8(DIR_UNCOVERED_TAG);
                encode_into(*fs_id, &mut h);
            }
            ChildEntry::Dir(DirChild::Denied(fs_id)) => {
                h.put_u8(DIR_DENIED_TAG);
                encode_into(*fs_id, &mut h);
            }
        }
    }

    h.finish_u128()
}

// ---------------------------------------------------------------------------
// subtree_at_dir
// ---------------------------------------------------------------------------

/// Descend from `root` (a Dir-shaped anchor snapshot) by following the segment chain to `target`
/// and return the matching subtree (or `None` if navigation cannot reach `target`).
///
/// Same semantics as [`TreeSnapshot::subtree_at`] but typed for the Dir-only call sites — graft /
/// splice plumbing — so they avoid the `TreeSnapshot::Dir(Arc::clone(root))` wrapper required to
/// reach the `&TreeSnapshot`-keyed entry point. The `Arc::clone` at `chain.len() == 1` (target ==
/// anchor) is intrinsic: the return type owns an `Arc<DirSnapshot>`, and at depth 1 we can either
/// clone the input or have a degenerate path that consumes it. Cloning keeps the helper
/// non-consuming.
///
/// `anchor` is supplied by the caller — typically `profile.resource` for navigation off
/// [`crate::Profile::current`]. The snapshot itself carries no engine identity; navigation is
/// `&Tree`-driven from `anchor` down to `target`.
///
/// `None` arms:
/// - `target` is outside `anchor`'s tree subtree (ancestor walk bottoms out before reaching
///   `anchor`).
/// - The chain crosses a [`ChildEntry::Leaf`] (snapshot identity flip at an intermediate segment).
/// - The chain crosses a directory the snapshot holds no listing of ([`DirChild::Uncovered`] or
///   [`DirChild::Denied`]).
/// - Any segment fails to resolve via [`Tree::name`] (slot reaped).
#[must_use]
pub fn subtree_at_dir(
    root: &Arc<DirSnapshot>, anchor: ResourceId, target: ResourceId, tree: &Tree,
) -> Option<Arc<DirSnapshot>> {
    let chain = ancestor_chain(target, anchor, tree)?;

    // Descend from `root` by following segment names. `chain[0] == anchor` matches `root` already,
    // so we start at `chain[1]`. Any non-covered intermediate (Leaf, Uncovered / Denied Dir, or
    // missing entry) yields None via `lookup_covered_dir`'s unified gate.
    let mut current: Arc<DirSnapshot> = Arc::clone(root);
    for &id in chain.iter().skip(1) {
        let name = tree.name(id)?;
        let next = current.lookup_covered_dir(name)?;
        current = Arc::clone(next);
    }
    Some(current)
}

/// Walk `tree.parent` from `target` up to `anchor` and return the inclusive chain `[anchor, mid_1,
/// ..., target]`. Returns `None` when `target` is not in `anchor`'s subtree (the parent walk bottoms
/// out before reaching `anchor`).
///
/// Sole helper for navigation that needs to follow the path from an anchor down to one of its
/// descendants — [`subtree_at_dir`] consumes it as the descent guide for snapshot navigation;
/// [`splice`] consumes it to know which intermediate `DirSnapshot`s need rebuilding.
///
/// Termination relies on the [`Tree`] acyclicity invariant: each `tree.parent` step strictly ascends,
/// so the walk reaches `anchor` or bottoms out at a root (`None`) in at most `depth(target)` steps.
/// The loop is intentionally not depth-bounded here — the bound is a property of [`Tree`]
/// construction, not a guard this hot path re-checks.
fn ancestor_chain(
    target: ResourceId, anchor: ResourceId, tree: &Tree,
) -> Option<SmallVec<[ResourceId; 8]>> {
    let mut chain: SmallVec<[ResourceId; 8]> = SmallVec::new();
    let mut cur = target;
    loop {
        chain.push(cur);
        if cur == anchor {
            chain.reverse();
            return Some(chain);
        }
        cur = tree.parent(cur)?;
    }
}

// ---------------------------------------------------------------------------
// splice
// ---------------------------------------------------------------------------

/// Outcome of [`splice`].
///
/// On `Spliced` the caller adopts the carried view as the new current; on `CrossedUncovered` it keeps
/// the view it has.
#[derive(Debug)]
pub enum SpliceResult {
    /// Splice succeeded. The new view integrates `replacement` at `target` (or is the trivial
    /// wholesale-replace when prior was `None` / target-equals-anchor).
    Spliced(Arc<DirSnapshot>),
    /// Splice could not navigate from the prior anchor down to `target`. The payload demuxes the
    /// three structural failure modes: [`SpliceFailureCause::TargetOutsideAnchorSubtree`] (target
    /// outside anchor's tree subtree), [`SpliceFailureCause::SlotReapedMidGraft`] (interior slot's
    /// generation moved mid-graft), and [`SpliceFailureCause::IntermediateUncovered`] (path crossed
    /// a directory the snapshot holds no listing of, a missing entry, or a `Leaf` at an interior
    /// segment).
    ///
    /// The caller leaves its prior view in place and emits
    /// [`crate::Diagnostic::SpliceCrossedUncovered`] carrying the cause so the contract violation
    /// is visible in operator logs with the failure mode pre-classified.
    ///
    /// Engine contract is "graft only into observed subtrees": the pre-fire target rule roots every
    /// Standard probe at a directory the Profile's snapshot lists, so the splice path crosses only
    /// `Covered` entries of the very snapshot it splices into, and no cause is reachable through
    /// legitimate filesystem state. The caller keeps the arm as a defence.
    CrossedUncovered(SpliceFailureCause),
}

/// Tree-zipper splice that replaces the subtree at `target` within a Dir-shaped prior.
///
/// Produces a new view whose subtree at `target` is `replacement`, whatever its hash: the hash leaves
/// a directory's stamp out, and a stamp left behind would have every later walk read that directory
/// again. Off-path subtrees are shared with `prior` via `Arc`, and at most `depth(target)`
/// `DirSnapshot`s are rebuilt along the path-to-anchor — none where `replacement` is `prior`'s own
/// listing at `target`, as a walk that skipped it hands back: the view is then `prior` itself.
///
/// `anchor` is the Profile's anchor `ResourceId` — the engine-side identity the caller knows `prior`
/// is rooted at. It drives `ancestor_chain`'s walk and isn't compared against any snapshot field;
/// the wire payload is path-and-content only.
///
/// Returns [`SpliceResult::Spliced`] with `replacement` itself where `prior` is `None` (first graft)
/// or `target` is the anchor.
///
/// Returns [`SpliceResult::CrossedUncovered`] when the engine's "graft only into observed subtrees"
/// contract is violated. The carried [`SpliceFailureCause`] demuxes the three structural triggers:
/// - [`SpliceFailureCause::TargetOutsideAnchorSubtree`] — parent walk bottoms out before reaching
///   `anchor`.
/// - [`SpliceFailureCause::SlotReapedMidGraft`] — an interior segment's slot was reaped mid-graft
///   (`Tree::name` ⇒ `None`).
/// - [`SpliceFailureCause::IntermediateUncovered`] — the path from anchor to target crosses a
///   directory the snapshot holds no listing of (a coverage gap), a missing entry, or a `Leaf` at
///   an interior segment.
///
/// None is reachable through legitimate filesystem state: the engine roots every probe at a directory
/// `prior` lists.
#[must_use]
pub fn splice(
    prior: Option<&Arc<DirSnapshot>>, anchor: ResourceId, target: ResourceId,
    replacement: Arc<DirSnapshot>, tree: &Tree,
) -> SpliceResult {
    match prior {
        None => SpliceResult::Spliced(replacement),
        Some(root) => splice_dir_prior(root, anchor, target, replacement, tree),
    }
}

/// Dir-prior splice path. Extracted so [`splice`]'s top-level match reads as one branch per `prior`
/// shape rather than mixing Dir-only flow into the dispatcher.
fn splice_dir_prior(
    root: &Arc<DirSnapshot>, anchor: ResourceId, target: ResourceId, replacement: Arc<DirSnapshot>,
    tree: &Tree,
) -> SpliceResult {
    if target == anchor {
        return SpliceResult::Spliced(replacement);
    }

    let Some(chain) = ancestor_chain(target, anchor, tree) else {
        // Target outside anchor's tree subtree. Wholesale-replacing with `replacement` would leave
        // `Profile.current` rooted at `target` (not anchor) and violate the snapshot navigation
        // invariants.
        return SpliceResult::CrossedUncovered(SpliceFailureCause::TargetOutsideAnchorSubtree);
    };

    // chain is [anchor, mid_1, ..., mid_k, target]; we already consumed the anchor as `root`, so
    // descend with chain[1..]. The recursive helper threads the typed [`SpliceFailureCause`] up via
    // `?` from whichever interior site fails; the failure-site discrimination (slot reaped vs.
    // uncovered intermediate) lives at the recursion leaves rather than being reconstructed at this
    // dispatcher.
    match splice_dir(root, &chain[1..], replacement, tree) {
        Ok(new_root) => SpliceResult::Spliced(new_root),
        Err(cause) => SpliceResult::CrossedUncovered(cause),
    }
}

/// Recursive splice helper. Returns `Ok(arc)`, this level rebuilt around its spliced child, or
/// `prior` itself where that child is the one `prior` lists; returns `Err(cause)` when navigation
/// can't proceed at this level. The two failure modes:
/// - [`SpliceFailureCause::SlotReapedMidGraft`] — `tree.name(next_id)` returned `None` for an
///   interior segment; the slot's generation moved between burst start and graft commit.
/// - [`SpliceFailureCause::IntermediateUncovered`] — the prior snapshot's `lookup_covered_dir(name)`
///   returned `None` (entry is absent, a `Leaf`, or a `DirChild::Uncovered` / `DirChild::Denied`).
///
/// The typed error threads through the recursive call via `?`, so deeper failures surface at the
/// dispatcher with the originating site's classification intact. [`splice_dir_prior`] wraps the
/// result into [`SpliceResult::CrossedUncovered`] preserving the prior unchanged.
///
/// **Performance.** Each ancestor on the path-to-anchor clones its `BTreeMap<CompactString,
/// ChildEntry>` to install one updated slot — `O(Σ fanout_per_ancestor)` per splice, plus one
/// `compute_dir_hash` fold per rebuilt ancestor. Worst-case for a 1000-entry directory at depth-3
/// splice: ~3000 `ChildEntry` clones plus the BTreeMap's interior-node allocs (4-8 entries per node
/// ⇒ ~150 node allocs per level).
fn splice_dir(
    prior: &Arc<DirSnapshot>, rest: &[ResourceId], replacement: Arc<DirSnapshot>, tree: &Tree,
) -> Result<Arc<DirSnapshot>, SpliceFailureCause> {
    let Some((&next_id, deeper)) = rest.split_first() else {
        return Ok(replacement);
    };
    // Slot reaped mid-graft. Engine contract says this can't happen for an observed subtree; surface
    // as SlotReapedMidGraft so operators can demux it from IntermediateUncovered.
    let name = tree.name(next_id).ok_or(SpliceFailureCause::SlotReapedMidGraft)?;
    // Path crossed a directory the snapshot holds no listing of, a missing entry, or a Leaf at this
    // interior segment. We don't synthesise empty intermediates — that would lie to `dir_hash`.
    // Surface as IntermediateUncovered; the engine keeps its prior view and converges on the next
    // probe.
    let pc: Arc<DirSnapshot> = Arc::clone(
        prior.lookup_covered_dir(name).ok_or(SpliceFailureCause::IntermediateUncovered)?,
    );
    let new_child = splice_dir(&pc, deeper, replacement, tree)?;
    if Arc::ptr_eq(&new_child, &pc) {
        return Ok(Arc::clone(prior));
    }

    // `prior.lookup_covered_dir(name)` above proved the key exists, so we mutate the cloned entry
    // in place — `BTreeMap::insert(K, V)` would drop a fresh `CompactString::new(name)` on the floor
    // here (insert updates the value but never the key when the key was already present in the map).
    let mut new_entries = prior.entries.clone();
    *new_entries.get_mut(name).expect(
        "entry at `name` is present in `new_entries` because the prior \
         `lookup_covered_dir(name)` resolution succeeded above",
    ) = ChildEntry::Dir(DirChild::Covered(new_child));
    // Preserve prior's `captured_with` on the rebuilt parent: it is conceptually "still the same
    // observation as prior, with one child subtree spliced in", and `captured_with` is constant
    // within a Profile by construction.
    Ok(Arc::new(DirSnapshot::new(prior.root_meta, prior.captured_with, new_entries)))
}

// ---------------------------------------------------------------------------
// keeping
// ---------------------------------------------------------------------------

/// `view`, with each path of `kept` put back to what `earlier` holds there; `None` where `base`
/// itself is kept and `earlier` holds no listing of `view`'s own directory, whose state it keeps
/// whole.
///
/// `earlier` is the earlier tree at `base`, or none where nothing stood there. The paths are read
/// under `base`; one outside it, or not UTF-8, keys nothing. Along a kept path the two trees are
/// descended together while each holds a listing of one directory, by name and identity — at `base`
/// too, so an anchor made again is another directory; below a directory `earlier` holds no listing
/// of, it holds nothing, and `view`'s listing is descended alone. Where `view` holds no listing on
/// the way, the path is not in it, and its entry stands. A kept path takes `earlier`'s entry there,
/// or none; a directory both list as one keeps `earlier`'s names and identities, each entry both
/// hold keeping `view`'s content.
///
/// A listing no kept path changes is `view`'s own `Arc`; one it changes is rebuilt and its hash
/// folded again whole, so the cost is the fanouts the kept paths run through, never the tree's.
#[must_use]
pub fn keeping(
    view: &Arc<DirSnapshot>, earlier: Option<&Arc<DirSnapshot>>, kept: &PathSet, base: &Path,
) -> Option<Arc<DirSnapshot>> {
    // Each path by its names below `base`, in the set's component order, so `base` itself, which
    // has none, comes first.
    let kept: Vec<Vec<&str>> =
        kept.iter().filter_map(|path| names(path.strip_prefix(base).ok()?)).collect();
    let (members, below) = match kept.split_first() {
        Some((root, below)) if root.is_empty() => (true, below),
        _ => (false, kept.as_slice()),
    };
    let earlier = earlier.filter(|earlier| earlier.root_meta.fs_id == view.root_meta.fs_id);
    if members && earlier.is_none() {
        return None;
    }
    Some(keep_listing(view, earlier, below, 0, members))
}

/// [`keeping`] over `view`'s listing of one directory: `earlier` is the earlier tree's listing of
/// it, or none where that tree holds none; `kept` is the paths below it, in component order, by their
/// names from the `depth`th on; and `members` keeps `earlier`'s names and identities.
fn keep_listing(
    view: &Arc<DirSnapshot>, earlier: Option<&Arc<DirSnapshot>>, kept: &[Vec<&str>], depth: usize,
    members: bool,
) -> Arc<DirSnapshot> {
    let mut entries = Cow::Borrowed(&view.entries);
    if let Some(earlier) = earlier.filter(|_| members) {
        keep_members(&mut entries, view, earlier);
    }
    for group in kept.chunk_by(|a, b| a[depth] == b[depth]) {
        let name = group[0][depth];
        // A path that ends at `name` sorts before those below it.
        let here = group[0].len() == depth + 1;
        let below = &group[usize::from(here)..];
        let held = earlier.and_then(|listing| listing.entries.get(name));
        let entry = match (entries.get(name), held) {
            (
                Some(ChildEntry::Dir(DirChild::Covered(dir))),
                Some(ChildEntry::Dir(DirChild::Covered(same))),
            ) if dir.root_meta.fs_id == same.root_meta.fs_id => {
                let listing = keep_listing(dir, Some(same), below, depth + 1, here);
                if Arc::ptr_eq(&listing, dir) {
                    continue;
                }
                Some(ChildEntry::Dir(DirChild::Covered(listing)))
            }
            (current, held) if here => {
                if current == held {
                    continue;
                }
                held.cloned()
            }
            (Some(ChildEntry::Dir(DirChild::Covered(dir))), _) => {
                let listing = keep_listing(dir, None, below, depth + 1, false);
                if Arc::ptr_eq(&listing, dir) {
                    continue;
                }
                Some(ChildEntry::Dir(DirChild::Covered(listing)))
            }
            _ => continue,
        };
        put(&mut entries, name, entry);
    }
    match entries {
        Cow::Borrowed(_) => Arc::clone(view),
        Cow::Owned(entries) => {
            Arc::new(DirSnapshot::new(view.root_meta, view.captured_with, entries))
        }
    }
}

/// Give `entries`, `view`'s listing, `earlier`'s names and identities: an entry both hold as one
/// object keeps its own, any other is `earlier`'s, or none.
fn keep_members(
    entries: &mut Cow<'_, BTreeMap<CompactString, ChildEntry>>, view: &DirSnapshot,
    earlier: &DirSnapshot,
) {
    for (name, entry) in &view.entries {
        match earlier.entries.get(name) {
            Some(held) if held.kind() == entry.kind() && held.fs_id() == entry.fs_id() => {}
            held => put(entries, name, held.cloned()),
        }
    }
    for (name, held) in &earlier.entries {
        if !view.entries.contains_key(name) {
            put(entries, name, Some(held.clone()));
        }
    }
}

/// `entries` with `name` holding `entry`, or nothing.
fn put(
    entries: &mut Cow<'_, BTreeMap<CompactString, ChildEntry>>, name: &str,
    entry: Option<ChildEntry>,
) {
    let entries = entries.to_mut();
    match entry {
        Some(entry) => match entries.get_mut(name) {
            Some(held) => *held = entry,
            None => {
                entries.insert(CompactString::new(name), entry);
            }
        },
        None => {
            entries.remove(name);
        }
    }
}

/// The names `rel`, a path below a tree's root, runs through; `None` where one is not a plain UTF-8
/// name.
fn names(rel: &Path) -> Option<Vec<&str>> {
    rel.components()
        .map(|component| match component {
            Component::Normal(name) => name.to_str(),
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => None,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// diff_tree
// ---------------------------------------------------------------------------

/// [`Diff`] over two parallel [`DirSnapshot`] trees rooted at the same anchor / target.
///
/// Walks in lock-step, pruning equal-`dir_hash` subtrees. Each output list is in **stable depth-first
/// pre-order**: `BTreeMap` iteration (lexicographic within a directory) then fixed recursion, so a
/// directory entry is immediately followed by its whole subtree, before the directory's lexical
/// siblings. Deterministic and replay-stable (`Diff: PartialEq`) but **not** a flat lexicographic
/// sort of `parent/child` paths: the two diverge whenever a sibling sorts between a directory and
/// its children (`d.txt` between `d` and `d/file`, since `/` = 0x2F sorts after `.` = 0x2E).
/// `renamed` is in baseline-side traversal order, not sorted by `from` (see `pair_renames`).
///
/// Cross-level rename detection: the per-level walk collects deltas keyed by `fs_id`; a
/// `pair_renames` post-pass then pairs `Created` and `Deleted` across the whole walk into `Renamed`.
///
/// This is the typed Dir/Dir surface — its production consumer is `specter_engine::graft::graft`
/// (Dir prior + Dir response by construction: no variant dispatch, no wrapper-`Arc` clone). The
/// [`TreeSnapshot`]-keyed [`diff_tree`] is the other production surface (anchor-shape dispatch,
/// consumed by [`crate::Profile::net_diff`]); both are real paths, not test-only.
#[must_use]
pub fn diff_dir_pair(baseline: &DirSnapshot, current: &DirSnapshot) -> Diff {
    let mut out = Diff::default();
    if baseline.dir_hash() == current.dir_hash() {
        return out; // O(1) prune at root
    }
    let mut staged_created: Vec<StagedEntry> = Vec::new();
    let mut staged_deleted: Vec<StagedEntry> = Vec::new();
    collect_dir_pair(
        baseline,
        current,
        "",
        &mut out.modified,
        &mut staged_created,
        &mut staged_deleted,
    );
    pair_renames(staged_created, staged_deleted, &mut out);
    out
}

/// [`Diff`] over two parallel [`TreeSnapshot`] trees.
///
/// Anchor-shape-dispatching surface: matches the [`TreeSnapshot`] variant pair to [`diff_dir_pair`]
/// (Dir/Dir) or [`diff_leaf`] (File/File). The production consumer is [`crate::Profile::net_diff`]
/// (the baseline against the view, owned [`TreeSnapshot`]s on the driver thread); test fixtures also
/// use it to diff over both anchor shapes. The typed Dir/Dir hot path
/// (`specter_engine::graft::graft`) calls [`diff_dir_pair`] directly to skip the variant match.
/// Per-list ordering is [`diff_dir_pair`]'s — stable depth-first pre-order.
///
/// Where the anchor's name holds an object of the other kind, the old object is deleted and the new
/// one created, each with every entry it holds: as [`diff_leaf`] has a file anchor's identity change,
/// the anchor's own leaf at its empty segment.
#[must_use]
pub fn diff_tree(baseline: &TreeSnapshot, current: &TreeSnapshot) -> Diff {
    match (baseline, current) {
        (TreeSnapshot::Dir(b), TreeSnapshot::Dir(c)) => diff_dir_pair(b, c),
        (TreeSnapshot::File(b), TreeSnapshot::File(c)) => diff_leaf(Some(b), c),
        (TreeSnapshot::Dir(b), TreeSnapshot::File(c)) => {
            Diff { created: smallvec![at_anchor(c)], ..Diff::all_deleted(b) }
        }
        (TreeSnapshot::File(b), TreeSnapshot::Dir(c)) => {
            Diff { deleted: smallvec![at_anchor(b)], ..Diff::all_created(c) }
        }
    }
}

/// [`Diff`] of a file anchor's leaf `current` over `baseline`, the leaf it replaces: the leaf twin
/// of [`diff_dir_pair`], and with no `baseline` of [`Diff::all_created`].
///
/// Each entry is at the anchor's own empty segment: `current` modified where it is the same object
/// and moved, and `baseline` deleted and `current` created where the name holds another.
#[must_use]
pub fn diff_leaf(baseline: Option<&LeafEntry>, current: &LeafEntry) -> Diff {
    let mut out = Diff::default();
    match baseline {
        Some(b) if b.fs_id == current.fs_id => {
            if b.leaf_hash() != current.leaf_hash() {
                out.modified.push(at_anchor(current));
            }
        }
        // Kernel-identity change at the file Profile's anchor: same-segment kind/identity flip. Emit
        // Deleted + Created (no Rename: a file Profile sees its anchor as one fact, not a moved
        // name).
        Some(b) => {
            out.deleted.push(at_anchor(b));
            out.created.push(at_anchor(current));
        }
        None => out.created.push(at_anchor(current)),
    }
    out
}

/// A file anchor's own leaf as a diff entry: at the anchor's empty segment.
fn at_anchor(leaf: &LeafEntry) -> EntryRef {
    EntryRef { segment: CompactString::default(), kind: leaf.kind(), fs_id: leaf.fs_id }
}

#[derive(Clone, Debug)]
struct StagedEntry {
    rel: CompactString,
    kind: EntryKind,
    fs_id: FsIdentity,
    /// When `false`, `pair_renames` skips this entry's `fs_id` from rename matching and routes it
    /// directly to `out.created` / `out.deleted`. Used for parent slots whose identity has flipped
    /// (kind change at the same name, Dir replaced at a different inode): such slots represent
    /// observably-different entities and are not rename candidates, even when their inodes coincide.
    /// Descendants of these slots remain eligible — genuine moves into / out of the slot surface as
    /// Renames.
    pair_eligible: bool,
}

impl StagedEntry {
    fn new(rel: CompactString, entry: &ChildEntry, pair_eligible: bool) -> Self {
        Self { rel, kind: entry.kind(), fs_id: entry.fs_id(), pair_eligible }
    }
}

fn collect_dir_pair(
    prior: &DirSnapshot, new: &DirSnapshot, rel_prefix: &str,
    modified: &mut SmallVec<[EntryRef; 4]>, staged_created: &mut Vec<StagedEntry>,
    staged_deleted: &mut Vec<StagedEntry>,
) {
    if prior.dir_hash() == new.dir_hash() {
        return;
    }

    let mut left = prior.entries.iter().peekable();
    let mut right = new.entries.iter().peekable();
    loop {
        match (left.peek(), right.peek()) {
            (None, None) => break,
            (Some((ln, lc)), None) => {
                stage(compose_rel(rel_prefix, ln), lc, true, staged_deleted);
                left.next();
            }
            (None, Some((rn, rc))) => {
                stage(compose_rel(rel_prefix, rn), rc, true, staged_created);
                right.next();
            }
            (Some((ln, lc)), Some((rn, rc))) => match ln.as_str().cmp(rn.as_str()) {
                std::cmp::Ordering::Less => {
                    stage(compose_rel(rel_prefix, ln), lc, true, staged_deleted);
                    left.next();
                }
                std::cmp::Ordering::Greater => {
                    stage(compose_rel(rel_prefix, rn), rc, true, staged_created);
                    right.next();
                }
                std::cmp::Ordering::Equal => {
                    diff_same_name(
                        ln,
                        lc,
                        rc,
                        rel_prefix,
                        modified,
                        staged_created,
                        staged_deleted,
                    );
                    left.next();
                    right.next();
                }
            },
        }
    }
}

fn diff_same_name(
    name: &CompactString, pc: &ChildEntry, nc: &ChildEntry, rel_prefix: &str,
    modified: &mut SmallVec<[EntryRef; 4]>, staged_created: &mut Vec<StagedEntry>,
    staged_deleted: &mut Vec<StagedEntry>,
) {
    let rel = compose_rel(rel_prefix, name);
    match (pc, nc) {
        (ChildEntry::Leaf(p), ChildEntry::Leaf(n)) => {
            if p.fs_id != n.fs_id {
                // Same name, different kernel identity ⇒ delete-then-create. Stage as pair_eligible:
                // each side may legitimately pair with a cross-level entry sharing its `fs_id` (the
                // user moved the prior file out and a different one in).
                stage(rel.clone(), pc, true, staged_deleted);
                stage(rel, nc, true, staged_created);
            } else if p.kind() != n.kind() {
                // An inode never changes kind, so the kernel gave a freed number to a new entry.
                stage_replaced(rel, pc, nc, staged_created, staged_deleted);
            } else if p.leaf_hash() != n.leaf_hash() {
                modified.push(EntryRef { segment: rel, kind: n.kind(), fs_id: n.fs_id });
            }
        }
        (ChildEntry::Dir(p), ChildEntry::Dir(n)) if p.fs_id() == n.fs_id() => match (p, n) {
            (DirChild::Covered(ps), DirChild::Covered(ns)) => {
                if ps.dir_hash() != ns.dir_hash() {
                    collect_dir_pair(ps, ns, &rel, modified, staged_created, staged_deleted);
                }
            }
            (DirChild::Uncovered(_), DirChild::Uncovered(_))
            | (DirChild::Denied(_), DirChild::Denied(_)) => {
                // Neither side observed beyond the identity (a boundary, or a directory still
                // denied): no delta.
            }
            (DirChild::Denied(_), DirChild::Covered(_)) => {
                // The branch opened — the one same-fs_id flip that occurs. It stages as replaced,
                // and the denied side contributes nothing, so the directory and its listing surface
                // as created, which installs its watch through the ordinary path.
                stage_replaced(rel, pc, nc, staged_created, staged_deleted);
            }
            _ => {
                // Every other same-fs_id flip is v1-unreachable. Between a listed variant and
                // `Uncovered` it would need a gate the config froze (`max_depth` and cross-fs are
                // `config_hash`-frozen per Profile or change `fs_id`); `Covered` → `Denied` would
                // be a walk denied a directory it held a listing of, where that listing stands in.
                //
                // Degrade, don't abort: a panic here stalls the single-threaded engine driver for a
                // compounding routing breach. Release stages the name as replaced, surfacing the
                // dropped coverage delta rather than silently leaking Tree watches.
                debug_assert!(
                    false,
                    "diff_same_name: a same-fs_id coverage flip other than \
                     (Denied, Covered) is v1-unreachable — the shape's gates \
                     are config-frozen, and a listing stands in for its own \
                     denied directory",
                );
                stage_replaced(rel, pc, nc, staged_created, staged_deleted);
            }
        },
        // The name changed entity: a Dir replaced at another kernel identity, or a kind change
        // (Leaf↔Dir).
        _ => stage_replaced(rel, pc, nc, staged_created, staged_deleted),
    }
}

/// A name whose entity changed between the two snapshots. Each side stages ineligible — the slot
/// must surface as Deleted + Created, never collapse into a same-name "Rename", even where the kernel
/// reused the inode across the change — and its descendants stage eligible, so a genuine move into
/// or out of the slot still pairs as a cross-level Rename against the rest of the walk.
fn stage_replaced(
    rel: CompactString, prior: &ChildEntry, new: &ChildEntry,
    staged_created: &mut Vec<StagedEntry>, staged_deleted: &mut Vec<StagedEntry>,
) {
    stage(rel.clone(), prior, false, staged_deleted);
    stage(rel, new, false, staged_created);
}

/// Stage `entry` at `rel` on one side of a diff, then every entry of the listing beneath it, eligible
/// — the one primitive every staged entry passes through, and so the one gate that keeps a denied
/// directory out of every diff. Depth-first pre-order: an entry precedes its subtree, and each level
/// is lex-ordered by its `BTreeMap`. The output is a flat Diff for the Effect API, which does not
/// care about reap order.
fn stage(
    rel: CompactString, entry: &ChildEntry, pair_eligible: bool, staged: &mut Vec<StagedEntry>,
) {
    match entry {
        ChildEntry::Dir(DirChild::Covered(sub)) => {
            staged.push(StagedEntry::new(rel.clone(), entry, pair_eligible));
            for (name, child) in &sub.entries {
                stage(compose_rel(&rel, name), child, true, staged);
            }
        }
        ChildEntry::Dir(DirChild::Uncovered(_)) | ChildEntry::Leaf(_) => {
            staged.push(StagedEntry::new(rel, entry, pair_eligible));
        }
        // A denied directory stages nothing: a diff entry is a slot and, for an interior directory,
        // a watch — on a directory the process may not read, a watch the kernel refuses. It enters
        // a diff when its branch opens.
        ChildEntry::Dir(DirChild::Denied(_)) => {}
    }
}

// ---------------------------------------------------------------------------
// Diff single-snapshot constructors
// ---------------------------------------------------------------------------
//
// `all_created` / `all_deleted` are the snapshot ↔ empty transformations. They exist as named methods
// (rather than `diff_tree(empty, snap)` calls) to avoid allocating an empty `DirSnapshot` per
// invocation; both reuse the same depth-first pre-order staging recursion as `diff_tree`.
//
// **Asymmetry vs `modified` / `renamed`.** The four `Diff` categories do not have symmetric
// single-snapshot reductions:
//
// - `created` / `deleted`: snapshot ↔ empty has a natural meaning (every entry appeared / disappeared
//   relative to the empty state).
// - `modified`: pairs entries across two non-empty snapshots by identity (same `(inode, device)`
//   and kind, different `leaf_hash`). One snapshot alone cannot express "modified relative to what"
//   — there is no implicit prior identity.
// - `renamed`: pairs entries across two non-empty snapshots by both `(inode, device)` and `segment`.
//   Requires both endpoints.
//
// So `all_modified` / `all_renamed` have no semantically grounded definition, only an arbitrary one
// (e.g. "every entry as Modified relative to itself") that no engine path would need. They are
// omitted by design.

impl Diff {
    /// Construct a [`Diff`] where every entry of `snap` (recursively, into covered subtrees) appears
    /// as a `Created` entry, in stable depth-first pre-order (the same order [`diff_dir_pair`]
    /// emits).
    ///
    /// Equivalent to `diff_tree(empty_dirsnapshot, snap)` without the empty `DirSnapshot` allocation.
    /// Sole intended caller is `specter_engine::graft::graft`'s first-graft path (`Profile.current ==
    /// None` ⇒ every entry of the response is new from the engine's perspective).
    ///
    /// `modified` / `renamed` are empty by construction — there is no prior snapshot to pair entries
    /// against; see the module-level asymmetry rationale.
    #[must_use]
    pub fn all_created(snap: &DirSnapshot) -> Self {
        let mut staged: Vec<StagedEntry> = Vec::new();
        for (name, child) in &snap.entries {
            stage(name.clone(), child, true, &mut staged);
        }
        let mut out = Self::default();
        out.created.reserve(staged.len());
        for s in staged {
            out.created.push(EntryRef { segment: s.rel, kind: s.kind, fs_id: s.fs_id });
        }
        out
    }

    /// Symmetric counterpart of [`Diff::all_created`]: every entry of `snap` appears as a `Deleted`
    /// entry, in stable depth-first pre-order. Used by
    /// `specter_engine::Engine::release_descendant_claim` for whole-snapshot teardown.
    ///
    /// See [`Diff::all_created`] for the modified/renamed asymmetry rationale.
    #[must_use]
    pub fn all_deleted(snap: &DirSnapshot) -> Self {
        let mut staged: Vec<StagedEntry> = Vec::new();
        for (name, child) in &snap.entries {
            stage(name.clone(), child, true, &mut staged);
        }
        let mut out = Self::default();
        out.deleted.reserve(staged.len());
        for s in staged {
            out.deleted.push(EntryRef { segment: s.rel, kind: s.kind, fs_id: s.fs_id });
        }
        out
    }
}

/// Pair Created/Deleted entries by `fs_id` to recover Renames.
///
/// The index uses `BTreeMap::insert` semantics, so when an `fs_id` collides (the pathological
/// hardlink case of multiple Created at the same inode) the *last* index wins. The `paired` set
/// guarantees one Created can match at most one Deleted.
///
/// **Pairing rules.** A `(deleted, created)` pair becomes a `Rename` iff (1) both sides are
/// `pair_eligible`, (2) the `fs_id` matches, (3) the `kind` matches, and (4) the `rel` differs.
/// Same-`rel` candidates are structurally impossible for eligible entries (parent kind changes and
/// Dir-replace-at-different-fs_id stage their parents ineligible; other staging paths cannot produce
/// same-rel collisions in the global buffer) — pinned by the `debug_assert` below. Cross-kind
/// candidates arise from kernel inode reuse across unrelated operations and are not renames; they
/// fall through to Created+Deleted.
///
/// Output order: unpaired Created/Deleted are emitted in collection order (depth-first pre-order on
/// each side); Renamed entries are emitted in `staged_deleted`'s iteration order — the baseline-side
/// depth-first pre-order, not sorted by `from`.
///
/// The BTreeMap is keyed lookup-only (never iterated), so the canonical `FsIdentity` ord (inode-first
/// by declaration order) supersedes the pre-migration `(device, inode)` tuple ord with no observable
/// effect.
fn pair_renames(
    staged_created: Vec<StagedEntry>, staged_deleted: Vec<StagedEntry>, out: &mut Diff,
) {
    let mut by_key: BTreeMap<FsIdentity, usize> = BTreeMap::new();
    for (i, c) in staged_created.iter().enumerate() {
        if c.pair_eligible {
            by_key.insert(c.fs_id, i);
        }
    }
    let mut paired: BTreeSet<usize> = BTreeSet::new();
    let mut leftover_deleted: Vec<StagedEntry> = Vec::with_capacity(staged_deleted.len());

    for d in staged_deleted {
        if !d.pair_eligible {
            // Ineligible parent (kind change or Dir-replace): never a rename. Route to out.deleted
            // in lex order via the shared leftover queue.
            leftover_deleted.push(d);
            continue;
        }
        match by_key.get(&d.fs_id) {
            Some(&ci) if !paired.contains(&ci) => {
                let c = &staged_created[ci];
                debug_assert!(
                    c.rel != d.rel,
                    "staging invariant: eligible same-rel pairs should be \
                     reduced upstream (modified, dir-recursion, or marked \
                     ineligible) and never reach pair_renames",
                );
                if c.kind != d.kind {
                    // Cross-kind inode collision (kernel reuse across unrelated operations). Not a
                    // rename — let both sides surface as Created/Deleted.
                    leftover_deleted.push(d);
                    continue;
                }
                out.renamed.push(Rename {
                    from: EntryRef { segment: d.rel, kind: d.kind, fs_id: d.fs_id },
                    to: EntryRef { segment: c.rel.clone(), kind: c.kind, fs_id: c.fs_id },
                });
                paired.insert(ci);
            }
            _ => leftover_deleted.push(d),
        }
    }

    for (i, c) in staged_created.into_iter().enumerate() {
        if !paired.contains(&i) {
            out.created.push(EntryRef { segment: c.rel, kind: c.kind, fs_id: c.fs_id });
        }
    }
    for d in leftover_deleted {
        out.deleted.push(EntryRef { segment: d.rel, kind: d.kind, fs_id: d.fs_id });
    }
}

fn compose_rel(prefix: &str, name: &CompactString) -> CompactString {
    if prefix.is_empty() {
        name.clone()
    } else {
        let mut s = CompactString::new(prefix);
        s.push('/');
        s.push_str(name);
        s
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
