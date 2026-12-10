//! Hierarchical snapshot — `DirSnapshot`, `LeafEntry`, `DirChild`, `ChildEntry`, `DirMetadata`, and
//! the engine-facing `TreeSnapshot` enum (re-exported at the lib root as [`crate::TreeSnapshot`]).
//!
//! ## Identity model
//!
//! - Snapshots are tree-shaped. Each `DirSnapshot` owns one directory's `lstat` triple
//!   ([`DirMetadata`]), the `ScanConfig` hash they were captured under (`captured_with`), and a
//!   `BTreeMap<CompactString, ChildEntry>` of direct children (string-keyed — keeps the hash
//!   cross-process stable).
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
//!   boundary and a denied directory of one identity fold apart). `root_metadata.mtime` is **not**
//!   folded — `dir_hash` is filter-aware identity ("are these snapshots observably the same to the
//!   user?"), and a directory's mtime bumps on every dirent-block change including filtered-out
//!   entries (`.DS_Store`, hidden files, excluded paths) the user-configured filter would never
//!   present. The walker's mtime-skip optimisation reads `root_metadata.mtime` as a struct field on
//!   [`DirSnapshot`] (its own kernel-aware identity); no consumer needs the value composed into the
//!   hash.
//! - Both hashes are computed **eagerly at construction** and stored as plain `u128` fields. The
//!   walker pays SipHash-2-4 on its worker thread (parallel pool); the engine driver reads the field
//!   via a `const fn` accessor. Eager construction collapses the prior `OnceLock<u128>` cache
//!   discipline (manual `Clone` / `PartialEq` / `Debug` impls, `with_cached_hash` poisoning hazard)
//!   into a function-of-data invariant: `leaf_hash(l) == hash_leaf(l.fields)` and `dir_hash(d) ==
//!   hash_dir(d.fields)` hold by construction, not by convention.
//! - 128-bit width (`siphasher::sip128`): pair-comparison space at scale (`O(levels × bursts ×
//!   profiles)`) makes 64-bit collision probability uncomfortable; 128 bits is astronomically safe.
//! - `FsIdentity` folds into a digest only via [`crate::inode::encode_into`] (`inode` then `device`,
//!   each a little-endian `u64`); nested digests (`leaf_hash`, `dir_hash`) fold through
//!   `StableHasher::put_u128`, an endian-explicit width. Pinned by
//!   `inode::tests::encode_into_matches_inode_then_device` plus the snapshot goldens so a field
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
use crate::diagnostic::SpliceFailureCause;
use crate::diff::{Diff, EntryRef, Rename};
use crate::hash::{hasher_128, put_systemtime_into};
use crate::ids::ResourceId;
use crate::inode::{FsIdentity, encode_into};
use crate::tree::Tree;
use compact_str::CompactString;
use smallvec::{SmallVec, smallvec};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::{Component, Path};
use std::sync::Arc;
use std::time::SystemTime;

// ---------------------------------------------------------------------------
// DirMetadata
// ---------------------------------------------------------------------------

/// `lstat` pair of a directory: the load-bearing fields for the walker's mtime-skip plus the kernel
/// identity guarding against the delete-and-recreate-at-same-path case.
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
/// private and the sole production constructor, [`DirMetadata::from_metadata`], reads both halves
/// from one `&Metadata`. The pair feeds both `hash_dir` (via `fs_id`) and the walker's
/// whole-`DirMetadata` mtime-skip compare, so a torn pair is correctness-adjacent, not hygiene —
/// the invariant is discharged by the type, not by caller convention.
///
/// `Ord`/`PartialOrd` are intentionally absent: nothing orders `DirMetadata` (the `pair_renames`
/// index keys on `FsIdentity`). `Eq`/ `PartialEq` are load-bearing — the walker's mtime-skip compares
/// the whole pair and [`DirSnapshot`]'s derived `PartialEq` composes it.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DirMetadata {
    mtime: SystemTime,
    fs_id: FsIdentity,
}

impl DirMetadata {
    /// Construct from a single freshly-`lstat`ed `Metadata`.
    ///
    /// Both halves are read here, inside the constructor, from the *same* `&Metadata` — this is what
    /// discharges the atomicity invariant at the type boundary. `Metadata::modified` and
    /// `MetadataExt::ino`/`dev` read fields the sensor's `lstat` already populated; they are *not*
    /// syscalls, so this stays consistent with `core`'s no-I/O discipline.
    ///
    /// The `UNIX_EPOCH` mtime fallback (platform without a usable modified-time) is centralised here
    /// — the single production source of a `DirMetadata` mtime, so the sentinel cannot vary across
    /// walker call sites.
    #[must_use]
    pub fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        Self {
            mtime: metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
            fs_id: FsIdentity::from_metadata(metadata),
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
    /// [`DirMetadata::from_metadata`] enforces. Compiled only under the `testkit` feature, mirroring
    /// [`FsIdentity::synthetic`].
    #[cfg(feature = "testkit")]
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
/// `lstat`'s and `leaf_hash == hash_leaf(body, fs_id)` holds by construction. `Clone` / `PartialEq`
/// / `Debug` auto-derive correctly because the hash is a pure function of the data.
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
        Self { body, fs_id, leaf_hash: hash_leaf(body, fs_id) }
    }

    /// Construct from a single freshly-`lstat`ed `Metadata`, computing `leaf_hash` eagerly.
    ///
    /// **Precondition:** `metadata` is *not* a directory. There is no `is_dir` arm — a directory
    /// would degrade to a special leaf; the precondition holds by caller contract and is not
    /// re-checked here.
    ///
    /// `Metadata` field reads are not syscalls — consistent with `core`'s no-I/O discipline.
    #[must_use]
    pub fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        Self::from_parts(LeafBody::from_metadata(metadata), FsIdentity::from_metadata(metadata))
    }

    /// As [`LeafEntry::from_metadata`], but answers the leaf `held` is — what an earlier listing
    /// holds under the name — where that leaf holds what this `lstat` reads, eliding one SipHash-2-4
    /// fold per unchanged leaf in a dirent-bumped directory. Equal to recomputation: the leaf was
    /// built through `from_parts`, so its hash is what its fields fold. Same non-directory
    /// precondition as [`LeafEntry::from_metadata`].
    #[must_use]
    pub fn from_metadata_or_inherit(
        metadata: &std::fs::Metadata, held: Option<&ChildEntry>,
    ) -> Self {
        let body = LeafBody::from_metadata(metadata);
        let fs_id = FsIdentity::from_metadata(metadata);
        match held {
            Some(ChildEntry::Leaf(held)) if held.body == body && held.fs_id == fs_id => {
                held.clone()
            }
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
    /// compiled only under the `testkit` feature, mirroring [`FsIdentity::synthetic`].
    #[cfg(feature = "testkit")]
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
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        let file_type = metadata.file_type();
        Self::new(
            entry_kind_from_flags(file_type.is_file(), file_type.is_symlink()),
            Stamp::from_metadata(metadata),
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
    #[must_use]
    pub fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        Self { size: metadata.len(), mtime: metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH) }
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
    /// only under the `testkit` feature, mirroring [`FsIdentity::synthetic`].
    #[cfg(feature = "testkit")]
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
/// A watch op answers with it ([`crate::WatchOutcome`]). Built from one `&Metadata`, as
/// [`DirMetadata`] and [`LeafEntry`] are, so its identity and its stamp are one stat's.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum EntryStat {
    File { fs_id: FsIdentity, stamp: Stamp },
    Dir(DirMetadata),
}

impl EntryStat {
    /// What `metadata` says of its entry, where a watch can be on it: `None` for a symlink or a
    /// special file.
    #[must_use]
    pub fn from_metadata(metadata: &std::fs::Metadata) -> Option<Self> {
        let file_type = metadata.file_type();
        if file_type.is_file() {
            Some(Self::File {
                fs_id: FsIdentity::from_metadata(metadata),
                stamp: Stamp::from_metadata(metadata),
            })
        } else if file_type.is_dir() {
            Some(Self::Dir(DirMetadata::from_metadata(metadata)))
        } else {
            None
        }
    }

    /// The entry's kernel identity.
    #[must_use]
    pub const fn fs_id(self) -> FsIdentity {
        match self {
            Self::File { fs_id, .. } => fs_id,
            Self::Dir(metadata) => metadata.fs_id(),
        }
    }
}

// ---------------------------------------------------------------------------
// EntryKind
// ---------------------------------------------------------------------------

/// Filesystem entry kind. `#[repr(u8)]` with explicit discriminants pins the hash encoding (folded
/// as `kind as u8` in `leaf_hash`): a reordering is a breaking change the golden tests show.
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum EntryKind {
    File = 0,
    Dir = 1,
    Symlink = 2,
    /// A FIFO, a socket or a device.
    Special = 3,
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
    fn from(file_type: std::fs::FileType) -> Self {
        if file_type.is_dir() {
            Self::Dir
        } else {
            entry_kind_from_flags(file_type.is_file(), file_type.is_symlink())
        }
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
// ResourceKind
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ResourceKind {
    File,
    Dir,
    #[default]
    Unknown,
}

crate::words!(ResourceKind { File: "file", Dir: "dir", Unknown: "unknown" });

/// An entry no watch is put on, and so no kind of slot: a watch witnesses a regular file's bytes or
/// a directory's entries, and these hold neither.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UnwatchableKind {
    Symlink,
    /// A FIFO, a socket or a device.
    Special,
}

crate::words!(UnwatchableKind { Symlink: "symlink", Special: "special" });

impl TryFrom<EntryKind> for ResourceKind {
    type Error = UnwatchableKind;

    fn try_from(kind: EntryKind) -> Result<Self, UnwatchableKind> {
        match kind {
            EntryKind::File => Ok(Self::File),
            EntryKind::Dir => Ok(Self::Dir),
            EntryKind::Symlink => Err(UnwatchableKind::Symlink),
            EntryKind::Special => Err(UnwatchableKind::Special),
        }
    }
}

impl ResourceKind {
    /// File-shape for a slot not yet classified: [`Self::Unknown`] collapses to [`Self::File`].
    #[must_use]
    pub const fn effective(self) -> Self {
        match self {
            Self::Unknown => Self::File,
            other => other,
        }
    }
}

// ---------------------------------------------------------------------------
// DirChild
// ---------------------------------------------------------------------------

/// Direct child that *is* a directory: one of the three things a walk can truthfully say of one.
///
/// - `Covered` — the walk listed it. The recursive `Arc<DirSnapshot>` is the listing; its
///   `root_metadata.fs_id` is the kernel identity.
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
/// `Covered(_).root_metadata.mtime` and is consumed by the walker's mtime-skip directly off the
/// [`DirSnapshot`] struct field. The parent `dir_hash` fold deliberately omits subtree mtime
/// (filter-aware identity is independent of kernel-side dirent-block churn).
///
/// Every variant projects a uniform `fs_id()` (sourced from the subtree's `root_metadata.fs_id` on
/// `Covered`, stored directly on the other two); the hash fold tags each variant, so the three shapes
/// contribute distinct payloads even when their identities coincide.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DirChild {
    /// The walk listed it. The kernel identity lives at `arc.root_metadata.fs_id`.
    Covered(Arc<DirSnapshot>),
    /// The shape does not list it: a boundary. Its identity is all the proof folds.
    Uncovered(FsIdentity),
    /// The shape lists it, and the walk could not read it and holds no earlier listing of it. Its
    /// identity is all that is known.
    Denied(FsIdentity),
}

impl DirChild {
    /// Kernel identity of the directory. For `Covered`, sourced from the subtree's
    /// `root_metadata.fs_id`; for the other two, the stored value. Single source of truth per
    /// variant.
    #[must_use]
    pub fn fs_id(&self) -> FsIdentity {
        match self {
            Self::Covered(s) => s.root_metadata.fs_id,
            Self::Uncovered(fs_id) | Self::Denied(fs_id) => *fs_id,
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
            Some(listing) if listing.root_metadata.fs_id == fs_id => Self::Listed(listing),
            _ => Self::Unseen,
        }
    }

    /// What `held`, the entry an earlier listing holds under a directory's name, is of the directory
    /// of identity `fs_id`: its listing, its denial, or nothing known.
    #[must_use]
    pub fn from_entry(held: Option<&'a ChildEntry>, fs_id: FsIdentity) -> Self {
        match held {
            Some(ChildEntry::Dir(DirChild::Covered(listing)))
                if listing.root_metadata.fs_id == fs_id =>
            {
                Self::Listed(listing)
            }
            Some(ChildEntry::Dir(DirChild::Denied(id))) if *id == fs_id => Self::Denied,
            _ => Self::Unseen,
        }
    }

    /// The entry under `name`, if it holds a directory of identity `fs_id`. `Denied` and `Unseen`
    /// descend to `Unseen`: an earlier snapshot saw nothing below a directory it could not read.
    #[must_use]
    pub fn child(self, name: &str, fs_id: FsIdentity) -> Self {
        match self {
            Self::Listed(listing) => Self::from_entry(listing.entries.get(name), fs_id),
            Self::Denied | Self::Unseen => Self::Unseen,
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
/// the seal closes. `root_metadata` is an atomic-by-construction [`DirMetadata`] (one `lstat`, via
/// [`DirMetadata::from_metadata`]); the sole constructor [`Self::new`] folds `dir_hash` eagerly from
/// the inputs. Within this module every constructor folds eagerly, so the module — not a caller
/// convention — is the trust boundary: there is no public surface, in any crate, that installs a
/// `dir_hash` disagreeing with the data. `Clone` / `PartialEq` / `Debug` auto-derive correctly
/// because the hash is a pure function of the rest. `Send + Sync` are trivially derived; compile-time
/// pinned in tests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirSnapshot {
    root_metadata: DirMetadata,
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
        root_metadata: DirMetadata, captured_with: u64,
        entries: BTreeMap<CompactString, ChildEntry>,
    ) -> Self {
        let dir_hash = hash_dir(&root_metadata, captured_with, &entries);
        Self { root_metadata, captured_with, entries, dir_hash }
    }

    /// The directory's atomic `lstat` pair ([`DirMetadata`]) at capture time. `DirMetadata` is
    /// `Copy`; the walker's mtime-skip compares the whole pair against a fresh `lstat`.
    #[must_use]
    pub const fn root_metadata(&self) -> DirMetadata {
        self.root_metadata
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

    /// 128-bit fingerprint of `(captured_with, root_metadata.fs_id, entries)`. `root_metadata.mtime`
    /// is intentionally absent from the fold — `dir_hash` is filter-aware identity, while the raw
    /// `lstat` mtime lives on the [`DirSnapshot::root_metadata`] struct field for kernel-aware
    /// comparisons (the walker's mtime-skip). Computed at construction; this accessor is `const fn`
    /// and reads the stored field.
    #[must_use]
    pub const fn dir_hash(&self) -> u128 {
        self.dir_hash
    }

    /// Look up `name` and return the covered subtree iff present and the entry is a
    /// `Dir(Covered(_))`. Returns `None` for missing entries, for `Leaf` entries, and for the
    /// directories the snapshot holds no listing of, `Dir(Uncovered(_))` and `Dir(Denied(_))`.
    ///
    /// It matches by name alone: a walk that must know the listing is of this very directory goes
    /// through [`PriorDir`], which matches identity too.
    #[must_use]
    pub fn find_covered_dir(&self, name: &str) -> Option<&Arc<Self>> {
        match self.entries.get(name)? {
            ChildEntry::Dir(DirChild::Covered(s)) => Some(s),
            ChildEntry::Dir(DirChild::Uncovered(_) | DirChild::Denied(_)) | ChildEntry::Leaf(_) => {
                None
            }
        }
    }

    /// The entry at `relative`, a path below this listing, and the listing that holds it. `None`
    /// where `relative` names nothing, or crosses an entry this snapshot holds no listing of.
    #[must_use]
    pub fn entry_at(&self, relative: &str) -> Option<(&Self, &ChildEntry)> {
        let mut segments = relative.split('/').filter(|segment| !segment.is_empty());
        let mut name = segments.next()?;
        let mut listing = self;
        for next in segments {
            listing = listing.find_covered_dir(name)?;
            name = next;
        }
        Some((listing, listing.entries.get(name)?))
    }

    /// Whether this listing holds `stamp` and `entries`, in name order: its stamp is `stamp`; each
    /// entry is one of `entries` under the same name, a listed directory by its listing's own
    /// allocation and any other by value; and none is left over. It walks no listing below this one.
    #[must_use]
    pub fn holds(&self, stamp: DirMetadata, entries: &[(CompactString, ChildEntry)]) -> bool {
        self.root_metadata == stamp
            && self.entries.len() == entries.len()
            && self.entries.iter().zip(entries).all(|((name, held), (read_name, read))| {
                name == read_name
                    && match (held, read) {
                        (
                            ChildEntry::Dir(DirChild::Covered(held)),
                            ChildEntry::Dir(DirChild::Covered(read)),
                        ) => Arc::ptr_eq(held, read),
                        (held, read) => held == read,
                    }
            })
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
            Self::Dir(listing) => listing.dir_hash(),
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
    /// [`crate::Profile::view`], this is `profile.resource`. Navigation uses `&Tree` exclusively;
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

// Per-child variant discriminators folded into `hash_dir` so the encoding is unambiguous across
// variants. `0u8` is reserved (never emitted) — the gap defends against zero-padded inputs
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

fn hash_leaf(body: LeafBody, fs_id: FsIdentity) -> u128 {
    let mut hasher = hasher_128();
    hasher.put_u8(body.kind() as u8);
    if let Some(Stamp { size, mtime }) = body.stamp() {
        hasher.put_u64(size);
        put_systemtime_into(mtime, &mut hasher);
    }
    encode_into(fs_id, &mut hasher);
    hasher.finish_u128()
}

fn hash_dir(
    root_metadata: &DirMetadata, captured_with: u64, entries: &BTreeMap<CompactString, ChildEntry>,
) -> u128 {
    let mut hasher = hasher_128();

    // Header: ScanConfig hash + the directory's own kernel identity. `root_metadata.mtime` is **not**
    // folded — filter-aware identity is independent of kernel-side dirent-block churn (filtered-out
    // entries bump mtime without changing the user-visible state). The walker reads
    // `root_metadata.mtime` directly off the struct field for its mtime-skip; no consumer needs it
    // via the hash.
    hasher.put_u64(captured_with);
    encode_into(root_metadata.fs_id, &mut hasher);

    // Length prefix: belt-and-suspenders alongside SipHash-2-4's prefix-freeness. Keeps the golden
    // test legible.
    hasher.put_u64(entries.len() as u64);

    // Sequential lex-order fold (BTreeMap iterates in lex order). XOR was rejected: sequential
    // preserves ordering information and avoids commutative-fold subtleties at no real cost (entries
    // are already sorted by construction).
    //
    // Per-variant tags keep the three child shapes unambiguous at the hash level — without a tag, a
    // `Leaf` with `leaf_hash = X` and a `Dir(Covered)` whose subtree's `dir_hash = X` would fold
    // identically into the parent (vanishingly unlikely under SipHash-2-4, but the tag makes the
    // discrimination structural):
    // - `Leaf`          contributes `leaf_hash` (transitively folds
    //                   its kind, its stamp where held, and its `fs_id`).
    // - `Dir(Covered)`   contributes `dir_hash` (transitively folds
    //                   `(root_metadata.fs_id, entries...)`).
    // - `Dir(Uncovered)` contributes the raw `fs_id` — the walker has no observation beyond the
    //   directory's identity.
    // - `Dir(Denied)`    contributes the raw `fs_id` under its own tag — likewise identity alone,
    //   kept apart from a boundary of the same identity.
    for (name, child) in entries {
        hasher.put_str(name.as_str());
        match child {
            ChildEntry::Leaf(leaf) => {
                hasher.put_u8(LEAF_TAG);
                hasher.put_u128(leaf.leaf_hash());
            }
            ChildEntry::Dir(DirChild::Covered(listing)) => {
                hasher.put_u8(DIR_COVERED_TAG);
                hasher.put_u128(listing.dir_hash());
            }
            ChildEntry::Dir(DirChild::Uncovered(fs_id)) => {
                hasher.put_u8(DIR_UNCOVERED_TAG);
                encode_into(*fs_id, &mut hasher);
            }
            ChildEntry::Dir(DirChild::Denied(fs_id)) => {
                hasher.put_u8(DIR_DENIED_TAG);
                encode_into(*fs_id, &mut hasher);
            }
        }
    }

    hasher.finish_u128()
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
/// [`crate::Profile::view`]. The snapshot itself carries no engine identity; navigation is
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
    // missing entry) yields None via `find_covered_dir`'s unified gate.
    let mut listing: Arc<DirSnapshot> = Arc::clone(root);
    for &id in chain.iter().skip(1) {
        let name = tree.name(id)?;
        let next = listing.find_covered_dir(name)?;
        listing = Arc::clone(next);
    }
    Some(listing)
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
    let mut current = target;
    loop {
        chain.push(current);
        if current == anchor {
            chain.reverse();
            return Some(chain);
        }
        current = tree.parent(current)?;
    }
}

// ---------------------------------------------------------------------------
// splice
// ---------------------------------------------------------------------------

/// Outcome of [`splice`].
///
/// On `Spliced` the caller adopts the carried view as its own; on `CrossedUncovered` it keeps the
/// view it has.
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
/// listing at `target`, as a walk hands back where it stood on that listing or read the directory
/// and found it as held: the view is then `prior` itself.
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
        // `Profile::view` rooted at `target` (not anchor) and violate the snapshot navigation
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
/// - [`SpliceFailureCause::SlotReapedMidGraft`] — `tree.name(next)` returned `None` for an interior
///   segment; the slot's generation moved between burst start and graft commit.
/// - [`SpliceFailureCause::IntermediateUncovered`] — the prior snapshot's `find_covered_dir(name)`
///   returned `None` (entry is absent, a `Leaf`, or a `DirChild::Uncovered` / `DirChild::Denied`).
///
/// The typed error threads through the recursive call via `?`, so deeper failures surface at the
/// dispatcher with the originating site's classification intact. [`splice_dir_prior`] wraps the
/// result into [`SpliceResult::CrossedUncovered`] preserving the prior unchanged.
///
/// **Performance.** Each ancestor on the path-to-anchor clones its `BTreeMap<CompactString,
/// ChildEntry>` to install one updated slot — `O(Σ fanout_per_ancestor)` per splice, plus one
/// `hash_dir` fold per rebuilt ancestor. Worst-case for a 1000-entry directory at depth-3 splice:
/// ~3000 `ChildEntry` clones plus the `BTreeMap`'s interior-node allocs (4-8 entries per node ⇒ ~150
/// node allocs per level).
fn splice_dir(
    prior: &Arc<DirSnapshot>, rest: &[ResourceId], replacement: Arc<DirSnapshot>, tree: &Tree,
) -> Result<Arc<DirSnapshot>, SpliceFailureCause> {
    let Some((&next, deeper)) = rest.split_first() else {
        return Ok(replacement);
    };
    // Slot reaped mid-graft. Engine contract says this can't happen for an observed subtree; surface
    // as SlotReapedMidGraft so operators can demux it from IntermediateUncovered.
    let name = tree.name(next).ok_or(SpliceFailureCause::SlotReapedMidGraft)?;
    // Path crossed a directory the snapshot holds no listing of, a missing entry, or a Leaf at this
    // interior segment. We don't synthesise empty intermediates — that would lie to `dir_hash`.
    // Surface as IntermediateUncovered; the engine keeps its prior view and converges on the next
    // probe.
    let old_child: Arc<DirSnapshot> =
        Arc::clone(prior.find_covered_dir(name).ok_or(SpliceFailureCause::IntermediateUncovered)?);
    let new_child = splice_dir(&old_child, deeper, replacement, tree)?;
    if Arc::ptr_eq(&new_child, &old_child) {
        return Ok(Arc::clone(prior));
    }

    // `prior.find_covered_dir(name)` above proved the key exists, so we mutate the cloned entry in
    // place — `BTreeMap::insert(K, V)` would drop a fresh `CompactString::new(name)` on the floor
    // here (insert updates the value but never the key when the key was already present in the map).
    let mut new_entries = prior.entries.clone();
    *new_entries.get_mut(name).expect(
        "entry at `name` is present in `new_entries` because the prior \
         `find_covered_dir(name)` resolution succeeded above",
    ) = ChildEntry::Dir(DirChild::Covered(new_child));
    // Preserve prior's `captured_with` on the rebuilt parent: it is conceptually "still the same
    // observation as prior, with one child subtree spliced in", and `captured_with` is constant
    // within a Profile by construction.
    Ok(Arc::new(DirSnapshot::new(prior.root_metadata, prior.captured_with, new_entries)))
}

// ---------------------------------------------------------------------------
// keeping
// ---------------------------------------------------------------------------

/// `view`, with each path of `kept` put back to what `prior` holds there; `None` where `base` itself
/// is kept and `prior` holds no listing of `view`'s own directory, whose state it keeps whole.
///
/// `prior` is the prior tree at `base`, or none where nothing stood there. The paths are read under
/// `base`; one outside it, or not UTF-8, keys nothing. Along a kept path the two trees are descended
/// together while each holds a listing of one directory, by name and identity — at `base` too, so
/// an anchor made again is another directory; below a directory `prior` holds no listing of, it holds
/// nothing, and `view`'s listing is descended alone. Where `view` holds no listing on the way, the
/// path is not in it, and its entry stands. A kept path takes `prior`'s entry there, or none; a
/// directory both list as one keeps `prior`'s names and identities, each entry both hold keeping
/// `view`'s content.
///
/// A listing no kept path changes is `view`'s own `Arc`; one it changes is rebuilt and its hash
/// folded again whole, so the cost is the fanouts the kept paths run through, never the tree's.
#[must_use]
pub fn keeping(
    view: &Arc<DirSnapshot>, prior: Option<&Arc<DirSnapshot>>, kept: &PathSet, base: &Path,
) -> Option<Arc<DirSnapshot>> {
    // Each path by its names below `base`, in the set's component order, so `base` itself, which
    // has none, comes first.
    let kept: Vec<Vec<&str>> =
        kept.iter().filter_map(|path| names(path.strip_prefix(base).ok()?)).collect();
    let (members, below) = match kept.split_first() {
        Some((root, below)) if root.is_empty() => (true, below),
        _ => (false, kept.as_slice()),
    };
    let prior = prior.filter(|prior| prior.root_metadata.fs_id == view.root_metadata.fs_id);
    if members && prior.is_none() {
        return None;
    }
    Some(keep_listing(view, prior, below, 0, members))
}

/// [`keeping`] over `view`'s listing of one directory: `prior` is the prior tree's listing of it,
/// or none where that tree holds none; `kept` is the paths below it, in component order, by their
/// names from the `depth`th on; and `members` keeps `prior`'s names and identities.
fn keep_listing(
    view: &Arc<DirSnapshot>, prior: Option<&Arc<DirSnapshot>>, kept: &[Vec<&str>], depth: usize,
    members: bool,
) -> Arc<DirSnapshot> {
    let mut entries = Cow::Borrowed(&view.entries);
    if let Some(prior) = prior.filter(|_| members) {
        keep_members(&mut entries, view, prior);
    }
    for group in kept.chunk_by(|a, b| a[depth] == b[depth]) {
        let name = group[0][depth];
        // A path that ends at `name` sorts before those below it.
        let here = group[0].len() == depth + 1;
        let below = &group[usize::from(here)..];
        let held = prior.and_then(|listing| listing.entries.get(name));
        let entry = match (entries.get(name), held) {
            (
                Some(ChildEntry::Dir(DirChild::Covered(dir))),
                Some(ChildEntry::Dir(DirChild::Covered(same))),
            ) if dir.root_metadata.fs_id == same.root_metadata.fs_id => {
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
            Arc::new(DirSnapshot::new(view.root_metadata, view.captured_with, entries))
        }
    }
}

/// Give `entries`, `view`'s listing, `prior`'s names and identities: an entry both hold as one object
/// keeps its own, any other is `prior`'s, or none.
fn keep_members(
    entries: &mut Cow<'_, BTreeMap<CompactString, ChildEntry>>, view: &DirSnapshot,
    prior: &DirSnapshot,
) {
    for (name, entry) in &view.entries {
        match prior.entries.get(name) {
            Some(held) if held.kind() == entry.kind() && held.fs_id() == entry.fs_id() => {}
            held => put(entries, name, held.cloned()),
        }
    }
    for (name, held) in &prior.entries {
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

/// The names `relative`, a path below a tree's root, runs through; `None` where one is not a plain
/// UTF-8 name.
fn names(relative: &Path) -> Option<Vec<&str>> {
    relative
        .components()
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

/// [`Diff`] over two parallel [`DirSnapshot`] trees rooted at the same anchor / target: what `new`
/// shows over `old`.
///
/// Walks in lock-step, pruning equal-`dir_hash` subtrees. Each output list is in **stable depth-first
/// pre-order**: `BTreeMap` iteration (lexicographic within a directory) then fixed recursion, so a
/// directory entry is immediately followed by its whole subtree, before the directory's lexical
/// siblings. Deterministic and replay-stable (`Diff: PartialEq`) but **not** a flat lexicographic
/// sort of `parent/child` paths: the two diverge whenever a sibling sorts between a directory and
/// its children (`d.txt` between `d` and `d/file`, since `/` = 0x2F sorts after `.` = 0x2E).
/// `renamed` is in old-side traversal order, not sorted by `from` (see `pair_renames`).
///
/// Cross-level rename detection: the per-level walk collects deltas keyed by `fs_id`; a
/// `pair_renames` post-pass then pairs `Created` and `Deleted` across the whole walk into `Renamed`.
///
/// This is the typed Dir/Dir surface — its production consumer is `specter_engine::graft::graft`
/// (Dir prior + Dir response by construction: no variant dispatch, no wrapper-`Arc` clone). The
/// [`TreeSnapshot`]-keyed [`diff_tree`] is the other production surface (anchor-shape dispatch,
/// consumed by [`crate::Profile::net_diff`]); both are real paths, not test-only.
#[must_use]
pub fn diff_dir_pair(old: &DirSnapshot, new: &DirSnapshot) -> Diff {
    let mut out = Diff::default();
    if old.dir_hash() == new.dir_hash() {
        return out; // O(1) prune at root
    }
    let mut staged_created: Vec<StagedEntry> = Vec::new();
    let mut staged_deleted: Vec<StagedEntry> = Vec::new();
    collect_dir_pair(old, new, "", &mut out.modified, &mut staged_created, &mut staged_deleted);
    pair_renames(staged_created, staged_deleted, &mut out);
    out
}

/// [`Diff`] over two parallel [`TreeSnapshot`] trees: what `new` shows over `old`.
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
pub fn diff_tree(old: &TreeSnapshot, new: &TreeSnapshot) -> Diff {
    match (old, new) {
        (TreeSnapshot::Dir(old), TreeSnapshot::Dir(new)) => diff_dir_pair(old, new),
        (TreeSnapshot::File(old), TreeSnapshot::File(new)) => diff_leaf(Some(old), new),
        (TreeSnapshot::Dir(old), TreeSnapshot::File(new)) => {
            Diff { created: smallvec![at_anchor(new)], ..Diff::all_deleted(old) }
        }
        (TreeSnapshot::File(old), TreeSnapshot::Dir(new)) => {
            Diff { deleted: smallvec![at_anchor(old)], ..Diff::all_created(new) }
        }
    }
}

/// [`Diff`] of a file anchor's leaf `new` over `old`, the leaf it replaces: the leaf twin of
/// [`diff_dir_pair`], and with no `old` of [`Diff::all_created`].
///
/// Each entry is at the anchor's own empty segment: `new` modified where it is the same object and
/// moved, and `old` deleted and `new` created where the name holds another.
#[must_use]
pub fn diff_leaf(old: Option<&LeafEntry>, new: &LeafEntry) -> Diff {
    let mut out = Diff::default();
    match old {
        Some(old) if old.fs_id == new.fs_id => {
            if old.leaf_hash() != new.leaf_hash() {
                out.modified.push(at_anchor(new));
            }
        }
        // Kernel-identity change at the file Profile's anchor: same-segment kind/identity flip. Emit
        // Deleted + Created (no Rename: a file Profile sees its anchor as one fact, not a moved
        // name).
        Some(old) => {
            out.deleted.push(at_anchor(old));
            out.created.push(at_anchor(new));
        }
        None => out.created.push(at_anchor(new)),
    }
    out
}

/// A file anchor's own leaf as a diff entry: at the anchor's empty segment.
fn at_anchor(leaf: &LeafEntry) -> EntryRef {
    EntryRef { relative: CompactString::default(), kind: leaf.kind(), fs_id: leaf.fs_id }
}

/// An entry the walk staged on one side of a diff, before renames are paired.
#[derive(Clone, Debug)]
struct StagedEntry {
    entry: EntryRef,
    /// When `false`, `pair_renames` skips this entry's `fs_id` from rename matching and routes it
    /// directly to `out.created` / `out.deleted`. Used for parent slots whose identity has flipped
    /// (kind change at the same name, Dir replaced at a different inode): such slots represent
    /// observably-different entities and are not rename candidates, even when their inodes coincide.
    /// Descendants of these slots remain eligible — genuine moves into / out of the slot surface as
    /// Renames.
    pair_eligible: bool,
}

impl StagedEntry {
    fn new(relative: CompactString, child: &ChildEntry, pair_eligible: bool) -> Self {
        let entry = EntryRef { relative, kind: child.kind(), fs_id: child.fs_id() };
        Self { entry, pair_eligible }
    }
}

/// Stage what `new` shows over `old`, one directory's two listings under `prefix`, whose hashes
/// differ: each caller compares them first.
fn collect_dir_pair(
    old: &DirSnapshot, new: &DirSnapshot, prefix: &str, modified: &mut SmallVec<[EntryRef; 4]>,
    staged_created: &mut Vec<StagedEntry>, staged_deleted: &mut Vec<StagedEntry>,
) {
    let mut old_entries = old.entries.iter().peekable();
    let mut new_entries = new.entries.iter().peekable();
    loop {
        match (old_entries.peek(), new_entries.peek()) {
            (None, None) => break,
            (Some((name, child)), None) => {
                stage(prefix, name, child, true, staged_deleted);
                old_entries.next();
            }
            (None, Some((name, child))) => {
                stage(prefix, name, child, true, staged_created);
                new_entries.next();
            }
            (Some((old_name, old_child)), Some((new_name, new_child))) => {
                match old_name.as_str().cmp(new_name.as_str()) {
                    std::cmp::Ordering::Less => {
                        stage(prefix, old_name, old_child, true, staged_deleted);
                        old_entries.next();
                    }
                    std::cmp::Ordering::Greater => {
                        stage(prefix, new_name, new_child, true, staged_created);
                        new_entries.next();
                    }
                    std::cmp::Ordering::Equal => {
                        diff_same_name(
                            old_name,
                            old_child,
                            new_child,
                            prefix,
                            modified,
                            staged_created,
                            staged_deleted,
                        );
                        old_entries.next();
                        new_entries.next();
                    }
                }
            }
        }
    }
}

fn diff_same_name(
    name: &CompactString, old: &ChildEntry, new: &ChildEntry, prefix: &str,
    modified: &mut SmallVec<[EntryRef; 4]>, staged_created: &mut Vec<StagedEntry>,
    staged_deleted: &mut Vec<StagedEntry>,
) {
    // Each arm that needs the entry's path composes it: composed here it would be built for every
    // name the two listings share, and most hold what they held.
    match (old, new) {
        (ChildEntry::Leaf(old_leaf), ChildEntry::Leaf(new_leaf)) => {
            if old_leaf.fs_id != new_leaf.fs_id {
                // Same name, different kernel identity ⇒ delete-then-create. Stage as pair_eligible:
                // each side may legitimately pair with a cross-level entry sharing its `fs_id` (the
                // user moved the prior file out and a different one in).
                stage(prefix, name, old, true, staged_deleted);
                stage(prefix, name, new, true, staged_created);
            } else if old_leaf.kind() != new_leaf.kind() {
                // An inode never changes kind, so the kernel gave a freed number to a new entry.
                stage_replaced(prefix, name, old, new, staged_created, staged_deleted);
            } else if old_leaf.leaf_hash() != new_leaf.leaf_hash() {
                modified.push(EntryRef {
                    relative: compose_relative(prefix, name),
                    kind: new_leaf.kind(),
                    fs_id: new_leaf.fs_id,
                });
            }
        }
        (ChildEntry::Dir(old_dir), ChildEntry::Dir(new_dir))
            if old_dir.fs_id() == new_dir.fs_id() =>
        {
            match (old_dir, new_dir) {
                (DirChild::Covered(old_listing), DirChild::Covered(new_listing)) => {
                    if old_listing.dir_hash() != new_listing.dir_hash() {
                        let relative = compose_relative(prefix, name);
                        collect_dir_pair(
                            old_listing,
                            new_listing,
                            &relative,
                            modified,
                            staged_created,
                            staged_deleted,
                        );
                    }
                }
                (DirChild::Uncovered(_), DirChild::Uncovered(_))
                | (DirChild::Denied(_), DirChild::Denied(_)) => {
                    // Neither side observed beyond the identity (a boundary, or a directory still
                    // denied): no delta.
                }
                (DirChild::Denied(_), DirChild::Covered(_)) => {
                    // The branch opened — the one same-fs_id flip that occurs. It stages as replaced,
                    // and the denied side contributes nothing, so the directory and its listing
                    // surface as created, which installs its watch through the ordinary path.
                    stage_replaced(prefix, name, old, new, staged_created, staged_deleted);
                }
                _ => {
                    // Every other same-fs_id flip is unreachable. Between a listed variant and
                    // `Uncovered` it would need a gate the config froze (`max_depth` and cross-fs
                    // are `config_hash`-frozen per Profile or change `fs_id`); `Covered` → `Denied`
                    // would be a walk denied a directory it held a listing of, where that listing
                    // stands in.
                    //
                    // Degrade, don't abort: a panic here stalls the single-threaded engine driver
                    // for a compounding routing breach. Release stages the name as replaced,
                    // surfacing the dropped coverage delta rather than silently leaking Tree watches.
                    debug_assert!(
                        false,
                        "diff_same_name: a same-fs_id coverage flip other than \
                         (Denied, Covered) is unreachable — the shape's gates \
                         are config-frozen, and a listing stands in for its own \
                         denied directory",
                    );
                    stage_replaced(prefix, name, old, new, staged_created, staged_deleted);
                }
            }
        }
        // The name changed entity: a Dir replaced at another kernel identity, or a kind change
        // (Leaf↔Dir).
        _ => stage_replaced(prefix, name, old, new, staged_created, staged_deleted),
    }
}

/// A name whose entity changed between the two snapshots. Each side stages ineligible — the slot
/// must surface as Deleted + Created, never collapse into a same-name "Rename", even where the kernel
/// reused the inode across the change — and its descendants stage eligible, so a genuine move into
/// or out of the slot still pairs as a cross-level Rename against the rest of the walk.
fn stage_replaced(
    prefix: &str, name: &CompactString, old: &ChildEntry, new: &ChildEntry,
    staged_created: &mut Vec<StagedEntry>, staged_deleted: &mut Vec<StagedEntry>,
) {
    stage(prefix, name, old, false, staged_deleted);
    stage(prefix, name, new, false, staged_created);
}

/// Stage `entry`, `name` under `prefix`, on one side of a diff, then every entry of the listing
/// beneath it, eligible — the one primitive every staged entry passes through, and so the one gate
/// that keeps a denied directory out of every diff. Depth-first pre-order: an entry precedes its
/// subtree, and each level is lex-ordered by its `BTreeMap`. The output is a flat Diff for the Effect
/// API, which does not care about reap order.
fn stage(
    prefix: &str, name: &CompactString, entry: &ChildEntry, pair_eligible: bool,
    staged: &mut Vec<StagedEntry>,
) {
    match entry {
        ChildEntry::Dir(DirChild::Covered(listing)) => {
            let relative = compose_relative(prefix, name);
            staged.push(StagedEntry::new(relative.clone(), entry, pair_eligible));
            for (name, child) in &listing.entries {
                stage(&relative, name, child, true, staged);
            }
        }
        ChildEntry::Dir(DirChild::Uncovered(_)) | ChildEntry::Leaf(_) => {
            staged.push(StagedEntry::new(compose_relative(prefix, name), entry, pair_eligible));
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
// (rather than `diff_tree(empty, snapshot)` calls) to avoid allocating an empty `DirSnapshot` per
// invocation; both stage through the depth-first pre-order recursion `diff_tree` stages through.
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
    /// Construct a [`Diff`] where every entry of `snapshot` (recursively, into covered subtrees)
    /// appears as a `Created` entry, in stable depth-first pre-order (the same order
    /// [`diff_dir_pair`] emits): what `snapshot` shows over nothing.
    ///
    /// `modified` / `renamed` are empty by construction — there is no prior snapshot to pair entries
    /// against; see the module-level asymmetry rationale.
    #[must_use]
    pub fn all_created(snapshot: &DirSnapshot) -> Self {
        let mut staged: Vec<StagedEntry> = Vec::new();
        for (name, child) in &snapshot.entries {
            stage("", name, child, true, &mut staged);
        }
        Self {
            created: staged.into_iter().map(|created| created.entry).collect(),
            ..Self::default()
        }
    }

    /// Symmetric counterpart of [`Diff::all_created`]: every entry of `snapshot` appears as a
    /// `Deleted` entry, in stable depth-first pre-order.
    ///
    /// See [`Diff::all_created`] for the modified/renamed asymmetry rationale.
    #[must_use]
    pub fn all_deleted(snapshot: &DirSnapshot) -> Self {
        let mut staged: Vec<StagedEntry> = Vec::new();
        for (name, child) in &snapshot.entries {
            stage("", name, child, true, &mut staged);
        }
        Self {
            deleted: staged.into_iter().map(|deleted| deleted.entry).collect(),
            ..Self::default()
        }
    }
}

/// Pair Created/Deleted entries by `fs_id` to recover Renames.
///
/// The index is a map, so when an `fs_id` collides (the pathological hardlink case of multiple
/// Created at the same inode) the *last* created entry wins it; a created entry pairs at most once.
///
/// **Pairing rules.** A `(deleted, created)` pair becomes a `Rename` iff (1) both sides are
/// `pair_eligible`, (2) the `fs_id` matches, (3) the `kind` matches, and (4) the path differs.
/// Same-path candidates are structurally impossible for eligible entries (parent kind changes and
/// Dir-replace-at-different-fs_id stage their parents ineligible; other staging paths cannot produce
/// same-path collisions in the global buffer) — pinned by the `debug_assert` below. Cross-kind
/// candidates arise from kernel inode reuse across unrelated operations and are not renames; they
/// fall through to Created+Deleted.
///
/// Output order: unpaired Created/Deleted are emitted in collection order (depth-first pre-order on
/// each side); Renamed entries are emitted in `staged_deleted`'s iteration order — the old-side
/// depth-first pre-order, not sorted by `from`.
///
/// The `BTreeMap` is keyed lookup-only (never iterated), so the canonical `FsIdentity` ord
/// (inode-first by declaration order) has no observable effect.
fn pair_renames(
    staged_created: Vec<StagedEntry>, staged_deleted: Vec<StagedEntry>, out: &mut Diff,
) {
    let by_fs_id: BTreeMap<FsIdentity, usize> = staged_created
        .iter()
        .enumerate()
        .filter(|(_, created)| created.pair_eligible)
        .map(|(index, created)| (created.entry.fs_id, index))
        .collect();
    // A created entry leaves `unpaired` as a rename takes it, so none pairs twice.
    let mut unpaired: Vec<Option<StagedEntry>> = staged_created.into_iter().map(Some).collect();

    for deleted in staged_deleted {
        let paired = by_fs_id.get(&deleted.entry.fs_id).filter(|_| deleted.pair_eligible).and_then(
            |&index| unpaired[index].take_if(|created| created.entry.kind == deleted.entry.kind),
        );
        match paired {
            Some(created) => {
                debug_assert!(
                    created.entry.relative != deleted.entry.relative,
                    "staging invariant: eligible same-path pairs should be \
                     reduced upstream (modified, dir-recursion, or marked \
                     ineligible) and never reach pair_renames",
                );
                out.renamed.push(Rename { from: deleted.entry, to: created.entry });
            }
            // Ineligible (a replaced name), unmatched, or a cross-kind inode collision: not a rename,
            // so each side surfaces as Created/Deleted.
            None => out.deleted.push(deleted.entry),
        }
    }
    out.created.extend(unpaired.into_iter().flatten().map(|created| created.entry));
}

fn compose_relative(prefix: &str, name: &CompactString) -> CompactString {
    if prefix.is_empty() {
        name.clone()
    } else {
        // Sized once: appended to a prefix that is itself past the inline bytes, the separator
        // reallocates the string and the name may again (`compact_str` `repr/mod.rs Repr::reserve`).
        let mut relative = CompactString::with_capacity(prefix.len() + 1 + name.len());
        relative.push_str(prefix);
        relative.push('/');
        relative.push_str(name);
        relative
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ChildEntry, DirChild, DirMetadata, DirSnapshot, EntryKind, LeafEntry, PriorDir,
        SpliceResult, TreeSnapshot, diff_dir_pair, diff_tree, keeping, splice, subtree_at_dir,
    };
    use crate::burst::PathSet;
    use crate::diagnostic::SpliceFailureCause;
    use crate::diff::{Diff, EntryRef, Rename};
    use crate::ids::ResourceId;
    use crate::inode::FsIdentity;
    use crate::resource::ResourceRole;
    use crate::tree::Tree;
    use compact_str::CompactString;
    use proptest::prelude::*;
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};

    // ---------------------------------------------------------------------------
    // Fixture helpers
    // ---------------------------------------------------------------------------

    fn metadata(mtime_secs: u64, inode: u64, device: u64) -> DirMetadata {
        DirMetadata::synthetic(
            UNIX_EPOCH + Duration::from_secs(mtime_secs),
            FsIdentity::synthetic(inode, device),
        )
    }

    fn leaf(kind: EntryKind, size: u64, mtime_secs: u64, inode: u64, device: u64) -> LeafEntry {
        LeafEntry::synthetic(
            kind,
            size,
            UNIX_EPOCH + Duration::from_secs(mtime_secs),
            FsIdentity::synthetic(inode, device),
        )
    }

    fn dir(inode: u64, device: u64, subtree: Option<Arc<DirSnapshot>>) -> ChildEntry {
        match subtree {
            Some(s) => ChildEntry::Dir(DirChild::Covered(s)),
            None => ChildEntry::Dir(DirChild::Uncovered(FsIdentity::synthetic(inode, device))),
        }
    }

    fn make_dir(
        root_metadata: DirMetadata, captured_with: u64,
        entries: BTreeMap<CompactString, ChildEntry>,
    ) -> Arc<DirSnapshot> {
        Arc::new(DirSnapshot::new(root_metadata, captured_with, entries))
    }

    fn name(segment: &str) -> CompactString {
        CompactString::new(segment)
    }

    /// Extract the inner `Arc<DirSnapshot>` from a `ChildEntry`. Panics if the entry is a Leaf or a
    /// Dir the snapshot holds no listing of — only used in fixtures where the structure is statically
    /// known.
    fn dir_subtree(entry: &ChildEntry) -> &Arc<DirSnapshot> {
        match entry {
            ChildEntry::Dir(DirChild::Covered(s)) => s,
            ChildEntry::Dir(DirChild::Uncovered(_) | DirChild::Denied(_)) => {
                panic!("expected covered Dir entry")
            }
            ChildEntry::Leaf(_) => panic!("expected Dir entry, got Leaf"),
        }
    }

    /// Build a chain `anchor → a → b → c → ...` in the given Tree, returning the leaf id along with
    /// each level's id. Each segment becomes a `User` role; this matches what `Tree::ensure_path`
    /// does for the leaf, and is fine for tests that don't rely on the role distinction.
    fn ensure_chain(tree: &mut Tree, segments: &[&str]) -> Vec<ResourceId> {
        let mut ids = Vec::with_capacity(segments.len());
        let mut current: Option<ResourceId> = None;
        for segment in segments {
            let id = match current {
                None => tree.ensure_root(segment, ResourceRole::User),
                Some(parent) => tree
                    .ensure_child(parent, segment, ResourceRole::User)
                    .expect("test live parent"),
            };
            ids.push(id);
            current = Some(id);
        }
        ids
    }

    // ---------------------------------------------------------------------------
    // DirSnapshot construction
    // ---------------------------------------------------------------------------

    #[test]
    fn dir_snapshot_new_empty_well_formed() {
        let metadata = metadata(1, 100, 1);
        let snapshot = make_dir(metadata, 7, BTreeMap::new());
        assert_eq!(snapshot.root_metadata(), metadata);
        assert_eq!(snapshot.captured_with(), 7);
        assert!(snapshot.entries().is_empty());
    }

    #[test]
    fn dir_snapshot_clone_preserves_dir_hash() {
        // Eager construction makes `dir_hash` a plain field on the snapshot; auto-derived `Clone`
        // copies the field. This test pins that the derived clone preserves the data-derived hash.
        let snapshot = make_dir(metadata(1, 100, 1), 0, BTreeMap::new());
        let hash = snapshot.dir_hash();
        let cloned = (*snapshot).clone();
        assert_eq!(cloned.dir_hash(), hash);
    }

    #[test]
    fn leaf_entry_clone_preserves_leaf_hash() {
        let original = leaf(EntryKind::File, 10, 1, 42, 0);
        let hash = original.leaf_hash();
        let cloned = original.clone();
        assert_eq!(cloned.leaf_hash(), hash);
        assert_eq!(original.leaf_hash(), hash);
    }

    // Compile-time assertion: the load-bearing concurrency properties of `DirSnapshot` / `LeafEntry`
    // and the `Diff` types. Both snapshot types are fully immutable post-construction with no
    // interior mutability, so `Send + Sync` follow trivially from each field being `Send + Sync`;
    // this assertion guards against a future regression that introduces an `Rc`, a `*const`, or a
    // `Cell<...>` field into any of them.
    const _: fn() = || {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}
        assert_send::<DirMetadata>();
        assert_sync::<DirMetadata>();
        assert_send::<LeafEntry>();
        assert_sync::<LeafEntry>();
        assert_send::<DirChild>();
        assert_sync::<DirChild>();
        assert_send::<ChildEntry>();
        assert_sync::<ChildEntry>();
        assert_send::<DirSnapshot>();
        assert_sync::<DirSnapshot>();
        assert_send::<TreeSnapshot>();
        assert_sync::<TreeSnapshot>();
        assert_send::<EntryRef>();
        assert_sync::<EntryRef>();
        assert_send::<Rename>();
        assert_sync::<Rename>();
        assert_send::<Diff>();
        assert_sync::<Diff>();
    };

    // ---------------------------------------------------------------------------
    // DirSnapshot dir_hash
    // ---------------------------------------------------------------------------

    #[test]
    fn dir_hash_deterministic_same_input() {
        let mut entries = BTreeMap::new();
        entries.insert(name("foo"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 1, 0)));
        let first = make_dir(metadata(1, 100, 1), 0, entries.clone());
        let second = make_dir(metadata(1, 100, 1), 0, entries);
        assert_eq!(first.dir_hash(), second.dir_hash());
    }

    #[test]
    fn dir_hash_idempotent_across_calls() {
        let snapshot = make_dir(metadata(1, 100, 1), 0, BTreeMap::new());
        let hash1 = snapshot.dir_hash();
        let hash2 = snapshot.dir_hash();
        let hash3 = snapshot.dir_hash();
        assert_eq!(hash1, hash2);
        assert_eq!(hash2, hash3);
    }

    #[test]
    fn dir_hash_invariant_under_root_metadata_mtime() {
        // `root_metadata.mtime` is intentionally absent from the dir_hash fold: filter-aware identity
        // must be independent of the directory's own lstat-mtime, which the kernel bumps for any
        // dirent-block change (including filtered-out entries the user-configured filter removes
        // from `entries`). Two snapshots whose `(captured_with, inode, device, entries)` agree must
        // hash equal regardless of mtime.
        let old = make_dir(metadata(1, 100, 1), 0, BTreeMap::new());
        let new = make_dir(metadata(2, 100, 1), 0, BTreeMap::new());
        assert_eq!(old.dir_hash(), new.dir_hash());
    }

    #[test]
    fn dir_hash_distinguishes_root_metadata_inode() {
        let old = make_dir(metadata(1, 100, 1), 0, BTreeMap::new());
        let new = make_dir(metadata(1, 101, 1), 0, BTreeMap::new());
        assert_ne!(old.dir_hash(), new.dir_hash());
    }

    #[test]
    fn dir_hash_distinguishes_root_metadata_device() {
        let old = make_dir(metadata(1, 100, 1), 0, BTreeMap::new());
        let new = make_dir(metadata(1, 100, 2), 0, BTreeMap::new());
        assert_ne!(old.dir_hash(), new.dir_hash());
    }

    #[test]
    fn dir_hash_distinguishes_captured_with() {
        let old = make_dir(metadata(1, 100, 1), 0, BTreeMap::new());
        let new = make_dir(metadata(1, 100, 1), 1, BTreeMap::new());
        assert_ne!(old.dir_hash(), new.dir_hash());
    }

    #[test]
    fn dir_hash_distinguishes_entry_name() {
        let mut old_entries = BTreeMap::new();
        old_entries.insert(name("foo"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 1, 0)));
        let mut new_entries = BTreeMap::new();
        new_entries.insert(name("bar"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 1, 0)));
        let old = make_dir(metadata(1, 100, 1), 0, old_entries);
        let new = make_dir(metadata(1, 100, 1), 0, new_entries);
        assert_ne!(old.dir_hash(), new.dir_hash());
    }

    #[test]
    fn dir_hash_distinguishes_entry_count() {
        let mut old_entries = BTreeMap::new();
        old_entries.insert(name("foo"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 1, 0)));
        let mut new_entries = old_entries.clone();
        new_entries.insert(name("bar"), ChildEntry::Leaf(leaf(EntryKind::File, 20, 2, 2, 0)));
        let old = make_dir(metadata(1, 100, 1), 0, old_entries);
        let new = make_dir(metadata(1, 100, 1), 0, new_entries);
        assert_ne!(old.dir_hash(), new.dir_hash());
    }

    #[test]
    fn dir_hash_distinguishes_leaf_vs_dir_at_same_name() {
        let mut old_entries = BTreeMap::new();
        old_entries.insert(name("x"), ChildEntry::Leaf(leaf(EntryKind::File, 0, 1, 5, 0)));
        let mut new_entries = BTreeMap::new();
        new_entries.insert(name("x"), dir(5, 0, None));
        let old = make_dir(metadata(1, 100, 1), 0, old_entries);
        let new = make_dir(metadata(1, 100, 1), 0, new_entries);
        assert_ne!(old.dir_hash(), new.dir_hash());
    }

    #[test]
    fn dir_hash_distinguishes_subtree_present_vs_none() {
        let inner = make_dir(metadata(2, 200, 1), 0, BTreeMap::new());
        let mut old_entries = BTreeMap::new();
        old_entries.insert(name("d"), dir(200, 1, Some(inner)));
        let mut new_entries = BTreeMap::new();
        new_entries.insert(name("d"), dir(200, 1, None));
        let old = make_dir(metadata(1, 100, 1), 0, old_entries);
        let new = make_dir(metadata(1, 100, 1), 0, new_entries);
        assert_ne!(old.dir_hash(), new.dir_hash());
    }

    #[test]
    fn dir_hash_distinguishes_subtree_content() {
        let mut left_inner_entries = BTreeMap::new();
        left_inner_entries
            .insert(name("file"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)));
        let left_inner = make_dir(metadata(2, 200, 1), 0, left_inner_entries);
        let mut right_inner_entries = BTreeMap::new();
        right_inner_entries.insert(
            name("file"),
            ChildEntry::Leaf(leaf(EntryKind::File, 99, 1, 7, 0)), // different size
        );
        let right_inner = make_dir(metadata(2, 200, 1), 0, right_inner_entries);
        let mut old_entries = BTreeMap::new();
        old_entries.insert(name("d"), dir(200, 1, Some(left_inner)));
        let mut new_entries = BTreeMap::new();
        new_entries.insert(name("d"), dir(200, 1, Some(right_inner)));
        let old = make_dir(metadata(1, 100, 1), 0, old_entries);
        let new = make_dir(metadata(1, 100, 1), 0, new_entries);
        assert_ne!(old.dir_hash(), new.dir_hash());
    }

    /// Golden hash — pins the 128-bit `dir_hash` encoding (header layout, length prefix, leaf vs
    /// dir tags, lex-by-name fold). Drift here changes every cached `dir_hash` this binary computes;
    /// update only this constant after a deliberate review.
    #[test]
    fn dir_hash_known_good_golden() {
        let mut entries = BTreeMap::new();
        entries.insert(
            name("foo.c"),
            ChildEntry::Leaf(LeafEntry::synthetic(
                EntryKind::File,
                100,
                UNIX_EPOCH + Duration::from_secs(1),
                FsIdentity::synthetic(42, 99),
            )),
        );
        let snapshot = make_dir(
            DirMetadata::synthetic(
                UNIX_EPOCH + Duration::from_secs(7),
                FsIdentity::synthetic(1, 99),
            ),
            13,
            entries,
        );
        assert_eq!(snapshot.dir_hash(), GOLDEN_DIR_HASH);
    }

    const GOLDEN_DIR_HASH: u128 = 0x689b_b808_8bed_61eb_18e1_e6e8_675b_e51f;

    // ---------------------------------------------------------------------------
    // LeafEntry leaf_hash
    // ---------------------------------------------------------------------------

    #[test]
    fn leaf_hash_deterministic() {
        let first = leaf(EntryKind::File, 10, 1, 7, 0);
        let second = leaf(EntryKind::File, 10, 1, 7, 0);
        assert_eq!(first.leaf_hash(), second.leaf_hash());
    }

    #[test]
    fn leaf_hash_idempotent() {
        let leaf = leaf(EntryKind::File, 10, 1, 7, 0);
        let hash1 = leaf.leaf_hash();
        let hash2 = leaf.leaf_hash();
        let hash3 = leaf.leaf_hash();
        assert_eq!(hash1, hash2);
        assert_eq!(hash2, hash3);
    }

    #[test]
    fn leaf_hash_distinguishes_kind() {
        let old = leaf(EntryKind::File, 10, 1, 7, 0);
        let new = leaf(EntryKind::Symlink, 10, 1, 7, 0);
        assert_ne!(old.leaf_hash(), new.leaf_hash());
    }

    /// Traffic through a FIFO moves its size and mtime and changes nothing in the tree.
    #[test]
    fn a_special_leaf_folds_its_identity_alone() {
        let fifo = |size, mtime_secs, inode| leaf(EntryKind::Special, size, mtime_secs, inode, 0);
        assert_eq!(fifo(0, 1, 7), fifo(100, 2, 7), "traffic moves nothing a special leaf holds");
        assert_ne!(fifo(0, 1, 7).leaf_hash(), fifo(0, 1, 8).leaf_hash(), "its identity folds");
        assert_ne!(
            leaf(EntryKind::Symlink, 4, 1, 7, 0).leaf_hash(),
            leaf(EntryKind::Symlink, 4, 2, 7, 0).leaf_hash(),
            "a symlink folds its stamp",
        );

        let holding = |fifo| {
            let entries = BTreeMap::from([(name("p"), ChildEntry::Leaf(fifo))]);
            TreeSnapshot::Dir(make_dir(metadata(1, 1, 0), 0, entries))
        };
        let diff = diff_tree(&holding(fifo(0, 1, 7)), &holding(fifo(100, 2, 7)));
        assert!(diff.is_empty(), "a FIFO whose mtime moved diffs as unchanged: {diff:?}");
    }

    #[test]
    fn leaf_hash_distinguishes_size() {
        let old = leaf(EntryKind::File, 10, 1, 7, 0);
        let new = leaf(EntryKind::File, 11, 1, 7, 0);
        assert_ne!(old.leaf_hash(), new.leaf_hash());
    }

    #[test]
    fn leaf_hash_distinguishes_mtime() {
        let old = leaf(EntryKind::File, 10, 1, 7, 0);
        let new = leaf(EntryKind::File, 10, 2, 7, 0);
        assert_ne!(old.leaf_hash(), new.leaf_hash());
    }

    #[test]
    fn leaf_hash_distinguishes_inode() {
        let old = leaf(EntryKind::File, 10, 1, 7, 0);
        let new = leaf(EntryKind::File, 10, 1, 8, 0);
        assert_ne!(old.leaf_hash(), new.leaf_hash());
    }

    #[test]
    fn leaf_hash_distinguishes_device() {
        let old = leaf(EntryKind::File, 10, 1, 7, 0);
        let new = leaf(EntryKind::File, 10, 1, 7, 1);
        assert_ne!(old.leaf_hash(), new.leaf_hash());
    }

    /// Golden hash — pins the 128-bit `leaf_hash` encoding (kind tag, size, mtime, inode, device
    /// fold). Drift here changes every cached `leaf_hash` this binary computes; update only this
    /// constant after a deliberate review.
    #[test]
    fn leaf_hash_known_good_golden() {
        let leaf = LeafEntry::synthetic(
            EntryKind::File,
            100,
            UNIX_EPOCH + Duration::from_secs(1),
            FsIdentity::synthetic(42, 99),
        );
        assert_eq!(leaf.leaf_hash(), GOLDEN_LEAF_HASH);
    }

    const GOLDEN_LEAF_HASH: u128 = 0x8b04_357b_6b61_4546_6947_f1f3_280d_d31b;

    // ---------------------------------------------------------------------------
    // LeafEntry inherit-equivalence (no core unit test by design)
    //
    // `from_metadata_or_inherit` answers the earlier leaf itself where the `lstat` reads what it
    // holds, so the answer equals recomputation by construction. The `&Metadata` entry point cannot
    // be exercised fs-free in `core`; the walker's inherit path is covered in `specter-sensor`'s
    // `prober::walk::tests` (`cache_transfer_*`).
    // ---------------------------------------------------------------------------

    // ---------------------------------------------------------------------------
    // entry_kind_from_flags — leaf-kind derivation (fs-free)
    // ---------------------------------------------------------------------------

    /// Pins the leaf-kind decision over its two booleans. `(false, false)` is the load-bearing case:
    /// a directory `FileType` (`is_file=false`, `is_symlink=false`) maps to `Special`, never a panic
    /// or a stray kind — fifo/socket/block/char land here too. Leaf construction is never reached
    /// for a directory (the walker never builds a leaf for one), so this documents the
    /// degrade-to-Special contract; the `is_dir` arm is structurally absent (the fn cannot observe
    /// it). `is_file` dominates — a regular file via `lstat` is never also a symlink.
    #[test]
    fn entry_kind_from_flags_maps_every_shape() {
        use super::entry_kind_from_flags;
        assert_eq!(entry_kind_from_flags(true, false), EntryKind::File);
        assert_eq!(entry_kind_from_flags(false, true), EntryKind::Symlink);
        assert_eq!(
            entry_kind_from_flags(false, false),
            EntryKind::Special,
            "directory / fifo / socket / block / char degrade to Special",
        );
        assert_eq!(
            entry_kind_from_flags(true, true),
            EntryKind::File,
            "is_file dominates is_symlink"
        );
    }

    // ---------------------------------------------------------------------------
    // DirSnapshot::find_covered_dir
    // ---------------------------------------------------------------------------

    #[test]
    fn find_covered_dir_returns_inner_arc_when_covered() {
        let inner = make_dir(metadata(2, 200, 1), 0, BTreeMap::new());
        let mut entries = BTreeMap::new();
        entries.insert(name("d"), dir(200, 1, Some(Arc::clone(&inner))));
        let parent = make_dir(metadata(1, 100, 1), 0, entries);
        let got = parent.find_covered_dir("d").expect("covered dir present");
        assert!(Arc::ptr_eq(got, &inner));
    }

    #[test]
    fn find_covered_dir_returns_none_when_missing() {
        let parent = make_dir(metadata(1, 100, 1), 0, BTreeMap::new());
        assert!(parent.find_covered_dir("missing").is_none());
    }

    #[test]
    fn find_covered_dir_returns_none_for_uncovered_dir() {
        let mut entries = BTreeMap::new();
        entries.insert(name("d"), dir(200, 1, None));
        let parent = make_dir(metadata(1, 100, 1), 0, entries);
        assert!(parent.find_covered_dir("d").is_none());
    }

    #[test]
    fn find_covered_dir_returns_none_for_leaf_entry() {
        let mut entries = BTreeMap::new();
        entries.insert(name("d"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)));
        let parent = make_dir(metadata(1, 100, 1), 0, entries);
        assert!(parent.find_covered_dir("d").is_none());
    }

    // ---------------------------------------------------------------------------
    // DirSnapshot::entry_at
    // ---------------------------------------------------------------------------

    /// The entry at a path below a listing comes with the listing that holds it, through the listings
    /// the snapshot holds and through nothing else.
    #[test]
    fn entry_at_walks_the_listings_to_its_entry() {
        let mut below = BTreeMap::new();
        below.insert(name("f"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 1)));
        let inner = make_dir(metadata(2, 200, 1), 0, below);
        let mut entries = BTreeMap::new();
        entries.insert(name("d"), dir(200, 1, Some(Arc::clone(&inner))));
        entries.insert(name("f"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 8, 1)));
        entries.insert(name("u"), dir(300, 1, None));
        let root = make_dir(metadata(1, 100, 1), 0, entries);

        let (listing, entry) = root.entry_at("d/f").expect("f, below d");
        assert!(std::ptr::eq(listing, Arc::as_ptr(&inner)));
        assert_eq!(entry.fs_id(), FsIdentity::synthetic(7, 1));
        let (listing, _) = root.entry_at("d").expect("d itself");
        assert!(std::ptr::eq(listing, Arc::as_ptr(&root)));
        assert!(root.entry_at("d/missing").is_none());
        assert!(root.entry_at("u/f").is_none(), "through a directory the snapshot does not list");
        assert!(root.entry_at("d/f/g").is_none(), "through a leaf");
        assert!(root.entry_at("").is_none());
    }

    // ---------------------------------------------------------------------------
    // DirSnapshot::holds
    // ---------------------------------------------------------------------------

    /// A listed directory is held by its allocation, so `holds` walks no listing below its own. No
    /// walk hands in one of equal value built anew, so only this test tells that arm from a compare
    /// by value.
    #[test]
    fn holds_a_listed_directory_by_its_own_allocation() {
        let entry_listing =
            make_dir(metadata(2, 200, 1), 0, BTreeMap::from_iter([(name("f"), file(1, 7))]));
        let listing = make_dir(
            metadata(1, 100, 1),
            0,
            BTreeMap::from_iter([(name("d"), dir(200, 1, Some(Arc::clone(&entry_listing))))]),
        );
        let read = |entry_listing| [(name("d"), dir(200, 1, Some(entry_listing)))];

        assert!(listing.holds(listing.root_metadata(), &read(Arc::clone(&entry_listing))));
        assert!(
            !listing.holds(
                listing.root_metadata(),
                &read(Arc::new(DirSnapshot::clone(&entry_listing)))
            ),
            "an equal listing built anew",
        );
    }

    // ---------------------------------------------------------------------------
    // DirChild::fs_id projection
    // ---------------------------------------------------------------------------

    #[test]
    fn dirchild_fs_id_covered_sources_from_root_metadata() {
        let inner = make_dir(metadata(2, 200, 1), 0, BTreeMap::new());
        let dir_child = DirChild::Covered(inner);
        assert_eq!(dir_child.fs_id(), FsIdentity::synthetic(200, 1));
    }

    #[test]
    fn dirchild_fs_id_uncovered_returns_stored_value() {
        let dir_child = DirChild::Uncovered(FsIdentity::synthetic(42, 99));
        assert_eq!(dir_child.fs_id(), FsIdentity::synthetic(42, 99));
    }

    // ---------------------------------------------------------------------------
    // hash_dir — per-variant tag discrimination
    // ---------------------------------------------------------------------------
    //
    // The per-variant tags make the child shapes structurally distinguishable in the fold. Verify
    // that the discrimination survives a "naïve" attack: two snapshots whose payloads coincidentally
    // hash to the same value at the slot, but whose variant tags differ.

    #[test]
    fn dir_hash_distinguishes_denied_from_uncovered_same_fs_id() {
        // Both fold the raw `fs_id`; only the tag tells a denied directory from a boundary.
        assert_ne!(
            holding(Some(denied(5)), 1).dir_hash(),
            holding(Some(dir(5, 0, None)), 1).dir_hash(),
        );
    }

    #[test]
    fn dir_hash_distinguishes_covered_empty_from_uncovered_same_fs_id() {
        // Covered with an empty subtree at fs_id (200, 1) — `dir_hash` of the inner is *not* equal
        // to 0 in general, but specifically it differs from the raw fs_id fold the Uncovered arm
        // emits.
        let inner_empty = make_dir(metadata(2, 200, 1), 0, BTreeMap::new());
        let mut old_entries = BTreeMap::new();
        old_entries.insert(name("d"), dir(200, 1, Some(inner_empty)));
        let mut new_entries = BTreeMap::new();
        new_entries.insert(name("d"), dir(200, 1, None));
        let old = make_dir(metadata(1, 100, 1), 0, old_entries);
        let new = make_dir(metadata(1, 100, 1), 0, new_entries);
        assert_ne!(
            old.dir_hash(),
            new.dir_hash(),
            "Covered(empty) and Uncovered at the same fs_id must hash distinctly",
        );
    }

    // ---------------------------------------------------------------------------
    // TreeSnapshot::subtree_at
    // ---------------------------------------------------------------------------

    /// Build a 4-level snapshot anchor → a → b → c, in lock-step with a Tree. Returns (snapshot,
    /// tree, ids). Ids is `[anchor, a, b, c]`.
    fn build_4_level_tree() -> (TreeSnapshot, Tree, Vec<ResourceId>) {
        let mut tree = Tree::new();
        let ids = ensure_chain(&mut tree, &["anchor", "a", "b", "c"]);

        // c (leaf dir, no children)
        let snapshot_c = make_dir(metadata(4, 4, 0), 7, BTreeMap::new());
        // b contains c
        let mut entries_b = BTreeMap::new();
        entries_b.insert(name("c"), dir(4, 0, Some(Arc::clone(&snapshot_c))));
        let snapshot_b = make_dir(metadata(3, 3, 0), 7, entries_b);
        // a contains b
        let mut entries_a = BTreeMap::new();
        entries_a.insert(name("b"), dir(3, 0, Some(Arc::clone(&snapshot_b))));
        let snapshot_a = make_dir(metadata(2, 2, 0), 7, entries_a);
        // anchor contains a + a sibling leaf for off-path testing
        let mut root_entries = BTreeMap::new();
        root_entries.insert(name("a"), dir(2, 0, Some(Arc::clone(&snapshot_a))));
        root_entries.insert(name("z_leaf"), ChildEntry::Leaf(leaf(EntryKind::File, 99, 1, 99, 0)));
        let root = make_dir(metadata(1, 1, 0), 7, root_entries);

        (TreeSnapshot::Dir(root), tree, ids)
    }

    #[test]
    fn subtree_at_anchor_returns_root() {
        let (snapshot, tree, ids) = build_4_level_tree();
        let anchor = ids[0];
        let got = snapshot.subtree_at(anchor, anchor, &tree).expect("anchor resolves");
        if let TreeSnapshot::Dir(root) = &snapshot {
            assert!(Arc::ptr_eq(&got, root));
        } else {
            panic!("expected Dir snapshot");
        }
    }

    #[test]
    fn subtree_at_one_level_deep() {
        let (snapshot, tree, ids) = build_4_level_tree();
        let anchor = ids[0];
        let a = ids[1];
        let got = snapshot.subtree_at(anchor, a, &tree).expect("a resolves");
        assert!(got.entries().contains_key("b"));
    }

    #[test]
    fn subtree_at_three_levels_deep() {
        let (snapshot, tree, ids) = build_4_level_tree();
        let anchor = ids[0];
        let c = ids[3];
        let got = snapshot.subtree_at(anchor, c, &tree).expect("c resolves");
        assert!(got.entries().is_empty());
    }

    #[test]
    fn subtree_at_returns_arc_ptr_eq_with_internal_subtree() {
        let (snapshot, tree, ids) = build_4_level_tree();
        let anchor = ids[0];
        let b = ids[2];
        let got = snapshot.subtree_at(anchor, b, &tree).expect("b resolves");
        if let TreeSnapshot::Dir(root) = &snapshot {
            let internal_a = dir_subtree(root.entries().get("a").unwrap());
            let internal_b = dir_subtree(internal_a.entries().get("b").unwrap());
            assert!(Arc::ptr_eq(&got, internal_b));
        } else {
            panic!("expected Dir snapshot");
        }
    }

    #[test]
    fn subtree_at_target_outside_anchor_returns_none() {
        let (snapshot, mut tree, ids) = build_4_level_tree();
        let anchor = ids[0];
        // Add a sibling root with no relation to the anchor's chain.
        let stranger = tree.ensure_root("stranger", ResourceRole::User);
        assert!(snapshot.subtree_at(anchor, stranger, &tree).is_none());
    }

    #[test]
    fn subtree_at_target_path_through_leaf_returns_none() {
        let (snapshot, mut tree, ids) = build_4_level_tree();
        let anchor = ids[0];
        // Descend into z_leaf (a Leaf entry) — chain anchor → z_leaf — and ask for a child *of*
        // z_leaf, which is impossible in tree terms. Synthesise a tree id under z_leaf to drive the
        // path.
        let z_leaf =
            tree.ensure_child(anchor, "z_leaf", ResourceRole::User).expect("test live parent");
        let inside_leaf =
            tree.ensure_child(z_leaf, "inside", ResourceRole::User).expect("test live parent");
        assert!(
            snapshot.subtree_at(anchor, inside_leaf, &tree).is_none(),
            "chain through Leaf must yield None",
        );
    }

    #[test]
    fn subtree_at_target_path_through_uncovered_returns_none() {
        let mut tree = Tree::new();
        let ids = ensure_chain(&mut tree, &["anchor", "a", "b"]);
        let anchor = ids[0];
        let a = ids[1];
        let b = ids[2];

        // TreeSnapshot represents anchor with `a` as `DirChild::Uncovered(_)` — the walker stored
        // "a" but did not recurse. Asking for `b` (under uncovered `a`) must return None.
        let mut root_entries = BTreeMap::new();
        root_entries.insert(name("a"), dir(2, 0, None));
        let root = make_dir(metadata(1, 1, 0), 7, root_entries);
        let snapshot = TreeSnapshot::Dir(root);
        assert!(snapshot.subtree_at(anchor, a, &tree).is_none());
        assert!(snapshot.subtree_at(anchor, b, &tree).is_none());
    }

    #[test]
    fn subtree_at_stale_target_returns_none() {
        let mut tree = Tree::new();
        let ids = ensure_chain(&mut tree, &["anchor", "a"]);
        let anchor = ids[0];
        let a = ids[1];
        let stale = a;

        // Build snapshot with anchor → a (no subtree).
        let mut root_entries = BTreeMap::new();
        root_entries.insert(name("a"), dir(2, 0, None));
        let root = make_dir(metadata(1, 1, 0), 7, root_entries);
        let snapshot = TreeSnapshot::Dir(root);

        // Vacate a and try to reap (children=0, profiles=0 ⇒ reaps clean).
        let reaped = tree.try_reap(a);
        assert!(reaped, "a is reapable in this fixture");
        // Now stale is a fresh-looking id with no live slot.
        assert!(snapshot.subtree_at(anchor, stale, &tree).is_none());
    }

    #[test]
    fn subtree_at_file_snapshot_returns_none() {
        let snapshot = TreeSnapshot::File(leaf(EntryKind::File, 0, 0, 0, 0));
        let mut tree = Tree::new();
        let id = tree.ensure_root("anything", ResourceRole::User);
        assert!(snapshot.subtree_at(id, id, &tree).is_none());
    }

    // ---------------------------------------------------------------------------
    // splice
    // ---------------------------------------------------------------------------

    /// Test helper: unwrap a `SpliceResult::Spliced(_)` to its inner snapshot, asserting the splice
    /// did NOT report a `CrossedUncovered` contract violation. Tests that exercise the failure path
    /// use the variant match directly and pin the carried [`SpliceFailureCause`].
    fn unwrap_spliced(result: SpliceResult) -> Arc<DirSnapshot> {
        match result {
            SpliceResult::Spliced(s) => s,
            SpliceResult::CrossedUncovered(cause) => {
                panic!("expected Spliced, got CrossedUncovered({cause:?})")
            }
        }
    }

    #[test]
    fn splice_no_prior_returns_replacement() {
        let mut tree = Tree::new();
        let id = tree.ensure_root("anchor", ResourceRole::User);
        let replacement = make_dir(metadata(1, 1, 0), 0, BTreeMap::new());
        let new_root = unwrap_spliced(splice(None, id, id, Arc::clone(&replacement), &tree));
        assert!(Arc::ptr_eq(&new_root, &replacement));
    }

    /// At the anchor the answer is the view, whatever its hash: here one equal to the prior's, its
    /// stamp moved.
    #[test]
    fn splice_at_anchor_replaces_root() {
        let mut tree = Tree::new();
        let id = tree.ensure_root("anchor", ResourceRole::User);
        let prior = make_dir(metadata(1, 1, 0), 0, BTreeMap::new());
        let replacement = make_dir(metadata(2, 1, 0), 0, BTreeMap::new());
        assert_eq!(prior.dir_hash(), replacement.dir_hash());
        let new_root =
            unwrap_spliced(splice(Some(&prior), id, id, Arc::clone(&replacement), &tree));
        assert!(Arc::ptr_eq(&new_root, &replacement));
    }

    #[test]
    fn splice_one_level_deep_off_path_arc_ptr_eq() {
        let mut tree = Tree::new();
        let ids = ensure_chain(&mut tree, &["anchor", "a"]);
        let anchor = ids[0];
        let a = ids[1];

        // Sibling subtree "off_path"; we'll splice at `a` and assert the sibling's Arc inside the
        // rebuilt root is the *same* Arc as before.
        let off_path = make_dir(metadata(99, 99, 0), 0, BTreeMap::new());
        let prior_a = make_dir(metadata(2, 2, 0), 0, BTreeMap::new());
        let mut root_entries = BTreeMap::new();
        root_entries.insert(name("a"), dir(2, 0, Some(Arc::clone(&prior_a))));
        root_entries.insert(name("off_path"), dir(99, 0, Some(Arc::clone(&off_path))));
        let root = make_dir(metadata(1, 1, 0), 0, root_entries);

        // Replacement at `a` carries a child the prior didn't — observably different snapshots,
        // distinct dir_hash.
        let mut replacement_entries = BTreeMap::new();
        replacement_entries
            .insert(name("file"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 7, 0)));
        let replacement = make_dir(metadata(2, 2, 0), 0, replacement_entries);
        assert_ne!(prior_a.dir_hash(), replacement.dir_hash());
        let new_root = unwrap_spliced(splice(Some(&root), anchor, a, replacement, &tree));
        let off_path_after = dir_subtree(new_root.entries().get("off_path").unwrap());
        assert!(Arc::ptr_eq(off_path_after, &off_path), "off-path sibling Arc preserved");
    }

    #[test]
    fn splice_three_levels_deep_off_path_arc_ptr_eq() {
        let mut tree = Tree::new();
        let ids = ensure_chain(&mut tree, &["anchor", "a", "b", "c"]);
        let anchor = ids[0];
        let a = ids[1];
        let c = ids[3];

        // Build a sibling "top_sib" under anchor, and "mid_sib" under a, to assert spine-rebuild
        // preserves both.
        let _top_sib =
            tree.ensure_child(anchor, "top_sib", ResourceRole::User).expect("test live parent");
        let _mid_sib =
            tree.ensure_child(a, "mid_sib", ResourceRole::User).expect("test live parent");
        let top_sib = make_dir(metadata(91, 91, 0), 0, BTreeMap::new());
        let mid_sib = make_dir(metadata(92, 92, 0), 0, BTreeMap::new());

        let prior_c = make_dir(metadata(4, 4, 0), 0, BTreeMap::new());
        let mut entries_b = BTreeMap::new();
        entries_b.insert(name("c"), dir(4, 0, Some(Arc::clone(&prior_c))));
        let snapshot_b = make_dir(metadata(3, 3, 0), 0, entries_b);
        let mut entries_a = BTreeMap::new();
        entries_a.insert(name("b"), dir(3, 0, Some(Arc::clone(&snapshot_b))));
        entries_a.insert(name("mid_sib"), dir(92, 0, Some(Arc::clone(&mid_sib))));
        let snapshot_a = make_dir(metadata(2, 2, 0), 0, entries_a);
        let mut root_entries = BTreeMap::new();
        root_entries.insert(name("a"), dir(2, 0, Some(Arc::clone(&snapshot_a))));
        root_entries.insert(name("top_sib"), dir(91, 0, Some(Arc::clone(&top_sib))));
        let root = make_dir(metadata(1, 1, 0), 0, root_entries);

        let replacement_c = make_dir(metadata(40, 4, 0), 0, BTreeMap::new());
        let new_root = unwrap_spliced(splice(Some(&root), anchor, c, replacement_c, &tree));
        let top_sib_after = dir_subtree(new_root.entries().get("top_sib").unwrap());
        assert!(Arc::ptr_eq(top_sib_after, &top_sib), "top-level sibling Arc preserved");
        let new_a = dir_subtree(new_root.entries().get("a").unwrap());
        let mid_sib_after = dir_subtree(new_a.entries().get("mid_sib").unwrap());
        assert!(Arc::ptr_eq(mid_sib_after, &mid_sib), "mid-level sibling Arc preserved");
    }

    /// An answer that is the view's own listing at the target, as a walk hands back where nothing
    /// changed there, rebuilds nothing: the view is the prior itself.
    #[test]
    fn splice_of_the_views_own_listing_keeps_the_view() {
        let mut tree = Tree::new();
        let ids = ensure_chain(&mut tree, &["anchor", "a", "b"]);
        let anchor = ids[0];
        let b = ids[2];
        let snapshot_b = make_dir(metadata(3, 3, 0), 0, BTreeMap::new());
        let mut entries_a = BTreeMap::new();
        entries_a.insert(name("b"), dir(3, 0, Some(Arc::clone(&snapshot_b))));
        let snapshot_a = make_dir(metadata(2, 2, 0), 0, entries_a);
        let mut root_entries = BTreeMap::new();
        root_entries.insert(name("a"), dir(2, 0, Some(Arc::clone(&snapshot_a))));
        let root = make_dir(metadata(1, 1, 0), 0, root_entries);

        let new_root = unwrap_spliced(splice(Some(&root), anchor, b, snapshot_b, &tree));
        assert!(Arc::ptr_eq(&new_root, &root));
    }

    #[test]
    fn splice_replacement_changes_dir_hash_uncached_recompute_correct() {
        let mut tree = Tree::new();
        let ids = ensure_chain(&mut tree, &["anchor", "a"]);
        let anchor = ids[0];
        let a = ids[1];
        let prior_a = make_dir(metadata(2, 2, 0), 0, BTreeMap::new());
        let mut root_entries = BTreeMap::new();
        root_entries.insert(name("a"), dir(2, 0, Some(Arc::clone(&prior_a))));
        let root = make_dir(metadata(1, 1, 0), 0, root_entries);
        let prior_root_hash = root.dir_hash();

        // Replacement at `a` carries a child the prior didn't — observably different, so the spine
        // rebuild produces a different root hash.
        let mut replacement_entries = BTreeMap::new();
        replacement_entries
            .insert(name("file"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 7, 0)));
        let replacement_a = make_dir(metadata(2, 2, 0), 0, replacement_entries);
        let new_root = unwrap_spliced(splice(Some(&root), anchor, a, replacement_a, &tree));
        // The new root must have a fresh dir_hash that differs from prior.
        assert_ne!(new_root.dir_hash(), prior_root_hash);
    }

    #[test]
    fn splice_target_outside_observed_returns_crossed_uncovered() {
        // Target is in the Tree but outside the prior anchor's subtree, so splice returns
        // SpliceResult::CrossedUncovered rather than wholesale-replacing with `replacement` (which
        // would corrupt the root).
        let mut tree = Tree::new();
        let ids = ensure_chain(&mut tree, &["anchor"]);
        let anchor = ids[0];
        let stranger = tree.ensure_root("stranger", ResourceRole::User);
        let prior = make_dir(metadata(1, 1, 0), 0, BTreeMap::new());
        let replacement = make_dir(metadata(2, 2, 0), 0, BTreeMap::new());
        let result = splice(Some(&prior), anchor, stranger, replacement, &tree);
        assert!(
            matches!(
                result,
                SpliceResult::CrossedUncovered(SpliceFailureCause::TargetOutsideAnchorSubtree)
            ),
            "target outside observed subtree ⇒ TargetOutsideAnchorSubtree (got {result:?})",
        );
    }

    #[test]
    fn splice_target_chain_through_uncovered_returns_crossed_uncovered() {
        // Snapshot has anchor → a, but a's subtree is None (uncovered). The splice path reaches the
        // uncovered intermediate and cannot navigate further: SpliceResult::CrossedUncovered.
        let mut tree = Tree::new();
        let ids = ensure_chain(&mut tree, &["anchor", "a", "b"]);
        let anchor = ids[0];
        let b = ids[2];

        let mut root_entries = BTreeMap::new();
        root_entries.insert(name("a"), dir(2, 0, None));
        let root = make_dir(metadata(1, 1, 0), 0, root_entries);

        let replacement_b = make_dir(metadata(3, 3, 0), 0, BTreeMap::new());
        let result = splice(Some(&root), anchor, b, replacement_b, &tree);
        assert!(
            matches!(
                result,
                SpliceResult::CrossedUncovered(SpliceFailureCause::IntermediateUncovered)
            ),
            "uncovered intermediate ⇒ IntermediateUncovered (got {result:?})",
        );
    }

    // ---------------------------------------------------------------------------
    // keeping
    // ---------------------------------------------------------------------------

    /// A file of `size` bytes whose identity is `inode`.
    fn file(size: u64, inode: u64) -> ChildEntry {
        ChildEntry::Leaf(leaf(EntryKind::File, size, 1, inode, 0))
    }

    /// A listing of the directory whose identity is `inode`.
    fn listing<'a>(
        inode: u64, entries: impl IntoIterator<Item = (&'a str, ChildEntry)>,
    ) -> Arc<DirSnapshot> {
        make_dir(metadata(1, inode, 0), 0, entries.into_iter().map(|(n, e)| (name(n), e)).collect())
    }

    /// `paths` below `/w`, the base every `keeping` pin reads them under.
    fn kept(paths: &[&str]) -> PathSet {
        paths.iter().map(|path| Arc::from(Path::new("/w").join(path))).collect()
    }

    #[test]
    fn keeping_a_file_takes_the_earlier_entry_or_none() {
        let view = listing(1, [("a", file(2, 10)), ("b", file(1, 11)), ("d", file(2, 13))]);
        let prior = listing(1, [("a", file(1, 10)), ("c", file(1, 12)), ("d", file(1, 13))]);
        let got = keeping(&view, Some(&prior), &kept(&["a", "b", "c"]), Path::new("/w"));
        assert_eq!(
            got.expect("the view stands").entries(),
            listing(1, [("a", file(1, 10)), ("c", file(1, 12)), ("d", file(2, 13))]).entries(),
            "`a` the earlier leaf, `b` gone, `c` back, `d` unkept and the view's",
        );
    }

    #[test]
    fn keeping_a_directory_keeps_the_earlier_names_and_the_views_content() {
        let view = listing(
            1,
            [(
                "d",
                dir(
                    2,
                    0,
                    Some(listing(
                        2,
                        [("a", file(2, 10)), ("new", file(1, 11)), ("swapped", file(1, 14))],
                    )),
                ),
            )],
        );
        let prior = listing(
            1,
            [(
                "d",
                dir(
                    2,
                    0,
                    Some(listing(
                        2,
                        [("a", file(1, 10)), ("gone", file(1, 12)), ("swapped", file(1, 13))],
                    )),
                ),
            )],
        );
        let got =
            keeping(&view, Some(&prior), &kept(&["d"]), Path::new("/w")).expect("the view stands");
        assert_eq!(
            got.find_covered_dir("d").expect("`d` is listed").entries(),
            listing(2, [("a", file(2, 10)), ("gone", file(1, 12)), ("swapped", file(1, 13))])
                .entries(),
            "one object keeps the view's content; a name the earlier tree lacks goes, \
             one it alone holds returns, another object under a name is the earlier one",
        );
    }

    #[test]
    fn keeping_below_a_directory_the_earlier_tree_lacks_takes_only_its_own_entry() {
        let view = listing(
            1,
            [("d", dir(2, 0, Some(listing(2, [("a", file(1, 10)), ("b", file(1, 11))]))))],
        );
        let made_again = listing(1, [("d", dir(3, 0, Some(listing(3, [("a", file(1, 9))]))))]);
        for prior in [listing(1, []), made_again] {
            let got = keeping(&view, Some(&prior), &kept(&["d/a"]), Path::new("/w"))
                .expect("the view stands");
            let d = got.find_covered_dir("d").expect("`d` is the view's");
            assert_eq!(d.root_metadata().fs_id(), FsIdentity::synthetic(2, 0));
            assert_eq!(d.entries(), listing(2, [("b", file(1, 11))]).entries(), "`a` alone goes");
        }
    }

    #[test]
    fn keeping_leaves_the_views_own_listing_where_nothing_changes() {
        let x = listing(4, [("s", file(1, 20))]);
        let z = listing(6, [("t", file(1, 21))]);
        let view = listing(
            1,
            [
                ("f", file(1, 10)),
                ("same", file(1, 11)),
                ("x", dir(4, 0, Some(Arc::clone(&x)))),
                ("y", file(2, 12)),
                ("z", dir(6, 0, Some(Arc::clone(&z)))),
            ],
        );
        let prior = listing(
            1,
            [
                ("f", dir(5, 0, Some(listing(5, [("g", file(1, 13))])))),
                ("same", file(1, 11)),
                ("y", file(1, 12)),
                ("z", dir(6, 0, Some(listing(6, [("t", file(1, 21))])))),
            ],
        );
        let base = Path::new("/w");
        let outside: PathSet = std::iter::once(Arc::from(Path::new("/elsewhere/y"))).collect();
        for (paths, what) in [
            (kept(&["f/g"]), "a path the view holds no listing on the way to"),
            (kept(&["same"]), "an entry both hold alike"),
            (kept(&["z/t"]), "an entry both hold alike, below a directory both list"),
            (
                kept(&["x/absent"]),
                "an entry neither holds, below a directory the earlier tree lacks",
            ),
            (outside, "a path outside the base"),
        ] {
            let got = keeping(&view, Some(&prior), &paths, base).expect("the view stands");
            assert!(Arc::ptr_eq(&got, &view), "{what}");
        }
        let got = keeping(&view, Some(&prior), &kept(&["y"]), base).expect("the view stands");
        assert!(!Arc::ptr_eq(&got, &view));
        assert!(Arc::ptr_eq(got.find_covered_dir("x").expect("`x` is listed"), &x));
        assert!(Arc::ptr_eq(got.find_covered_dir("z").expect("`z` is listed"), &z));
    }

    #[test]
    fn keeping_the_anchor_itself() {
        let view = listing(1, [("a", file(2, 10)), ("b", file(1, 11))]);
        let same = listing(1, [("a", file(1, 10)), ("c", file(1, 12))]);
        let made_again = listing(9, [("a", file(1, 8))]);
        let base = Path::new("/w");
        assert_eq!(
            keeping(&view, Some(&same), &kept(&[""]), base).expect("one directory").entries(),
            listing(1, [("a", file(2, 10)), ("c", file(1, 12))]).entries(),
            "the anchor's names and identities are the earlier tree's",
        );
        for (prior, what) in [(Some(&made_again), "an anchor made again"), (None, "absence")] {
            assert!(keeping(&view, prior, &kept(&[""]), base).is_none(), "{what} stands whole");
            assert_eq!(
                keeping(&view, prior, &kept(&["a"]), base).expect("the view stands").entries(),
                listing(1, [("b", file(1, 11))]).entries(),
                "below {what}, the earlier tree holds nothing",
            );
        }
    }

    // ---------------------------------------------------------------------------
    // diff_tree
    // ---------------------------------------------------------------------------

    #[test]
    fn diff_tree_self_is_empty() {
        let snapshot = TreeSnapshot::Dir(make_dir(metadata(1, 1, 0), 0, BTreeMap::new()));
        let diff = diff_tree(&snapshot, &snapshot);
        assert!(diff.is_empty());
    }

    #[test]
    fn diff_tree_dir_hash_short_circuit() {
        // Two structurally-equal Dir snapshots must short-circuit and emit an empty Diff regardless
        // of how deep the tree is.
        let inner_a = make_dir(
            metadata(2, 2, 0),
            0,
            BTreeMap::from_iter([(
                name("file"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)),
            )]),
        );
        let inner_b = make_dir(
            metadata(2, 2, 0),
            0,
            BTreeMap::from_iter([(
                name("file"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)),
            )]),
        );
        let old = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(name("d"), dir(2, 0, Some(inner_a)))]),
        ));
        let new = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(name("d"), dir(2, 0, Some(inner_b)))]),
        ));
        let diff = diff_tree(&old, &new);
        assert!(diff.is_empty());
    }

    #[test]
    fn diff_tree_across_a_kind_change_deletes_the_old_anchor_and_creates_the_new() {
        fn relative_paths(entries: &[EntryRef]) -> Vec<&str> {
            entries.iter().map(|e| e.relative.as_str()).collect()
        }
        let listed = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(name("a"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 7, 0)))]),
        ));
        let filed = TreeSnapshot::File(leaf(EntryKind::File, 1, 1, 9, 0));
        let forward = diff_tree(&listed, &filed);
        assert_eq!(
            (relative_paths(&forward.deleted), relative_paths(&forward.created)),
            (vec!["a"], vec![""])
        );
        let reverse = diff_tree(&filed, &listed);
        assert_eq!(
            (relative_paths(&reverse.deleted), relative_paths(&reverse.created)),
            (vec![""], vec!["a"])
        );
    }

    #[test]
    fn diff_tree_single_leaf_modified() {
        let old = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(
                name("foo"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)),
            )]),
        ));
        let new = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(
                name("foo"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 2, 7, 0)), // mtime bumped
            )]),
        ));
        let diff = diff_tree(&old, &new);
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.modified[0].relative.as_str(), "foo");
        assert_eq!(diff.modified[0].kind, EntryKind::File);
        assert!(diff.created.is_empty());
        assert!(diff.deleted.is_empty());
        assert!(diff.renamed.is_empty());
    }

    #[test]
    fn diff_tree_single_leaf_created() {
        let old = TreeSnapshot::Dir(make_dir(metadata(1, 1, 0), 0, BTreeMap::new()));
        let new = TreeSnapshot::Dir(make_dir(
            metadata(2, 1, 0),
            0,
            BTreeMap::from_iter([(
                name("foo"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)),
            )]),
        ));
        let diff = diff_tree(&old, &new);
        assert_eq!(diff.created.len(), 1);
        assert_eq!(diff.created[0].relative.as_str(), "foo");
        assert!(diff.deleted.is_empty());
        assert!(diff.modified.is_empty());
        assert!(diff.renamed.is_empty());
    }

    #[test]
    fn diff_tree_single_leaf_deleted() {
        let old = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(
                name("foo"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)),
            )]),
        ));
        let new = TreeSnapshot::Dir(make_dir(metadata(2, 1, 0), 0, BTreeMap::new()));
        let diff = diff_tree(&old, &new);
        assert_eq!(diff.deleted.len(), 1);
        assert_eq!(diff.deleted[0].relative.as_str(), "foo");
        assert!(diff.created.is_empty());
    }

    #[test]
    fn diff_tree_single_dir_created_emits_descendants() {
        let inner = make_dir(
            metadata(2, 2, 0),
            0,
            BTreeMap::from_iter([(
                name("file"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)),
            )]),
        );
        let old = TreeSnapshot::Dir(make_dir(metadata(1, 1, 0), 0, BTreeMap::new()));
        let new = TreeSnapshot::Dir(make_dir(
            metadata(2, 1, 0),
            0,
            BTreeMap::from_iter([(name("d"), dir(2, 0, Some(inner)))]),
        ));
        let diff = diff_tree(&old, &new);
        let created: Vec<_> = diff.created.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(created, vec!["d", "d/file"], "Dir create emits dir + descendants");
        assert!(diff.deleted.is_empty());
        assert!(diff.renamed.is_empty());
    }

    #[test]
    fn diff_tree_single_dir_deleted_emits_descendants() {
        let inner = make_dir(
            metadata(2, 2, 0),
            0,
            BTreeMap::from_iter([(
                name("file"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)),
            )]),
        );
        let old = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(name("d"), dir(2, 0, Some(inner)))]),
        ));
        let new = TreeSnapshot::Dir(make_dir(metadata(2, 1, 0), 0, BTreeMap::new()));
        let diff = diff_tree(&old, &new);
        let deleted: Vec<_> = diff.deleted.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(deleted, vec!["d", "d/file"]);
    }

    #[test]
    fn diff_tree_same_level_rename() {
        // Same inode at name "foo" in `old` → name "bar" in `new`.
        let old = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(
                name("foo"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)),
            )]),
        ));
        let new = TreeSnapshot::Dir(make_dir(
            metadata(2, 1, 0),
            0,
            BTreeMap::from_iter([(
                name("bar"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)),
            )]),
        ));
        let diff = diff_tree(&old, &new);
        assert_eq!(diff.renamed.len(), 1);
        assert_eq!(diff.renamed[0].from.relative.as_str(), "foo");
        assert_eq!(diff.renamed[0].to.relative.as_str(), "bar");
        assert!(diff.created.is_empty());
        assert!(diff.deleted.is_empty());
    }

    #[test]
    fn diff_tree_cross_level_rename() {
        // Baseline: /a/foo (inode 7). Current: /b/foo (same inode).
        let inner_a = make_dir(
            metadata(2, 2, 0),
            0,
            BTreeMap::from_iter([(
                name("foo"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)),
            )]),
        );
        let inner_b = make_dir(
            metadata(2, 3, 0),
            0,
            BTreeMap::from_iter([(
                name("foo"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)),
            )]),
        );
        let old = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(name("a"), dir(2, 0, Some(inner_a)))]),
        ));
        let new = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(name("b"), dir(3, 0, Some(inner_b)))]),
        ));
        let diff = diff_tree(&old, &new);
        let renames: Vec<(&str, &str)> = diff
            .renamed
            .iter()
            .map(|r| (r.from.relative.as_str(), r.to.relative.as_str()))
            .collect();
        // The pair_renames pass should match the inode-7 leaf across levels.
        assert!(
            renames.contains(&("a/foo", "b/foo")),
            "expected /a/foo → /b/foo rename, got {renames:?}",
        );
    }

    #[test]
    fn diff_tree_same_name_different_inode_emits_pair() {
        // Same name, different inode: pair_renames sees same `relative` and skips the rename, leaving
        // Created+Deleted unpaired in their lists.
        let old = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(
                name("foo"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)),
            )]),
        ));
        let new = TreeSnapshot::Dir(make_dir(
            metadata(2, 1, 0),
            0,
            BTreeMap::from_iter([(
                name("foo"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 8, 0)), // new inode
            )]),
        ));
        let diff = diff_tree(&old, &new);
        assert!(diff.renamed.is_empty(), "same name + new inode is not a rename");
        assert_eq!(diff.deleted.len(), 1);
        assert_eq!(diff.created.len(), 1);
        assert_eq!(diff.deleted[0].relative.as_str(), "foo");
        assert_eq!(diff.created[0].relative.as_str(), "foo");
        assert_eq!(diff.deleted[0].fs_id.inode(), 7);
        assert_eq!(diff.created[0].fs_id.inode(), 8);
    }

    #[test]
    fn diff_tree_same_name_kind_change() {
        // Same name "x", file in `old`, dir in `new`.
        let new_dir = make_dir(metadata(2, 8, 0), 0, BTreeMap::new());
        let old = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(
                name("x"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)),
            )]),
        ));
        let new = TreeSnapshot::Dir(make_dir(
            metadata(2, 1, 0),
            0,
            BTreeMap::from_iter([(name("x"), dir(8, 0, Some(new_dir)))]),
        ));
        let diff = diff_tree(&old, &new);
        assert_eq!(diff.deleted.len(), 1);
        assert_eq!(diff.deleted[0].kind, EntryKind::File);
        assert_eq!(diff.created.len(), 1);
        assert_eq!(diff.created[0].kind, EntryKind::Dir);
        assert!(diff.renamed.is_empty(), "kind change is not a rename");
    }

    #[test]
    fn diff_tree_same_name_kind_change_dir_with_descendants() {
        // Baseline: /foo (File). Current: /foo (Dir with two children). The kind-change arm must
        // recurse into the new Dir's subtree so the descendants surface to the engine's
        // per-stable-file emission path.
        let new_dir = make_dir(
            metadata(2, 8, 0),
            0,
            BTreeMap::from_iter([
                (name("x"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 10, 0))),
                (name("y"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 11, 0))),
            ]),
        );
        let old = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(
                name("foo"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)),
            )]),
        ));
        let new = TreeSnapshot::Dir(make_dir(
            metadata(2, 1, 0),
            0,
            BTreeMap::from_iter([(name("foo"), dir(8, 0, Some(new_dir)))]),
        ));
        let diff = diff_tree(&old, &new);

        let created: Vec<_> = diff.created.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(
            created,
            vec!["foo", "foo/x", "foo/y"],
            "kind change → Dir must surface descendants in lex order",
        );
        let deleted: Vec<_> = diff.deleted.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(deleted, vec!["foo"]);
        assert!(diff.renamed.is_empty());
    }

    #[test]
    fn diff_tree_same_name_kind_change_dir_to_file_with_prior_descendants() {
        // Reverse direction: `old` /foo (Dir with two children), `new` /foo (File). The prior
        // subtree's descendants must surface as Deleted so consumers see they're gone.
        let prior_dir = make_dir(
            metadata(1, 8, 0),
            0,
            BTreeMap::from_iter([
                (name("x"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 10, 0))),
                (name("y"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 11, 0))),
            ]),
        );
        let old = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(name("foo"), dir(8, 0, Some(prior_dir)))]),
        ));
        let new = TreeSnapshot::Dir(make_dir(
            metadata(2, 1, 0),
            0,
            BTreeMap::from_iter([(
                name("foo"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 2, 7, 0)),
            )]),
        ));
        let diff = diff_tree(&old, &new);

        let deleted: Vec<_> = diff.deleted.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(
            deleted,
            vec!["foo", "foo/x", "foo/y"],
            "kind change → Leaf must surface prior descendants in lex order",
        );
        let created: Vec<_> = diff.created.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(created, vec!["foo"]);
        assert!(diff.renamed.is_empty());
    }

    #[test]
    fn diff_tree_same_name_kind_change_with_inode_collision() {
        // Both prior and new at "foo" share inode 100, but kind differs (Dir → File via kernel inode
        // reuse). The rename pairing layer must NOT collapse them into a (nonsensical) same-name
        // "Rename".
        let old = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(
                name("foo"),
                dir(100, 0, Some(make_dir(metadata(1, 100, 0), 0, BTreeMap::new()))),
            )]),
        ));
        let new = TreeSnapshot::Dir(make_dir(
            metadata(2, 1, 0),
            0,
            BTreeMap::from_iter([(
                name("foo"),
                ChildEntry::Leaf(leaf(EntryKind::File, 0, 0, 100, 0)),
            )]),
        ));
        let diff = diff_tree(&old, &new);
        assert!(
            diff.renamed.is_empty(),
            "same-path kind change with inode reuse is not a rename, got {:?}",
            diff.renamed,
        );
        assert_eq!(diff.deleted.len(), 1);
        assert_eq!(diff.deleted[0].kind, EntryKind::Dir);
        assert_eq!(diff.deleted[0].fs_id.inode(), 100);
        assert_eq!(diff.created.len(), 1);
        assert_eq!(diff.created[0].kind, EntryKind::File);
        assert_eq!(diff.created[0].fs_id.inode(), 100);
    }

    #[test]
    fn diff_tree_same_name_leaf_kind_change_with_inode_collision() {
        // A FIFO given the inode number a regular file freed at the same name is a new entry, each
        // side under its own kind — not the file modified.
        let entries =
            |kind| BTreeMap::from_iter([(name("p"), ChildEntry::Leaf(leaf(kind, 0, 1, 100, 0)))]);
        let old = TreeSnapshot::Dir(make_dir(metadata(1, 1, 0), 0, entries(EntryKind::File)));
        let new = TreeSnapshot::Dir(make_dir(metadata(2, 1, 0), 0, entries(EntryKind::Special)));
        let diff = diff_tree(&old, &new);
        assert!(diff.modified.is_empty() && diff.renamed.is_empty(), "got {diff:?}");
        assert_eq!(diff.deleted.iter().map(|e| e.kind).collect::<Vec<_>>(), [EntryKind::File]);
        assert_eq!(diff.created.iter().map(|e| e.kind).collect::<Vec<_>>(), [EntryKind::Special]);
    }

    #[test]
    fn diff_tree_cross_kind_inode_collision_no_phantom_rename() {
        // Different paths, different kinds, same inode (kernel reuse across unrelated rm + mkdir).
        // Must NOT be paired as a "Rename file → dir".
        let old = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(
                name("alpha"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 100, 0)),
            )]),
        ));
        let new = TreeSnapshot::Dir(make_dir(
            metadata(2, 1, 0),
            0,
            BTreeMap::from_iter([(
                name("beta"),
                dir(100, 0, Some(make_dir(metadata(2, 100, 0), 0, BTreeMap::new()))),
            )]),
        ));
        let diff = diff_tree(&old, &new);
        assert!(
            diff.renamed.is_empty(),
            "cross-kind inode collision is not a rename, got {:?}",
            diff.renamed,
        );
        let deleted: Vec<_> = diff.deleted.iter().map(|e| e.relative.as_str()).collect();
        let created: Vec<_> = diff.created.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(deleted, vec!["alpha"]);
        assert_eq!(created, vec!["beta"]);
        assert_eq!(diff.deleted[0].kind, EntryKind::File);
        assert_eq!(diff.created[0].kind, EntryKind::Dir);
    }

    #[test]
    fn diff_tree_dir_replace_at_different_inode_emits_descendants() {
        // Same-name dir replaced with a fresh dir at a different inode (the user `rm -rf foo && mkdir
        // foo`). Both the parent slot and every descendant on each side must surface — the parent
        // identity is structurally different, and the prior children are gone while the new children
        // are new.
        let prior_inner = make_dir(
            metadata(1, 200, 0),
            0,
            BTreeMap::from_iter([
                (name("x"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 10, 0))),
                (name("y"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 11, 0))),
            ]),
        );
        let new_inner = make_dir(
            metadata(2, 300, 0),
            0,
            BTreeMap::from_iter([
                (name("p"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 2, 20, 0))),
                (name("q"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 2, 21, 0))),
            ]),
        );
        let old = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(name("foo"), dir(200, 0, Some(prior_inner)))]),
        ));
        let new = TreeSnapshot::Dir(make_dir(
            metadata(2, 1, 0),
            0,
            BTreeMap::from_iter([(name("foo"), dir(300, 0, Some(new_inner)))]),
        ));
        let diff = diff_tree(&old, &new);

        let deleted: Vec<_> = diff.deleted.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(
            deleted,
            vec!["foo", "foo/x", "foo/y"],
            "dir-replace must surface prior descendants in lex order",
        );
        let created: Vec<_> = diff.created.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(
            created,
            vec!["foo", "foo/p", "foo/q"],
            "dir-replace must surface new descendants in lex order",
        );
        assert!(diff.renamed.is_empty());
    }

    /// Same-name `"dir"` whose coverage flips Covered→Uncovered at the **same** `fs_id`. The matching
    /// `fs_id` makes `diff_same_name` reach its unreachable-flip arm; the Covered side carries one
    /// child so the outer `dir_hash` differs (Covered-non-empty vs Uncovered) and the walk descends
    /// into `"dir"` instead of short-circuiting at the root. Constructor-level only — the walker's
    /// config-frozen / fs_id-changing gates make this state unreachable on a real probe.
    fn coverage_flip_same_fs_id_pair() -> (TreeSnapshot, TreeSnapshot) {
        let inner = make_dir(
            metadata(1, 500, 0),
            0,
            BTreeMap::from_iter([(
                name("k"),
                ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 77, 0)),
            )]),
        );
        let old = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([(name("dir"), dir(500, 0, Some(inner)))]),
        ));
        let new = TreeSnapshot::Dir(make_dir(
            metadata(2, 1, 0),
            0,
            BTreeMap::from_iter([(name("dir"), dir(500, 0, None))]),
        ));
        (old, new)
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(
        expected = "same-fs_id coverage flip other than (Denied, Covered) is unreachable"
    )]
    fn diff_same_name_coverage_flip_trips_debug_assert() {
        let (old, new) = coverage_flip_same_fs_id_pair();
        let _ = diff_tree(&old, &new);
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn diff_same_name_coverage_flip_degrades_to_delete_create_in_release() {
        let (old, new) = coverage_flip_same_fs_id_pair();
        let diff = diff_tree(&old, &new);
        let deleted: Vec<_> = diff.deleted.iter().map(|e| e.relative.as_str()).collect();
        let created: Vec<_> = diff.created.iter().map(|e| e.relative.as_str()).collect();
        // Conservative over-approximation: the flipped slot plus the Covered side's observed
        // descendants surface as Deleted; the Uncovered side contributes only the slot (no
        // descendants were observed). Never collapses to a Rename, never aborts.
        assert_eq!(deleted, vec!["dir", "dir/k"]);
        assert_eq!(created, vec!["dir"]);
        assert!(diff.renamed.is_empty(), "coverage flip must not collapse to a Rename");
    }

    // ---------------------------------------------------------------------------
    // Denied entries
    // ---------------------------------------------------------------------------

    fn denied(inode: u64) -> ChildEntry {
        ChildEntry::Dir(DirChild::Denied(FsIdentity::synthetic(inode, 0)))
    }

    /// A read directory of identity `inode` listing one leaf `"k"`.
    fn listed(inode: u64) -> ChildEntry {
        let leaf_k = ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 77, 0));
        dir(
            inode,
            0,
            Some(make_dir(metadata(1, inode, 0), 0, BTreeMap::from_iter([(name("k"), leaf_k)]))),
        )
    }

    /// A snapshot holding `child` (if any) under `"d"`, beside a leaf `"z"` of size `size_z`. A
    /// sibling that changes lets two snapshots whose `"d"` entries hash alike still reach
    /// `diff_same_name`.
    fn holding(child: Option<ChildEntry>, size_z: u64) -> Arc<DirSnapshot> {
        let z = ChildEntry::Leaf(leaf(EntryKind::File, size_z, 1, 90, 0));
        make_dir(
            metadata(1, 1, 0),
            0,
            child.map(|c| (name("d"), c)).into_iter().chain([(name("z"), z)]).collect(),
        )
    }

    fn relative_paths(entries: &[EntryRef]) -> Vec<&str> {
        entries.iter().map(|e| e.relative.as_str()).collect()
    }

    /// A denied directory never enters a diff: at one name, a pair holding a denied entry diffs
    /// exactly as it would with that side absent. The other side stages as usual — the branch that
    /// opened, a denied directory replaced, a directory or a leaf replaced by a denied one — and a
    /// denied directory that appears, goes, or stays denied stages nothing.
    #[test]
    fn a_denied_entry_diffs_as_an_absent_one() {
        let file = ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 6, 0));
        let pairs = [
            (Some(denied(5)), Some(listed(5))),
            (Some(denied(4)), Some(listed(5))),
            (Some(denied(4)), Some(dir(5, 0, None))),
            (Some(denied(4)), Some(file.clone())),
            (Some(listed(5)), Some(denied(4))),
            (Some(dir(5, 0, None)), Some(denied(4))),
            (Some(file), Some(denied(4))),
            (Some(denied(5)), Some(denied(5))),
            (Some(denied(5)), Some(denied(4))),
            (None, Some(denied(5))),
            (Some(denied(5)), None),
        ];
        let as_absent = |side: &Option<ChildEntry>| {
            side.clone().filter(|c| !matches!(c, ChildEntry::Dir(DirChild::Denied(_))))
        };
        for (prior, new) in pairs {
            assert_eq!(
                diff_dir_pair(&holding(prior.clone(), 1), &holding(new.clone(), 2)),
                diff_dir_pair(&holding(as_absent(&prior), 1), &holding(as_absent(&new), 2)),
                "{prior:?} -> {new:?}",
            );
        }
    }

    #[test]
    fn all_created_and_all_deleted_skip_a_denied_entry() {
        let snapshot = holding(Some(denied(5)), 1);
        assert_eq!(relative_paths(&Diff::all_created(&snapshot).created), ["z"]);
        assert_eq!(relative_paths(&Diff::all_deleted(&snapshot).deleted), ["z"]);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(
        expected = "same-fs_id coverage flip other than (Denied, Covered) is unreachable"
    )]
    fn diff_same_name_listing_turned_denied_trips_debug_assert() {
        let _ = diff_dir_pair(&holding(Some(listed(5)), 1), &holding(Some(denied(5)), 2));
    }

    #[test]
    fn prior_dir_matches_by_identity_and_knows_nothing_below_a_denied_directory() {
        let id = |inode| FsIdentity::synthetic(inode, 0);
        let listing = make_dir(metadata(1, 5, 0), 0, BTreeMap::from_iter([(name("g"), denied(7))]));
        let root = make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([
                (name("s"), ChildEntry::Dir(DirChild::Covered(Arc::clone(&listing)))),
                (name("x"), denied(6)),
                (name("b"), dir(8, 0, None)),
            ]),
        );

        let prior = PriorDir::root(Some(&root), id(1));
        assert!(prior.listing().is_some_and(|l| Arc::ptr_eq(l, &root)));
        assert!(matches!(PriorDir::root(Some(&root), id(2)), PriorDir::Unseen), "another root");
        assert!(matches!(PriorDir::root(None, id(1)), PriorDir::Unseen), "no snapshot");

        let s = prior.child("s", id(5));
        assert!(s.listing().is_some_and(|l| Arc::ptr_eq(l, &listing)), "a listed child");
        assert!(matches!(prior.child("s", id(9)), PriorDir::Unseen), "another directory, one name");
        assert!(matches!(prior.child("x", id(6)), PriorDir::Denied), "a denied child");
        assert!(
            matches!(prior.child("x", id(9)), PriorDir::Unseen),
            "denied under another identity"
        );
        assert!(matches!(prior.child("b", id(8)), PriorDir::Unseen), "a boundary lists nothing");
        assert!(matches!(prior.child("y", id(1)), PriorDir::Unseen), "no entry");
        assert!(matches!(s.child("g", id(7)), PriorDir::Denied), "denied deeper down");
        assert!(
            matches!(prior.child("x", id(6)).child("g", id(7)), PriorDir::Unseen),
            "nothing is known below a denied directory",
        );
    }

    #[test]
    fn diff_tree_rename_into_kind_change_slot() {
        // Combined scenario: /old changes kind File→Dir AND a file at /something/dir moves into the
        // new Dir as /old/x (same inode 500). The kind change must surface as Deleted+Created at
        // /old, and the genuine cross-level move must surface as a Rename — neither should be lost
        // or collapsed by the staging architecture.
        let new_inner = make_dir(
            metadata(2, 200, 0),
            0,
            BTreeMap::from_iter([(
                name("x"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 2, 500, 0)),
            )]),
        );
        let prior_something = make_dir(
            metadata(1, 999, 0),
            0,
            BTreeMap::from_iter([(
                name("dir"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 500, 0)),
            )]),
        );
        let new_something = make_dir(metadata(2, 999, 0), 0, BTreeMap::new());
        let old = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([
                (name("old"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 100, 0))),
                (name("something"), dir(999, 0, Some(prior_something))),
            ]),
        ));
        let new = TreeSnapshot::Dir(make_dir(
            metadata(2, 1, 0),
            0,
            BTreeMap::from_iter([
                (name("old"), dir(200, 0, Some(new_inner))),
                (name("something"), dir(999, 0, Some(new_something))),
            ]),
        ));
        let diff = diff_tree(&old, &new);

        let renames: Vec<(&str, &str)> = diff
            .renamed
            .iter()
            .map(|r| (r.from.relative.as_str(), r.to.relative.as_str()))
            .collect();
        assert_eq!(
            renames,
            vec![("something/dir", "old/x")],
            "cross-level rename into kind-changed slot must be detected",
        );
        let deleted: Vec<_> = diff.deleted.iter().map(|e| e.relative.as_str()).collect();
        let created: Vec<_> = diff.created.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(deleted, vec!["old"], "kind change at /old must surface as Deleted (File)");
        assert_eq!(
            created,
            vec!["old"],
            "kind change at /old must surface as Created (Dir); /old/x was paired as Rename",
        );
        assert_eq!(diff.deleted[0].kind, EntryKind::File);
        assert_eq!(diff.deleted[0].fs_id.inode(), 100);
        assert_eq!(diff.created[0].kind, EntryKind::Dir);
        assert_eq!(diff.created[0].fs_id.inode(), 200);
    }

    #[test]
    fn diff_tree_file_pair_device_change_is_delete_create() {
        // File-anchored Profile, anchor's device flips. `diff_leaf` must emit Deleted+Created (not
        // Modified): the snapshot identity changed.
        let old = TreeSnapshot::File(leaf(EntryKind::File, 10, 1, 7, 0));
        let new = TreeSnapshot::File(leaf(EntryKind::File, 10, 1, 7, 1));
        let diff = diff_tree(&old, &new);
        assert_eq!(diff.deleted.len(), 1);
        assert_eq!(diff.created.len(), 1);
        assert_eq!(diff.deleted[0].fs_id.inode(), 7);
        assert_eq!(diff.created[0].fs_id.inode(), 7);
        assert!(diff.modified.is_empty());
        assert!(diff.renamed.is_empty());
    }

    #[test]
    fn diff_tree_modified_lists_in_lex_order() {
        let old = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([
                (name("a_first"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 1, 0))),
                (name("z_last"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 2, 0))),
                (name("m_mid"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 3, 0))),
            ]),
        ));
        let new = TreeSnapshot::Dir(make_dir(
            metadata(1, 1, 0),
            0,
            BTreeMap::from_iter([
                (name("a_first"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 9, 1, 0))),
                (name("z_last"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 9, 2, 0))),
                (name("m_mid"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 9, 3, 0))),
            ]),
        ));
        let diff = diff_tree(&old, &new);
        let modified: Vec<_> = diff.modified.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(modified, vec!["a_first", "m_mid", "z_last"]);
    }

    #[test]
    fn diff_tree_created_lists_in_lex_order() {
        let old = TreeSnapshot::Dir(make_dir(metadata(1, 1, 0), 0, BTreeMap::new()));
        let new = TreeSnapshot::Dir(make_dir(
            metadata(2, 1, 0),
            0,
            BTreeMap::from_iter([
                (name("z_last"), ChildEntry::Leaf(leaf(EntryKind::File, 0, 0, 3, 0))),
                (name("a_first"), ChildEntry::Leaf(leaf(EntryKind::File, 0, 0, 1, 0))),
                (name("m_mid"), ChildEntry::Leaf(leaf(EntryKind::File, 0, 0, 2, 0))),
            ]),
        ));
        let diff = diff_tree(&old, &new);
        let created: Vec<_> = diff.created.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(created, vec!["a_first", "m_mid", "z_last"]);
    }

    #[test]
    fn diff_dir_pair_created_is_depth_first_preorder_not_flat_lex() {
        // Contract pin (audit Test-gap #1): `created` is stable depth-first pre-order — a directory
        // entry, then its whole subtree, then the directory's lexical siblings — NOT a flat
        // lexicographic sort of `parent/child` paths.
        //
        // `{"d": Dir{"file"}, "d.txt": Leaf}` is the minimal divergent fixture: depth-first pre-order
        // yields ["d", "d/file", "d.txt"], while a flat-lex sort would place "d.txt" before "d/file"
        // (the separator '/' = 0x2F sorts after '.' = 0x2E). Equality with the sorted order would
        // mean the implementation silently switched to a sort, breaking the replay-stable ordering
        // contract.
        let inner = make_dir(
            metadata(1, 2, 0),
            0,
            BTreeMap::from_iter([(
                name("file"),
                ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 9, 0)),
            )]),
        );
        let old = make_dir(metadata(1, 1, 0), 0, BTreeMap::new());
        let new = make_dir(
            metadata(2, 1, 0),
            0,
            BTreeMap::from_iter([
                (name("d"), dir(2, 0, Some(inner))),
                (name("d.txt"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 10, 0))),
            ]),
        );

        let diff = diff_dir_pair(&old, &new);
        let created: Vec<&str> = diff.created.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(
            created,
            vec!["d", "d/file", "d.txt"],
            "created must be stable depth-first pre-order",
        );

        let mut flat_lex = created.clone();
        flat_lex.sort_unstable();
        assert_eq!(
            flat_lex,
            vec!["d", "d.txt", "d/file"],
            "fixture sanity: flat-lex order genuinely diverges from pre-order",
        );
        assert_ne!(
            created, flat_lex,
            "ordering is depth-first pre-order by contract, not a flat-lex sort",
        );
    }

    #[test]
    fn diff_tree_file_to_file_modified() {
        let old = TreeSnapshot::File(leaf(EntryKind::File, 10, 1, 7, 0));
        let new = TreeSnapshot::File(leaf(EntryKind::File, 10, 2, 7, 0)); // mtime bumped
        let diff = diff_tree(&old, &new);
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.modified[0].relative.as_str(), "");
        assert_eq!(diff.modified[0].fs_id.inode(), 7);
    }

    #[test]
    fn diff_tree_file_to_file_inode_change() {
        let old = TreeSnapshot::File(leaf(EntryKind::File, 10, 1, 7, 0));
        let new = TreeSnapshot::File(leaf(EntryKind::File, 10, 1, 8, 0));
        let diff = diff_tree(&old, &new);
        assert_eq!(diff.deleted.len(), 1);
        assert_eq!(diff.created.len(), 1);
        assert_eq!(diff.deleted[0].fs_id.inode(), 7);
        assert_eq!(diff.created[0].fs_id.inode(), 8);
        assert!(diff.renamed.is_empty(), "File-anchor inode flip is delete+create, not rename");
    }

    #[test]
    fn diff_tree_recursive_three_levels_deep_change() {
        // anchor → a → b: only b's contents differ. dir_hash short-circuits at any unchanged sibling
        // but recurses through a → b until the affected leaf.
        fn build(top_mtime: u64, leaf_mtime: u64) -> TreeSnapshot {
            let b = make_dir(
                metadata(3, 3, 0),
                0,
                BTreeMap::from_iter([(
                    name("file"),
                    ChildEntry::Leaf(leaf(EntryKind::File, 10, leaf_mtime, 7, 0)),
                )]),
            );
            let a = make_dir(
                metadata(2, 2, 0),
                0,
                BTreeMap::from_iter([(name("b"), dir(3, 0, Some(b)))]),
            );
            let other = make_dir(
                metadata(2, 99, 0),
                0,
                BTreeMap::from_iter([(
                    name("untouched"),
                    ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 1, 0)),
                )]),
            );
            TreeSnapshot::Dir(make_dir(
                metadata(top_mtime, 1, 0),
                0,
                BTreeMap::from_iter([
                    (name("a"), dir(2, 0, Some(a))),
                    (name("other"), dir(99, 0, Some(other))),
                ]),
            ))
        }
        let old = build(1, 1);
        let new = build(1, 2); // leaf mtime bumped — only one change

        // Note: the `other` subtree has matching dir_hash across `old` and `new`; we expect
        // short-circuit at that sibling.
        let diff = diff_tree(&old, &new);
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.modified[0].relative.as_str(), "a/b/file");
        assert!(diff.created.is_empty());
        assert!(diff.deleted.is_empty());
        assert!(diff.renamed.is_empty());
    }

    // ---------------------------------------------------------------------------
    // Diff::all_created / Diff::all_deleted
    // ---------------------------------------------------------------------------

    #[test]
    fn diff_all_created_empty_snapshot_yields_empty_diff() {
        let snapshot = DirSnapshot::new(metadata(1, 100, 0), 0, BTreeMap::new());
        let diff = Diff::all_created(&snapshot);
        assert!(diff.is_empty());
    }

    #[test]
    fn diff_all_deleted_empty_snapshot_yields_empty_diff() {
        let snapshot = DirSnapshot::new(metadata(1, 100, 0), 0, BTreeMap::new());
        let diff = Diff::all_deleted(&snapshot);
        assert!(diff.is_empty());
    }

    #[test]
    fn diff_all_created_single_leaf_emits_one_created_entry() {
        let mut entries = BTreeMap::new();
        entries.insert(name("a.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 42, 0)));
        let snapshot = DirSnapshot::new(metadata(1, 100, 0), 0, entries);

        let diff = Diff::all_created(&snapshot);
        assert_eq!(diff.created.len(), 1);
        assert_eq!(diff.created[0].relative.as_str(), "a.rs");
        assert_eq!(diff.created[0].kind, EntryKind::File);
        assert_eq!(diff.created[0].fs_id.inode(), 42);
        assert!(diff.deleted.is_empty());
        assert!(diff.modified.is_empty());
        assert!(diff.renamed.is_empty());
    }

    #[test]
    fn diff_all_deleted_single_leaf_emits_one_deleted_entry() {
        let mut entries = BTreeMap::new();
        entries.insert(name("a.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 42, 0)));
        let snapshot = DirSnapshot::new(metadata(1, 100, 0), 0, entries);

        let diff = Diff::all_deleted(&snapshot);
        assert_eq!(diff.deleted.len(), 1);
        assert_eq!(diff.deleted[0].relative.as_str(), "a.rs");
        assert_eq!(diff.deleted[0].kind, EntryKind::File);
        assert_eq!(diff.deleted[0].fs_id.inode(), 42);
        assert!(diff.created.is_empty());
        assert!(diff.modified.is_empty());
        assert!(diff.renamed.is_empty());
    }

    #[test]
    fn diff_all_created_uncovered_dir_emits_dir_only_no_descendants() {
        // `DirChild::Uncovered(_)` — the walker stored the entry but didn't recurse. all_created
        // emits the Dir entry itself but cannot synthesise descendants it never saw.
        let mut entries = BTreeMap::new();
        entries.insert(name("sub"), dir(7, 0, None));
        let snapshot = DirSnapshot::new(metadata(1, 100, 0), 0, entries);

        let diff = Diff::all_created(&snapshot);
        assert_eq!(diff.created.len(), 1);
        assert_eq!(diff.created[0].relative.as_str(), "sub");
        assert_eq!(diff.created[0].kind, EntryKind::Dir);
        assert_eq!(diff.created[0].fs_id.inode(), 7);
    }

    #[test]
    fn diff_all_created_covered_dir_emits_recursive_entries_depth_first_lex() {
        // Structure: root/{a (Dir, covered)/{b.rs}, c.rs}. Expected depth-first pre-order in
        // `created`: "a", "a/b.rs", "c.rs" (coincides with flat lex for this fixture; the divergent
        // case is pinned by `diff_dir_pair_created_is_depth_first_preorder_not_flat_lex`).
        let mut inner = BTreeMap::new();
        inner.insert(name("b.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 11, 0)));
        let inner_snapshot = make_dir(metadata(1, 7, 0), 0, inner);

        let mut entries = BTreeMap::new();
        entries.insert(name("a"), dir(7, 0, Some(Arc::clone(&inner_snapshot))));
        entries.insert(name("c.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 22, 0)));
        let snapshot = DirSnapshot::new(metadata(1, 100, 0), 0, entries);

        let diff = Diff::all_created(&snapshot);
        let created: Vec<&str> = diff.created.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(created, vec!["a", "a/b.rs", "c.rs"]);
    }

    #[test]
    fn diff_all_deleted_covered_dir_emits_recursive_entries_depth_first_lex() {
        // Symmetric to `diff_all_created_covered_dir_emits_recursive_entries_depth_first_lex`.
        let mut inner = BTreeMap::new();
        inner.insert(name("b.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 11, 0)));
        let inner_snapshot = make_dir(metadata(1, 7, 0), 0, inner);

        let mut entries = BTreeMap::new();
        entries.insert(name("a"), dir(7, 0, Some(Arc::clone(&inner_snapshot))));
        entries.insert(name("c.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 22, 0)));
        let snapshot = DirSnapshot::new(metadata(1, 100, 0), 0, entries);

        let diff = Diff::all_deleted(&snapshot);
        let deleted: Vec<&str> = diff.deleted.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(deleted, vec!["a", "a/b.rs", "c.rs"]);
    }

    #[test]
    fn diff_all_created_deep_nesting() {
        // Three-level deep nesting: r/{x (Dir)/{y (Dir)/{leaf.rs}}}.
        let mut entries3 = BTreeMap::new();
        entries3.insert(name("leaf.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 13, 0)));
        let snapshot3 = make_dir(metadata(1, 12, 0), 0, entries3);

        let mut entries2 = BTreeMap::new();
        entries2.insert(name("y"), dir(12, 0, Some(snapshot3)));
        let snapshot2 = make_dir(metadata(1, 11, 0), 0, entries2);

        let mut entries1 = BTreeMap::new();
        entries1.insert(name("x"), dir(11, 0, Some(snapshot2)));
        let snapshot = DirSnapshot::new(metadata(1, 10, 0), 0, entries1);

        let diff = Diff::all_created(&snapshot);
        let created: Vec<&str> = diff.created.iter().map(|e| e.relative.as_str()).collect();
        assert_eq!(created, vec!["x", "x/y", "x/y/leaf.rs"]);
    }

    #[test]
    fn diff_all_created_matches_diff_against_empty_baseline() {
        // Equivalence with the canonical form: diff_tree(empty, snap).created should equal
        // Diff::all_created(snap).created (segment + kind + inode tuples, ignoring SmallVec capacity
        // differences).
        let mut inner = BTreeMap::new();
        inner.insert(name("file.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 11, 0)));
        let inner_snapshot = make_dir(metadata(1, 7, 0), 0, inner);

        let mut entries = BTreeMap::new();
        entries.insert(name("sub"), dir(7, 0, Some(inner_snapshot)));
        entries.insert(name("top.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 22, 0)));
        let snapshot = make_dir(metadata(1, 100, 0), 0, entries);

        let empty = make_dir(metadata(1, 100, 0), 0, BTreeMap::new());
        let canonical =
            diff_tree(&TreeSnapshot::Dir(empty), &TreeSnapshot::Dir(Arc::clone(&snapshot)));
        let shorthand = Diff::all_created(&snapshot);

        let canonical_tuples: Vec<(String, EntryKind, u64)> = canonical
            .created
            .iter()
            .map(|e| (e.relative.to_string(), e.kind, e.fs_id.inode()))
            .collect();
        let short_tuples: Vec<(String, EntryKind, u64)> = shorthand
            .created
            .iter()
            .map(|e| (e.relative.to_string(), e.kind, e.fs_id.inode()))
            .collect();
        assert_eq!(canonical_tuples, short_tuples);

        // Modified/renamed/deleted must be empty on both sides.
        assert!(canonical.deleted.is_empty());
        assert!(canonical.modified.is_empty());
        assert!(canonical.renamed.is_empty());
        assert!(shorthand.deleted.is_empty());
        assert!(shorthand.modified.is_empty());
        assert!(shorthand.renamed.is_empty());
    }

    #[test]
    fn diff_all_deleted_matches_diff_from_empty_target() {
        // Symmetric equivalence: diff_tree(snap, empty).deleted should match
        // Diff::all_deleted(snap).deleted.
        let mut entries = BTreeMap::new();
        entries.insert(name("top.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 22, 0)));
        let snapshot = make_dir(metadata(1, 100, 0), 0, entries);
        let empty = make_dir(metadata(1, 100, 0), 0, BTreeMap::new());

        let canonical =
            diff_tree(&TreeSnapshot::Dir(Arc::clone(&snapshot)), &TreeSnapshot::Dir(empty));
        let shorthand = Diff::all_deleted(&snapshot);

        let canonical_tuples: Vec<(String, EntryKind, u64)> = canonical
            .deleted
            .iter()
            .map(|e| (e.relative.to_string(), e.kind, e.fs_id.inode()))
            .collect();
        let short_tuples: Vec<(String, EntryKind, u64)> = shorthand
            .deleted
            .iter()
            .map(|e| (e.relative.to_string(), e.kind, e.fs_id.inode()))
            .collect();
        assert_eq!(canonical_tuples, short_tuples);
    }

    // ---------------------------------------------------------------------------
    // TreeSnapshot::hash
    // ---------------------------------------------------------------------------

    #[test]
    fn tree_snapshot_hash_returns_dir_hash_for_dir_variant() {
        let listing = make_dir(metadata(1, 100, 1), 0, BTreeMap::new());
        let tree_snapshot = TreeSnapshot::Dir(Arc::clone(&listing));
        assert_eq!(tree_snapshot.hash(), listing.dir_hash());
    }

    #[test]
    fn tree_snapshot_hash_returns_leaf_hash_for_file_variant() {
        let leaf = leaf(EntryKind::File, 10, 1, 42, 0);
        let tree_snapshot = TreeSnapshot::File(leaf.clone());
        assert_eq!(tree_snapshot.hash(), leaf.leaf_hash());
    }

    // ---------------------------------------------------------------------------
    // Property tests
    // ---------------------------------------------------------------------------

    fn arb_kind() -> impl Strategy<Value = EntryKind> {
        prop_oneof![Just(EntryKind::File), Just(EntryKind::Symlink), Just(EntryKind::Special),]
    }

    fn arb_leaf() -> impl Strategy<Value = LeafEntry> {
        (arb_kind(), 0u64..1024, 0u64..1024, 1u64..1024, 0u64..4)
            .prop_map(|(k, size, mtime_secs, ino, dev)| leaf(k, size, mtime_secs, ino, dev))
    }

    fn arb_simple_entries() -> impl Strategy<Value = BTreeMap<CompactString, ChildEntry>> {
        proptest::collection::vec(("[a-z]{1,4}", arb_leaf()), 0..6).prop_map(|named_leaves| {
            let mut entries = BTreeMap::new();
            for (index, (name, leaf)) in named_leaves.into_iter().enumerate() {
                // Disambiguate: BTreeMap drops duplicates; the proptest may generate the same name
                // twice. Index-prefix to keep the name unique while preserving lex sortability.
                entries
                    .insert(CompactString::new(format!("{index}_{name}")), ChildEntry::Leaf(leaf));
            }
            entries
        })
    }

    proptest! {
        /// Same inputs ⇒ same dir_hash, regardless of insertion order (BTreeMap is sorted-by-key,
        /// but two separate constructions with the same data must agree).
        #[test]
        fn prop_dir_hash_deterministic(
            mtime_secs in 0u64..100,
            inode in 1u64..1000,
            captured_with in 0u64..16,
            entries in arb_simple_entries(),
        ) {
            let metadata = metadata(mtime_secs, inode, 0);
            let first = make_dir(metadata, captured_with, entries.clone());
            let second = make_dir(metadata, captured_with, entries);
            prop_assert_eq!(first.dir_hash(), second.dir_hash());
        }

        /// Same inputs in any insertion order ⇒ same hash. BTreeMap sorts by key, so iteration order
        /// is deterministic regardless of insertion order. Belt-and-suspenders: verify via
        /// reverse-order rebuild.
        #[test]
        fn prop_dir_hash_order_independent(
            entries in arb_simple_entries(),
        ) {
            let metadata = metadata(1, 1, 0);
            let first = make_dir(metadata, 0, entries.clone());
            let mut reversed: BTreeMap<CompactString, ChildEntry> = BTreeMap::new();
            for (name, entry) in entries.into_iter().rev() {
                reversed.insert(name, entry);
            }
            let second = make_dir(metadata, 0, reversed);
            prop_assert_eq!(first.dir_hash(), second.dir_hash());
        }

        #[test]
        fn prop_leaf_hash_deterministic(leaf in arb_leaf()) {
            let first = leaf.clone();
            let second = leaf;
            prop_assert_eq!(first.leaf_hash(), second.leaf_hash());
        }

        #[test]
        fn prop_dir_hash_distinguishes_root_metadata_inode_field(
            entries in arb_simple_entries(),
        ) {
            let old = make_dir(metadata(1, 100, 0), 0, entries.clone());
            let new = make_dir(metadata(1, 101, 0), 0, entries);
            prop_assert_ne!(old.dir_hash(), new.dir_hash());
        }

        #[test]
        fn prop_diff_tree_self_is_empty(entries in arb_simple_entries()) {
            let snapshot = TreeSnapshot::Dir(make_dir(metadata(1, 1, 0), 0, entries));
            let diff = diff_tree(&snapshot, &snapshot);
            prop_assert!(diff.is_empty());
        }

        /// Inverse symmetry: diff(a,b).created == diff(b,a).deleted (as segment-and-kind sets,
        /// ignoring renames). Renames flip from↔to.
        #[test]
        fn prop_diff_tree_inverse(
            old_entries in arb_simple_entries(),
            new_entries in arb_simple_entries(),
        ) {
            let old = TreeSnapshot::Dir(make_dir(metadata(1, 1, 0), 0, old_entries));
            let new = TreeSnapshot::Dir(make_dir(metadata(2, 1, 0), 0, new_entries));
            let forward = diff_tree(&old, &new);
            let reverse = diff_tree(&new, &old);

            let forward_created: std::collections::BTreeSet<(String, EntryKind, u64)> = forward
                .created
                .iter()
                .map(|e| (e.relative.to_string(), e.kind, e.fs_id.inode()))
                .collect();
            let reverse_deleted: std::collections::BTreeSet<(String, EntryKind, u64)> = reverse
                .deleted
                .iter()
                .map(|e| (e.relative.to_string(), e.kind, e.fs_id.inode()))
                .collect();
            prop_assert_eq!(forward_created, reverse_deleted);

            let forward_deleted: std::collections::BTreeSet<(String, EntryKind, u64)> = forward
                .deleted
                .iter()
                .map(|e| (e.relative.to_string(), e.kind, e.fs_id.inode()))
                .collect();
            let reverse_created: std::collections::BTreeSet<(String, EntryKind, u64)> = reverse
                .created
                .iter()
                .map(|e| (e.relative.to_string(), e.kind, e.fs_id.inode()))
                .collect();
            prop_assert_eq!(forward_deleted, reverse_created);
        }

        /// Off-path Arc preservation: splice at a single subtree leaves the other top-level children
        /// Arc::ptr_eq with their pre-splice values.
        #[test]
        fn prop_splice_off_path_unchanged(
            leaf_size in 1u64..10,
            sibling_count in 0usize..4,
        ) {
            let mut tree = Tree::new();
            let ids = ensure_chain(&mut tree, &["anchor", "a"]);
            let anchor = ids[0];
            let a = ids[1];

            let prior_a = make_dir(metadata(2, 2, 0), 0, BTreeMap::new());
            let mut root_entries = BTreeMap::new();
            root_entries.insert(name("a"), dir(2, 0, Some(Arc::clone(&prior_a))));
            let mut siblings: Vec<Arc<DirSnapshot>> = Vec::new();
            for index in 0..sibling_count {
                let sib_name = format!("sib_{index}");
                let _sib = tree
                    .ensure_child(anchor, &sib_name, ResourceRole::User)
                    .expect("test live parent");
                let sib = make_dir(
                    metadata(50 + index as u64, 50 + index as u64, 0),
                    0,
                    BTreeMap::new(),
                );
                siblings.push(Arc::clone(&sib));
                root_entries
                    .insert(CompactString::new(sib_name), dir(50 + index as u64, 0, Some(sib)));
            }
            let root = make_dir(metadata(1, 1, 0), 0, root_entries);

            // Replacement carries a child whose size is proptest-driven; this yields a structurally
            // distinct snapshot whose dir_hash differs from the empty prior_a regardless of
            // `root_metadata.mtime`.
            let mut replacement_entries = BTreeMap::new();
            replacement_entries.insert(
                name("file"),
                ChildEntry::Leaf(leaf(EntryKind::File, leaf_size, 1, 7, 0)),
            );
            let replacement = make_dir(metadata(2, 2, 0), 0, replacement_entries);
            prop_assert_ne!(prior_a.dir_hash(), replacement.dir_hash());
            let result = splice(Some(&root), anchor, a, replacement, &tree);
            let SpliceResult::Spliced(new_root) = result else { unreachable!() };
            for (index, sib) in siblings.iter().enumerate() {
                let key = format!("sib_{index}");
                let after = dir_subtree(new_root.entries().get(key.as_str()).unwrap());
                prop_assert!(Arc::ptr_eq(after, sib));
            }
        }

        /// splice(prior, anchor, target, replacement) ⇒ subtree_at(target) is replacement, whatever
        /// its hash: a file added, or no entry changed and its stamp moved or not.
        #[test]
        fn prop_splice_then_subtree_at_returns_replacement(
            stamp_secs in 3u64..50,
            file in proptest::option::of(1u64..50),
        ) {
            let mut tree = Tree::new();
            let ids = ensure_chain(&mut tree, &["anchor", "a", "b"]);
            let anchor = ids[0];
            let b = ids[2];

            let prior_b = make_dir(metadata(3, 3, 0), 0, BTreeMap::new());
            let snapshot_a = make_dir(
                metadata(2, 2, 0),
                0,
                BTreeMap::from_iter([(name("b"), dir(3, 0, Some(Arc::clone(&prior_b))))]),
            );
            let root = make_dir(
                metadata(1, 1, 0),
                0,
                BTreeMap::from_iter([(name("a"), dir(2, 0, Some(snapshot_a)))]),
            );
            let entries = file
                .map(|size| (name("file"), ChildEntry::Leaf(leaf(EntryKind::File, size, 1, 7, 0))))
                .into_iter()
                .collect();
            let replacement = make_dir(metadata(stamp_secs, 3, 0), 0, entries);
            let result = splice(Some(&root), anchor, b, Arc::clone(&replacement), &tree);
            let SpliceResult::Spliced(view) = result else { unreachable!() };
            let got = subtree_at_dir(&view, anchor, b, &tree).expect("b resolves after splice");
            prop_assert!(Arc::ptr_eq(&got, &replacement));
        }
    }
}
