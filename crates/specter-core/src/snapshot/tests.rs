use super::{
    ChildEntry, DirChild, DirMeta, DirSnapshot, LeafEntry, PriorDir, SpliceResult, TreeSnapshot,
    diff_dir_pair, diff_tree, keeping, splice, subtree_at_dir,
};
use crate::burst::PathSet;
use crate::diag::SpliceFailureCause;
use crate::diff::{Diff, EntryRef, Rename};
use crate::ids::ResourceId;
use crate::inode::FsIdentity;
use crate::resource::ResourceRole;
use crate::snapshot::EntryKind;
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

fn meta(mtime_secs: u64, inode: u64, device: u64) -> DirMeta {
    DirMeta::synthetic(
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
    root_meta: DirMeta, captured_with: u64, entries: BTreeMap<CompactString, ChildEntry>,
) -> Arc<DirSnapshot> {
    Arc::new(DirSnapshot::new(root_meta, captured_with, entries))
}

fn name(s: &str) -> CompactString {
    CompactString::new(s)
}

/// Extract the inner `Arc<DirSnapshot>` from a `ChildEntry`. Panics if the entry is a Leaf or a Dir
/// the snapshot holds no listing of — only used in fixtures where the structure is statically known.
fn dir_subtree(c: &ChildEntry) -> &Arc<DirSnapshot> {
    match c {
        ChildEntry::Dir(DirChild::Covered(s)) => s,
        ChildEntry::Dir(DirChild::Uncovered(_) | DirChild::Denied(_)) => {
            panic!("expected covered Dir entry")
        }
        ChildEntry::Leaf(_) => panic!("expected Dir entry, got Leaf"),
    }
}

/// Build a chain `anchor → a → b → c → ...` in the given Tree, returning the leaf id along with each
/// level's id. Each segment becomes a `User` role; this matches what `Tree::ensure_path` does for
/// the leaf, and is fine for tests that don't rely on the role distinction.
fn ensure_chain(tree: &mut Tree, segments: &[&str]) -> Vec<ResourceId> {
    let mut ids = Vec::with_capacity(segments.len());
    let mut cur: Option<ResourceId> = None;
    for s in segments {
        let id = match cur {
            None => tree.ensure_root(s, ResourceRole::User),
            Some(p) => tree.ensure_child(p, s, ResourceRole::User).expect("test live parent"),
        };
        ids.push(id);
        cur = Some(id);
    }
    ids
}

// ---------------------------------------------------------------------------
// DirSnapshot construction
// ---------------------------------------------------------------------------

#[test]
fn dir_snapshot_new_empty_well_formed() {
    let m = meta(1, 100, 1);
    let d = make_dir(m, 7, BTreeMap::new());
    assert_eq!(d.root_meta(), m);
    assert_eq!(d.captured_with(), 7);
    assert!(d.entries().is_empty());
}

#[test]
fn dir_snapshot_clone_preserves_dir_hash() {
    // Eager construction makes `dir_hash` a plain field on the snapshot; auto-derived `Clone` copies
    // the field. This test pins that the derived clone preserves the data-derived hash.
    let d = make_dir(meta(1, 100, 1), 0, BTreeMap::new());
    let h = d.dir_hash();
    let cloned = (*d).clone();
    assert_eq!(cloned.dir_hash(), h);
}

#[test]
fn leaf_entry_clone_preserves_leaf_hash() {
    let original = leaf(EntryKind::File, 10, 1, 42, 0);
    let h = original.leaf_hash();
    let cloned = original.clone();
    assert_eq!(cloned.leaf_hash(), h);
    assert_eq!(original.leaf_hash(), h);
}

// Compile-time assertion: the load-bearing concurrency properties of `DirSnapshot` / `LeafEntry`
// and the `Diff` types. Both snapshot types are fully immutable post-construction with no interior
// mutability, so `Send + Sync` follow trivially from each field being `Send + Sync`; this assertion
// guards against a future regression that introduces an `Rc`, a `*const`, or a `Cell<...>` field
// into any of them.
const _: fn() = || {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}
    assert_send::<DirMeta>();
    assert_sync::<DirMeta>();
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
    let mut e = BTreeMap::new();
    e.insert(name("foo"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 1, 0)));
    let a = make_dir(meta(1, 100, 1), 0, e.clone());
    let b = make_dir(meta(1, 100, 1), 0, e);
    assert_eq!(a.dir_hash(), b.dir_hash());
}

#[test]
fn dir_hash_idempotent_across_calls() {
    let d = make_dir(meta(1, 100, 1), 0, BTreeMap::new());
    let h1 = d.dir_hash();
    let h2 = d.dir_hash();
    let h3 = d.dir_hash();
    assert_eq!(h1, h2);
    assert_eq!(h2, h3);
}

#[test]
fn dir_hash_invariant_under_root_meta_mtime() {
    // `root_meta.mtime` is intentionally absent from the dir_hash fold: filter-aware identity must
    // be independent of the directory's own lstat-mtime, which the kernel bumps for any dirent-block
    // change (including filtered-out entries the user-configured filter removes from `entries`).
    // Two snapshots whose `(captured_with, inode, device, entries)` agree must hash equal regardless
    // of mtime.
    let a = make_dir(meta(1, 100, 1), 0, BTreeMap::new());
    let b = make_dir(meta(2, 100, 1), 0, BTreeMap::new());
    assert_eq!(a.dir_hash(), b.dir_hash());
}

#[test]
fn dir_hash_distinguishes_root_meta_inode() {
    let a = make_dir(meta(1, 100, 1), 0, BTreeMap::new());
    let b = make_dir(meta(1, 101, 1), 0, BTreeMap::new());
    assert_ne!(a.dir_hash(), b.dir_hash());
}

#[test]
fn dir_hash_distinguishes_root_meta_device() {
    let a = make_dir(meta(1, 100, 1), 0, BTreeMap::new());
    let b = make_dir(meta(1, 100, 2), 0, BTreeMap::new());
    assert_ne!(a.dir_hash(), b.dir_hash());
}

#[test]
fn dir_hash_distinguishes_captured_with() {
    let a = make_dir(meta(1, 100, 1), 0, BTreeMap::new());
    let b = make_dir(meta(1, 100, 1), 1, BTreeMap::new());
    assert_ne!(a.dir_hash(), b.dir_hash());
}

#[test]
fn dir_hash_distinguishes_entry_name() {
    let mut ea = BTreeMap::new();
    ea.insert(name("foo"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 1, 0)));
    let mut eb = BTreeMap::new();
    eb.insert(name("bar"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 1, 0)));
    let a = make_dir(meta(1, 100, 1), 0, ea);
    let b = make_dir(meta(1, 100, 1), 0, eb);
    assert_ne!(a.dir_hash(), b.dir_hash());
}

#[test]
fn dir_hash_distinguishes_entry_count() {
    let mut ea = BTreeMap::new();
    ea.insert(name("foo"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 1, 0)));
    let mut eb = ea.clone();
    eb.insert(name("bar"), ChildEntry::Leaf(leaf(EntryKind::File, 20, 2, 2, 0)));
    let a = make_dir(meta(1, 100, 1), 0, ea);
    let b = make_dir(meta(1, 100, 1), 0, eb);
    assert_ne!(a.dir_hash(), b.dir_hash());
}

#[test]
fn dir_hash_distinguishes_leaf_vs_dir_at_same_name() {
    let mut ea = BTreeMap::new();
    ea.insert(name("x"), ChildEntry::Leaf(leaf(EntryKind::File, 0, 1, 5, 0)));
    let mut eb = BTreeMap::new();
    eb.insert(name("x"), dir(5, 0, None));
    let a = make_dir(meta(1, 100, 1), 0, ea);
    let b = make_dir(meta(1, 100, 1), 0, eb);
    assert_ne!(a.dir_hash(), b.dir_hash());
}

#[test]
fn dir_hash_distinguishes_subtree_present_vs_none() {
    let inner = make_dir(meta(2, 200, 1), 0, BTreeMap::new());
    let mut ea = BTreeMap::new();
    ea.insert(name("d"), dir(200, 1, Some(inner)));
    let mut eb = BTreeMap::new();
    eb.insert(name("d"), dir(200, 1, None));
    let a = make_dir(meta(1, 100, 1), 0, ea);
    let b = make_dir(meta(1, 100, 1), 0, eb);
    assert_ne!(a.dir_hash(), b.dir_hash());
}

#[test]
fn dir_hash_distinguishes_subtree_content() {
    let mut left_inner_entries = BTreeMap::new();
    left_inner_entries.insert(name("file"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)));
    let left_inner = make_dir(meta(2, 200, 1), 0, left_inner_entries);
    let mut right_inner_entries = BTreeMap::new();
    right_inner_entries.insert(
        name("file"),
        ChildEntry::Leaf(leaf(EntryKind::File, 99, 1, 7, 0)), // different size
    );
    let right_inner = make_dir(meta(2, 200, 1), 0, right_inner_entries);
    let mut ea = BTreeMap::new();
    ea.insert(name("d"), dir(200, 1, Some(left_inner)));
    let mut eb = BTreeMap::new();
    eb.insert(name("d"), dir(200, 1, Some(right_inner)));
    let a = make_dir(meta(1, 100, 1), 0, ea);
    let b = make_dir(meta(1, 100, 1), 0, eb);
    assert_ne!(a.dir_hash(), b.dir_hash());
}

/// Golden hash — pins the 128-bit `dir_hash` encoding (header layout, length prefix, leaf vs dir
/// tags, lex-by-name fold). Drift here changes every cached `dir_hash` this binary computes; update
/// only this constant after a deliberate review.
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
    let d = make_dir(
        DirMeta::synthetic(UNIX_EPOCH + Duration::from_secs(7), FsIdentity::synthetic(1, 99)),
        13,
        entries,
    );
    assert_eq!(d.dir_hash(), GOLDEN_DIR_HASH);
}

const GOLDEN_DIR_HASH: u128 = 0x689b_b808_8bed_61eb_18e1_e6e8_675b_e51f;

// ---------------------------------------------------------------------------
// LeafEntry leaf_hash
// ---------------------------------------------------------------------------

#[test]
fn leaf_hash_deterministic() {
    let a = leaf(EntryKind::File, 10, 1, 7, 0);
    let b = leaf(EntryKind::File, 10, 1, 7, 0);
    assert_eq!(a.leaf_hash(), b.leaf_hash());
}

#[test]
fn leaf_hash_idempotent() {
    let l = leaf(EntryKind::File, 10, 1, 7, 0);
    let h1 = l.leaf_hash();
    let h2 = l.leaf_hash();
    let h3 = l.leaf_hash();
    assert_eq!(h1, h2);
    assert_eq!(h2, h3);
}

#[test]
fn leaf_hash_distinguishes_kind() {
    let a = leaf(EntryKind::File, 10, 1, 7, 0);
    let b = leaf(EntryKind::Symlink, 10, 1, 7, 0);
    assert_ne!(a.leaf_hash(), b.leaf_hash());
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
        TreeSnapshot::Dir(make_dir(meta(1, 1, 0), 0, entries))
    };
    let diff = diff_tree(&holding(fifo(0, 1, 7)), &holding(fifo(100, 2, 7)));
    assert!(diff.is_empty(), "a FIFO whose mtime moved diffs as unchanged: {diff:?}");
}

#[test]
fn leaf_hash_distinguishes_size() {
    let a = leaf(EntryKind::File, 10, 1, 7, 0);
    let b = leaf(EntryKind::File, 11, 1, 7, 0);
    assert_ne!(a.leaf_hash(), b.leaf_hash());
}

#[test]
fn leaf_hash_distinguishes_mtime() {
    let a = leaf(EntryKind::File, 10, 1, 7, 0);
    let b = leaf(EntryKind::File, 10, 2, 7, 0);
    assert_ne!(a.leaf_hash(), b.leaf_hash());
}

#[test]
fn leaf_hash_distinguishes_inode() {
    let a = leaf(EntryKind::File, 10, 1, 7, 0);
    let b = leaf(EntryKind::File, 10, 1, 8, 0);
    assert_ne!(a.leaf_hash(), b.leaf_hash());
}

#[test]
fn leaf_hash_distinguishes_device() {
    let a = leaf(EntryKind::File, 10, 1, 7, 0);
    let b = leaf(EntryKind::File, 10, 1, 7, 1);
    assert_ne!(a.leaf_hash(), b.leaf_hash());
}

/// Golden hash — pins the 128-bit `leaf_hash` encoding (kind tag, size, mtime, inode, device fold).
/// Drift here changes every cached `leaf_hash` this binary computes; update only this constant after
/// a deliberate review.
#[test]
fn leaf_hash_known_good_golden() {
    let l = LeafEntry::synthetic(
        EntryKind::File,
        100,
        UNIX_EPOCH + Duration::from_secs(1),
        FsIdentity::synthetic(42, 99),
    );
    assert_eq!(l.leaf_hash(), GOLDEN_LEAF_HASH);
}

const GOLDEN_LEAF_HASH: u128 = 0x8b04_357b_6b61_4546_6947_f1f3_280d_d31b;

// ---------------------------------------------------------------------------
// LeafEntry inherit-equivalence (no core unit test by design)
//
// `from_metadata_or_inherit` answers the baseline itself where the `lstat` reads what it holds, so
// the answer equals recomputation by construction. The `&Metadata` entry point cannot be exercised
// fs-free in `core`; the walker's inherit path is covered in `specter-sensor::prober::tests`
// (`cache_transfer_*`).
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// entry_kind_from_flags — leaf-kind derivation (fs-free)
// ---------------------------------------------------------------------------

/// Pins the leaf-kind decision over its two booleans. `(false, false)` is the load-bearing case: a
/// directory `FileType` (is_file=false, is_symlink=false) maps to `Special`, never a panic or a stray
/// kind — fifo/socket/block/char land here too. Leaf construction is never reached for a directory
/// (the walker never builds a leaf for one), so this documents the degrade-to-Special contract; the
/// `is_dir` arm is structurally absent (the fn cannot observe it). `is_file` dominates — a regular
/// file via `lstat` is never also a symlink.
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
    assert_eq!(entry_kind_from_flags(true, true), EntryKind::File, "is_file dominates is_symlink");
}

// ---------------------------------------------------------------------------
// DirSnapshot::lookup_leaf
// ---------------------------------------------------------------------------

#[test]
fn lookup_leaf_returns_leaf_when_present() {
    let mut entries = BTreeMap::new();
    let l = leaf(EntryKind::File, 10, 1, 7, 0);
    let h = l.leaf_hash();
    entries.insert(name("a.c"), ChildEntry::Leaf(l));
    let d = make_dir(meta(1, 100, 1), 0, entries);
    let got = d.lookup_leaf("a.c").expect("a.c present");
    assert_eq!(got.leaf_hash(), h);
}

#[test]
fn lookup_leaf_returns_none_when_missing() {
    let d = make_dir(meta(1, 100, 1), 0, BTreeMap::new());
    assert!(d.lookup_leaf("missing").is_none());
}

#[test]
fn lookup_leaf_returns_none_for_dir_entry() {
    let mut entries = BTreeMap::new();
    entries.insert(name("a"), dir(7, 0, None));
    let d = make_dir(meta(1, 100, 1), 0, entries);
    assert!(d.lookup_leaf("a").is_none());
}

// ---------------------------------------------------------------------------
// DirSnapshot::lookup_covered_dir
// ---------------------------------------------------------------------------

#[test]
fn lookup_covered_dir_returns_inner_arc_when_covered() {
    let inner = make_dir(meta(2, 200, 1), 0, BTreeMap::new());
    let mut entries = BTreeMap::new();
    entries.insert(name("d"), dir(200, 1, Some(Arc::clone(&inner))));
    let parent = make_dir(meta(1, 100, 1), 0, entries);
    let got = parent.lookup_covered_dir("d").expect("covered dir present");
    assert!(Arc::ptr_eq(got, &inner));
}

#[test]
fn lookup_covered_dir_returns_none_when_missing() {
    let parent = make_dir(meta(1, 100, 1), 0, BTreeMap::new());
    assert!(parent.lookup_covered_dir("missing").is_none());
}

#[test]
fn lookup_covered_dir_returns_none_for_uncovered_dir() {
    let mut entries = BTreeMap::new();
    entries.insert(name("d"), dir(200, 1, None));
    let parent = make_dir(meta(1, 100, 1), 0, entries);
    assert!(parent.lookup_covered_dir("d").is_none());
}

#[test]
fn lookup_covered_dir_returns_none_for_leaf_entry() {
    let mut entries = BTreeMap::new();
    entries.insert(name("d"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)));
    let parent = make_dir(meta(1, 100, 1), 0, entries);
    assert!(parent.lookup_covered_dir("d").is_none());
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
    let inner = make_dir(meta(2, 200, 1), 0, below);
    let mut entries = BTreeMap::new();
    entries.insert(name("d"), dir(200, 1, Some(Arc::clone(&inner))));
    entries.insert(name("f"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 8, 1)));
    entries.insert(name("u"), dir(300, 1, None));
    let root = make_dir(meta(1, 100, 1), 0, entries);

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
// DirChild::fs_id projection
// ---------------------------------------------------------------------------

#[test]
fn dirchild_fs_id_covered_sources_from_root_meta() {
    let inner = make_dir(meta(2, 200, 1), 0, BTreeMap::new());
    let dc = DirChild::Covered(inner);
    assert_eq!(dc.fs_id(), FsIdentity::synthetic(200, 1));
}

#[test]
fn dirchild_fs_id_uncovered_returns_stored_value() {
    let dc = DirChild::Uncovered(FsIdentity::synthetic(42, 99));
    assert_eq!(dc.fs_id(), FsIdentity::synthetic(42, 99));
}

// ---------------------------------------------------------------------------
// compute_dir_hash — per-variant tag discrimination
// ---------------------------------------------------------------------------
//
// The per-variant tags make the child shapes structurally distinguishable in the fold. Verify that
// the discrimination survives a "naïve" attack: two snapshots whose payloads coincidentally hash to
// the same value at the slot, but whose variant tags differ.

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
    // Covered with an empty subtree at fs_id (200, 1) — `dir_hash` of the inner is *not* equal to 0
    // in general, but specifically it differs from the raw fs_id fold the Uncovered arm emits.
    let inner_empty = make_dir(meta(2, 200, 1), 0, BTreeMap::new());
    let mut ea = BTreeMap::new();
    ea.insert(name("d"), dir(200, 1, Some(inner_empty)));
    let mut eb = BTreeMap::new();
    eb.insert(name("d"), dir(200, 1, None));
    let a = make_dir(meta(1, 100, 1), 0, ea);
    let b = make_dir(meta(1, 100, 1), 0, eb);
    assert_ne!(
        a.dir_hash(),
        b.dir_hash(),
        "Covered(empty) and Uncovered at the same fs_id must hash distinctly",
    );
}

// ---------------------------------------------------------------------------
// TreeSnapshot::subtree_at
// ---------------------------------------------------------------------------

/// Build a 4-level snapshot anchor → a → b → c, in lock-step with a Tree. Returns (snapshot, tree,
/// ids). Ids is `[anchor, a, b, c]`.
fn build_4_level_tree() -> (TreeSnapshot, Tree, Vec<ResourceId>) {
    let mut tree = Tree::new();
    let ids = ensure_chain(&mut tree, &["anchor", "a", "b", "c"]);

    // c (leaf dir, no children)
    let c_snap = make_dir(meta(4, 4, 0), 7, BTreeMap::new());
    // b contains c
    let mut b_entries = BTreeMap::new();
    b_entries.insert(name("c"), dir(4, 0, Some(Arc::clone(&c_snap))));
    let b_snap = make_dir(meta(3, 3, 0), 7, b_entries);
    // a contains b
    let mut a_entries = BTreeMap::new();
    a_entries.insert(name("b"), dir(3, 0, Some(Arc::clone(&b_snap))));
    let a_snap = make_dir(meta(2, 2, 0), 7, a_entries);
    // anchor contains a + a sibling leaf for off-path testing
    let mut root_entries = BTreeMap::new();
    root_entries.insert(name("a"), dir(2, 0, Some(Arc::clone(&a_snap))));
    root_entries.insert(name("z_leaf"), ChildEntry::Leaf(leaf(EntryKind::File, 99, 1, 99, 0)));
    let root = make_dir(meta(1, 1, 0), 7, root_entries);

    (TreeSnapshot::Dir(root), tree, ids)
}

#[test]
fn subtree_at_anchor_returns_root() {
    let (snap, tree, ids) = build_4_level_tree();
    let anchor = ids[0];
    let got = snap.subtree_at(anchor, anchor, &tree).expect("anchor resolves");
    if let TreeSnapshot::Dir(root) = &snap {
        assert!(Arc::ptr_eq(&got, root));
    } else {
        panic!("expected Dir snapshot");
    }
}

#[test]
fn subtree_at_one_level_deep() {
    let (snap, tree, ids) = build_4_level_tree();
    let anchor = ids[0];
    let a = ids[1];
    let got = snap.subtree_at(anchor, a, &tree).expect("a resolves");
    assert!(got.entries().contains_key("b"));
}

#[test]
fn subtree_at_three_levels_deep() {
    let (snap, tree, ids) = build_4_level_tree();
    let anchor = ids[0];
    let c = ids[3];
    let got = snap.subtree_at(anchor, c, &tree).expect("c resolves");
    assert!(got.entries().is_empty());
}

#[test]
fn subtree_at_returns_arc_ptr_eq_with_internal_subtree() {
    let (snap, tree, ids) = build_4_level_tree();
    let anchor = ids[0];
    let b = ids[2];
    let got = snap.subtree_at(anchor, b, &tree).expect("b resolves");
    if let TreeSnapshot::Dir(root) = &snap {
        let internal_a = dir_subtree(root.entries().get("a").unwrap());
        let internal_b = dir_subtree(internal_a.entries().get("b").unwrap());
        assert!(Arc::ptr_eq(&got, internal_b));
    } else {
        panic!("expected Dir snapshot");
    }
}

#[test]
fn subtree_at_target_outside_anchor_returns_none() {
    let (snap, mut tree, ids) = build_4_level_tree();
    let anchor = ids[0];
    // Add a sibling root with no relation to the anchor's chain.
    let stranger = tree.ensure_root("stranger", ResourceRole::User);
    assert!(snap.subtree_at(anchor, stranger, &tree).is_none());
}

#[test]
fn subtree_at_target_path_through_leaf_returns_none() {
    let (snap, mut tree, ids) = build_4_level_tree();
    let anchor = ids[0];
    // Descend into z_leaf (a Leaf entry) — chain anchor → z_leaf — and ask for a child *of* z_leaf,
    // which is impossible in tree terms. Synthesise a tree id under z_leaf to drive the path.
    let z_leaf_id =
        tree.ensure_child(anchor, "z_leaf", ResourceRole::User).expect("test live parent");
    let inside_leaf =
        tree.ensure_child(z_leaf_id, "inside", ResourceRole::User).expect("test live parent");
    assert!(
        snap.subtree_at(anchor, inside_leaf, &tree).is_none(),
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

    // TreeSnapshot represents anchor with `a` as `DirChild::Uncovered(_)` — the walker stored "a"
    // but did not recurse. Asking for `b` (under uncovered `a`) must return None.
    let mut root_entries = BTreeMap::new();
    root_entries.insert(name("a"), dir(2, 0, None));
    let root = make_dir(meta(1, 1, 0), 7, root_entries);
    let snap = TreeSnapshot::Dir(root);
    assert!(snap.subtree_at(anchor, a, &tree).is_none());
    assert!(snap.subtree_at(anchor, b, &tree).is_none());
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
    let root = make_dir(meta(1, 1, 0), 7, root_entries);
    let snap = TreeSnapshot::Dir(root);

    // Vacate a and try to reap (children=0, profiles=0 ⇒ reaps clean).
    let reaped = tree.try_reap(a);
    assert!(reaped, "a is reapable in this fixture");
    // Now stale is a fresh-looking id with no live slot.
    assert!(snap.subtree_at(anchor, stale, &tree).is_none());
}

#[test]
fn subtree_at_file_snapshot_returns_none() {
    let snap = TreeSnapshot::File(leaf(EntryKind::File, 0, 0, 0, 0));
    let mut tree = Tree::new();
    let id = tree.ensure_root("anything", ResourceRole::User);
    assert!(snap.subtree_at(id, id, &tree).is_none());
}

// ---------------------------------------------------------------------------
// splice
// ---------------------------------------------------------------------------

/// Test helper: unwrap a `SpliceResult::Spliced(_)` to its inner snapshot, asserting the splice did
/// NOT report a CrossedUncovered contract violation. Tests that exercise the failure path use the
/// variant match directly and pin the carried [`SpliceFailureCause`].
fn unwrap_spliced(r: SpliceResult) -> Arc<DirSnapshot> {
    match r {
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
    let r = make_dir(meta(1, 1, 0), 0, BTreeMap::new());
    let s = unwrap_spliced(splice(None, id, id, Arc::clone(&r), &tree));
    assert!(Arc::ptr_eq(&s, &r));
}

/// At the anchor the answer is the view, whatever its hash: here one equal to the prior's, its stamp
/// moved.
#[test]
fn splice_at_anchor_replaces_root() {
    let mut tree = Tree::new();
    let id = tree.ensure_root("anchor", ResourceRole::User);
    let prior = make_dir(meta(1, 1, 0), 0, BTreeMap::new());
    let replacement = make_dir(meta(2, 1, 0), 0, BTreeMap::new());
    assert_eq!(prior.dir_hash(), replacement.dir_hash());
    let s = unwrap_spliced(splice(Some(&prior), id, id, Arc::clone(&replacement), &tree));
    assert!(Arc::ptr_eq(&s, &replacement));
}

#[test]
fn splice_one_level_deep_off_path_arc_ptr_eq() {
    let mut tree = Tree::new();
    let ids = ensure_chain(&mut tree, &["anchor", "a"]);
    let anchor = ids[0];
    let a = ids[1];

    // Sibling subtree "off_path"; we'll splice at `a` and assert the sibling's Arc inside the rebuilt
    // root is the *same* Arc as before.
    let off_path = make_dir(meta(99, 99, 0), 0, BTreeMap::new());
    let prior_a = make_dir(meta(2, 2, 0), 0, BTreeMap::new());
    let mut root_entries = BTreeMap::new();
    root_entries.insert(name("a"), dir(2, 0, Some(Arc::clone(&prior_a))));
    root_entries.insert(name("off_path"), dir(99, 0, Some(Arc::clone(&off_path))));
    let root = make_dir(meta(1, 1, 0), 0, root_entries);

    // Replacement at `a` carries a child the prior didn't — observably different snapshots, distinct
    // dir_hash.
    let mut replacement_entries = BTreeMap::new();
    replacement_entries.insert(name("file"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 7, 0)));
    let replacement = make_dir(meta(2, 2, 0), 0, replacement_entries);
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
    let _top_sib_id =
        tree.ensure_child(anchor, "top_sib", ResourceRole::User).expect("test live parent");
    let _mid_sib_id =
        tree.ensure_child(a, "mid_sib", ResourceRole::User).expect("test live parent");
    let top_sib = make_dir(meta(91, 91, 0), 0, BTreeMap::new());
    let mid_sib = make_dir(meta(92, 92, 0), 0, BTreeMap::new());

    let prior_c = make_dir(meta(4, 4, 0), 0, BTreeMap::new());
    let mut b_entries = BTreeMap::new();
    b_entries.insert(name("c"), dir(4, 0, Some(Arc::clone(&prior_c))));
    let b_snap = make_dir(meta(3, 3, 0), 0, b_entries);
    let mut a_entries = BTreeMap::new();
    a_entries.insert(name("b"), dir(3, 0, Some(Arc::clone(&b_snap))));
    a_entries.insert(name("mid_sib"), dir(92, 0, Some(Arc::clone(&mid_sib))));
    let a_snap = make_dir(meta(2, 2, 0), 0, a_entries);
    let mut root_entries = BTreeMap::new();
    root_entries.insert(name("a"), dir(2, 0, Some(Arc::clone(&a_snap))));
    root_entries.insert(name("top_sib"), dir(91, 0, Some(Arc::clone(&top_sib))));
    let root = make_dir(meta(1, 1, 0), 0, root_entries);

    let replacement_c = make_dir(meta(40, 4, 0), 0, BTreeMap::new());
    let new_root = unwrap_spliced(splice(Some(&root), anchor, c, replacement_c, &tree));
    let top_sib_after = dir_subtree(new_root.entries().get("top_sib").unwrap());
    assert!(Arc::ptr_eq(top_sib_after, &top_sib), "top-level sibling Arc preserved");
    let new_a = dir_subtree(new_root.entries().get("a").unwrap());
    let mid_sib_after = dir_subtree(new_a.entries().get("mid_sib").unwrap());
    assert!(Arc::ptr_eq(mid_sib_after, &mid_sib), "mid-level sibling Arc preserved");
}

/// An answer that is the view's own listing at the target, as a walk that skipped it hands back,
/// rebuilds nothing: the view is the prior itself.
#[test]
fn splice_of_the_views_own_listing_keeps_the_view() {
    let mut tree = Tree::new();
    let ids = ensure_chain(&mut tree, &["anchor", "a", "b"]);
    let anchor = ids[0];
    let b = ids[2];
    let b_snap = make_dir(meta(3, 3, 0), 0, BTreeMap::new());
    let mut a_entries = BTreeMap::new();
    a_entries.insert(name("b"), dir(3, 0, Some(Arc::clone(&b_snap))));
    let a_snap = make_dir(meta(2, 2, 0), 0, a_entries);
    let mut root_entries = BTreeMap::new();
    root_entries.insert(name("a"), dir(2, 0, Some(Arc::clone(&a_snap))));
    let root = make_dir(meta(1, 1, 0), 0, root_entries);

    let new_root = unwrap_spliced(splice(Some(&root), anchor, b, b_snap, &tree));
    assert!(Arc::ptr_eq(&new_root, &root));
}

#[test]
fn splice_replacement_changes_dir_hash_uncached_recompute_correct() {
    let mut tree = Tree::new();
    let ids = ensure_chain(&mut tree, &["anchor", "a"]);
    let anchor = ids[0];
    let a = ids[1];
    let prior_a = make_dir(meta(2, 2, 0), 0, BTreeMap::new());
    let mut root_entries = BTreeMap::new();
    root_entries.insert(name("a"), dir(2, 0, Some(Arc::clone(&prior_a))));
    let root = make_dir(meta(1, 1, 0), 0, root_entries);
    let prior_root_hash = root.dir_hash();

    // Replacement at `a` carries a child the prior didn't — observably different, so the spine
    // rebuild produces a different root hash.
    let mut replacement_entries = BTreeMap::new();
    replacement_entries.insert(name("file"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 7, 0)));
    let replacement_a = make_dir(meta(2, 2, 0), 0, replacement_entries);
    let new_root = unwrap_spliced(splice(Some(&root), anchor, a, replacement_a, &tree));
    // The new root must have a fresh dir_hash that differs from prior.
    assert_ne!(new_root.dir_hash(), prior_root_hash);
}

#[test]
fn splice_target_outside_observed_returns_crossed_uncovered() {
    // Target is in the Tree but outside the prior anchor's subtree, so splice returns
    // SpliceResult::CrossedUncovered rather than wholesale-replacing with `replacement` (which would
    // corrupt the root).
    let mut tree = Tree::new();
    let ids = ensure_chain(&mut tree, &["anchor"]);
    let anchor = ids[0];
    let stranger = tree.ensure_root("stranger", ResourceRole::User);
    let prior = make_dir(meta(1, 1, 0), 0, BTreeMap::new());
    let replacement = make_dir(meta(2, 2, 0), 0, BTreeMap::new());
    let s = splice(Some(&prior), anchor, stranger, replacement, &tree);
    assert!(
        matches!(s, SpliceResult::CrossedUncovered(SpliceFailureCause::TargetOutsideAnchorSubtree)),
        "target outside observed subtree ⇒ TargetOutsideAnchorSubtree (got {s:?})",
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
    let root = make_dir(meta(1, 1, 0), 0, root_entries);

    let replacement_b = make_dir(meta(3, 3, 0), 0, BTreeMap::new());
    let s = splice(Some(&root), anchor, b, replacement_b, &tree);
    assert!(
        matches!(s, SpliceResult::CrossedUncovered(SpliceFailureCause::IntermediateUncovered)),
        "uncovered intermediate ⇒ IntermediateUncovered (got {s:?})",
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
    make_dir(meta(1, inode, 0), 0, entries.into_iter().map(|(n, e)| (name(n), e)).collect())
}

/// `paths` below `/w`, the base every `keeping` pin reads them under.
fn kept(paths: &[&str]) -> PathSet {
    paths.iter().map(|path| Arc::from(Path::new("/w").join(path))).collect()
}

#[test]
fn keeping_a_file_takes_the_earlier_entry_or_none() {
    let view = listing(1, [("a", file(2, 10)), ("b", file(1, 11)), ("d", file(2, 13))]);
    let earlier = listing(1, [("a", file(1, 10)), ("c", file(1, 12)), ("d", file(1, 13))]);
    let got = keeping(&view, Some(&earlier), &kept(&["a", "b", "c"]), Path::new("/w"));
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
    let earlier = listing(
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
        keeping(&view, Some(&earlier), &kept(&["d"]), Path::new("/w")).expect("the view stands");
    assert_eq!(
        got.lookup_covered_dir("d").expect("`d` is listed").entries(),
        listing(2, [("a", file(2, 10)), ("gone", file(1, 12)), ("swapped", file(1, 13))]).entries(),
        "one object keeps the view's content; a name the earlier tree lacks goes, one it alone holds \
         returns, another object under a name is the earlier one",
    );
}

#[test]
fn keeping_below_a_directory_the_earlier_tree_lacks_takes_only_its_own_entry() {
    let view =
        listing(1, [("d", dir(2, 0, Some(listing(2, [("a", file(1, 10)), ("b", file(1, 11))]))))]);
    let made_again = listing(1, [("d", dir(3, 0, Some(listing(3, [("a", file(1, 9))]))))]);
    for earlier in [listing(1, []), made_again] {
        let got = keeping(&view, Some(&earlier), &kept(&["d/a"]), Path::new("/w"))
            .expect("the view stands");
        let d = got.lookup_covered_dir("d").expect("`d` is the view's");
        assert_eq!(d.root_meta().fs_id(), FsIdentity::synthetic(2, 0));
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
    let earlier = listing(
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
        (kept(&["x/absent"]), "an entry neither holds, below a directory the earlier tree lacks"),
        (outside, "a path outside the base"),
    ] {
        let got = keeping(&view, Some(&earlier), &paths, base).expect("the view stands");
        assert!(Arc::ptr_eq(&got, &view), "{what}");
    }
    let got = keeping(&view, Some(&earlier), &kept(&["y"]), base).expect("the view stands");
    assert!(!Arc::ptr_eq(&got, &view));
    assert!(Arc::ptr_eq(got.lookup_covered_dir("x").expect("`x` is listed"), &x));
    assert!(Arc::ptr_eq(got.lookup_covered_dir("z").expect("`z` is listed"), &z));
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
    for (earlier, what) in [(Some(&made_again), "an anchor made again"), (None, "absence")] {
        assert!(keeping(&view, earlier, &kept(&[""]), base).is_none(), "{what} stands whole");
        assert_eq!(
            keeping(&view, earlier, &kept(&["a"]), base).expect("the view stands").entries(),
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
    let s = TreeSnapshot::Dir(make_dir(meta(1, 1, 0), 0, BTreeMap::new()));
    let d = diff_tree(&s, &s);
    assert!(d.is_empty());
}

#[test]
fn diff_tree_dir_hash_short_circuit() {
    // Two structurally-equal Dir snapshots must short-circuit and emit an empty Diff regardless of
    // how deep the tree is.
    let inner_a = make_dir(
        meta(2, 2, 0),
        0,
        BTreeMap::from_iter([(name("file"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)))]),
    );
    let inner_b = make_dir(
        meta(2, 2, 0),
        0,
        BTreeMap::from_iter([(name("file"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)))]),
    );
    let a = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(name("d"), dir(2, 0, Some(inner_a)))]),
    ));
    let b = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(name("d"), dir(2, 0, Some(inner_b)))]),
    ));
    let d = diff_tree(&a, &b);
    assert!(d.is_empty());
}

#[test]
fn diff_tree_across_a_kind_change_deletes_the_old_anchor_and_creates_the_new() {
    fn segments(entries: &[EntryRef]) -> Vec<&str> {
        entries.iter().map(|e| e.segment.as_str()).collect()
    }
    let listed = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(name("a"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 7, 0)))]),
    ));
    let filed = TreeSnapshot::File(leaf(EntryKind::File, 1, 1, 9, 0));
    let d = diff_tree(&listed, &filed);
    assert_eq!((segments(&d.deleted), segments(&d.created)), (vec!["a"], vec![""]));
    let d = diff_tree(&filed, &listed);
    assert_eq!((segments(&d.deleted), segments(&d.created)), (vec![""], vec!["a"]));
}

#[test]
fn diff_tree_single_leaf_modified() {
    let a = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(name("foo"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)))]),
    ));
    let b = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(
            name("foo"),
            ChildEntry::Leaf(leaf(EntryKind::File, 10, 2, 7, 0)), // mtime bumped
        )]),
    ));
    let d = diff_tree(&a, &b);
    assert_eq!(d.modified.len(), 1);
    assert_eq!(d.modified[0].segment.as_str(), "foo");
    assert_eq!(d.modified[0].kind, EntryKind::File);
    assert!(d.created.is_empty());
    assert!(d.deleted.is_empty());
    assert!(d.renamed.is_empty());
}

#[test]
fn diff_tree_single_leaf_created() {
    let a = TreeSnapshot::Dir(make_dir(meta(1, 1, 0), 0, BTreeMap::new()));
    let b = TreeSnapshot::Dir(make_dir(
        meta(2, 1, 0),
        0,
        BTreeMap::from_iter([(name("foo"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)))]),
    ));
    let d = diff_tree(&a, &b);
    assert_eq!(d.created.len(), 1);
    assert_eq!(d.created[0].segment.as_str(), "foo");
    assert!(d.deleted.is_empty());
    assert!(d.modified.is_empty());
    assert!(d.renamed.is_empty());
}

#[test]
fn diff_tree_single_leaf_deleted() {
    let a = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(name("foo"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)))]),
    ));
    let b = TreeSnapshot::Dir(make_dir(meta(2, 1, 0), 0, BTreeMap::new()));
    let d = diff_tree(&a, &b);
    assert_eq!(d.deleted.len(), 1);
    assert_eq!(d.deleted[0].segment.as_str(), "foo");
    assert!(d.created.is_empty());
}

#[test]
fn diff_tree_single_dir_created_emits_descendants() {
    let inner = make_dir(
        meta(2, 2, 0),
        0,
        BTreeMap::from_iter([(name("file"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)))]),
    );
    let a = TreeSnapshot::Dir(make_dir(meta(1, 1, 0), 0, BTreeMap::new()));
    let b = TreeSnapshot::Dir(make_dir(
        meta(2, 1, 0),
        0,
        BTreeMap::from_iter([(name("d"), dir(2, 0, Some(inner)))]),
    ));
    let d = diff_tree(&a, &b);
    let segs: Vec<_> = d.created.iter().map(|e| e.segment.as_str()).collect();
    assert_eq!(segs, vec!["d", "d/file"], "Dir create emits dir + descendants");
    assert!(d.deleted.is_empty());
    assert!(d.renamed.is_empty());
}

#[test]
fn diff_tree_single_dir_deleted_emits_descendants() {
    let inner = make_dir(
        meta(2, 2, 0),
        0,
        BTreeMap::from_iter([(name("file"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)))]),
    );
    let a = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(name("d"), dir(2, 0, Some(inner)))]),
    ));
    let b = TreeSnapshot::Dir(make_dir(meta(2, 1, 0), 0, BTreeMap::new()));
    let d = diff_tree(&a, &b);
    let segs: Vec<_> = d.deleted.iter().map(|e| e.segment.as_str()).collect();
    assert_eq!(segs, vec!["d", "d/file"]);
}

#[test]
fn diff_tree_same_level_rename() {
    // Same inode at name "foo" in baseline → name "bar" in current.
    let a = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(name("foo"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)))]),
    ));
    let b = TreeSnapshot::Dir(make_dir(
        meta(2, 1, 0),
        0,
        BTreeMap::from_iter([(name("bar"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)))]),
    ));
    let d = diff_tree(&a, &b);
    assert_eq!(d.renamed.len(), 1);
    assert_eq!(d.renamed[0].from.segment.as_str(), "foo");
    assert_eq!(d.renamed[0].to.segment.as_str(), "bar");
    assert!(d.created.is_empty());
    assert!(d.deleted.is_empty());
}

#[test]
fn diff_tree_cross_level_rename() {
    // Baseline: /a/foo (inode 7). Current: /b/foo (same inode).
    let a_inner = make_dir(
        meta(2, 2, 0),
        0,
        BTreeMap::from_iter([(name("foo"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)))]),
    );
    let b_inner = make_dir(
        meta(2, 3, 0),
        0,
        BTreeMap::from_iter([(name("foo"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)))]),
    );
    let baseline = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(name("a"), dir(2, 0, Some(a_inner)))]),
    ));
    let current = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(name("b"), dir(3, 0, Some(b_inner)))]),
    ));
    let d = diff_tree(&baseline, &current);
    let renames: Vec<(&str, &str)> =
        d.renamed.iter().map(|r| (r.from.segment.as_str(), r.to.segment.as_str())).collect();
    // The pair_renames pass should match the inode-7 leaf across levels.
    assert!(
        renames.contains(&("a/foo", "b/foo")),
        "expected /a/foo → /b/foo rename, got {renames:?}",
    );
}

#[test]
fn diff_tree_same_name_different_inode_emits_pair() {
    // Same name, different inode: pair_renames sees same `rel` and skips the rename, leaving
    // Created+Deleted unpaired in their lists.
    let a = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(name("foo"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)))]),
    ));
    let b = TreeSnapshot::Dir(make_dir(
        meta(2, 1, 0),
        0,
        BTreeMap::from_iter([(
            name("foo"),
            ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 8, 0)), // new inode
        )]),
    ));
    let d = diff_tree(&a, &b);
    assert!(d.renamed.is_empty(), "same name + new inode is not a rename");
    assert_eq!(d.deleted.len(), 1);
    assert_eq!(d.created.len(), 1);
    assert_eq!(d.deleted[0].segment.as_str(), "foo");
    assert_eq!(d.created[0].segment.as_str(), "foo");
    assert_eq!(d.deleted[0].fs_id.inode(), 7);
    assert_eq!(d.created[0].fs_id.inode(), 8);
}

#[test]
fn diff_tree_same_name_kind_change() {
    // Same name "x", file in baseline, dir in current.
    let new_dir = make_dir(meta(2, 8, 0), 0, BTreeMap::new());
    let a = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(name("x"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)))]),
    ));
    let b = TreeSnapshot::Dir(make_dir(
        meta(2, 1, 0),
        0,
        BTreeMap::from_iter([(name("x"), dir(8, 0, Some(new_dir)))]),
    ));
    let d = diff_tree(&a, &b);
    assert_eq!(d.deleted.len(), 1);
    assert_eq!(d.deleted[0].kind, EntryKind::File);
    assert_eq!(d.created.len(), 1);
    assert_eq!(d.created[0].kind, EntryKind::Dir);
    assert!(d.renamed.is_empty(), "kind change is not a rename");
}

#[test]
fn diff_tree_same_name_kind_change_dir_with_descendants() {
    // Baseline: /foo (File). Current: /foo (Dir with two children). The kind-change arm must recurse
    // into the new Dir's subtree so the descendants surface to the engine's per-stable-file emission
    // path.
    let new_dir = make_dir(
        meta(2, 8, 0),
        0,
        BTreeMap::from_iter([
            (name("x"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 10, 0))),
            (name("y"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 11, 0))),
        ]),
    );
    let a = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(name("foo"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 7, 0)))]),
    ));
    let b = TreeSnapshot::Dir(make_dir(
        meta(2, 1, 0),
        0,
        BTreeMap::from_iter([(name("foo"), dir(8, 0, Some(new_dir)))]),
    ));
    let d = diff_tree(&a, &b);

    let created_segs: Vec<_> = d.created.iter().map(|e| e.segment.as_str()).collect();
    assert_eq!(
        created_segs,
        vec!["foo", "foo/x", "foo/y"],
        "kind change → Dir must surface descendants in lex order",
    );
    let deleted_segs: Vec<_> = d.deleted.iter().map(|e| e.segment.as_str()).collect();
    assert_eq!(deleted_segs, vec!["foo"]);
    assert!(d.renamed.is_empty());
}

#[test]
fn diff_tree_same_name_kind_change_dir_to_file_with_prior_descendants() {
    // Reverse direction: baseline /foo (Dir with two children), current /foo (File). The prior
    // subtree's descendants must surface as Deleted so consumers see they're gone.
    let prior_dir = make_dir(
        meta(1, 8, 0),
        0,
        BTreeMap::from_iter([
            (name("x"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 10, 0))),
            (name("y"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 11, 0))),
        ]),
    );
    let a = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(name("foo"), dir(8, 0, Some(prior_dir)))]),
    ));
    let b = TreeSnapshot::Dir(make_dir(
        meta(2, 1, 0),
        0,
        BTreeMap::from_iter([(name("foo"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 2, 7, 0)))]),
    ));
    let d = diff_tree(&a, &b);

    let deleted_segs: Vec<_> = d.deleted.iter().map(|e| e.segment.as_str()).collect();
    assert_eq!(
        deleted_segs,
        vec!["foo", "foo/x", "foo/y"],
        "kind change → Leaf must surface prior descendants in lex order",
    );
    let created_segs: Vec<_> = d.created.iter().map(|e| e.segment.as_str()).collect();
    assert_eq!(created_segs, vec!["foo"]);
    assert!(d.renamed.is_empty());
}

#[test]
fn diff_tree_same_name_kind_change_with_inode_collision() {
    // Both prior and new at "foo" share inode 100, but kind differs (Dir → File via kernel inode
    // reuse). The rename pairing layer must NOT collapse them into a (nonsensical) same-name
    // "Rename".
    let a = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(
            name("foo"),
            dir(100, 0, Some(make_dir(meta(1, 100, 0), 0, BTreeMap::new()))),
        )]),
    ));
    let b = TreeSnapshot::Dir(make_dir(
        meta(2, 1, 0),
        0,
        BTreeMap::from_iter([(name("foo"), ChildEntry::Leaf(leaf(EntryKind::File, 0, 0, 100, 0)))]),
    ));
    let d = diff_tree(&a, &b);
    assert!(
        d.renamed.is_empty(),
        "same-path kind change with inode reuse is not a rename, got {:?}",
        d.renamed,
    );
    assert_eq!(d.deleted.len(), 1);
    assert_eq!(d.deleted[0].kind, EntryKind::Dir);
    assert_eq!(d.deleted[0].fs_id.inode(), 100);
    assert_eq!(d.created.len(), 1);
    assert_eq!(d.created[0].kind, EntryKind::File);
    assert_eq!(d.created[0].fs_id.inode(), 100);
}

#[test]
fn diff_tree_same_name_leaf_kind_change_with_inode_collision() {
    // A FIFO given the inode number a regular file freed at the same name is a new entry, each side
    // under its own kind — not the file modified.
    let entries =
        |kind| BTreeMap::from_iter([(name("p"), ChildEntry::Leaf(leaf(kind, 0, 1, 100, 0)))]);
    let a = TreeSnapshot::Dir(make_dir(meta(1, 1, 0), 0, entries(EntryKind::File)));
    let b = TreeSnapshot::Dir(make_dir(meta(2, 1, 0), 0, entries(EntryKind::Special)));
    let d = diff_tree(&a, &b);
    assert!(d.modified.is_empty() && d.renamed.is_empty(), "got {d:?}");
    assert_eq!(d.deleted.iter().map(|e| e.kind).collect::<Vec<_>>(), [EntryKind::File]);
    assert_eq!(d.created.iter().map(|e| e.kind).collect::<Vec<_>>(), [EntryKind::Special]);
}

#[test]
fn diff_tree_cross_kind_inode_collision_no_phantom_rename() {
    // Different paths, different kinds, same inode (kernel reuse across unrelated rm + mkdir). Must
    // NOT be paired as a "Rename file → dir".
    let a = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(
            name("alpha"),
            ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 100, 0)),
        )]),
    ));
    let b = TreeSnapshot::Dir(make_dir(
        meta(2, 1, 0),
        0,
        BTreeMap::from_iter([(
            name("beta"),
            dir(100, 0, Some(make_dir(meta(2, 100, 0), 0, BTreeMap::new()))),
        )]),
    ));
    let d = diff_tree(&a, &b);
    assert!(
        d.renamed.is_empty(),
        "cross-kind inode collision is not a rename, got {:?}",
        d.renamed,
    );
    let deleted_segs: Vec<_> = d.deleted.iter().map(|e| e.segment.as_str()).collect();
    let created_segs: Vec<_> = d.created.iter().map(|e| e.segment.as_str()).collect();
    assert_eq!(deleted_segs, vec!["alpha"]);
    assert_eq!(created_segs, vec!["beta"]);
    assert_eq!(d.deleted[0].kind, EntryKind::File);
    assert_eq!(d.created[0].kind, EntryKind::Dir);
}

#[test]
fn diff_tree_dir_replace_at_different_inode_emits_descendants() {
    // Same-name dir replaced with a fresh dir at a different inode (the user `rm -rf foo && mkdir
    // foo`). Both the parent slot and every descendant on each side must surface — the parent
    // identity is structurally different, and the prior children are gone while the new children
    // are new.
    let prior_inner = make_dir(
        meta(1, 200, 0),
        0,
        BTreeMap::from_iter([
            (name("x"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 10, 0))),
            (name("y"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 11, 0))),
        ]),
    );
    let new_inner = make_dir(
        meta(2, 300, 0),
        0,
        BTreeMap::from_iter([
            (name("p"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 2, 20, 0))),
            (name("q"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 2, 21, 0))),
        ]),
    );
    let a = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(name("foo"), dir(200, 0, Some(prior_inner)))]),
    ));
    let b = TreeSnapshot::Dir(make_dir(
        meta(2, 1, 0),
        0,
        BTreeMap::from_iter([(name("foo"), dir(300, 0, Some(new_inner)))]),
    ));
    let d = diff_tree(&a, &b);

    let deleted_segs: Vec<_> = d.deleted.iter().map(|e| e.segment.as_str()).collect();
    assert_eq!(
        deleted_segs,
        vec!["foo", "foo/x", "foo/y"],
        "dir-replace must surface prior descendants in lex order",
    );
    let created_segs: Vec<_> = d.created.iter().map(|e| e.segment.as_str()).collect();
    assert_eq!(
        created_segs,
        vec!["foo", "foo/p", "foo/q"],
        "dir-replace must surface new descendants in lex order",
    );
    assert!(d.renamed.is_empty());
}

/// Same-name `"dir"` whose coverage flips Covered→Uncovered at the **same** `fs_id`. The matching
/// `fs_id` makes `diff_same_name` reach its unreachable-flip arm; the Covered side carries one child
/// so the outer `dir_hash` differs (Covered-non-empty vs Uncovered) and the walk descends into
/// `"dir"` instead of short-circuiting at the root. Constructor-level only — the walker's
/// config-frozen / fs_id-changing gates make this state v1-unreachable on a real probe.
fn coverage_flip_same_fs_id_pair() -> (TreeSnapshot, TreeSnapshot) {
    let inner = make_dir(
        meta(1, 500, 0),
        0,
        BTreeMap::from_iter([(name("k"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 77, 0)))]),
    );
    let a = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([(name("dir"), dir(500, 0, Some(inner)))]),
    ));
    let b = TreeSnapshot::Dir(make_dir(
        meta(2, 1, 0),
        0,
        BTreeMap::from_iter([(name("dir"), dir(500, 0, None))]),
    ));
    (a, b)
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(
    expected = "same-fs_id coverage flip other than (Denied, Covered) is v1-unreachable"
)]
fn diff_same_name_coverage_flip_trips_debug_assert() {
    let (a, b) = coverage_flip_same_fs_id_pair();
    let _ = diff_tree(&a, &b);
}

#[cfg(not(debug_assertions))]
#[test]
fn diff_same_name_coverage_flip_degrades_to_delete_create_in_release() {
    let (a, b) = coverage_flip_same_fs_id_pair();
    let d = diff_tree(&a, &b);
    let deleted: Vec<_> = d.deleted.iter().map(|e| e.segment.as_str()).collect();
    let created: Vec<_> = d.created.iter().map(|e| e.segment.as_str()).collect();
    // Conservative over-approximation: the flipped slot plus the Covered side's observed descendants
    // surface as Deleted; the Uncovered side contributes only the slot (no descendants were
    // observed). Never collapses to a Rename, never aborts.
    assert_eq!(deleted, vec!["dir", "dir/k"]);
    assert_eq!(created, vec!["dir"]);
    assert!(d.renamed.is_empty(), "coverage flip must not collapse to a Rename");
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
    dir(inode, 0, Some(make_dir(meta(1, inode, 0), 0, BTreeMap::from_iter([(name("k"), leaf_k)]))))
}

/// A snapshot holding `child` (if any) under `"d"`, beside a leaf `"z"` of size `z_size`. A sibling
/// that changes lets two snapshots whose `"d"` entries hash alike still reach `diff_same_name`.
fn holding(child: Option<ChildEntry>, z_size: u64) -> Arc<DirSnapshot> {
    let z = ChildEntry::Leaf(leaf(EntryKind::File, z_size, 1, 90, 0));
    make_dir(
        meta(1, 1, 0),
        0,
        child.map(|c| (name("d"), c)).into_iter().chain([(name("z"), z)]).collect(),
    )
}

fn segments(entries: &[EntryRef]) -> Vec<&str> {
    entries.iter().map(|e| e.segment.as_str()).collect()
}

/// A denied directory never enters a diff: at one name, a pair holding a denied entry diffs exactly
/// as it would with that side absent. The other side stages as usual — the branch that opened, a
/// denied directory replaced, a directory or a leaf replaced by a denied one — and a denied directory
/// that appears, goes, or stays denied stages nothing.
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
    let snap = holding(Some(denied(5)), 1);
    assert_eq!(segments(&Diff::all_created(&snap).created), ["z"]);
    assert_eq!(segments(&Diff::all_deleted(&snap).deleted), ["z"]);
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(
    expected = "same-fs_id coverage flip other than (Denied, Covered) is v1-unreachable"
)]
fn diff_same_name_listing_turned_denied_trips_debug_assert() {
    let _ = diff_dir_pair(&holding(Some(listed(5)), 1), &holding(Some(denied(5)), 2));
}

#[test]
fn prior_dir_matches_by_identity_and_knows_nothing_below_a_denied_directory() {
    let id = |inode| FsIdentity::synthetic(inode, 0);
    let sub = make_dir(meta(1, 5, 0), 0, BTreeMap::from_iter([(name("g"), denied(7))]));
    let root = make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([
            (name("s"), ChildEntry::Dir(DirChild::Covered(Arc::clone(&sub)))),
            (name("x"), denied(6)),
            (name("b"), dir(8, 0, None)),
        ]),
    );

    let prior = PriorDir::root(Some(&root), id(1));
    assert!(prior.listing().is_some_and(|l| Arc::ptr_eq(l, &root)));
    assert!(matches!(PriorDir::root(Some(&root), id(2)), PriorDir::Unseen), "another root");
    assert!(matches!(PriorDir::root(None, id(1)), PriorDir::Unseen), "no snapshot");

    let s = prior.child("s", id(5));
    assert!(s.listing().is_some_and(|l| Arc::ptr_eq(l, &sub)), "a listed child");
    assert!(matches!(prior.child("s", id(9)), PriorDir::Unseen), "another directory, one name");
    assert!(matches!(prior.child("x", id(6)), PriorDir::Denied), "a denied child");
    assert!(matches!(prior.child("x", id(9)), PriorDir::Unseen), "denied under another identity");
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
    // Combined scenario: /old changes kind File→Dir AND a file at /something/dir moves into the new
    // Dir as /old/x (same inode 500). The kind change must surface as Deleted+Created at /old, and
    // the genuine cross-level move must surface as a Rename — neither should be lost or collapsed
    // by the staging architecture.
    let new_inner = make_dir(
        meta(2, 200, 0),
        0,
        BTreeMap::from_iter([(name("x"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 2, 500, 0)))]),
    );
    let prior_something = make_dir(
        meta(1, 999, 0),
        0,
        BTreeMap::from_iter([(
            name("dir"),
            ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 500, 0)),
        )]),
    );
    let new_something = make_dir(meta(2, 999, 0), 0, BTreeMap::new());
    let a = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([
            (name("old"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 100, 0))),
            (name("something"), dir(999, 0, Some(prior_something))),
        ]),
    ));
    let b = TreeSnapshot::Dir(make_dir(
        meta(2, 1, 0),
        0,
        BTreeMap::from_iter([
            (name("old"), dir(200, 0, Some(new_inner))),
            (name("something"), dir(999, 0, Some(new_something))),
        ]),
    ));
    let d = diff_tree(&a, &b);

    let renames: Vec<(&str, &str)> =
        d.renamed.iter().map(|r| (r.from.segment.as_str(), r.to.segment.as_str())).collect();
    assert_eq!(
        renames,
        vec![("something/dir", "old/x")],
        "cross-level rename into kind-changed slot must be detected",
    );
    let deleted_segs: Vec<_> = d.deleted.iter().map(|e| e.segment.as_str()).collect();
    let created_segs: Vec<_> = d.created.iter().map(|e| e.segment.as_str()).collect();
    assert_eq!(deleted_segs, vec!["old"], "kind change at /old must surface as Deleted (File)");
    assert_eq!(
        created_segs,
        vec!["old"],
        "kind change at /old must surface as Created (Dir); /old/x was paired as Rename",
    );
    assert_eq!(d.deleted[0].kind, EntryKind::File);
    assert_eq!(d.deleted[0].fs_id.inode(), 100);
    assert_eq!(d.created[0].kind, EntryKind::Dir);
    assert_eq!(d.created[0].fs_id.inode(), 200);
}

#[test]
fn diff_tree_file_pair_device_change_is_delete_create() {
    // File-anchored Profile, anchor's device flips. `diff_leaf` must emit Deleted+Created (not
    // Modified): the snapshot identity changed.
    let a = TreeSnapshot::File(leaf(EntryKind::File, 10, 1, 7, 0));
    let b = TreeSnapshot::File(leaf(EntryKind::File, 10, 1, 7, 1));
    let d = diff_tree(&a, &b);
    assert_eq!(d.deleted.len(), 1);
    assert_eq!(d.created.len(), 1);
    assert_eq!(d.deleted[0].fs_id.inode(), 7);
    assert_eq!(d.created[0].fs_id.inode(), 7);
    assert!(d.modified.is_empty());
    assert!(d.renamed.is_empty());
}

#[test]
fn diff_tree_modified_lists_in_lex_order() {
    let a = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([
            (name("a_first"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 1, 0))),
            (name("z_last"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 2, 0))),
            (name("m_mid"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 3, 0))),
        ]),
    ));
    let b = TreeSnapshot::Dir(make_dir(
        meta(1, 1, 0),
        0,
        BTreeMap::from_iter([
            (name("a_first"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 9, 1, 0))),
            (name("z_last"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 9, 2, 0))),
            (name("m_mid"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 9, 3, 0))),
        ]),
    ));
    let d = diff_tree(&a, &b);
    let segs: Vec<_> = d.modified.iter().map(|e| e.segment.as_str()).collect();
    assert_eq!(segs, vec!["a_first", "m_mid", "z_last"]);
}

#[test]
fn diff_tree_created_lists_in_lex_order() {
    let a = TreeSnapshot::Dir(make_dir(meta(1, 1, 0), 0, BTreeMap::new()));
    let b = TreeSnapshot::Dir(make_dir(
        meta(2, 1, 0),
        0,
        BTreeMap::from_iter([
            (name("z_last"), ChildEntry::Leaf(leaf(EntryKind::File, 0, 0, 3, 0))),
            (name("a_first"), ChildEntry::Leaf(leaf(EntryKind::File, 0, 0, 1, 0))),
            (name("m_mid"), ChildEntry::Leaf(leaf(EntryKind::File, 0, 0, 2, 0))),
        ]),
    ));
    let d = diff_tree(&a, &b);
    let segs: Vec<_> = d.created.iter().map(|e| e.segment.as_str()).collect();
    assert_eq!(segs, vec!["a_first", "m_mid", "z_last"]);
}

#[test]
fn diff_dir_pair_created_is_depth_first_preorder_not_flat_lex() {
    // Contract pin (audit Test-gap #1): `created` is stable depth-first pre-order — a directory
    // entry, then its whole subtree, then the directory's lexical siblings — NOT a flat lexicographic
    // sort of `parent/child` paths.
    //
    // `{"d": Dir{"file"}, "d.txt": Leaf}` is the minimal divergent fixture: depth-first pre-order
    // yields ["d", "d/file", "d.txt"], while a flat-lex sort would place "d.txt" before "d/file"
    // (the separator '/' = 0x2F sorts after '.' = 0x2E). Equality with the sorted order would mean
    // the implementation silently switched to a sort, breaking the replay-stable ordering contract.
    let inner = make_dir(
        meta(1, 2, 0),
        0,
        BTreeMap::from_iter([(name("file"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 9, 0)))]),
    );
    let baseline = make_dir(meta(1, 1, 0), 0, BTreeMap::new());
    let current = make_dir(
        meta(2, 1, 0),
        0,
        BTreeMap::from_iter([
            (name("d"), dir(2, 0, Some(inner))),
            (name("d.txt"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 10, 0))),
        ]),
    );

    let d = diff_dir_pair(&baseline, &current);
    let created: Vec<&str> = d.created.iter().map(|e| e.segment.as_str()).collect();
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
    let a = TreeSnapshot::File(leaf(EntryKind::File, 10, 1, 7, 0));
    let b = TreeSnapshot::File(leaf(EntryKind::File, 10, 2, 7, 0)); // mtime bumped
    let d = diff_tree(&a, &b);
    assert_eq!(d.modified.len(), 1);
    assert_eq!(d.modified[0].segment.as_str(), "");
    assert_eq!(d.modified[0].fs_id.inode(), 7);
}

#[test]
fn diff_tree_file_to_file_inode_change() {
    let a = TreeSnapshot::File(leaf(EntryKind::File, 10, 1, 7, 0));
    let b = TreeSnapshot::File(leaf(EntryKind::File, 10, 1, 8, 0));
    let d = diff_tree(&a, &b);
    assert_eq!(d.deleted.len(), 1);
    assert_eq!(d.created.len(), 1);
    assert_eq!(d.deleted[0].fs_id.inode(), 7);
    assert_eq!(d.created[0].fs_id.inode(), 8);
    assert!(d.renamed.is_empty(), "File-anchor inode flip is delete+create, not rename");
}

#[test]
fn diff_tree_recursive_three_levels_deep_change() {
    // anchor → a → b: only b's contents differ. dir_hash short-circuits at any unchanged sibling
    // but recurses through a → b until the affected leaf.
    fn build(top_mtime: u64, leaf_mtime: u64) -> TreeSnapshot {
        let b = make_dir(
            meta(3, 3, 0),
            0,
            BTreeMap::from_iter([(
                name("file"),
                ChildEntry::Leaf(leaf(EntryKind::File, 10, leaf_mtime, 7, 0)),
            )]),
        );
        let a = make_dir(meta(2, 2, 0), 0, BTreeMap::from_iter([(name("b"), dir(3, 0, Some(b)))]));
        let other = make_dir(
            meta(2, 99, 0),
            0,
            BTreeMap::from_iter([(
                name("untouched"),
                ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 1, 0)),
            )]),
        );
        TreeSnapshot::Dir(make_dir(
            meta(top_mtime, 1, 0),
            0,
            BTreeMap::from_iter([
                (name("a"), dir(2, 0, Some(a))),
                (name("other"), dir(99, 0, Some(other))),
            ]),
        ))
    }
    let baseline = build(1, 1);
    let current = build(1, 2); // leaf mtime bumped — only one change

    // Note: the `other` subtree has matching dir_hash across baseline and current; we expect
    // short-circuit at that sibling.
    let d = diff_tree(&baseline, &current);
    assert_eq!(d.modified.len(), 1);
    assert_eq!(d.modified[0].segment.as_str(), "a/b/file");
    assert!(d.created.is_empty());
    assert!(d.deleted.is_empty());
    assert!(d.renamed.is_empty());
}

// ---------------------------------------------------------------------------
// Diff::all_created / Diff::all_deleted
// ---------------------------------------------------------------------------

#[test]
fn diff_all_created_empty_snapshot_yields_empty_diff() {
    let snap = DirSnapshot::new(meta(1, 100, 0), 0, BTreeMap::new());
    let d = Diff::all_created(&snap);
    assert!(d.is_empty());
}

#[test]
fn diff_all_deleted_empty_snapshot_yields_empty_diff() {
    let snap = DirSnapshot::new(meta(1, 100, 0), 0, BTreeMap::new());
    let d = Diff::all_deleted(&snap);
    assert!(d.is_empty());
}

#[test]
fn diff_all_created_single_leaf_emits_one_created_entry() {
    let mut entries = BTreeMap::new();
    entries.insert(name("a.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 42, 0)));
    let snap = DirSnapshot::new(meta(1, 100, 0), 0, entries);

    let d = Diff::all_created(&snap);
    assert_eq!(d.created.len(), 1);
    assert_eq!(d.created[0].segment.as_str(), "a.rs");
    assert_eq!(d.created[0].kind, EntryKind::File);
    assert_eq!(d.created[0].fs_id.inode(), 42);
    assert!(d.deleted.is_empty());
    assert!(d.modified.is_empty());
    assert!(d.renamed.is_empty());
}

#[test]
fn diff_all_deleted_single_leaf_emits_one_deleted_entry() {
    let mut entries = BTreeMap::new();
    entries.insert(name("a.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 10, 1, 42, 0)));
    let snap = DirSnapshot::new(meta(1, 100, 0), 0, entries);

    let d = Diff::all_deleted(&snap);
    assert_eq!(d.deleted.len(), 1);
    assert_eq!(d.deleted[0].segment.as_str(), "a.rs");
    assert_eq!(d.deleted[0].kind, EntryKind::File);
    assert_eq!(d.deleted[0].fs_id.inode(), 42);
    assert!(d.created.is_empty());
    assert!(d.modified.is_empty());
    assert!(d.renamed.is_empty());
}

#[test]
fn diff_all_created_uncovered_dir_emits_dir_only_no_descendants() {
    // `DirChild::Uncovered(_)` — the walker stored the entry but didn't recurse. all_created emits
    // the Dir entry itself but cannot synthesise descendants it never saw.
    let mut entries = BTreeMap::new();
    entries.insert(name("sub"), dir(7, 0, None));
    let snap = DirSnapshot::new(meta(1, 100, 0), 0, entries);

    let d = Diff::all_created(&snap);
    assert_eq!(d.created.len(), 1);
    assert_eq!(d.created[0].segment.as_str(), "sub");
    assert_eq!(d.created[0].kind, EntryKind::Dir);
    assert_eq!(d.created[0].fs_id.inode(), 7);
}

#[test]
fn diff_all_created_covered_dir_emits_recursive_entries_depth_first_lex() {
    // Structure: root/{a (Dir, covered)/{b.rs}, c.rs}. Expected depth-first pre-order in `created`:
    // "a", "a/b.rs", "c.rs" (coincides with flat lex for this fixture; the divergent case is pinned
    // by `diff_dir_pair_created_is_depth_first_preorder_not_flat_lex`).
    let mut inner = BTreeMap::new();
    inner.insert(name("b.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 11, 0)));
    let inner_snap = make_dir(meta(1, 7, 0), 0, inner);

    let mut entries = BTreeMap::new();
    entries.insert(name("a"), dir(7, 0, Some(Arc::clone(&inner_snap))));
    entries.insert(name("c.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 22, 0)));
    let snap = DirSnapshot::new(meta(1, 100, 0), 0, entries);

    let d = Diff::all_created(&snap);
    let segments: Vec<&str> = d.created.iter().map(|e| e.segment.as_str()).collect();
    assert_eq!(segments, vec!["a", "a/b.rs", "c.rs"]);
}

#[test]
fn diff_all_deleted_covered_dir_emits_recursive_entries_depth_first_lex() {
    // Symmetric to `diff_all_created_covered_dir_emits_recursive_entries_depth_first_lex`.
    let mut inner = BTreeMap::new();
    inner.insert(name("b.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 11, 0)));
    let inner_snap = make_dir(meta(1, 7, 0), 0, inner);

    let mut entries = BTreeMap::new();
    entries.insert(name("a"), dir(7, 0, Some(Arc::clone(&inner_snap))));
    entries.insert(name("c.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 22, 0)));
    let snap = DirSnapshot::new(meta(1, 100, 0), 0, entries);

    let d = Diff::all_deleted(&snap);
    let segments: Vec<&str> = d.deleted.iter().map(|e| e.segment.as_str()).collect();
    assert_eq!(segments, vec!["a", "a/b.rs", "c.rs"]);
}

#[test]
fn diff_all_created_deep_nesting() {
    // Three-level deep nesting: r/{x (Dir)/{y (Dir)/{leaf.rs}}}.
    let mut l3 = BTreeMap::new();
    l3.insert(name("leaf.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 13, 0)));
    let l3_snap = make_dir(meta(1, 12, 0), 0, l3);

    let mut l2 = BTreeMap::new();
    l2.insert(name("y"), dir(12, 0, Some(l3_snap)));
    let l2_snap = make_dir(meta(1, 11, 0), 0, l2);

    let mut l1 = BTreeMap::new();
    l1.insert(name("x"), dir(11, 0, Some(l2_snap)));
    let snap = DirSnapshot::new(meta(1, 10, 0), 0, l1);

    let d = Diff::all_created(&snap);
    let segments: Vec<&str> = d.created.iter().map(|e| e.segment.as_str()).collect();
    assert_eq!(segments, vec!["x", "x/y", "x/y/leaf.rs"]);
}

#[test]
fn diff_all_created_matches_diff_against_empty_baseline() {
    // Equivalence with the canonical form: diff_tree(empty, snap).created should equal
    // Diff::all_created(snap).created (segment + kind + inode tuples, ignoring SmallVec capacity
    // differences).
    let mut inner = BTreeMap::new();
    inner.insert(name("file.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 11, 0)));
    let inner_snap = make_dir(meta(1, 7, 0), 0, inner);

    let mut entries = BTreeMap::new();
    entries.insert(name("sub"), dir(7, 0, Some(inner_snap)));
    entries.insert(name("top.rs"), ChildEntry::Leaf(leaf(EntryKind::File, 1, 1, 22, 0)));
    let snap = make_dir(meta(1, 100, 0), 0, entries);

    let empty = make_dir(meta(1, 100, 0), 0, BTreeMap::new());
    let canonical = diff_tree(&TreeSnapshot::Dir(empty), &TreeSnapshot::Dir(Arc::clone(&snap)));
    let shorthand = Diff::all_created(&snap);

    let canon_tuples: Vec<(String, EntryKind, u64)> = canonical
        .created
        .iter()
        .map(|e| (e.segment.to_string(), e.kind, e.fs_id.inode()))
        .collect();
    let short_tuples: Vec<(String, EntryKind, u64)> = shorthand
        .created
        .iter()
        .map(|e| (e.segment.to_string(), e.kind, e.fs_id.inode()))
        .collect();
    assert_eq!(canon_tuples, short_tuples);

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
    let snap = make_dir(meta(1, 100, 0), 0, entries);
    let empty = make_dir(meta(1, 100, 0), 0, BTreeMap::new());

    let canonical = diff_tree(&TreeSnapshot::Dir(Arc::clone(&snap)), &TreeSnapshot::Dir(empty));
    let shorthand = Diff::all_deleted(&snap);

    let canon_tuples: Vec<(String, EntryKind, u64)> = canonical
        .deleted
        .iter()
        .map(|e| (e.segment.to_string(), e.kind, e.fs_id.inode()))
        .collect();
    let short_tuples: Vec<(String, EntryKind, u64)> = shorthand
        .deleted
        .iter()
        .map(|e| (e.segment.to_string(), e.kind, e.fs_id.inode()))
        .collect();
    assert_eq!(canon_tuples, short_tuples);
}

// ---------------------------------------------------------------------------
// TreeSnapshot::hash
// ---------------------------------------------------------------------------

#[test]
fn tree_snapshot_hash_returns_dir_hash_for_dir_variant() {
    let arc = make_dir(meta(1, 100, 1), 0, BTreeMap::new());
    let snap = TreeSnapshot::Dir(Arc::clone(&arc));
    assert_eq!(snap.hash(), arc.dir_hash());
}

#[test]
fn tree_snapshot_hash_returns_leaf_hash_for_file_variant() {
    let l = leaf(EntryKind::File, 10, 1, 42, 0);
    let snap = TreeSnapshot::File(l.clone());
    assert_eq!(snap.hash(), l.leaf_hash());
}

// ---------------------------------------------------------------------------
// Property tests
// ---------------------------------------------------------------------------

fn arb_kind() -> impl Strategy<Value = EntryKind> {
    prop_oneof![Just(EntryKind::File), Just(EntryKind::Symlink), Just(EntryKind::Special),]
}

fn arb_leaf() -> impl Strategy<Value = LeafEntry> {
    (arb_kind(), 0u64..1024, 0u64..1024, 1u64..1024, 0u64..4)
        .prop_map(|(k, sz, mt, ino, dev)| leaf(k, sz, mt, ino, dev))
}

fn arb_simple_entries() -> impl Strategy<Value = BTreeMap<CompactString, ChildEntry>> {
    proptest::collection::vec(("[a-z]{1,4}", arb_leaf()), 0..6).prop_map(|v| {
        let mut m = BTreeMap::new();
        for (i, (s, l)) in v.into_iter().enumerate() {
            // Disambiguate: BTreeMap drops duplicates; the proptest may generate the same name twice.
            // Index-prefix to keep the name unique while preserving lex sortability.
            m.insert(CompactString::new(format!("{i}_{s}")), ChildEntry::Leaf(l));
        }
        m
    })
}

proptest! {
    /// Same inputs ⇒ same dir_hash, regardless of insertion order (BTreeMap is sorted-by-key, but
    /// two separate constructions with the same data must agree).
    #[test]
    fn prop_dir_hash_deterministic(
        meta_secs in 0u64..100,
        meta_inode in 1u64..1000,
        captured_with in 0u64..16,
        e in arb_simple_entries(),
    ) {
        let m = meta(meta_secs, meta_inode, 0);
        let a = make_dir(m, captured_with, e.clone());
        let b = make_dir(m, captured_with, e);
        prop_assert_eq!(a.dir_hash(), b.dir_hash());
    }

    /// Same inputs in any insertion order ⇒ same hash. BTreeMap sorts by key, so iteration order is
    /// deterministic regardless of insertion order. Belt-and-suspenders: verify via reverse-order
    /// rebuild.
    #[test]
    fn prop_dir_hash_order_independent(
        e in arb_simple_entries(),
    ) {
        let m = meta(1, 1, 0);
        let a = make_dir(m, 0, e.clone());
        let mut reversed: BTreeMap<CompactString, ChildEntry> = BTreeMap::new();
        for (k, v) in e.into_iter().rev() {
            reversed.insert(k, v);
        }
        let b = make_dir(m, 0, reversed);
        prop_assert_eq!(a.dir_hash(), b.dir_hash());
    }

    #[test]
    fn prop_leaf_hash_deterministic(l in arb_leaf()) {
        let a = l.clone();
        let b = l;
        prop_assert_eq!(a.leaf_hash(), b.leaf_hash());
    }

    #[test]
    fn prop_dir_hash_distinguishes_root_meta_inode_field(
        e in arb_simple_entries(),
    ) {
        let a = make_dir(meta(1, 100, 0), 0, e.clone());
        let b = make_dir(meta(1, 101, 0), 0, e);
        prop_assert_ne!(a.dir_hash(), b.dir_hash());
    }

    #[test]
    fn prop_diff_tree_self_is_empty(e in arb_simple_entries()) {
        let s = TreeSnapshot::Dir(make_dir(meta(1, 1, 0), 0, e));
        let d = diff_tree(&s, &s);
        prop_assert!(d.is_empty());
    }

    /// Inverse symmetry: diff(a,b).created == diff(b,a).deleted (as segment-and-kind sets, ignoring
    /// renames). Renames flip from↔to.
    #[test]
    fn prop_diff_tree_inverse(
        ea in arb_simple_entries(),
        eb in arb_simple_entries(),
    ) {
        let a = TreeSnapshot::Dir(make_dir(meta(1, 1, 0), 0, ea));
        let b = TreeSnapshot::Dir(make_dir(meta(2, 1, 0), 0, eb));
        let fwd = diff_tree(&a, &b);
        let rev = diff_tree(&b, &a);

        let fwd_created: std::collections::BTreeSet<(String, EntryKind, u64)> = fwd
            .created
            .iter()
            .map(|e| (e.segment.to_string(), e.kind, e.fs_id.inode()))
            .collect();
        let rev_deleted: std::collections::BTreeSet<(String, EntryKind, u64)> = rev
            .deleted
            .iter()
            .map(|e| (e.segment.to_string(), e.kind, e.fs_id.inode()))
            .collect();
        prop_assert_eq!(fwd_created, rev_deleted);

        let fwd_deleted: std::collections::BTreeSet<(String, EntryKind, u64)> = fwd
            .deleted
            .iter()
            .map(|e| (e.segment.to_string(), e.kind, e.fs_id.inode()))
            .collect();
        let rev_created: std::collections::BTreeSet<(String, EntryKind, u64)> = rev
            .created
            .iter()
            .map(|e| (e.segment.to_string(), e.kind, e.fs_id.inode()))
            .collect();
        prop_assert_eq!(fwd_deleted, rev_created);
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

        let prior_a = make_dir(meta(2, 2, 0), 0, BTreeMap::new());
        let mut root_entries = BTreeMap::new();
        root_entries.insert(name("a"), dir(2, 0, Some(Arc::clone(&prior_a))));
        let mut siblings: Vec<Arc<DirSnapshot>> = Vec::new();
        for i in 0..sibling_count {
            let sib_name = format!("sib_{i}");
            let _sib_id = tree.ensure_child(anchor, &sib_name, ResourceRole::User).expect("test live parent");
            let sib = make_dir(meta(50 + i as u64, 50 + i as u64, 0), 0, BTreeMap::new());
            siblings.push(Arc::clone(&sib));
            root_entries.insert(CompactString::new(sib_name), dir(50 + i as u64, 0, Some(sib)));
        }
        let root = make_dir(meta(1, 1, 0), 0, root_entries);

        // Replacement carries a child whose size is proptest-driven; this yields a structurally
        // distinct snapshot whose dir_hash differs from the empty prior_a regardless of
        // `root_meta.mtime`.
        let mut replacement_entries = BTreeMap::new();
        replacement_entries.insert(
            name("file"),
            ChildEntry::Leaf(leaf(EntryKind::File, leaf_size, 1, 7, 0)),
        );
        let replacement = make_dir(meta(2, 2, 0), 0, replacement_entries);
        prop_assert_ne!(prior_a.dir_hash(), replacement.dir_hash());
        let s = splice(Some(&root), anchor, a, replacement, &tree);
        let SpliceResult::Spliced(new_root) = s else { unreachable!() };
        for (i, sib) in siblings.iter().enumerate() {
            let key = format!("sib_{i}");
            let after = dir_subtree(new_root.entries().get(key.as_str()).unwrap());
            prop_assert!(Arc::ptr_eq(after, sib));
        }
    }

    /// splice(prior, anchor, target, replacement) ⇒ subtree_at(target) is replacement, whatever its
    /// hash: a file added, or no entry changed and its stamp moved or not.
    #[test]
    fn prop_splice_then_subtree_at_returns_replacement(
        stamp_secs in 3u64..50,
        file in proptest::option::of(1u64..50),
    ) {
        let mut tree = Tree::new();
        let ids = ensure_chain(&mut tree, &["anchor", "a", "b"]);
        let anchor = ids[0];
        let b = ids[2];

        let prior_b = make_dir(meta(3, 3, 0), 0, BTreeMap::new());
        let a_snap = make_dir(
            meta(2, 2, 0),
            0,
            BTreeMap::from_iter([(name("b"), dir(3, 0, Some(Arc::clone(&prior_b))))]),
        );
        let root = make_dir(
            meta(1, 1, 0),
            0,
            BTreeMap::from_iter([(name("a"), dir(2, 0, Some(a_snap)))]),
        );
        let entries = file
            .map(|size| (name("file"), ChildEntry::Leaf(leaf(EntryKind::File, size, 1, 7, 0))))
            .into_iter()
            .collect();
        let replacement = make_dir(meta(stamp_secs, 3, 0), 0, entries);
        let s = splice(Some(&root), anchor, b, Arc::clone(&replacement), &tree);
        let SpliceResult::Spliced(view) = s else { unreachable!() };
        let got = subtree_at_dir(&view, anchor, b, &tree).expect("b resolves after splice");
        prop_assert!(Arc::ptr_eq(&got, &replacement));
    }
}
