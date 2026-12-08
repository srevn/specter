//! The probe walkers, one per [`specter_core::ProbeRequest`] variant: [`probe_anchor_file`] and
//! [`probe_descent`] each `lstat` one path; [`probe_subtree`] walks a directory and certifies the
//! walk.
//!
//! A walk reads a directory's level whole — the open, every entry, every child's `lstat` — before
//! it enters any child directory, and it classifies a failed read in one place
//! ([`WalkContext::level_fault`]), as one of three things said of the level:
//!
//! - **Gone** (`ENOENT`, `ENOTDIR`, `ELOOP`: no longer a directory): left out of its parent's
//!   listing, and `Vanished` at the walk's root. A child's own `ENOENT` leaves the level whole.
//! - **Want of a resource**: it says nothing of the tree, so the walk stops with `Failed(Pressure)`.
//! - **Denied**, anything else: the level cannot be read whole, so it is denied as one, and what
//!   stands in for it is decided by [`stand_in`] — its earlier listing, matched by name and identity,
//!   or [`DirChild::Denied`], an identity with no content. A root with no earlier listing is one
//!   the walk cannot answer for: `Failed(Denied)`.
//!
//! The certificate names every directory the walk had cause to read and could not. A subtree watch's
//! lever over a directory it may not read is `exclude`, whose gate runs before the `lstat`.
//!
//! A level is read in name order beside its earlier listing, which is held in that order: each name
//! meets what the listing holds under it, and nothing is searched for. A leaf is the earlier one
//! where that holds what the `lstat` reads.
//!
//! A walk does not read a directory it owes no read — no obligation runs through it and its `lstat`
//! has not moved since its earlier listing — and stands on that listing, at every depth. A directory
//! it reads and finds as that listing holds it ([`DirSnapshot::holds`]) is answered with the listing
//! itself. Symlinks are never followed.

use crate::prober::PROBER_FAULT;
use crate::{ProbeFailureExt, uninterrupted};
use compact_str::CompactString;
use specter_core::{
    ChildEntry, DirChild, DirMetadata, DirSnapshot, EntryKind, FsIdentity, LeafEntry, PriorDir,
    ProbeFailure, ProbeOutcome, ProofAuthority, ProofObligation, ScanConfig, ScanPath,
};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io;
use std::mem;
use std::ops::{Deref, DerefMut};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// The most descriptors a walk holds at once: it reads a directory's level whole, its open closed
/// before it enters a child.
pub const WALK_DESCRIPTORS: usize = 1;

/// What a walk can say of one directory it reached. `T` is what a listing carries: a level's own
/// entries, or the finished snapshot.
enum ReachedDir<T> {
    Listed(T),
    Gone,
    Denied { errno: i32 },
}

impl ReachedDir<Arc<DirSnapshot>> {
    /// What the parent's listing holds for the child directory of identity `fs_id`: nothing, once
    /// it is gone.
    fn into_dir_child(self, fs_id: FsIdentity) -> Option<DirChild> {
        match self {
            Self::Listed(snapshot) => Some(DirChild::Covered(snapshot)),
            Self::Gone => None,
            Self::Denied { .. } => Some(DirChild::Denied(fs_id)),
        }
    }
}

/// What a level's read holds for one name, before any directory is read.
enum LevelEntry<'p> {
    /// The listing's entry as it stands: a leaf, a boundary directory the shape does not enter, or
    /// a directory the walk stands on unread.
    Child(ChildEntry),
    /// A directory the walk reads once the level is whole.
    Subdir(Subdir<'p>),
}

/// A directory a level holds that the walk reads: the `lstat` that named it, and what the earlier
/// listing holds under its name.
struct Subdir<'p> {
    metadata: DirMetadata,
    held: Option<&'p ChildEntry>,
}

/// The inputs every directory of one walk shares, built once by [`probe_subtree`].
#[derive(Clone, Copy)]
struct WalkContext<'a> {
    anchor_path: &'a Path,
    scan_config: &'a ScanConfig,
    /// Stamped on every listing, so that two Profiles sharing a directory under different shapes
    /// never share a `dir_hash`.
    captured_with: u64,
    obligation: &'a ProofObligation,
    /// The walk root's device, which a subtree watch does not leave.
    root_dev: u64,
}

impl WalkContext<'_> {
    /// Whether the walk enters a child directory at `depth` on device `dev`: the shape's recursion
    /// edge, told what core cannot see — whether `dev` is the walk root's.
    fn should_recurse(&self, depth: u32, dev: u64) -> bool {
        self.scan_config.descends_into(depth, dev == self.root_dev)
    }

    /// True iff an obligation chain runs at-or-through `path`.
    fn chain_through(&self, path: &Path) -> bool {
        match self.obligation {
            ProofObligation::Chains(chains) => chains.any_at_or_under(path),
            ProofObligation::WholeSubtree => false,
        }
    }

    /// True iff the walk has cause to read the directory at `path` afresh over `listing`, its earlier
    /// listing: an obligation runs through it, or its `lstat` (`root_metadata`) moved since.
    fn owes_read(&self, path: &Path, root_metadata: DirMetadata, listing: &DirSnapshot) -> bool {
        matches!(self.obligation, ProofObligation::WholeSubtree)
            || listing.root_metadata() != root_metadata
            || self.chain_through(path)
    }

    /// The earlier listing the walk stands on without reading the directory.
    fn mtime_skip<'p>(
        &self, path: &Path, root_metadata: DirMetadata, prior: PriorDir<'p>,
    ) -> Option<&'p Arc<DirSnapshot>> {
        prior.listing().filter(|listing| !self.owes_read(path, root_metadata, listing))
    }

    /// What a failed read says of the level it was reading — the one place a walk classifies an
    /// error. `read` is the path the read named: the level, or one of its children.
    fn level_fault<T>(
        &self, read: &Path, error: &io::Error, prior: PriorDir<'_>,
    ) -> Result<ReachedDir<T>, ProbeFailure> {
        let anchor = self.anchor_path;
        if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)) {
            tracing::trace!(?anchor, ?read, ?error, "probe_subtree: the level is gone");
            return Ok(ReachedDir::Gone);
        }
        match ProbeFailure::from_io(error) {
            failure @ ProbeFailure::Pressure { .. } => {
                tracing::debug!(?anchor, ?read, ?error, "probe_subtree: want of a resource");
                Err(failure)
            }
            ProbeFailure::Denied { errno } => {
                if matches!(prior, PriorDir::Denied) {
                    tracing::trace!(?anchor, ?read, ?error, "probe_subtree: still denied");
                } else {
                    tracing::debug!(?anchor, ?read, ?error, "probe_subtree: the level is denied");
                }
                Ok(ReachedDir::Denied { errno })
            }
        }
    }
}

/// Where a walk stands: a path on its way and that path's place under the Profile anchor — the
/// directory it reads, or, at a child's name, one entry of that directory's level. The kernel is
/// asked by the path; the shape's gates and its edge by the place, measured from the anchor as the
/// engine's `covers` measures it, even where the walk roots below it.
struct Frame {
    path: PathBuf,
    relative: ScanPath,
}

impl Frame {
    /// The frame of a walk rooted at `root`; `None` where `root` is not at or under `anchor`, or a
    /// name between them is not plain UTF-8.
    fn new(root: &Path, anchor: &Path) -> Option<Self> {
        let mut relative = ScanPath::default();
        for component in root.strip_prefix(anchor).ok()?.components() {
            let Component::Normal(name) = component else {
                return None;
            };
            relative.push(name.to_str()?);
        }
        Some(Self { path: root.to_path_buf(), relative })
    }

    /// This frame at `name`, an entry of its directory, until the guard drops.
    fn child(&mut self, name: &str) -> FrameGuard<'_> {
        let path_len = self.path.as_os_str().len();
        self.path.push(name);
        self.relative.push(name);
        FrameGuard { frame: self, path_len }
    }
}

/// A [`Frame`] at a child's name. Its drop takes the frame back to the directory, so no way out of
/// a read made there misses it.
#[must_use = "the frame is back at its directory once this drops"]
struct FrameGuard<'f> {
    frame: &'f mut Frame,
    path_len: usize,
}

impl Deref for FrameGuard<'_> {
    type Target = Frame;

    fn deref(&self) -> &Frame {
        self.frame
    }
}

impl DerefMut for FrameGuard<'_> {
    fn deref_mut(&mut self) -> &mut Frame {
        self.frame
    }
}

impl Drop for FrameGuard<'_> {
    fn drop(&mut self) {
        // Cut the path to the length the directory's had: `PathBuf::pop` finds it by parsing the
        // last component back, once an entry, and `OsString::truncate` (`os_string_truncate`) is
        // unstable.
        let mut bytes = mem::take(&mut self.frame.path).into_os_string().into_vec();
        bytes.truncate(self.path_len);
        self.frame.path = PathBuf::from(OsString::from_vec(bytes));
        self.frame.relative.pop();
    }
}

/// One `lstat` of a file anchor. Anything but a regular file is `Vanished`, as is nothing at all.
pub(super) fn probe_anchor_file(target_path: &Path) -> ProbeOutcome {
    let metadata = match uninterrupted(|| std::fs::symlink_metadata(target_path)) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return ProbeOutcome::Vanished,
        Err(e) => return ProbeOutcome::Failed(ProbeFailure::from_io(&e)),
    };
    if !metadata.is_file() {
        return ProbeOutcome::Vanished;
    }
    // `is_file` upholds `from_metadata`'s non-directory precondition.
    ProbeOutcome::AnchorOk(LeafEntry::from_metadata(&metadata))
}

/// The walk of the directory at `target_path` under `scan_config`, measured from `anchor_path`, over
/// `prior`, the Profile's earlier listing of it.
pub(super) fn probe_subtree(
    target_path: &Path, anchor_path: &Path, scan_config: &ScanConfig, captured_with: u64,
    prior: Option<&Arc<DirSnapshot>>, obligation: &ProofObligation,
) -> ProbeOutcome {
    let root_metadata = match uninterrupted(|| std::fs::symlink_metadata(target_path)) {
        Ok(metadata) if metadata.is_dir() => DirMetadata::from_metadata(&metadata),
        Ok(_) => return ProbeOutcome::Vanished,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return ProbeOutcome::Vanished,
        Err(e) => return ProbeOutcome::Failed(ProbeFailure::from_io(&e)),
    };
    let Some(mut frame) = Frame::new(target_path, anchor_path) else {
        return ProbeOutcome::Failed(walker_fault(target_path, "a walk rooted outside its anchor"));
    };
    let context = WalkContext {
        anchor_path,
        scan_config,
        captured_with,
        obligation,
        root_dev: root_metadata.fs_id().device(),
    };
    let prior = PriorDir::root(prior, root_metadata.fs_id());
    let mut denied = BTreeSet::new();
    let reached = match context.mtime_skip(&frame.path, root_metadata, prior) {
        Some(listing) => Ok(ReachedDir::Listed(Arc::clone(listing))),
        None => read_dir(&context, &mut frame, root_metadata, prior, &mut denied),
    };
    match reached {
        Ok(ReachedDir::Listed(snapshot)) => {
            ProbeOutcome::SubtreeProven { snapshot, authority: ProofAuthority::certify(denied) }
        }
        Ok(ReachedDir::Gone) => ProbeOutcome::Vanished,
        Ok(ReachedDir::Denied { errno }) => ProbeOutcome::Failed(ProbeFailure::Denied { errno }),
        Err(failure) => ProbeOutcome::Failed(failure),
    }
}

/// A descent's structural query: does `segment` exist under `prefix`, and as what kind? On a miss,
/// a second `lstat`, of the prefix, tells what is missing — the segment alone (`kind: None`), or
/// the prefix itself (`Vanished`) — and an unreadable prefix is `Failed`, a non-observation rather
/// than an absence. The two `lstat`s are not atomic; the next event re-probes whatever the second
/// saw.
pub(super) fn probe_descent(prefix: &Path, segment: &str) -> ProbeOutcome {
    match uninterrupted(|| std::fs::symlink_metadata(prefix.join(segment))) {
        Ok(metadata) => {
            ProbeOutcome::SegmentObserved { kind: Some(EntryKind::from(metadata.file_type())) }
        }
        // `ENOTDIR`: a component on the way stopped being a directory.
        Err(error)
            if matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) =>
        {
            match uninterrupted(|| std::fs::symlink_metadata(prefix)) {
                Ok(metadata) if metadata.is_dir() => ProbeOutcome::SegmentObserved { kind: None },
                Ok(_) => ProbeOutcome::Vanished,
                Err(e) if e.kind() == io::ErrorKind::NotFound => ProbeOutcome::Vanished,
                Err(e) => ProbeOutcome::Failed(ProbeFailure::from_io(&e)),
            }
        }
        Err(e) => ProbeOutcome::Failed(ProbeFailure::from_io(&e)),
    }
}

/// The listing of the directory `frame` stands in — `stamp` the `lstat` taken as the walk entered
/// it, `prior` what the earlier snapshot holds for it — naming in `denied` each directory the walk
/// had cause to read and could not. It is the earlier listing itself where the read finds the
/// directory as that listing holds it.
fn read_dir(
    context: &WalkContext<'_>, frame: &mut Frame, stamp: DirMetadata, prior: PriorDir<'_>,
    denied: &mut BTreeSet<Arc<Path>>,
) -> Result<ReachedDir<Arc<DirSnapshot>>, ProbeFailure> {
    Ok(match read_level(context, frame, prior)? {
        // The level is known whole before any child is entered, so whatever a child answers can no
        // longer deny the level, and everything `denied` names is an entry of the snapshot.
        ReachedDir::Listed(level) => {
            let mut entries = Vec::with_capacity(level.len());
            for (name, level_entry) in level {
                match level_entry {
                    LevelEntry::Child(child) => entries.push((name, child)),
                    LevelEntry::Subdir(subdir) => {
                        if let Some(dir_child) =
                            enter(context, &mut frame.child(&name), &subdir, denied)?
                        {
                            entries.push((name, ChildEntry::Dir(dir_child)));
                        }
                    }
                }
            }
            ReachedDir::Listed(match prior.listing() {
                // The earlier listing is the Profile's own, taken under this walk's scan: one that
                // holds what the read took and found is the listing the read would build.
                Some(listing) if listing.holds(stamp, &entries) => Arc::clone(listing),
                _ => Arc::new(DirSnapshot::new(
                    stamp,
                    context.captured_with,
                    entries.into_iter().collect(),
                )),
            })
        }
        ReachedDir::Gone => ReachedDir::Gone,
        ReachedDir::Denied { errno } => stand_in(&frame.path, prior, errno, denied),
    })
}

/// What stands in for the directory at `path`, which the walk had cause to read and could not read
/// whole: its earlier listing, or [`DirChild::Denied`]. `denied` names it, unless the earlier
/// snapshot already holds it denied.
fn stand_in(
    path: &Path, prior: PriorDir<'_>, errno: i32, denied: &mut BTreeSet<Arc<Path>>,
) -> ReachedDir<Arc<DirSnapshot>> {
    match prior {
        PriorDir::Listed(listing) => {
            denied.insert(Arc::from(path));
            ReachedDir::Listed(Arc::clone(listing))
        }
        // The earlier snapshot already holds it denied.
        PriorDir::Denied => ReachedDir::Denied { errno },
        PriorDir::Unseen => {
            denied.insert(Arc::from(path));
            ReachedDir::Denied { errno }
        }
    }
}

/// What the listing of a level holds for `subdir`, a directory it names and the walk reads, in
/// `frame`, the frame at its name: nothing, once it is no directory; a boundary, once the shape's
/// edge refuses the device it is on. The read takes the `lstat` again first: by then the level's is
/// older than the listing by the walks of the siblings before it, and a stamp older than its listing
/// would skip, at the next walk, what was made in between.
fn enter(
    context: &WalkContext<'_>, frame: &mut Frame, subdir: &Subdir<'_>,
    denied: &mut BTreeSet<Arc<Path>>,
) -> Result<Option<DirChild>, ProbeFailure> {
    let stamp = match uninterrupted(|| std::fs::symlink_metadata(&frame.path)) {
        Ok(metadata) if metadata.is_dir() => DirMetadata::from_metadata(&metadata),
        Ok(_) => return Ok(None),
        // The listing's own read meets what this one met, and says what it means.
        Err(_) => subdir.metadata,
    };
    // A volume mounted on the directory since its level read it: the shape's edge is asked again of
    // the device it is on now, and a refusal is the boundary the level would have recorded.
    if !context.should_recurse(frame.relative.depth(), stamp.fs_id().device()) {
        return Ok(Some(DirChild::Uncovered(stamp.fs_id())));
    }
    // Another directory under the name is not the one the earlier listing is of.
    let prior = PriorDir::from_entry(subdir.held, stamp.fs_id());
    Ok(read_dir(context, frame, stamp, prior, denied)?.into_dir_child(stamp.fs_id()))
}

/// Read the level of the directory `frame` stands in whole, through the shape's gates, in name order:
/// `prior`'s listing is walked beside the names, so each meets what it holds under it. A leaf is
/// the earlier one where that holds what the `lstat` reads; a directory the walk owes no read stands
/// on its earlier listing, and any other the shape enters is set aside to be read. It takes no denial
/// set, so it can enter no other directory. The directory is closed once its listing is read.
fn read_level<'p>(
    context: &WalkContext<'_>, frame: &mut Frame, prior: PriorDir<'p>,
) -> Result<ReachedDir<Vec<(CompactString, LevelEntry<'p>)>>, ProbeFailure> {
    let mut names = match uninterrupted(|| listing(&frame.path)) {
        Ok(names) => names,
        Err(e) => return context.level_fault(&frame.path, &e, prior),
    };
    // Each entry of the earlier listing is passed once, so the names are put in its order, each once:
    // a name a listing repeats would find its entry passed.
    names.sort_unstable();
    names.dedup();
    let mut earlier = prior.listing().into_iter().flat_map(|listing| listing.entries()).peekable();
    let mut level = Vec::with_capacity(names.len());
    for name in names {
        let entry = frame.child(&name);
        if !context.scan_config.accepts_structural(&entry.relative) {
            // The engine chains only a path `covers` admits, by this gate from this basis.
            if context.chain_through(&entry.path) {
                return Err(walker_fault(
                    &entry.path,
                    "scope regression: the structural gate dropped a dirent on an obligation chain",
                ));
            }
            continue;
        }
        let metadata = match uninterrupted(|| std::fs::symlink_metadata(&entry.path)) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                tracing::trace!(path = ?entry.path, "probe_subtree: gone before its lstat");
                continue;
            }
            // Any other error speaks of the level: `lstat` does not follow the child, so `ENOTDIR`
            // and `ELOOP` say the level is no longer a directory, and the rest leave it unread whole.
            Err(error) => return context.level_fault(&entry.path, &error, prior),
        };
        // A chained name's kind can flip under an atomic replace: the entry left scope, and its
        // absence differs from the prior that held it.
        if !context.scan_config.accepts_kinded(&entry.relative, metadata.is_dir()) {
            tracing::trace!(path = ?entry.path, "probe_subtree: its kind is out of scope");
            continue;
        }
        while earlier.next_if(|(listed, _)| **listed < name).is_some() {}
        let held = earlier.next_if(|(listed, _)| **listed == name).map(|(_, held)| held);
        let level_entry = if !metadata.is_dir() {
            LevelEntry::Child(ChildEntry::Leaf(LeafEntry::from_metadata_or_inherit(
                &metadata, held,
            )))
        } else if !context.should_recurse(entry.relative.depth(), metadata.dev()) {
            let boundary = DirChild::Uncovered(FsIdentity::from_metadata(&metadata));
            LevelEntry::Child(ChildEntry::Dir(boundary))
        } else {
            let metadata = DirMetadata::from_metadata(&metadata);
            match context.mtime_skip(
                &entry.path,
                metadata,
                PriorDir::from_entry(held, metadata.fs_id()),
            ) {
                Some(listing) => {
                    LevelEntry::Child(ChildEntry::Dir(DirChild::Covered(Arc::clone(listing))))
                }
                None => LevelEntry::Subdir(Subdir { metadata, held }),
            }
        };
        level.push((name, level_entry));
    }
    Ok(ReachedDir::Listed(level))
}

/// The names the directory at `path` lists, read whole — its open and every entry — as one read that
/// can be made again: std's `ReadDir` ends at an entry read that fails, so that read cannot be made
/// again alone.
fn listing(path: &Path) -> io::Result<Vec<CompactString>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(path)? {
        match entry?.file_name().into_string() {
            Ok(name) => names.push(CompactString::from(name)),
            // No snapshot key, chain, pattern or attach path is anything but UTF-8, so nothing can
            // name this entry or what lies beneath it: it is out of scope, and the level stays whole.
            Err(name) => {
                tracing::debug!(
                    ?path,
                    ?name,
                    "probe_subtree: a name that is not UTF-8 is out of scope"
                );
            }
        }
    }
    Ok(names)
}

/// A walker fault — the walk finds its own scope broken, and no filesystem refused anything. Loud
/// in a debug build; in release the walk stops with the answer a worker panic gives.
fn walker_fault(path: &Path, fault: &str) -> ProbeFailure {
    debug_assert!(false, "walker fault: {fault}: {}", path.display());
    tracing::warn!(?path, fault, "probe_subtree: a walker fault; the walk stops");
    PROBER_FAULT
}

#[cfg(test)]
mod tests {
    //! The walks read real `tempfile::TempDir` fixtures — no mocking the filesystem.

    use super::{
        Frame, LevelEntry, ReachedDir, WalkContext, enter, probe_anchor_file, probe_descent,
        probe_subtree, read_level,
    };
    use compact_str::CompactString;
    use specter_core::{
        ChildEntry, DirChild, DirMetadata, DirSnapshot, EntryKind, FsIdentity, GlobPattern,
        LeafEntry, NonEmptyPathSet, PatternSpec, PriorDir, ProbeFailure, ProbeOutcome,
        ProofAuthority, ProofObligation, ScanConfig, Stamp, SubtreeScan,
    };
    use std::collections::BTreeSet;
    use std::num::NonZeroU32;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};
    use tempfile::TempDir;

    /// A walk of `root`, its own anchor: its context, and its frame at the root.
    fn reading<'a>(
        root: &'a Path, scan_config: &'a ScanConfig, obligation: &'a ProofObligation,
    ) -> (WalkContext<'a>, Frame) {
        let root_dev = std::fs::symlink_metadata(root).expect("the root").dev();
        let context =
            WalkContext { anchor_path: root, scan_config, captured_with: 0, obligation, root_dev };
        (context, Frame::new(root, root).expect("a root is under itself"))
    }

    /// The level's `lstat` of a directory predates its listing by the walks of the siblings before
    /// it: what is made in the directory in between is listed under the stamp its entry took.
    #[test]
    fn a_directory_is_stamped_when_it_is_entered() {
        let temp_dir = TempDir::new().unwrap();
        let sub = temp_dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        // An old mtime, so the entry below moves it on a volume of any stamp granule.
        std::fs::File::open(&sub)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1))
            .unwrap();
        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let obligation = ProofObligation::WholeSubtree;
        let (context, mut frame) = reading(temp_dir.path(), &scan_config, &obligation);
        let Ok(ReachedDir::Listed(level)) = read_level(&context, &mut frame, PriorDir::Unseen)
        else {
            panic!("the level reads");
        };
        let [(_, LevelEntry::Subdir(subdir))] = &level[..] else {
            panic!("the level sets sub aside to be read");
        };

        std::fs::write(sub.join("made"), b"x").unwrap();
        let after = DirMetadata::from_metadata(&std::fs::symlink_metadata(&sub).unwrap());
        let mut denied = BTreeSet::new();
        let entered = enter(&context, &mut frame.child("sub"), subdir, &mut denied);

        let Ok(Some(DirChild::Covered(listing))) = entered else { panic!("sub is listed") };
        assert!(listing.entries().contains_key("made"));
        assert_ne!(after, subdir.metadata, "the entry moved the directory's stamp");
        assert_eq!(listing.root_metadata(), after, "the listing is stamped by its entry's lstat");
    }

    /// A directory replaced under its name between its level's read and its entry is another
    /// directory: it stands on nothing the earlier snapshot listed for the name.
    #[test]
    fn another_directory_entered_under_the_name_stands_on_no_earlier_listing() {
        let temp_dir = TempDir::new().unwrap();
        let sub = temp_dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("f"), b"x").unwrap();
        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let obligation = ProofObligation::WholeSubtree;
        let (prior, _) = proven(first_walk(temp_dir.path(), &scan_config));
        let (context, mut frame) = reading(temp_dir.path(), &scan_config, &obligation);
        let Ok(ReachedDir::Listed(level)) =
            read_level(&context, &mut frame, PriorDir::Listed(&prior))
        else {
            panic!("the level reads");
        };
        let [(_, LevelEntry::Subdir(subdir))] = &level[..] else {
            panic!("the level sets sub aside to be read");
        };

        // The old directory stays alive under another name, so the new one takes another inode.
        std::fs::rename(&sub, temp_dir.path().join("old")).unwrap();
        std::fs::create_dir(&sub).unwrap();
        let replaced = DirMetadata::from_metadata(&std::fs::symlink_metadata(&sub).unwrap());
        let _locked = Mode::set(&sub, 0o000);
        let mut denied = BTreeSet::new();
        let entered = enter(&context, &mut frame.child("sub"), subdir, &mut denied);

        assert!(
            matches!(entered, Ok(Some(DirChild::Denied(id))) if id == replaced.fs_id()),
            "the replacement is denied as itself: {entered:?}",
        );
        assert!(denied.contains(sub.as_path()), "and named: nothing earlier stands in for it");
    }

    /// A volume mounted on a directory between its level's read and its entry shows in the device
    /// of the stamp its entry takes, and the shape's edge refuses it there as the level would have:
    /// the directory is a boundary of that stamp's identity, and no directory the walk had cause to
    /// read. No mount can be built here, so the walk's root is put on another device instead.
    #[test]
    fn a_directory_on_another_device_when_it_is_entered_is_a_boundary() {
        let temp_dir = TempDir::new().unwrap();
        let sub = temp_dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let obligation = ProofObligation::WholeSubtree;
        let (context, mut frame) = reading(temp_dir.path(), &scan_config, &obligation);
        let Ok(ReachedDir::Listed(level)) = read_level(&context, &mut frame, PriorDir::Unseen)
        else {
            panic!("the level reads");
        };
        let [(_, LevelEntry::Subdir(subdir))] = &level[..] else {
            panic!("the level sets sub aside to be read");
        };

        let context = WalkContext { root_dev: context.root_dev.wrapping_add(1), ..context };
        let mut denied = BTreeSet::new();
        let entered = enter(&context, &mut frame.child("sub"), subdir, &mut denied);

        let stamp = DirMetadata::from_metadata(&std::fs::symlink_metadata(&sub).unwrap());
        assert!(
            matches!(entered, Ok(Some(DirChild::Uncovered(id))) if id == stamp.fs_id()),
            "a boundary of the stamp's identity: {entered:?}",
        );
        assert!(denied.is_empty(), "the walk had no cause to read a boundary");
    }

    /// The first phase classifies a failed open itself, since a race between the `lstat` that named
    /// a directory and its open is the only way a walk meets one: nothing at the path, or no longer
    /// a directory, is gone; a directory the walk may not open is denied.
    #[test]
    fn a_failed_open_is_gone_or_denied() {
        let temp_dir = TempDir::new().unwrap();
        let file = temp_dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        let locked = temp_dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        let _locked = Mode::set(&locked, 0o000);

        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let obligation = ProofObligation::WholeSubtree;
        let (context, mut frame) = reading(temp_dir.path(), &scan_config, &obligation);
        let mut read = |name: &str| read_level(&context, &mut frame.child(name), PriorDir::Unseen);
        let missing = read("missing");
        let not_a_dir = read("file");
        let denied = read("locked");

        assert!(matches!(missing, Ok(ReachedDir::Gone)));
        assert!(matches!(not_a_dir, Ok(ReachedDir::Gone)));
        assert!(matches!(denied, Ok(ReachedDir::Denied { errno: libc::EACCES })));
    }

    /// Mounts cannot be built in a unit test, so the cross-device pin is the predicate composition:
    /// a device-mismatched child still descends under `MatchChain` (a chain's levels may cross
    /// mounts) and refuses under `Subtree`, and the same-device control proves the `dev == root_dev`
    /// translation is not inverted.
    #[test]
    fn should_recurse_device_gate_is_shape_policy() {
        let obligation = ProofObligation::WholeSubtree;
        let chain_scan_config = ScanConfig::MatchChain(Arc::new(
            PatternSpec::parse("/srv/*/data/*/log").expect("test pattern parses"),
        ));
        let chain = WalkContext {
            anchor_path: Path::new("/srv"),
            scan_config: &chain_scan_config,
            captured_with: 0,
            obligation: &obligation,
            root_dev: 1,
        };
        assert!(chain.should_recurse(1, 2), "MatchChain is device-blind above the terminus");
        assert!(!chain.should_recurse(4, 2), "the terminus depth never descends");

        let subtree_scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let subtree = WalkContext { scan_config: &subtree_scan_config, ..chain };
        assert!(
            !subtree.should_recurse(1, 2),
            "an unbounded recursive walk refuses a cross-device child",
        );
        assert!(
            subtree.should_recurse(1, 1),
            "same-device control: the device translation is not inverted",
        );
    }
    // ---------------------------------------------------------------- helpers

    /// The obligation of a burst whose events named `path`.
    fn chain(path: &Path) -> ProofObligation {
        let paths = NonEmptyPathSet::new(BTreeSet::from([Arc::from(path)]));
        ProofObligation::Chains(paths.expect("a set of one path is not empty"))
    }

    /// The obligation of a burst whose events named a path no walk here lies under: no chain runs
    /// through a directory, so one whose `lstat` has not moved is stood on.
    fn chain_elsewhere() -> ProofObligation {
        chain(Path::new("/elsewhere"))
    }

    /// The walk of `root`, its own anchor, from no earlier listing.
    fn first_walk(root: &Path, scan_config: &ScanConfig) -> ProbeOutcome {
        probe_subtree(root, root, scan_config, 0, None, &chain_elsewhere())
    }

    /// The listing and certificate of a walk that answered.
    fn proven(outcome: ProbeOutcome) -> (Arc<DirSnapshot>, ProofAuthority) {
        match outcome {
            ProbeOutcome::SubtreeProven { snapshot, authority } => (snapshot, authority),
            other => panic!("expected SubtreeProven, got {other:?}"),
        }
    }

    /// Sets `path`'s mode until the guard drops, then gives its owner `rwx` back, so that `TempDir`
    /// can remove the tree even when an assertion fails first.
    struct Mode(PathBuf);

    impl Mode {
        fn set(path: &Path, mode: u32) -> Self {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
            Self(path.to_path_buf())
        }
    }

    impl Drop for Mode {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        }
    }

    /// Recursively collect every entry's path relative to the anchor from a
    /// `ProbeOutcome::SubtreeProven`. Sorted.
    fn relative_paths(outcome: &ProbeOutcome) -> Vec<String> {
        let ProbeOutcome::SubtreeProven { snapshot, .. } = outcome else {
            panic!("expected SubtreeProven, got {outcome:?}");
        };
        let mut out = Vec::new();
        collect_paths(snapshot, "", &mut out);
        out.sort();
        out
    }

    fn collect_paths(snapshot: &DirSnapshot, prefix: &str, out: &mut Vec<String>) {
        for (name, child) in snapshot.entries() {
            let composed =
                if prefix.is_empty() { name.to_string() } else { format!("{prefix}/{name}") };
            out.push(composed.clone());
            if let ChildEntry::Dir(DirChild::Covered(listing)) = child {
                collect_paths(listing, &composed, out);
            }
        }
    }

    /// Rewrites the file at `relative` below `root` in place, after a walk listed it as `listing`
    /// holds it: its leaf moves and its directory's stamp does not, so a read of that directory shows
    /// the rewrite and a skip of it misses it. The leaf as it stands now.
    fn rewrite_in_place(root: &Path, relative: &str, listing: &DirSnapshot) -> ChildEntry {
        let (holder, held) = listing.entry_at(relative).expect("the listing holds the file");
        let path = root.join(relative);
        std::fs::write(&path, b"rewritten in place").unwrap();
        let rewritten =
            ChildEntry::Leaf(LeafEntry::from_metadata(&std::fs::symlink_metadata(&path).unwrap()));
        let dir = path.parent().expect("the file lies in a directory");
        let stamp = DirMetadata::from_metadata(&std::fs::symlink_metadata(dir).unwrap());
        assert_ne!(held, &rewritten, "the rewrite moves the leaf");
        assert_eq!(stamp, holder.root_metadata(), "and not its directory's stamp");
        rewritten
    }

    /// The entry at `relative`, a path below `listing`.
    fn entry<'a>(listing: &'a DirSnapshot, relative: &str) -> Option<&'a ChildEntry> {
        listing.entry_at(relative).map(|(_, entry)| entry)
    }

    // ---------------------------------------------------------------- probe_anchor_file

    #[test]
    fn probe_anchor_file_returns_leaf_for_regular_file() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("foo.c");
        std::fs::write(&path, b"hello").unwrap();

        let outcome = probe_anchor_file(&path);
        let ProbeOutcome::AnchorOk(leaf) = outcome else {
            panic!("expected AnchorOk, got {outcome:?}");
        };
        assert_eq!(leaf.kind(), EntryKind::File);
        assert_eq!(leaf.stamp().map(Stamp::size), Some(5));
    }

    #[test]
    fn probe_anchor_file_returns_vanished_for_missing_path() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("nope");
        assert!(matches!(probe_anchor_file(&path), ProbeOutcome::Vanished));
    }

    #[test]
    fn probe_anchor_file_returns_vanished_for_directory() {
        let temp_dir = TempDir::new().unwrap();
        assert!(matches!(probe_anchor_file(temp_dir.path()), ProbeOutcome::Vanished));
    }

    #[test]
    fn probe_anchor_file_returns_vanished_for_symlink() {
        let temp_dir = TempDir::new().unwrap();
        let target = temp_dir.path().join("target.c");
        let link = temp_dir.path().join("link");
        std::fs::write(&target, b"x").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        // probe_anchor_file uses lstat — the symlink is the kind it sees, not the target. Symlink ≠
        // regular file ⇒ Vanished.
        assert!(matches!(probe_anchor_file(&link), ProbeOutcome::Vanished));
    }

    // ---------------------------------------------------------------- probe_subtree

    #[test]
    fn probe_subtree_returns_vanished_for_missing_path() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("nope");
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        assert!(matches!(first_walk(&path, &scan_config), ProbeOutcome::Vanished));
    }

    #[test]
    fn probe_subtree_returns_vanished_for_regular_file() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("file.txt");
        std::fs::write(&path, b"x").unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        assert!(matches!(first_walk(&path, &scan_config), ProbeOutcome::Vanished));
    }

    #[test]
    fn probe_subtree_empty_dir_returns_zero_entries() {
        let temp_dir = TempDir::new().unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let (snapshot, _) = proven(first_walk(temp_dir.path(), &scan_config));
        assert!(snapshot.entries().is_empty());
    }

    #[test]
    fn probe_subtree_flat_lists_children() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("a"), b"1").unwrap();
        std::fs::write(temp_dir.path().join("b"), b"2").unwrap();
        std::fs::write(temp_dir.path().join("c"), b"3").unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let paths = relative_paths(&first_walk(temp_dir.path(), &scan_config));
        assert_eq!(paths, vec!["a".to_string(), "b".to_string(), "c".to_string()]);
    }

    #[test]
    fn probe_subtree_recursive_collects_descendants() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join("sub")).unwrap();
        std::fs::write(temp_dir.path().join("sub/file.c"), b"x").unwrap();

        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let paths = relative_paths(&first_walk(temp_dir.path(), &scan_config));
        assert_eq!(paths, vec!["sub".to_string(), "sub/file.c".to_string()]);
    }

    #[test]
    fn probe_subtree_non_recursive_omits_grandchildren() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join("sub")).unwrap();
        std::fs::write(temp_dir.path().join("sub/file.c"), b"x").unwrap();

        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let paths = relative_paths(&first_walk(temp_dir.path(), &scan_config));
        assert_eq!(paths, vec!["sub".to_string()]);
    }

    #[test]
    fn probe_subtree_max_depth_one_excludes_grandchildren() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join("sub")).unwrap();
        std::fs::write(temp_dir.path().join("sub/grand.c"), b"x").unwrap();

        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let paths = relative_paths(&first_walk(temp_dir.path(), &scan_config));
        assert_eq!(paths, vec!["sub".to_string()]);
    }

    #[test]
    fn probe_subtree_max_depth_two_includes_grandchildren() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join("sub")).unwrap();
        std::fs::write(temp_dir.path().join("sub/grand.c"), b"x").unwrap();

        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(2)).build());
        let paths = relative_paths(&first_walk(temp_dir.path(), &scan_config));
        assert_eq!(paths, vec!["sub".to_string(), "sub/grand.c".to_string()]);
    }

    #[test]
    fn probe_subtree_max_depth_three_collects_three_levels() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir_all(temp_dir.path().join("a/b/c")).unwrap();
        std::fs::write(temp_dir.path().join("a/b/c/file.c"), b"x").unwrap();

        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(3)).build());
        let paths = relative_paths(&first_walk(temp_dir.path(), &scan_config));
        // Depth 1: "a"; depth 2: "a/b"; depth 3: "a/b/c". File is at depth 4 — excluded by
        // max_depth=3.
        assert_eq!(paths, vec!["a".to_string(), "a/b".to_string(), "a/b/c".to_string()]);
    }

    #[test]
    fn probe_subtree_exclude_drops_matched_entries() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join("target")).unwrap();
        std::fs::write(temp_dir.path().join("target/foo"), b"x").unwrap();
        std::fs::create_dir(temp_dir.path().join("src")).unwrap();
        std::fs::write(temp_dir.path().join("src/main.c"), b"x").unwrap();

        let exclude = GlobPattern::compile("target/**").unwrap();
        let scan_config = ScanConfig::from(SubtreeScan::builder().exclude(exclude).build());
        let paths = relative_paths(&first_walk(temp_dir.path(), &scan_config));
        // `target/**` matches paths under target (and `target` itself with globset's `**` semantics).
        // `target/foo` is excluded.
        assert!(!paths.iter().any(|s| s.starts_with("target/")));
        assert!(paths.contains(&"src".to_string()));
        assert!(paths.contains(&"src/main.c".to_string()));
    }

    #[test]
    fn probe_subtree_pattern_matches_files_only() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("main.c"), b"x").unwrap();
        std::fs::write(temp_dir.path().join("foo.txt"), b"x").unwrap();
        std::fs::create_dir(temp_dir.path().join("subdir")).unwrap();

        let pattern = GlobPattern::compile("**/*.c").unwrap();
        let scan_config = ScanConfig::from(
            SubtreeScan::builder().pattern(pattern).max_depth(NonZeroU32::new(1)).build(),
        );
        let paths = relative_paths(&first_walk(temp_dir.path(), &scan_config));
        // .c files: in. .txt: out. Subdirs: in (Dir bypass).
        assert!(paths.contains(&"main.c".to_string()));
        assert!(!paths.contains(&"foo.txt".to_string()));
        assert!(paths.contains(&"subdir".to_string()));
    }

    #[test]
    fn probe_subtree_pattern_recursive_matches_nested_files() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join("src")).unwrap();
        std::fs::write(temp_dir.path().join("src/main.c"), b"x").unwrap();
        std::fs::write(temp_dir.path().join("src/foo.txt"), b"x").unwrap();

        let pattern = GlobPattern::compile("**/*.c").unwrap();
        let scan_config = ScanConfig::from(SubtreeScan::builder().pattern(pattern).build());
        let paths = relative_paths(&first_walk(temp_dir.path(), &scan_config));
        assert!(paths.contains(&"src".to_string()));
        assert!(paths.contains(&"src/main.c".to_string()));
        assert!(!paths.iter().any(|s| s.contains("foo.txt")));
    }

    #[test]
    fn probe_subtree_hidden_false_skips_dotfiles() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join(".git")).unwrap();
        std::fs::write(temp_dir.path().join(".git/HEAD"), b"x").unwrap();
        std::fs::write(temp_dir.path().join("main.c"), b"x").unwrap();

        let scan_config = ScanConfig::from(SubtreeScan::builder().hidden(false).build());
        let paths = relative_paths(&first_walk(temp_dir.path(), &scan_config));
        assert_eq!(paths, vec!["main.c".to_string()]);
    }

    #[test]
    fn probe_subtree_hidden_true_includes_dotfiles() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join(".git")).unwrap();
        std::fs::write(temp_dir.path().join(".git/HEAD"), b"x").unwrap();
        std::fs::write(temp_dir.path().join("main.c"), b"x").unwrap();

        let scan_config = ScanConfig::from(SubtreeScan::builder().hidden(true).build());
        let paths = relative_paths(&first_walk(temp_dir.path(), &scan_config));
        assert!(paths.contains(&".git".to_string()));
        assert!(paths.contains(&".git/HEAD".to_string()));
        assert!(paths.contains(&"main.c".to_string()));
    }

    #[test]
    fn probe_subtree_does_not_descend_symlinks() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join("target")).unwrap();
        std::fs::write(temp_dir.path().join("target/file.c"), b"x").unwrap();
        std::os::unix::fs::symlink(temp_dir.path().join("target"), temp_dir.path().join("link"))
            .unwrap();

        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let paths = relative_paths(&first_walk(temp_dir.path(), &scan_config));
        // `link` is a symlink: emitted as Symlink entry but not descended through. `target` is a
        // real dir: emitted and descended.
        assert!(paths.contains(&"link".to_string()));
        assert!(paths.contains(&"target".to_string()));
        assert!(paths.contains(&"target/file.c".to_string()));
        // Critically: no `link/file.c` (would prove symlink traversal).
        assert!(!paths.iter().any(|s| s.starts_with("link/")));
    }

    #[test]
    fn probe_subtree_emits_symlink_entry_kind() {
        let temp_dir = TempDir::new().unwrap();
        let target = temp_dir.path().join("target.c");
        std::fs::write(&target, b"x").unwrap();
        std::os::unix::fs::symlink(&target, temp_dir.path().join("link")).unwrap();

        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let (snapshot, _) = proven(first_walk(temp_dir.path(), &scan_config));
        let link_entry = snapshot.entries().get("link").expect("link entry");
        let ChildEntry::Leaf(leaf) = link_entry else {
            panic!("symlink emits as Leaf");
        };
        assert_eq!(leaf.kind(), EntryKind::Symlink);
    }

    /// A symlink is a non-directory to the kinded gate, so `pattern` applies to it exactly as to a
    /// regular file. Pins the `accepts_kinded` agreement the walker and `covers` share:
    /// `ResourceKind` folds symlinks to `File`, so the walker's `!is_dir` and the predicate's `kind
    /// != Dir` mean the same thing — a non-matching symlink drops, a matching one stays.
    #[test]
    fn probe_subtree_pattern_applies_to_symlinks() {
        let temp_dir = TempDir::new().unwrap();
        let target = temp_dir.path().join("target.c");
        std::fs::write(&target, b"x").unwrap();
        std::os::unix::fs::symlink(&target, temp_dir.path().join("link.c")).unwrap();
        std::os::unix::fs::symlink(&target, temp_dir.path().join("link.log")).unwrap();

        let scan_config = ScanConfig::from(
            SubtreeScan::builder()
                .pattern(GlobPattern::compile("*.c").unwrap())
                .max_depth(NonZeroU32::new(1))
                .build(),
        );
        let (snapshot, _) = proven(first_walk(temp_dir.path(), &scan_config));
        assert!(
            !snapshot.entries().contains_key("link.log"),
            "non-matching symlink is pattern-dropped like any file",
        );
        let ChildEntry::Leaf(leaf) =
            snapshot.entries().get("link.c").expect("matching symlink stays")
        else {
            panic!("symlink emits as Leaf");
        };
        assert_eq!(leaf.kind(), EntryKind::Symlink);
    }

    // ---------------------------------------------------------------- static Uncovered emission
    //
    // `DirChild::Uncovered(fs_id)` is what the shape's recursion edge emits for a directory it does
    // not enter: `!recursive`, beyond `max_depth`, or on another device. The tests below pin the
    // first two; a mount cannot be built portably (see `walk.rs`'s inline pin of the device gate).

    #[test]
    fn probe_subtree_recursive_false_emits_uncovered_at_depth_one_dir_child() {
        // With `recursive=false`, the walker enumerates the anchor's direct children but does not
        // descend into any depth-1 directory. Each depth-1 directory dirent is stored as
        // `DirChild::Uncovered` — the walker knows it's a directory but its config refuses the
        // recursion.
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join("sub")).unwrap();
        std::fs::write(temp_dir.path().join("sub/inside.c"), b"x").unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let (snapshot, _) = proven(first_walk(temp_dir.path(), &scan_config));
        let ChildEntry::Dir(dir_child) = snapshot.entries().get("sub").expect("sub entry") else {
            panic!("sub must be a Dir entry");
        };
        assert!(
            matches!(dir_child, DirChild::Uncovered(_)),
            "recursive=false must emit DirChild::Uncovered for the depth-1 \
             dir, got {dir_child:?}",
        );
    }

    #[test]
    fn probe_subtree_max_depth_emits_uncovered_at_boundary() {
        // `max_depth=2` lets the depth=0 frame recurse into `a` (depth 1) because `0+1 < 2` is true;
        // inside `a` (now at depth 1), the gate `1+1 < 2` is false, so `b` is stored as
        // `DirChild::Uncovered`. Pins the `max_depth` arm at the boundary; cross-checks the gate's
        // "depth+1" half-open semantic.
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir_all(temp_dir.path().join("a/b")).unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(2)).build());
        let (snapshot, _) = proven(first_walk(temp_dir.path(), &scan_config));
        let listing_a = snapshot
            .find_covered_dir("a")
            .expect("a must be Covered — its depth-1 gate `0+1 < 2` is true");
        let ChildEntry::Dir(dir_child) = listing_a.entries().get("b").expect("b entry") else {
            panic!("b must be a Dir entry");
        };
        assert!(
            matches!(dir_child, DirChild::Uncovered(_)),
            "max_depth=2 must emit DirChild::Uncovered at the depth-2 \
             boundary (gate `depth+1 < max_depth` fails for depth=1), \
             got {dir_child:?}",
        );
    }

    // ---------------------------------------------------------------- mtime-skip
    //
    // The mtime-skip path: equal `(mtime, inode, device)` between `prior.root_metadata()` and the
    // freshly `lstat`ed directory ⇒ return `Arc::clone(prior)`. These tests pin the exact-match
    // success case and each defeat case.

    #[test]
    fn mtime_skip_stands_on_the_listing_when_root_metadata_matches() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("a.c"), b"x").unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let (prior, _) = proven(first_walk(temp_dir.path(), &scan_config));
        rewrite_in_place(temp_dir.path(), "a.c", &prior);
        let second = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&prior),
            &chain_elsewhere(),
        );
        let (snapshot, _) = proven(second);
        assert_eq!(
            entry(&snapshot, "a.c"),
            entry(&prior, "a.c"),
            "mtime-skip stands on the listing"
        );
    }

    #[test]
    fn mtime_skip_does_not_match_when_mtime_differs() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("a.c"), b"x").unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let (prior, _) = proven(first_walk(temp_dir.path(), &scan_config));
        // Forge a prior with a different mtime; walker enumerates fresh.
        let forged = Arc::new(DirSnapshot::new(
            DirMetadata::synthetic(std::time::UNIX_EPOCH, prior.root_metadata().fs_id()),
            prior.captured_with(),
            prior.entries().clone(),
        ));
        let result = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&forged),
            &chain_elsewhere(),
        );
        let (snapshot, _) = proven(result);
        assert_eq!(snapshot.entries(), forged.entries(), "the read finds what the listing holds");
        assert_eq!(
            snapshot.root_metadata(),
            prior.root_metadata(),
            "and answers it under the stamp it took"
        );
    }

    #[test]
    fn mtime_skip_does_not_match_when_inode_differs() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("a.c"), b"x").unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let (prior, _) = proven(first_walk(temp_dir.path(), &scan_config));
        let forged = Arc::new(DirSnapshot::new(
            DirMetadata::synthetic(
                prior.root_metadata().mtime(),
                FsIdentity::synthetic(
                    prior.root_metadata().fs_id().inode().wrapping_add(1),
                    prior.root_metadata().fs_id().device(),
                ),
            ),
            prior.captured_with(),
            prior.entries().clone(),
        ));
        let result = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&forged),
            &chain_elsewhere(),
        );
        let (snapshot, _) = proven(result);
        assert!(!Arc::ptr_eq(&forged, &snapshot));
    }

    #[test]
    fn mtime_skip_does_not_match_when_device_differs() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("a.c"), b"x").unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let (prior, _) = proven(first_walk(temp_dir.path(), &scan_config));
        let forged = Arc::new(DirSnapshot::new(
            DirMetadata::synthetic(
                prior.root_metadata().mtime(),
                FsIdentity::synthetic(
                    prior.root_metadata().fs_id().inode(),
                    prior.root_metadata().fs_id().device().wrapping_add(1),
                ),
            ),
            prior.captured_with(),
            prior.entries().clone(),
        ));
        let result = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&forged),
            &chain_elsewhere(),
        );
        let (snapshot, _) = proven(result);
        assert!(!Arc::ptr_eq(&forged, &snapshot));
    }

    // ---------------------------------------------------------------- obligation chains

    #[test]
    fn chains_with_path_in_set_refuses_skip() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("a.c"), b"x").unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let (prior, _) = proven(first_walk(temp_dir.path(), &scan_config));
        let rewritten = rewrite_in_place(temp_dir.path(), "a.c", &prior);
        // Chains = {target_path} — refuse the skip even though mtime matches.
        let obligation = chain(temp_dir.path());
        let second = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&prior),
            &obligation,
        );
        let (snapshot, _) = proven(second);
        assert_eq!(
            entry(&snapshot, "a.c"),
            Some(&rewritten),
            "an obligation chain on the target path should defeat mtime-skip"
        );
    }

    #[test]
    fn chains_with_descendant_in_set_refuses_skip_at_target() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join("sub")).unwrap();
        std::fs::write(temp_dir.path().join("sub/file.c"), b"x").unwrap();
        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let (prior, _) = proven(first_walk(temp_dir.path(), &scan_config));
        let rewritten = rewrite_in_place(temp_dir.path(), "sub/file.c", &prior);
        // Chains = {tmp/sub/file.c}: descendant; root must enumerate so we can recurse into `sub`.
        let obligation = chain(&temp_dir.path().join("sub").join("file.c"));
        let second = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&prior),
            &obligation,
        );
        let (snapshot, _) = proven(second);
        assert_eq!(entry(&snapshot, "sub/file.c"), Some(&rewritten));
    }

    #[test]
    fn an_entry_removed_under_a_stamp_put_back_is_absent() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("kept.c"), b"x").unwrap();
        std::fs::write(temp_dir.path().join("removed.c"), b"x").unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let (prior, _) = proven(first_walk(temp_dir.path(), &scan_config));
        // The stamp put back stands for a removal no stamp shows: one racing the read, after the
        // stamp the read took, or one inside a coarse volume's granule.
        std::fs::remove_file(temp_dir.path().join("removed.c")).unwrap();
        std::fs::File::open(temp_dir.path())
            .unwrap()
            .set_modified(prior.root_metadata().mtime())
            .unwrap();
        let stamp =
            DirMetadata::from_metadata(&std::fs::symlink_metadata(temp_dir.path()).unwrap());
        assert_eq!(stamp, prior.root_metadata(), "the stamp is put back");
        // Chains = {tmp/removed.c}: the burst its removal opened.
        let obligation = chain(&temp_dir.path().join("removed.c"));
        let second = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&prior),
            &obligation,
        );
        let (snapshot, _) = proven(second);
        let names: Vec<&str> = snapshot.entries().keys().map(CompactString::as_str).collect();
        assert_eq!(names, ["kept.c"], "a read lists the level whole, whatever its stamp says");
    }

    #[test]
    fn an_entry_renamed_under_a_stamp_put_back_is_listed_under_its_new_name() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("old.c"), b"x").unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let (prior, _) = proven(first_walk(temp_dir.path(), &scan_config));
        // As the removal's stamp, for a rename no stamp shows. It moves nothing of its leaf either:
        // the read finds as many entries as the listing holds, each equal to the one in its place.
        std::fs::rename(temp_dir.path().join("old.c"), temp_dir.path().join("new.c")).unwrap();
        std::fs::File::open(temp_dir.path())
            .unwrap()
            .set_modified(prior.root_metadata().mtime())
            .unwrap();
        let stamp =
            DirMetadata::from_metadata(&std::fs::symlink_metadata(temp_dir.path()).unwrap());
        assert_eq!(stamp, prior.root_metadata(), "the stamp is put back");
        // Chains = {tmp/old.c}: the burst its rename opened.
        let obligation = chain(&temp_dir.path().join("old.c"));
        let second = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&prior),
            &obligation,
        );
        let (snapshot, _) = proven(second);
        assert_eq!(entry(&snapshot, "new.c"), entry(&prior, "old.c"), "the rename moves no leaf");
        let names: Vec<&str> = snapshot.entries().keys().map(CompactString::as_str).collect();
        assert_eq!(names, ["new.c"], "a read lists each entry under the name it has");
    }

    #[test]
    fn chains_propagate_through_recursion_to_descendant() {
        // Chains = {target/dir_a/dir_b}: target enumerates → dir_a enumerates → dir_b enumerates.
        // sibling dir_c (mtime-stable) is mtime-skipped during the recursion, since no chain path
        // is at-or-under dir_c.
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir_all(temp_dir.path().join("dir_a/dir_b")).unwrap();
        std::fs::create_dir(temp_dir.path().join("dir_c")).unwrap();
        std::fs::write(temp_dir.path().join("dir_c/x.c"), b"x").unwrap();
        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let (prior, _) = proven(first_walk(temp_dir.path(), &scan_config));
        rewrite_in_place(temp_dir.path(), "dir_c/x.c", &prior);
        let obligation = chain(&temp_dir.path().join("dir_a").join("dir_b"));
        let second = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&prior),
            &obligation,
        );
        let (top, _) = proven(second);
        assert_eq!(
            entry(&top, "dir_c/x.c"),
            entry(&prior, "dir_c/x.c"),
            "the recursion stands on dir_c's prior listing",
        );
    }

    // ---------------------------------------------------------------- the earlier listing itself

    /// A walk that reads every level and finds each as its earlier listing holds it answers with
    /// that listing, at every depth: the commit is handed nothing to compare, rebuild or free.
    #[test]
    fn a_tree_read_and_found_as_its_earlier_listing_holds_it_is_that_listing() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join("sub")).unwrap();
        std::fs::write(temp_dir.path().join("sub/file.c"), b"x").unwrap();
        std::fs::write(temp_dir.path().join("a.c"), b"x").unwrap();
        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let (prior, _) = proven(first_walk(temp_dir.path(), &scan_config));
        let second = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&prior),
            &ProofObligation::WholeSubtree,
        );
        let (again, _) = proven(second);
        assert!(Arc::ptr_eq(&prior, &again));
    }

    // ---------------------------------------------------------------- leaf-hash cache transfer
    //
    // When mtime-skip fails for a directory but a child leaf is observably unchanged, the walker
    // constructs the fresh leaf via `LeafEntry::from_metadata_or_inherit`, which answers the prior
    // leaf itself where the fresh `lstat` reads what it holds. Under eager construction that leaf's
    // hash is byte-equal to what fresh computation would produce (both are pure functions of the
    // fields), so the inheritance is unobservable at the hash level; these tests pin the integration
    // shape and the gate's negative arm — a prior whose fields disagree must NOT leak its hash into
    // the freshly-stat'd output.

    /// Forge a prior whose `a.c` entry has the contents `leaf_override` (defaulting to the disk
    /// file's own leaf). `root_metadata`'s mtime is set to `UNIX_EPOCH` to defeat the walker's
    /// top-level mtime-skip, forcing the per-child cache-transfer path to run.
    fn prior_at_unix_epoch(
        real: &Arc<DirSnapshot>, leaf_override: Option<LeafEntry>,
    ) -> Arc<DirSnapshot> {
        let real_leaf = match real.entries().get("a.c").expect("fixture has a.c") {
            ChildEntry::Leaf(l) => l.clone(),
            ChildEntry::Dir(_) => panic!("a.c expected to be a leaf"),
        };
        let overlay = leaf_override.unwrap_or(real_leaf);
        let mut entries = real.entries().clone();
        entries.insert(CompactString::new("a.c"), ChildEntry::Leaf(overlay));
        Arc::new(DirSnapshot::new(
            DirMetadata::synthetic(std::time::UNIX_EPOCH, real.root_metadata().fs_id()),
            real.captured_with(),
            entries,
        ))
    }

    #[test]
    fn cache_transfer_matches_prior_hash_on_identity_match() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("a.c"), b"hello").unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let (real, _) = proven(first_walk(temp_dir.path(), &scan_config));
        let prior_leaf_hash = match real.entries().get("a.c").unwrap() {
            ChildEntry::Leaf(l) => l.leaf_hash(),
            ChildEntry::Dir(_) => panic!(),
        };

        let prior = prior_at_unix_epoch(&real, None);
        let result = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&prior),
            &chain_elsewhere(),
        );
        let (snapshot, _) = proven(result);
        let fresh = match snapshot.entries().get("a.c").unwrap() {
            ChildEntry::Leaf(l) => l,
            ChildEntry::Dir(_) => panic!(),
        };
        assert_eq!(
            fresh.leaf_hash(),
            prior_leaf_hash,
            "identity-matching prior must yield the same leaf_hash",
        );
    }

    #[test]
    fn cache_transfer_skipped_when_leaf_identity_changes() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("a.c"), b"hello").unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let (real, _) = proven(first_walk(temp_dir.path(), &scan_config));
        let real_leaf = match real.entries().get("a.c").unwrap() {
            ChildEntry::Leaf(l) => l.clone(),
            ChildEntry::Dir(_) => panic!(),
        };
        // Forge an identity-mismatched override (size differs by 1). The prior's hash differs from
        // the canonical hash of the disk's fields; the walker must NOT inherit the prior's stale
        // hash — the freshly-stat'd leaf must report its true (real-fields) hash, equal to
        // `real_leaf.leaf_hash()` and unequal to the mismatched prior's hash.
        let stamp = real_leaf.stamp().expect("a.c is a regular file");
        let mismatch = LeafEntry::synthetic(
            real_leaf.kind(),
            stamp.size().wrapping_add(1),
            stamp.mtime(),
            real_leaf.fs_id(),
        );
        let mismatch_hash = mismatch.leaf_hash();
        let prior = prior_at_unix_epoch(&real, Some(mismatch));

        let result = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&prior),
            &chain_elsewhere(),
        );
        let (snapshot, _) = proven(result);
        let fresh = match snapshot.entries().get("a.c").unwrap() {
            ChildEntry::Leaf(l) => l,
            ChildEntry::Dir(_) => panic!(),
        };
        assert_eq!(
            fresh.leaf_hash(),
            real_leaf.leaf_hash(),
            "fresh leaf must reflect the disk's real fields",
        );
        assert_ne!(
            fresh.leaf_hash(),
            mismatch_hash,
            "identity mismatch must defeat cache inheritance"
        );
    }

    #[test]
    fn cache_transfer_threads_through_recursion() {
        // Bumping both root and sub mtimes forces enumeration at every level; the deep leaf still
        // has the right hash via the threaded prior subtree.
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join("sub")).unwrap();
        std::fs::write(temp_dir.path().join("sub/file.c"), b"hello").unwrap();
        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let (real, _) = proven(first_walk(temp_dir.path(), &scan_config));
        let real_sub = Arc::clone(real.find_covered_dir("sub").unwrap());
        let prior_leaf_hash = match real_sub.entries().get("file.c").unwrap() {
            ChildEntry::Leaf(l) => l.leaf_hash(),
            ChildEntry::Dir(_) => panic!(),
        };

        let prior_sub = Arc::new(DirSnapshot::new(
            DirMetadata::synthetic(std::time::UNIX_EPOCH, real_sub.root_metadata().fs_id()),
            real_sub.captured_with(),
            real_sub.entries().clone(),
        ));
        let mut root_entries = real.entries().clone();
        root_entries.insert(
            CompactString::new("sub"),
            ChildEntry::Dir(DirChild::Covered(Arc::clone(&prior_sub))),
        );
        let prior = Arc::new(DirSnapshot::new(
            DirMetadata::synthetic(std::time::UNIX_EPOCH, real.root_metadata().fs_id()),
            real.captured_with(),
            root_entries,
        ));

        let result = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&prior),
            &chain_elsewhere(),
        );
        let (top, _) = proven(result);
        let new_sub = top.find_covered_dir("sub").unwrap().as_ref();
        let fresh = match new_sub.entries().get("file.c").unwrap() {
            ChildEntry::Leaf(l) => l,
            ChildEntry::Dir(_) => panic!(),
        };
        assert_eq!(fresh.leaf_hash(), prior_leaf_hash, "deep leaf hash must match prior");
    }

    // ---------------------------------------------------------------- DirSnapshot construction

    #[test]
    fn dir_snapshot_root_metadata_carries_lstat_triple() {
        use std::os::unix::fs::MetadataExt;
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("a.c"), b"x").unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let raw = std::fs::symlink_metadata(temp_dir.path()).unwrap();
        let (snapshot, _) = proven(first_walk(temp_dir.path(), &scan_config));
        assert_eq!(snapshot.root_metadata().fs_id().inode(), raw.ino());
        assert_eq!(snapshot.root_metadata().fs_id().device(), raw.dev());
    }

    #[test]
    fn dir_snapshot_captured_with_carries_request_value() {
        const STAMP: u64 = 0xCAFE_BABE_DEAD_BEEF;
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("a.c"), b"x").unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let result = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            STAMP,
            None,
            &chain_elsewhere(),
        );
        let (snapshot, _) = proven(result);
        assert_eq!(snapshot.captured_with(), STAMP);
    }

    #[test]
    fn dir_snapshot_uncovered_branches_have_subtree_none() {
        // max_depth=1 + grandchild dir → the depth-1 dir's subtree is None.
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join("sub")).unwrap();
        std::fs::create_dir(temp_dir.path().join("sub/inner")).unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let (snapshot, _) = proven(first_walk(temp_dir.path(), &scan_config));
        match snapshot.entries().get("sub").unwrap() {
            ChildEntry::Dir(dir_child) => {
                assert!(
                    matches!(dir_child, DirChild::Uncovered(_)),
                    "depth-1 dir uncovered (max_depth=1) ⇒ DirChild::Uncovered"
                );
            }
            ChildEntry::Leaf(_) => panic!(),
        }
    }

    #[test]
    fn dir_snapshot_pattern_filtered_files_absent() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("main.c"), b"x").unwrap();
        std::fs::write(temp_dir.path().join("foo.txt"), b"x").unwrap();
        let scan_config = ScanConfig::from(
            SubtreeScan::builder()
                .pattern(GlobPattern::compile("**/*.c").unwrap())
                .max_depth(NonZeroU32::new(1))
                .build(),
        );
        let (snapshot, _) = proven(first_walk(temp_dir.path(), &scan_config));
        assert!(snapshot.entries().contains_key("main.c"));
        assert!(!snapshot.entries().contains_key("foo.txt"));
    }

    #[test]
    fn dir_snapshot_excluded_paths_absent() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join("target")).unwrap();
        std::fs::write(temp_dir.path().join("target/foo"), b"x").unwrap();
        std::fs::write(temp_dir.path().join("main.c"), b"x").unwrap();
        let scan_config = ScanConfig::from(
            SubtreeScan::builder().exclude(GlobPattern::compile("target/**").unwrap()).build(),
        );
        let (snapshot, _) = proven(first_walk(temp_dir.path(), &scan_config));
        assert!(snapshot.entries().contains_key("main.c"));
        // `target/foo` excluded; `target` itself depends on glob semantics — `target/**` matches
        // paths under target, so `target` itself is in (the prober binary's `recursive` tests pin
        // the same).
        let target_present = snapshot.entries().contains_key("target");
        let target_uncovered = match snapshot.entries().get("target") {
            Some(ChildEntry::Dir(DirChild::Covered(s))) => s.entries().is_empty(),
            Some(ChildEntry::Dir(DirChild::Uncovered(_))) => true,
            _ => true,
        };
        assert!(
            !target_present || target_uncovered,
            "target's subtree (if present) must be empty post-exclude"
        );
    }

    // ---------------------------------------------------------------- determinism

    #[test]
    fn entries_are_lex_sorted_by_btreemap() {
        // BTreeMap iterates lex-by-key by construction; verify the walker produces a map whose keys'
        // iteration order is lex.
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("zeta"), b"x").unwrap();
        std::fs::write(temp_dir.path().join("alpha"), b"x").unwrap();
        std::fs::write(temp_dir.path().join("mu"), b"x").unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let (snapshot, _) = proven(first_walk(temp_dir.path(), &scan_config));
        let names: Vec<&str> =
            snapshot.entries().keys().map(compact_str::CompactString::as_str).collect();
        assert_eq!(names, vec!["alpha", "mu", "zeta"]);
    }

    #[test]
    fn dir_hash_recursive_is_deterministic_across_two_probes_on_stable_fs() {
        // Two probes against a static fs (no writes between) should produce identical dir_hash
        // values; mtime/inode/device are stable, entries identical.
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join("sub")).unwrap();
        std::fs::write(temp_dir.path().join("sub/file.c"), b"x").unwrap();
        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let (snapshot1, _) = proven(first_walk(temp_dir.path(), &scan_config));
        let (snapshot2, _) = proven(first_walk(temp_dir.path(), &scan_config));
        assert_eq!(snapshot1.dir_hash(), snapshot2.dir_hash());
    }

    // ---------------------------------------------------------------- anchor scope basis
    //
    // `ProbeRequest::Subtree` carries the Profile anchor distinct from the recursion-root
    // `target_path`. The walk's frame starts at its root's place under the anchor, so every dirent's
    // `relative` (hence its depth) is measured from the anchor, and `exclude` / `pattern` /
    // `max_depth` / `recursive` resolve against the same origin the engine's `covers` uses even when
    // a burst roots the walk at its chains' common ancestor below the anchor. These pins drive
    // `target` strictly below `anchor`, where measuring `relative` from the walk root instead of
    // the anchor would diverge from `covers`: a false `Authoritative` for path-shaped filters
    // (`exclude` / `pattern`), over-inclusion for depth-shaped ones (`max_depth` / `recursive`).

    /// `<temp_dir>/sub/secret/a` under a recursive `exclude=["secret/**"]` config, plus the
    /// obligation chain through the nested leaf. The recursion root is `<temp_dir>/sub`; the *true*
    /// anchor is `<temp_dir>`. Shared by the keeps-it (true anchor) and drops-it (anchor set to the
    /// LCA) pins — they differ only in the `anchor_path` argument to `probe_subtree`.
    fn nested_secret_fixture(temp_dir: &TempDir) -> (PathBuf, ScanConfig, ProofObligation) {
        let target = temp_dir.path().join("sub");
        std::fs::create_dir_all(target.join("secret")).unwrap();
        std::fs::write(target.join("secret/a"), b"x").unwrap();
        let scan_config = ScanConfig::from(
            SubtreeScan::builder().exclude(GlobPattern::compile("secret/**").unwrap()).build(),
        );
        let obligation = chain(&target.join("secret/a"));
        (target, scan_config, obligation)
    }

    #[test]
    fn anchor_relative_glob_keeps_deep_nested_match() {
        // anchor = <temp_dir>, recursion root = <temp_dir>/sub. The leaf's anchor-rel path is
        // `sub/secret/a`, which the start-anchored `secret/**` does NOT match — so it stays in scope.
        // Measuring `relative` from the LCA would yield `secret/a`, drop it, and certify
        // `Authoritative` over a region never observed. Chain-through + `Authoritative` proves the
        // on-chain leaf was observed, not filtered.
        let temp_dir = TempDir::new().unwrap();
        let (target, scan_config, obligation) = nested_secret_fixture(&temp_dir);
        let outcome = probe_subtree(&target, temp_dir.path(), &scan_config, 0, None, &obligation);
        let (snapshot, authority) = proven(outcome);
        let mut paths = Vec::new();
        collect_paths(&snapshot, "", &mut paths);
        assert!(
            paths.iter().any(|s| s == "secret/a"),
            "anchor-rel `sub/secret/a` is not matched by `secret/**`; the deep \
             leaf stays in scope; got {paths:?}",
        );
        assert_eq!(
            authority,
            ProofAuthority::Authoritative,
            "the on-chain leaf was observed, not filtered",
        );
    }

    #[test]
    fn depth_is_anchor_relative_when_rooted_below_anchor() {
        // The depth-shaped scope axis. Non-recursive, anchor = <temp_dir>; the lone dirty resource
        // is the depth-1 sub*directory* <temp_dir>/d, so the recursion root is <temp_dir>/d, below
        // the anchor. The file <temp_dir>/d/file is anchor-rel `d/file`, depth 2 → excluded by
        // `depth > 1 && !recursive`. Rooting the walk at <temp_dir>/d does not relax that: every
        // dirent's depth is the frame's, counted from the anchor, not walk-root-relative (an
        // LCA-relative depth of 1 would wrongly admit it). One pin covers the whole axis:
        // `accepts_structural` and `should_recurse` both read that one depth, so the `max_depth`
        // gate re-bases identically.
        let temp_dir = TempDir::new().unwrap();
        let target = temp_dir.path().join("d");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("file"), b"x").unwrap();
        let scan_config =
            ScanConfig::from(SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        let outcome =
            probe_subtree(&target, temp_dir.path(), &scan_config, 0, None, &chain_elsewhere());
        let paths = relative_paths(&outcome);
        assert!(
            paths.is_empty(),
            "the depth-2 grandchild (anchor-rel `d/file`) is out of scope for a \
             non-recursive watch even though the walk roots at the subdir; got {paths:?}",
        );
    }

    /// The engine's stale root is the empty path, beside an anchor that may still stand: it is gone
    /// before the walk measures it from that anchor.
    #[test]
    fn a_root_that_is_gone_is_vanished_whatever_its_anchor() {
        let temp_dir = TempDir::new().unwrap();
        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let outcome = probe_subtree(
            Path::new(""),
            temp_dir.path(),
            &scan_config,
            0,
            None,
            &chain_elsewhere(),
        );
        assert!(matches!(outcome, ProbeOutcome::Vanished), "got {outcome:?}");
    }

    /// The engine roots every walk at or under its anchor, so a root elsewhere is the walk's own
    /// scope broken: it faults before anything is read or left unread.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "a walk rooted outside its anchor")]
    fn a_walk_rooted_outside_its_anchor_faults_before_it_stands_on_a_listing() {
        let temp_dir = TempDir::new().unwrap();
        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let (prior, _) = proven(first_walk(temp_dir.path(), &scan_config));
        let anchor = temp_dir.path().join("anchor");
        // Called directly, not through the pool, whose `catch_unwind` would turn the panic into
        // `Failed`.
        let _ = probe_subtree(
            temp_dir.path(),
            &anchor,
            &scan_config,
            0,
            Some(&prior),
            &chain_elsewhere(),
        );
    }

    // ---------------------------------------------------------------- on-chain filter-drop tripwire
    //
    // The engine chains only a path `covers` admits, and the walker's structural gate measures the
    // same predicate from the same anchor basis, so the gate dropping a dirent on an obligation chain
    // is a scope regression — a walker fault, not a refusal by the filesystem. Feeding the
    // nested-secret fixture with `anchor_path == target` sets the basis to the LCA instead of the
    // true anchor, so the start-anchored `secret/**` matches the LCA-relative `secret/a` and drops
    // the on-chain leaf at the exclude gate. The kinded gate carries no such tripwire (its drop is
    // a legitimate atomic-replace identity change) —
    // `on_chain_kinded_drop_omits_and_stays_authoritative` pins that distinction.

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "scope regression")]
    fn on_chain_filter_drop_trips_debug_assert() {
        let temp_dir = TempDir::new().unwrap();
        let (target, scan_config, obligation) = nested_secret_fixture(&temp_dir);
        // Called directly, not through the pool, whose `catch_unwind` would turn the panic into
        // `Failed`.
        let _ = probe_subtree(&target, &target, &scan_config, 0, None, &obligation);
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn on_chain_filter_drop_stops_the_walk_in_release() {
        let tmp = TempDir::new().unwrap();
        let (target, cfg, obligation) = nested_secret_fixture(&tmp);
        let outcome = probe_subtree(&target, &target, &cfg, 0, None, &obligation);
        assert!(
            matches!(outcome, ProbeOutcome::Failed(ProbeFailure::Denied { errno: libc::EIO })),
            "a walker fault answers as a worker panic does; got {outcome:?}",
        );
    }

    // The kinded gate carries no on-chain tripwire — kind is time-varying. The structural gate above
    // reads only name + depth against frozen config, so an on-chain drop there is a real basis
    // desync; `accepts_kinded` reads the dirent's *current* kind, which an atomic replace can flip
    // between the event that chained the path and this probe. A path chained while it was a Dir,
    // swapped for a same-named pattern-failing file before the probe, is dropped at the kinded gate
    // — observed-absent -from-scope, not a regression. The walker omits it and stays `Authoritative`;
    // the omission hash-differs from a baseline holding the prior Dir, so the change fires through
    // the diff path rather than wedging the obligation in `Undischarged`.

    #[test]
    fn on_chain_kinded_drop_omits_and_stays_authoritative() {
        let temp_dir = TempDir::new().unwrap();
        // A regular file where the engine had chained a Dir of the same name. Under `pattern = *.log`
        // a non-`.log` file fails the kinded gate, while the structural gate (recursive, no
        // exclude/hidden/depth bound) admits it — so the drop lands on the kinded gate alone, the
        // path the previous two tests cannot reach.
        std::fs::write(temp_dir.path().join("build"), b"").unwrap();
        let scan_config = ScanConfig::from(
            SubtreeScan::builder().pattern(GlobPattern::compile("*.log").unwrap()).build(),
        );
        let obligation = chain(&temp_dir.path().join("build"));
        let outcome =
            probe_subtree(temp_dir.path(), temp_dir.path(), &scan_config, 0, None, &obligation);

        let (snapshot, authority) = proven(outcome);
        assert!(
            snapshot.entries().is_empty(),
            "the pattern-failing file is out of scope and omitted; got {:?}",
            snapshot.entries().keys().collect::<Vec<_>>(),
        );
        assert_eq!(
            authority,
            ProofAuthority::Authoritative,
            "a kinded-gate drop is out of scope, not a refusal — the change fires through the diff \
             path; got {authority:?}",
        );
    }

    // ---------------------------------------------------------------- non-UTF-8 filename omission
    //
    // A non-UTF-8 dirent name is permanently unaddressable: snapshot keys (`CompactString`),
    // obligation chains, config patterns and attach paths are all UTF-8, so no `Sub` can ever name
    // the entry or anything beneath it. The walk leaves it out as out of scope and keeps the level
    // whole; denying the level instead would wedge every proof over its directory. Its churn lands
    // on the parent's resource, the blindspot an excluded file has. Linux-only: APFS rejects
    // non-UTF-8 names at creation (EILSEQ).

    /// Create a file whose basename is deliberately not valid UTF-8 and return its path. The `0xFF`
    /// byte never appears in a UTF-8 sequence, so `OsStr::to_str` returns `None` — modelling a real
    /// on-disk filename the UTF-8-keyed identity model (snapshot keys, chains, patterns, attach
    /// paths) cannot address. `Path::join` on a byte-built `OsStr` is faithful: no lossy round-trip
    /// through `str`.
    #[cfg(target_os = "linux")]
    fn write_non_utf8_file(dir: &Path) -> PathBuf {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let path = dir.join(OsStr::from_bytes(b"bad\xffname.log"));
        std::fs::write(&path, b"x").expect("Linux accepts non-UTF-8 filenames");
        path
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn non_utf8_filename_omitted_under_whole_subtree_stays_authoritative() {
        // A whole-subtree walk reads every level, so one unaddressable name denying its level would
        // keep the Profile from ever pinning; the level stays whole and its addressable sibling is
        // listed.
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("normal.log"), b"x").unwrap();
        write_non_utf8_file(temp_dir.path());

        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let outcome = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            None,
            &ProofObligation::WholeSubtree,
        );
        let (snapshot, authority) = proven(outcome);
        assert_eq!(
            authority,
            ProofAuthority::Authoritative,
            "a permanently-unaddressable name is out of scope, not a refusal; got {authority:?}",
        );
        assert_eq!(
            snapshot.entries().len(),
            1,
            "only the addressable sibling is keyed; the non-UTF-8 entry is omitted; got {:?}",
            snapshot.entries().keys().collect::<Vec<_>>(),
        );
        assert!(
            snapshot.entries().contains_key("normal.log"),
            "the addressable sibling is observed normally",
        );
    }

    // ---------------------------------------------------------------- a directory it cannot read
    //
    // A level that cannot be read whole is denied as one. Its earlier listing, matched by name and
    // identity, stands in for it, or `DirChild::Denied` does; the certificate names it when the walk
    // had cause to read it. Like every permission pin, these assume a runner that is not root.

    /// The directories a certificate names, in order.
    fn named(authority: &ProofAuthority) -> Vec<&Path> {
        match authority {
            ProofAuthority::Authoritative => Vec::new(),
            ProofAuthority::Undischarged { denied } => denied.iter().map(AsRef::as_ref).collect(),
        }
    }

    /// A directory the walk never listed and cannot read is its identity alone, and the certificate
    /// names the directory wherever it lies — under the leaf an event named, or off every chain.
    /// Its siblings are listed.
    #[test]
    fn a_directory_never_read_is_denied_and_named_wherever_it_lies() {
        let temp_dir = TempDir::new().unwrap();
        let on_chain = temp_dir.path().join("on");
        let off_chain = temp_dir.path().join("off");
        for dir in [&on_chain, &off_chain] {
            std::fs::create_dir(dir).unwrap();
            std::fs::write(dir.join("inside.c"), b"x").unwrap();
        }
        std::fs::write(temp_dir.path().join("ok.c"), b"x").unwrap();
        let on_id = FsIdentity::from_metadata(&std::fs::symlink_metadata(&on_chain).unwrap());
        let _locked = [Mode::set(&on_chain, 0o000), Mode::set(&off_chain, 0o000)];

        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let leaf = on_chain.join("inside.c");
        let walk =
            probe_subtree(temp_dir.path(), temp_dir.path(), &scan_config, 0, None, &chain(&leaf));
        let (snapshot, authority) = proven(walk);

        assert_eq!(
            snapshot.entries().get("on"),
            Some(&ChildEntry::Dir(DirChild::Denied(on_id))),
            "a directory never read is its identity alone",
        );
        assert!(matches!(
            snapshot.entries().get("off"),
            Some(ChildEntry::Dir(DirChild::Denied(_)))
        ));
        assert!(snapshot.entries().contains_key("ok.c"), "its siblings are listed");
        assert_eq!(named(&authority), [off_chain.as_path(), on_chain.as_path()]);
    }

    /// A listed directory turned `r--` can be listed, but its children refuse their `lstat`, so its
    /// level is denied as one. A chain runs through it: its earlier listing stands, and the
    /// certificate names that directory alone.
    #[test]
    fn a_listed_directory_its_children_refuse_stands_and_is_named() {
        let temp_dir = TempDir::new().unwrap();
        let r = temp_dir.path().join("r");
        std::fs::create_dir(&r).unwrap();
        std::fs::write(r.join("f"), b"x").unwrap();
        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let (prior, _) = proven(first_walk(temp_dir.path(), &scan_config));
        let _list_only = Mode::set(&r, 0o444);

        let walk = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&prior),
            &chain(&r.join("f")),
        );
        let (snapshot, authority) = proven(walk);

        assert!(Arc::ptr_eq(
            prior.find_covered_dir("r").unwrap(),
            snapshot.find_covered_dir("r").expect("the earlier listing stands"),
        ));
        assert_eq!(named(&authority), [r.as_path()]);
    }

    /// A directory whose `lstat` moved since its earlier listing is owed a read with no chain through
    /// it: denied, that listing stands and is named.
    #[test]
    fn a_moved_listing_it_cannot_read_stands_and_is_named() {
        let temp_dir = TempDir::new().unwrap();
        let d = temp_dir.path().join("d");
        std::fs::create_dir(&d).unwrap();
        std::fs::write(d.join("x.c"), b"x").unwrap();
        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let (real, _) = proven(first_walk(temp_dir.path(), &scan_config));
        // The same directory listed at another moment: its identity, an older `lstat`.
        let real_d = real.find_covered_dir("d").unwrap();
        let moved_d = Arc::new(DirSnapshot::new(
            DirMetadata::synthetic(std::time::UNIX_EPOCH, real_d.root_metadata().fs_id()),
            real_d.captured_with(),
            real_d.entries().clone(),
        ));
        let mut entries = real.entries().clone();
        entries.insert(
            CompactString::new("d"),
            ChildEntry::Dir(DirChild::Covered(Arc::clone(&moved_d))),
        );
        let prior = Arc::new(DirSnapshot::new(real.root_metadata(), real.captured_with(), entries));
        let _locked = Mode::set(&d, 0o000);

        // The chain names a sibling: the root is read, and `d` lies off every chain.
        let sibling = temp_dir.path().join("other.c");
        let walk = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&prior),
            &chain(&sibling),
        );
        let (snapshot, authority) = proven(walk);

        assert!(Arc::ptr_eq(
            &moved_d,
            snapshot.find_covered_dir("d").expect("the earlier listing stands"),
        ));
        assert_eq!(named(&authority), [d.as_path()]);
    }

    /// A refusal the earlier listing already records is not named again, even by a walk that reads
    /// the whole subtree.
    #[test]
    fn a_directory_its_listing_records_denied_stays_denied_unnamed() {
        let temp_dir = TempDir::new().unwrap();
        let d = temp_dir.path().join("d");
        std::fs::create_dir(&d).unwrap();
        let _locked = Mode::set(&d, 0o000);
        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let (prior, first) = proven(first_walk(temp_dir.path(), &scan_config));
        assert_eq!(named(&first), [d.as_path()], "first met, it is named");

        let walk = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&prior),
            &ProofObligation::WholeSubtree,
        );
        let (snapshot, authority) = proven(walk);

        assert!(matches!(snapshot.entries().get("d"), Some(ChildEntry::Dir(DirChild::Denied(_)))));
        assert_eq!(authority, ProofAuthority::Authoritative);
    }

    /// A directory replaced by another the walk cannot read is a new directory: denied and named,
    /// never standing on the old one's listing.
    #[test]
    fn a_directory_replaced_by_one_it_cannot_read_is_denied_and_named() {
        let temp_dir = TempDir::new().unwrap();
        let d = temp_dir.path().join("d");
        std::fs::create_dir(&d).unwrap();
        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        let (prior, _) = proven(first_walk(temp_dir.path(), &scan_config));
        let old_id = prior.find_covered_dir("d").unwrap().root_metadata().fs_id();
        // The replacement exists beside the old directory before it takes the name, so the two cannot
        // share an inode.
        let staged = temp_dir.path().join("d.new");
        std::fs::create_dir(&staged).unwrap();
        std::fs::rename(&staged, &d).unwrap();
        let new_id = FsIdentity::from_metadata(&std::fs::symlink_metadata(&d).unwrap());
        let _locked = Mode::set(&d, 0o000);

        let walk = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&prior),
            &chain(&d),
        );
        let (snapshot, authority) = proven(walk);

        assert_ne!(old_id, new_id);
        assert_eq!(snapshot.entries().get("d"), Some(&ChildEntry::Dir(DirChild::Denied(new_id))));
        assert_eq!(named(&authority), [d.as_path()]);
    }

    /// A root the walk can neither read whole nor stand on an earlier listing for is one it cannot
    /// answer for. An `r--` directory lists its names and refuses every child's `lstat`; an empty
    /// one has nothing to refuse, and lists clean.
    #[test]
    fn a_root_never_read_whole_fails_and_an_empty_one_lists() {
        let temp_dir = TempDir::new().unwrap();
        let full = temp_dir.path().join("full");
        let empty = temp_dir.path().join("empty");
        std::fs::create_dir(&full).unwrap();
        std::fs::write(full.join("f"), b"x").unwrap();
        std::fs::create_dir(&empty).unwrap();
        let _list_only = [Mode::set(&full, 0o444), Mode::set(&empty, 0o444)];
        let scan_config = ScanConfig::from(SubtreeScan::builder().build());

        let outcome = first_walk(&full, &scan_config);
        assert!(
            matches!(outcome, ProbeOutcome::Failed(ProbeFailure::Denied { errno: libc::EACCES })),
            "got {outcome:?}",
        );
        let (snapshot, authority) = proven(first_walk(&empty, &scan_config));
        assert!(snapshot.entries().is_empty());
        assert_eq!(authority, ProofAuthority::Authoritative);
    }

    #[test]
    fn certify_absent_chain_leaf_is_authoritative_not_undischarged() {
        // A chain leaf created-then-removed within the settle window is absent from `read_dir`: an
        // absence observed, not a read refused. The walk must answer `Authoritative` (fire), or every
        // legitimate delete (rm -rf, rename-away, editor temp) would wedge into never-fire.
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("kept.c"), b"x").unwrap();
        let scan_config = ScanConfig::from(SubtreeScan::builder().build());
        // The obligation references a leaf that does not exist on disk.
        let obligation = chain(&temp_dir.path().join("deleted.c"));
        let outcome =
            probe_subtree(temp_dir.path(), temp_dir.path(), &scan_config, 0, None, &obligation);
        let (snapshot, authority) = proven(outcome);
        assert!(
            !snapshot.entries().contains_key("deleted.c"),
            "the chain leaf is genuinely gone from disk",
        );
        assert!(snapshot.entries().contains_key("kept.c"));
        assert_eq!(
            authority,
            ProofAuthority::Authoritative,
            "an absent (deleted) chain leaf is observed-absent, not a hole; got {authority:?}",
        );
    }

    // ---------------------------------------------------------------- MatchChain positional pruned
    // walk
    //
    // The positional shape probes membership, not content: chain dirs recurse (`Covered`), the
    // terminus stays unexplored (`Uncovered` dirs / plain `Leaf` files), and everything off the chain
    // is filter-dropped. The pattern's literal prefix need not equal the test anchor path: the walker
    // only consumes anchor-relative depths (`matches_at` / `terminus_depth`); anchor == literal
    // prefix is the engine's attach-time contract, not a walker input.

    fn chain_scan_config(pattern: &str) -> ScanConfig {
        ScanConfig::MatchChain(Arc::new(PatternSpec::parse(pattern).expect("test pattern parses")))
    }

    #[test]
    fn match_chain_walk_prunes_to_chain_and_terminus() {
        // `app*/log` below the anchor (terminus depth 2). One fixture exercises every drop and
        // terminus class: a dir terminus (app1/log) with content below it, a file terminus
        // (app2/log), a depth-2 non-match (app1/note), a mid-chain file matching the glob (app3),
        // and a depth-1 non-match (junk).
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir_all(temp_dir.path().join("app1/log/deep")).unwrap();
        std::fs::write(temp_dir.path().join("app1/log/deep/x"), b"x").unwrap();
        std::fs::write(temp_dir.path().join("app1/note"), b"x").unwrap();
        std::fs::create_dir(temp_dir.path().join("app2")).unwrap();
        std::fs::write(temp_dir.path().join("app2/log"), b"x").unwrap();
        std::fs::write(temp_dir.path().join("app3"), b"x").unwrap();
        std::fs::create_dir(temp_dir.path().join("junk")).unwrap();

        let scan_config = chain_scan_config("/srv/app*/log");
        let outcome = first_walk(temp_dir.path(), &scan_config);
        let paths = relative_paths(&outcome);
        assert_eq!(
            paths,
            vec!["app1", "app1/log", "app2", "app2/log"],
            "chain dirs and termini only — non-matching siblings, mid-chain files, and \
             below-terminus content are all out of the pruned snapshot",
        );

        let (snapshot, _) = proven(outcome);
        let app1 = snapshot.find_covered_dir("app1").expect("chain dir is Covered");
        assert!(
            matches!(app1.entries().get("log"), Some(ChildEntry::Dir(DirChild::Uncovered(_)))),
            "a dir terminus is Uncovered — membership observed, content never read",
        );
        let app2 = snapshot.find_covered_dir("app2").expect("chain dir is Covered");
        assert!(
            matches!(app2.entries().get("log"), Some(ChildEntry::Leaf(_))),
            "a file terminus is an ordinary Leaf",
        );
    }

    #[test]
    fn match_chain_off_chain_filter_drops_stay_authoritative() {
        // Positional filter drops are scope, not blindness: with a `Chains` obligation through one
        // chain (app1/log), dropping the non-matching sibling `junk` is off-chain and must not
        // degrade the proof. Doubles as the pin that a dir terminus *on* the obligation chain
        // discharges by observation at its parent's level — `Uncovered` is not a hole.
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir_all(temp_dir.path().join("app1/log")).unwrap();
        std::fs::create_dir(temp_dir.path().join("junk")).unwrap();
        let scan_config = chain_scan_config("/srv/app*/log");
        let obligation = chain(&temp_dir.path().join("app1/log"));
        let outcome =
            probe_subtree(temp_dir.path(), temp_dir.path(), &scan_config, 0, None, &obligation);
        let (_, authority) = proven(outcome);
        assert_eq!(
            authority,
            ProofAuthority::Authoritative,
            "an off-chain filter drop never flags; got {authority:?}",
        );
    }

    #[test]
    fn match_chain_mtime_skip_compounds_on_chain_dirs() {
        // The chain walk inherits per-level mtime-skip. An obligation chain naming an absent dirent
        // directly under the anchor forces the root frame to enumerate (deterministically — no
        // mtime-granularity dependence, and an absent leaf is observed-absent so nothing degrades)
        // while a chain dir below whose stamp did not move stays skippable. The root holds only chain
        // dirs, so its read shows in one whose own stamp moved: `app2`, given its terminus.
        let temp_dir = TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join("app1")).unwrap();
        std::fs::write(temp_dir.path().join("app1/log"), b"x").unwrap();
        std::fs::create_dir(temp_dir.path().join("app2")).unwrap();
        let scan_config = chain_scan_config("/srv/app*/log");
        let (prior, _) = proven(first_walk(temp_dir.path(), &scan_config));
        rewrite_in_place(temp_dir.path(), "app1/log", &prior);
        std::fs::write(temp_dir.path().join("app2/log"), b"x").unwrap();

        let obligation = chain(&temp_dir.path().join("absent"));
        let second = probe_subtree(
            temp_dir.path(),
            temp_dir.path(),
            &scan_config,
            0,
            Some(&prior),
            &obligation,
        );
        let (top, _) = proven(second);
        assert!(
            entry(&top, "app2/log").is_some(),
            "the obligation runs through the root frame — it must re-enumerate",
        );
        assert_eq!(
            entry(&top, "app1/log"),
            entry(&prior, "app1/log"),
            "the off-obligation chain dir stands on its prior frame",
        );
    }

    #[test]
    fn match_chain_depth_stays_anchor_relative_when_rooted_below_anchor() {
        // `/srv/*/data/*/log` (terminus depth 4), anchor = <temp_dir>, recursion root =
        // <temp_dir>/app1/data — a chains' common ancestor two levels down. The terminus leaf
        // box1/log sits at anchor-relative depth 4; a walk-root-relative measurement would test it
        // at depth 2 against the `data` literal and drop it. Its presence pins that positional
        // indexing keeps the anchor basis under walks rooted below the anchor.
        let temp_dir = TempDir::new().unwrap();
        let target = temp_dir.path().join("app1/data");
        std::fs::create_dir_all(target.join("box1")).unwrap();
        std::fs::write(target.join("box1/log"), b"x").unwrap();
        std::fs::write(target.join("box1/current"), b"x").unwrap();
        let scan_config = chain_scan_config("/srv/*/data/*/log");
        let outcome =
            probe_subtree(&target, temp_dir.path(), &scan_config, 0, None, &chain_elsewhere());
        let paths = relative_paths(&outcome);
        assert_eq!(
            paths,
            vec!["box1", "box1/log"],
            "box1 tests position 3 (`*`) and log position 4 (`log`) — anchor-relative; \
             the depth-4 non-match `current` is dropped",
        );
    }

    // ---------------------------------------------------------------- probe_descent
    //
    // `Descent` walks the walker's admit-all single-level descent policy — the variant carries no
    // `ScanConfig`.

    /// A present segment is observed with its total kind classification — directory included (the
    /// engine pins the anchor kind from it) — and the query consults no `ScanConfig`: a name a
    /// Subtree shape would filter (`.hidden` under `hidden=false`) is observed all the same, because
    /// there is no enumeration to filter.
    #[test]
    fn probe_descent_observes_present_segment_with_total_kind() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("main.c"), b"x").unwrap();
        std::fs::create_dir(temp_dir.path().join("subdir")).unwrap();
        std::os::unix::fs::symlink("main.c", temp_dir.path().join("link")).unwrap();
        std::fs::write(temp_dir.path().join(".hidden"), b"x").unwrap();

        for (segment, kind) in [
            ("main.c", EntryKind::File),
            ("subdir", EntryKind::Dir),
            ("link", EntryKind::Symlink),
            (".hidden", EntryKind::File),
        ] {
            let outcome = probe_descent(temp_dir.path(), segment);
            assert!(
                matches!(
                    outcome,
                    ProbeOutcome::SegmentObserved { kind: Some(k) } if k == kind,
                ),
                "segment {segment:?} expected kind {kind:?}, got {outcome:?}",
            );
        }
    }

    /// An absent segment under a healthy prefix is the park answer — `kind: None` — not `Vanished`:
    /// the prefix disambiguation `lstat` distinguishes "the segment alone is missing" from "the
    /// prefix is gone".
    #[test]
    fn probe_descent_absent_segment_under_healthy_prefix_is_kind_none() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("other"), b"x").unwrap();

        assert!(matches!(
            probe_descent(temp_dir.path(), "missing"),
            ProbeOutcome::SegmentObserved { kind: None },
        ));
    }

    /// Both ways the prefix itself can stop being a walkable directory collapse to `Vanished` — the
    /// rewind signal: absent outright (`ENOENT` on the disambiguation `lstat`), and atomically
    /// replaced by a file (`ENOTDIR` on the segment `lstat`, then the disambiguation observes a
    /// non-directory).
    #[test]
    fn probe_descent_gone_or_replaced_prefix_is_vanished() {
        let temp_dir = TempDir::new().unwrap();

        let absent_prefix = temp_dir.path().join("nonexistent");
        assert!(matches!(probe_descent(&absent_prefix, "seg"), ProbeOutcome::Vanished));

        let file_prefix = temp_dir.path().join("was-a-dir");
        std::fs::write(&file_prefix, b"x").unwrap();
        assert!(matches!(probe_descent(&file_prefix, "seg"), ProbeOutcome::Vanished));
    }

    /// An unsearchable prefix (`EACCES` on the segment `lstat`) is a non-observation, not an absence:
    /// `Failed` retains descent state rather than parking on a false absence half of the appearance
    /// witness.
    #[test]
    fn probe_descent_unsearchable_prefix_is_failed() {
        let temp_dir = TempDir::new().unwrap();
        let prefix = temp_dir.path().join("locked");
        std::fs::create_dir(&prefix).unwrap();
        std::fs::write(prefix.join("seg"), b"x").unwrap();
        let _locked = Mode::set(&prefix, 0o000);

        let outcome = probe_descent(&prefix, "seg");

        assert!(
            matches!(outcome, ProbeOutcome::Failed(_)),
            "EACCES at the prefix is Failed (retain + diagnostic), got {outcome:?}",
        );
    }
}
