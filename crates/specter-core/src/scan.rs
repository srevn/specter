//! What a walk reads, and which entries are in scope there: a subtree under a `[[watch]]`'s scan
//! knobs ([`SubtreeScan`]), or a pattern's chain, either as one shape ([`ScanConfig`]).

use crate::glob::Glob;
use crate::pattern::MatchChain;
use crate::snapshot::ResourceKind;
use crate::watcher::ClassSet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;

/// A `[[watch]]`'s scan knobs: what one walk of a subtree lists, each knob narrowing it. The default
/// is a block that writes none: every entry but a dotfile, at every depth. It crosses in the file's
/// keys.
///
/// Each list of globs is a set, so blocks that name the same ones, in any order and however often,
/// ask for one scan; and is shared, so a scan's copy, and an Effect's of its `exclude`, is a count's
/// bump.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SubtreeScan {
    /// The files it lists: each that one of these matches, by its whole path below the anchor, or
    /// every one where there is none. A directory is listed all the same: the walk goes through it.
    pub include: Arc<BTreeSet<Glob>>,
    /// The entries it leaves out, matched alike, a directory with all it holds.
    pub exclude: Arc<BTreeSet<Glob>>,
    /// Whether it lists dotfiles.
    pub hidden: bool,
    /// How deep it lists, the anchor's own entries being depth one; `None` is unbounded.
    pub max_depth: Option<NonZeroU32>,
}

/// What a walk reads: a subtree scan, or a pattern's chain.
///
/// A consumer reads a shape's fields through the named predicates ([`Self::accepts`],
/// [`Self::accepts_structural`], [`Self::accepts_kinded`], [`Self::descends_into`],
/// [`Self::proof_classes`], [`Self::denial`], [`Self::match_chain`]), never a destructure, so a field
/// a shape gains is a compile error here and nowhere else. It may match the variants to decide by
/// the shape what it does, binding no field: a new shape is then a compile error at that match too.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScanConfig {
    /// One walk of a subtree under a `[[watch]]`'s knobs.
    Subtree(SubtreeScan),
    /// A chain matched a level at a time below the anchor: an entry at depth `d` is tested by the
    /// chain's component `d` ([`MatchChain::matches_at`]), and the walk ends at the terminus
    /// ([`MatchChain::terminus_depth`]), where matched directories stay unexplored
    /// (`DirChild::Uncovered`) and matched files are ordinary leaves — the pruned walk observes chain
    /// membership, not subtree content.
    ///
    /// `Arc`: one parsed chain travels from a dynamic watch's target into its scan, each hop a
    /// refcount bump instead of a copy of the components and their matchers.
    MatchChain(Arc<MatchChain>),
}

impl ScanConfig {
    /// True iff an entry of `kind` at `relative`, below the anchor, is in scope.
    ///
    /// The single source of the scope predicate, composed of its two halves
    /// ([`Self::accepts_structural`] ∧ [`Self::accepts_kinded`]), which a caller that learns an
    /// entry's kind only from its `lstat` calls one on each side of it.
    ///
    /// `Subtree` folds `max_depth`, `hidden` (the entry's own name), `exclude` (its whole path),
    /// and `include` (a file's whole path — a directory passes it, for the walk descends through
    /// it); `MatchChain` tests the entry's name against its positional component and applies the
    /// chain kind rule (mid-chain must be Dir; the terminus admits any kind).
    #[must_use]
    pub fn accepts(&self, relative: &ScanPath, kind: ResourceKind) -> bool {
        self.accepts_structural(relative)
            && self.accepts_kinded(relative, matches!(kind, ResourceKind::Dir))
    }

    /// The kind-independent half of [`Self::accepts`]. For `Subtree`, folds the three gates that
    /// don't need a `ResourceKind`: `max_depth`, `hidden`, and `exclude`. For `MatchChain`, the
    /// positional segment test — the name `relative` ends in against the chain's component at its
    /// depth (the depth bound is [`MatchChain::matches_at`]'s own totality: out-of-range depths are
    /// `false`).
    ///
    /// Exists for the walker, which doesn't know `is_dir` until after the per-dirent `lstat`. Calling
    /// [`Self::accepts`] there with a guessed kind would either skip an in-scope Dir (guess `File`)
    /// or admit a File that no glob of `include` matches (guess `Dir`). Splitting lets the walker
    /// reject out-of-scope dirents pre-`lstat` — saving the syscall on a `target/` tree in a Cargo
    /// project (thousands of excluded dirents) — and gate the kinded half post-`lstat` against the
    /// known kind.
    ///
    /// **Fold-completeness ratchet.** The `Subtree` arm destructures exhaustively: a new field of
    /// [`SubtreeScan`] is a compile error here until the author decides which half it folds into —
    /// structural (a clause below) or kind-dependent (an arm in [`Self::accepts_kinded`], where
    /// `include` lives). A new *variant* is a non-exhaustive-match compile error across every
    /// predicate at once.
    #[must_use]
    pub fn accepts_structural(&self, relative: &ScanPath) -> bool {
        match self {
            // `include` lives here only to discharge the destructure; its gate is the kinded half.
            Self::Subtree(SubtreeScan { include: _, exclude, hidden, max_depth }) => {
                max_depth.is_none_or(|max| relative.depth() <= max.get())
                    && (*hidden || !relative.name().starts_with('.'))
                    && !exclude.iter().any(|glob| glob.matches_path(relative.as_path()))
            }
            // The positional test is the whole arm: `matches_at` already folds the depth bound
            // (beyond-terminus ⇒ false).
            Self::MatchChain(chain) => chain.matches_at(relative.depth(), relative.name()),
        }
    }

    /// The kind-dependent half of [`Self::accepts`]: the residual gate that needs to know whether
    /// the entry is a directory. For `Subtree`, the `include` arm — a file must match one of its
    /// globs where it holds any, and a directory passes it, for the walk descends through it. For
    /// `MatchChain`, the positional kind rule — an intermediate chain position names a directory
    /// the walk descends through, so a mid-chain non-dir is out of scope; the terminus admits any
    /// kind (a match terminates there regardless).
    ///
    /// One home for both consumers: [`Self::accepts`] passes `kind == Dir`, and the walker calls
    /// this directly post-`lstat` with the freshly-observed `is_dir`, so a symlink or a special file,
    /// which is of no [`ResourceKind`], is gated as a file is.
    #[must_use]
    pub fn accepts_kinded(&self, relative: &ScanPath, is_dir: bool) -> bool {
        match self {
            Self::Subtree(SubtreeScan { include, .. }) => {
                is_dir
                    || include.is_empty()
                    || include.iter().any(|glob| glob.matches_path(relative.as_path()))
            }
            Self::MatchChain(chain) => is_dir || relative.depth() >= chain.terminus_depth(),
        }
    }

    /// True iff the walk descends below a directory sitting at `child_depth` (anchor = 0, direct
    /// child = 1, …) — the recursion-edge decision, distinct from [`Self::accepts`]'s per-entry
    /// inclusion decision.
    ///
    /// The walker supplies `same_device` — its per-dirent observation that the child's device equals
    /// the recursion root's. Whether it *matters* is the shape's policy:
    ///
    /// - `Subtree` descends under `max_depth` and on the same device — an unbounded walk must not
    ///   wander into mounts.
    /// - `MatchChain` descends strictly above the terminus depth, device-blind: the walk is bounded
    ///   by the chain length (no runaway-cost concern), and chain positions may legitimately sit on
    ///   distinct mounts (one matched volume per level).
    ///
    /// Negation drives `DirChild::Uncovered(fs_id)` emission in the walker — uncovered-by-mount,
    /// beyond-`max_depth`, and the chain terminus all fall out of the same edge.
    #[must_use]
    pub fn descends_into(&self, child_depth: u32, same_device: bool) -> bool {
        match self {
            Self::Subtree(SubtreeScan { max_depth, .. }) => {
                max_depth.is_none_or(|max| child_depth < max.get()) && same_device
            }
            Self::MatchChain(chain) => child_depth < chain.terminus_depth(),
        }
    }

    /// The chain iff this is the `MatchChain` shape, a dynamic watch's walk's.
    #[must_use]
    pub const fn match_chain(&self) -> Option<&Arc<MatchChain>> {
        match self {
            Self::MatchChain(chain) => Some(chain),
            Self::Subtree(_) => None,
        }
    }

    /// The classes this shape's proof object holds: a difference a read shows in another is none,
    /// and a mask that misses one leaves no watch to speak for the whole subtree.
    ///
    /// - `Subtree` proves a content hash ⇒ [`ClassSet::SUBTREE_CHANGES`]: its entries and their
    ///   files' bytes.
    /// - `MatchChain` proves a match set ⇒ [`ClassSet::MEMBERSHIP_CHANGES`]: its members' coming
    ///   and going; a matched file that grows moves nothing of it.
    #[must_use]
    pub const fn proof_classes(&self) -> ClassSet {
        match self {
            Self::Subtree(_) => ClassSet::SUBTREE_CHANGES,
            Self::MatchChain(_) => ClassSet::MEMBERSHIP_CHANGES,
        }
    }

    /// What a directory the walk could not read means to this shape's proof object.
    #[must_use]
    pub const fn denial(&self) -> Denial {
        match self {
            Self::Subtree(_) => Denial::Hole,
            Self::MatchChain(_) => Denial::Bound,
        }
    }
}

/// Where an entry lies under a watch's anchor, as the scope predicates read it
/// ([`ScanConfig::accepts`]): its path there, the name it ends in and its depth.
///
/// The anchor itself is the empty path at depth 0. One is built a name at a time, down from the
/// anchor, so its path, its last name and its depth are one derivation, and every name in it is
/// UTF-8, as a snapshot's keys and a slot's segment are.
#[derive(Debug, Default)]
pub struct ScanPath {
    /// The names, a `/` before each but the first.
    path: String,
    /// Where each name begins in `path`.
    starts: Vec<usize>,
}

impl ScanPath {
    /// Step down to `name`, an entry of the directory this path names.
    pub fn push(&mut self, name: &str) {
        if !self.starts.is_empty() {
            self.path.push('/');
        }
        self.starts.push(self.path.len());
        self.path.push_str(name);
    }

    /// Step back up, [`Self::push`]'s opposite; the anchor has nothing above it.
    pub fn pop(&mut self) {
        if let Some(start) = self.starts.pop() {
            self.path.truncate(start.saturating_sub(1));
        }
    }

    /// How many names lie from the anchor down to the entry: the anchor's own entries are at 1.
    #[must_use]
    pub fn depth(&self) -> u32 {
        u32::try_from(self.starts.len()).unwrap_or(u32::MAX)
    }

    /// What a glob matches.
    fn as_path(&self) -> &Path {
        Path::new(&self.path)
    }

    /// The name the path ends in; empty at the anchor.
    fn name(&self) -> &str {
        &self.path[self.starts.last().copied().unwrap_or_default()..]
    }
}

/// What a directory the walk could not read means to a shape's proof object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    /// The proof object is content, and a denied directory is a hole in it: the proof refuses.
    Hole,
    /// The proof object is the set of matches the daemon may read, and a denied directory bounds
    /// it: the proof goes on over what was read, as a shell glob goes on past a directory it may
    /// not list.
    Bound,
}

#[cfg(test)]
mod tests {
    use super::{ResourceKind, ScanConfig, ScanPath, SubtreeScan};
    use crate::pattern::PatternSpec;
    use crate::testkit::globs;
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::sync::Arc;

    /// The scan that walks the chain `pattern` matches below its prefix.
    fn chain(pattern: &str) -> ScanConfig {
        ScanConfig::MatchChain(PatternSpec::parse(pattern).expect("test pattern parses").chain)
    }

    /// Where the entry at `path` lies, each of its names pushed in turn.
    fn relative(path: &str) -> ScanPath {
        let mut relative = ScanPath::default();
        path.split_terminator('/').for_each(|name| relative.push(name));
        relative
    }

    /// Predicate grid for the positional shape over `/srv/*/data/*/log` (terminus depth 4): a
    /// matching chain is admitted at every position, a non-matching segment rejects, scope ends at
    /// the terminus, and the kind rule drops mid-chain non-dirs while the terminus admits any kind.
    #[test]
    fn match_chain_accepts_positional_grid() {
        let match_chain = chain("/srv/*/data/*/log");

        // The matching chain, Dir-kinded, at every depth.
        assert!(match_chain.accepts(&relative("app1"), ResourceKind::Dir));
        assert!(match_chain.accepts(&relative("app1/data"), ResourceKind::Dir));
        assert!(match_chain.accepts(&relative("app1/data/box1"), ResourceKind::Dir));
        assert!(match_chain.accepts(&relative("app1/data/box1/log"), ResourceKind::Dir));
        // The terminus admits any kind — a match terminates there regardless.
        assert!(match_chain.accepts(&relative("app1/data/box1/log"), ResourceKind::File));

        // A non-matching segment rejects at its position.
        assert!(!match_chain.accepts(&relative("app1/etc"), ResourceKind::Dir));
        assert!(!match_chain.accepts(&relative("app1/data/box1/current"), ResourceKind::File));

        // Beyond the terminus is out of scope for every kind.
        assert!(!match_chain.accepts(&relative("app1/data/box1/log/below"), ResourceKind::Dir));
        assert!(!match_chain.accepts(&relative("app1/data/box1/log/below"), ResourceKind::File));

        // Mid-chain non-dir: an intermediate position names a directory the chain descends through;
        // a file there leads nowhere.
        assert!(!match_chain.accepts(&relative("app1"), ResourceKind::File));
        assert!(!match_chain.accepts(&relative("app1/data"), ResourceKind::File));
    }

    /// The recursion edge is shape policy over the walker's device observation: `MatchChain` is
    /// bounded by the terminus and device-blind (chain levels may legitimately sit on distinct
    /// mounts; the walk cost is bounded by the chain length), while `Subtree` keeps the
    /// cross-filesystem refusal — the widened signature must not invert that gate's polarity.
    #[test]
    fn descends_into_is_terminus_bounded_and_device_blind_for_match_chain() {
        let match_chain = chain("/srv/*/data/*/log");
        assert!(match_chain.descends_into(0, false));
        assert!(match_chain.descends_into(3, false));
        assert!(!match_chain.descends_into(4, true), "the terminus depth never descends");

        let subtree = ScanConfig::Subtree(SubtreeScan::default());
        assert!(subtree.descends_into(1, true));
        assert!(
            !subtree.descends_into(1, false),
            "Subtree keeps the cross-device refusal under the widened signature",
        );
    }

    /// Each knob decides an entry that the others pass, a file being taken, and an entry left out,
    /// where any glob of its list matches, here the second alone. The scan is written whole, so a
    /// knob it gains is a compile error here as it is in [`ScanConfig::accepts_structural`], until
    /// an entry shows that it is read.
    #[test]
    fn accepts_reads_every_field() {
        let scan = || SubtreeScan {
            include: globs(["*.rs", "*.toml"]),
            exclude: globs(["build", "target"]),
            hidden: true,
            max_depth: NonZeroU32::new(2),
        };
        let taken = |scan| -> Vec<&str> {
            let scan_config = ScanConfig::Subtree(scan);
            [
                (".git", ResourceKind::Dir),
                ("target", ResourceKind::Dir),
                ("src/lib.rs", ResourceKind::File),
                ("Cargo.toml", ResourceKind::File),
                ("notes.txt", ResourceKind::File),
            ]
            .into_iter()
            .filter(|(path, kind)| scan_config.accepts(&relative(path), *kind))
            .map(|(path, _)| path)
            .collect()
        };

        assert_eq!(taken(scan()), [".git", "src/lib.rs", "Cargo.toml"]);
        let include = SubtreeScan { include: Arc::default(), ..scan() };
        assert_eq!(taken(include), [".git", "src/lib.rs", "Cargo.toml", "notes.txt"]);
        let exclude = SubtreeScan { exclude: Arc::default(), ..scan() };
        assert_eq!(taken(exclude), [".git", "target", "src/lib.rs", "Cargo.toml"]);
        let hidden = SubtreeScan { hidden: false, ..scan() };
        assert_eq!(taken(hidden), ["src/lib.rs", "Cargo.toml"]);
        let max_depth = SubtreeScan { max_depth: NonZeroU32::new(1), ..scan() };
        assert_eq!(taken(max_depth), [".git", "Cargo.toml"]);
    }

    /// A path steps down and back up a name at a time, its path, the name it ends in and its depth
    /// moving together; the anchor has nothing above it.
    #[test]
    fn a_scan_path_steps_down_and_back_up_a_name_at_a_time() {
        fn read(relative: &ScanPath) -> (&Path, &str, u32) {
            (relative.as_path(), relative.name(), relative.depth())
        }

        let mut relative = ScanPath::default();
        assert_eq!(read(&relative), (Path::new(""), "", 0));

        relative.push("src");
        relative.push("lib.rs");
        assert_eq!(read(&relative), (Path::new("src/lib.rs"), "lib.rs", 2));
        relative.pop();
        assert_eq!(read(&relative), (Path::new("src"), "src", 1));

        relative.pop();
        relative.pop();
        assert_eq!(read(&relative), (Path::new(""), "", 0), "the anchor has nothing above it");
    }
}
