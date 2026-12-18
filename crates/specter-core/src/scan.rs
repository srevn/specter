//! Scan configuration.
//!
//! A [`SubtreeScan`] is a `[[watch]]`'s scan knobs; a [`ScanConfig`] is what a walk reads — a subtree
//! scan, or a pattern's chain.

use crate::pattern::MatchChain;
use crate::snapshot::ResourceKind;
use crate::watcher::ClassSet;
use compact_str::CompactString;
use globset::{Glob, GlobMatcher};
use std::cmp::Ordering;
use std::fmt;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;

/// A glob pattern: the canonical `source` text and its compiled matcher.
///
/// `source` is the sole identity axis across `PartialEq`/`Eq`/`Ord`. `matcher` is a transient
/// compiled artifact derived from `source` — never key any of those three on it.
#[derive(Clone)]
pub struct GlobPattern {
    source: CompactString,
    matcher: GlobMatcher,
}

impl GlobPattern {
    /// Compile a glob pattern. Two failure paths:
    ///
    /// - [`GlobError::Unreachable`] — the source is syntactically *valid* per `globset` but cannot
    ///   match any non-empty relative path under the walker's anchor-relative semantics (empty,
    ///   `"."`/`".."`, leading `/`, trailing `/` without `**`). Rejected at the floor so every
    ///   downstream consumer of a compiled `GlobPattern` is one that can potentially match something
    ///   — the gitignore-canonical `target/` footgun in particular fails fast rather than silently
    ///   doing nothing.
    /// - [`GlobError::Invalid`] — `globset` rejected the source itself (unbalanced brackets,
    ///   malformed alternation, etc.). The `globset::Error` is not `Clone`, so its display message
    ///   is rendered into a `String`.
    ///
    /// The unreachability check runs *before* `globset::Glob::new` so the variants are unambiguous:
    /// if `globset` accepts it, the only remaining failure is structural unreachability, and vice
    /// versa.
    pub fn compile(source: impl Into<CompactString>) -> Result<Self, GlobError> {
        let source: CompactString = source.into();
        validate_source_reachability(source.as_str())?;
        let glob = Glob::new(&source).map_err(|error| GlobError::Invalid {
            source: source.to_string(),
            message: error.to_string(),
        })?;
        Ok(Self { source, matcher: glob.compile_matcher() })
    }

    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    #[must_use]
    pub fn matches_path(&self, path: &Path) -> bool {
        self.matcher.is_match(path)
    }
}

impl PartialEq for GlobPattern {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl Eq for GlobPattern {}

impl Ord for GlobPattern {
    fn cmp(&self, other: &Self) -> Ordering {
        self.source.cmp(&other.source)
    }
}

impl PartialOrd for GlobPattern {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for GlobPattern {
    /// The glob as written: a derive prints its compiled matcher.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("GlobPattern").field(&self.source).finish()
    }
}

/// A `[[watch]]`'s scan knobs: the cumulative predicate one walk of a subtree admits.
///
/// Every filter narrows what the walk lists. A firing Profile's identity is built from one; a walk
/// reads it as [`ScanConfig::Subtree`]. [`SubtreeScanBuilder`] is its one constructor, so `exclude`
/// is in its canonical order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubtreeScan {
    hidden: bool,
    exclude: Vec<GlobPattern>,
    pattern: Option<GlobPattern>,
    /// How deep the walk lists, the anchor's own entries being depth one; `None` is unbounded.
    max_depth: Option<NonZeroU32>,
}

impl SubtreeScan {
    #[must_use]
    pub fn builder() -> SubtreeScanBuilder {
        SubtreeScanBuilder::default()
    }
}

/// The one constructor of a [`SubtreeScan`].
///
/// `build` canonicalises `exclude` — sorted by source, adjacent duplicates dropped — so knobs that
/// name one set of globs, in any order and however often, build equal scans.
///
/// Its default is a `[[watch]]` that writes none of these knobs: every depth, no dotfiles, no filter.
#[derive(Debug, Default)]
pub struct SubtreeScanBuilder {
    hidden: bool,
    exclude: Vec<GlobPattern>,
    pattern: Option<GlobPattern>,
    max_depth: Option<NonZeroU32>,
}

impl SubtreeScanBuilder {
    #[must_use]
    pub const fn hidden(mut self, hidden: bool) -> Self {
        self.hidden = hidden;
        self
    }

    #[must_use]
    pub fn exclude(mut self, glob: GlobPattern) -> Self {
        self.exclude.push(glob);
        self
    }

    #[must_use]
    pub fn excludes<I: IntoIterator<Item = GlobPattern>>(mut self, globs: I) -> Self {
        self.exclude.extend(globs);
        self
    }

    #[must_use]
    pub fn pattern(mut self, pattern: GlobPattern) -> Self {
        self.pattern = Some(pattern);
        self
    }

    #[must_use]
    pub const fn max_depth(mut self, max_depth: Option<NonZeroU32>) -> Self {
        self.max_depth = max_depth;
        self
    }

    #[must_use]
    pub fn build(mut self) -> SubtreeScan {
        // Sort then collapse duplicates: `GlobPattern` equality is source-keyed, so after the sort
        // every duplicate source is adjacent and `dedup` removes it exactly. This is the
        // canonicalisation the derived equality relies on: it compares the list in order, so a
        // logically equal exclude set must be one list.
        self.exclude.sort();
        self.exclude.dedup();
        SubtreeScan {
            hidden: self.hidden,
            exclude: self.exclude,
            pattern: self.pattern,
            max_depth: self.max_depth,
        }
    }
}

impl From<SubtreeScan> for ScanConfig {
    fn from(scan: SubtreeScan) -> Self {
        Self::Subtree(scan)
    }
}

/// What a walk reads and the engine's coverage tests: a subtree scan, or a pattern's chain.
///
/// A consumer reads a shape's fields through the named predicates ([`Self::accepts`],
/// [`Self::accepts_structural`], [`Self::accepts_kinded`], [`Self::descends_into`],
/// [`Self::exclude_globs`], [`Self::proof_classes`], [`Self::denial`], [`Self::subtree`],
/// [`Self::match_chain`]), never a destructure, so a field a shape gains is a compile error here
/// and nowhere else. It may match the variants to decide by the shape what it does, binding no field:
/// a new shape is then a compile error at that match too.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScanConfig {
    /// One walk of a subtree under a `[[watch]]`'s knobs.
    Subtree(SubtreeScan),
    /// A chain matched a level at a time below the anchor: an entry at depth `d` is tested by the
    /// chain's component `d` ([`MatchChain::matches_at`]), and coverage ends at the terminus
    /// ([`MatchChain::terminus_depth`]), where matched directories stay unexplored
    /// (`DirChild::Uncovered`) and matched files are ordinary leaves — the pruned walk observes chain
    /// membership, not subtree content.
    ///
    /// `Arc`: one parsed chain travels from a dynamic watch's target into its Profile's identity,
    /// each hop a refcount bump instead of a copy of the components and their matchers.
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
    /// and `pattern` (a file's whole path — directories are always covered; we descend through them);
    /// `MatchChain` tests the entry's name against its positional component and applies the chain
    /// kind rule (mid-chain must be Dir; the terminus admits any kind).
    ///
    /// Any `kind` but `Dir` reads as a file, `ResourceKind::Unknown` among them, as the walker's
    /// `!is_dir` does.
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
    /// [`Self::accepts`] there with a guessed kind would either skip a covered Dir (guess `File` +
    /// `pattern.matches == false`) or admit a pattern-violating File (guess `Dir`). Splitting lets
    /// the walker reject out-of-scope dirents pre-`lstat` — saving the syscall on a `target/` tree
    /// in a Cargo project (thousands of excluded dirents) — and gate the kinded half post-`lstat`
    /// against the known kind. Coverage has `kind` in hand and calls [`Self::accepts`] directly.
    ///
    /// **Fold-completeness ratchet.** The `Subtree` arm destructures exhaustively: a new field of
    /// [`SubtreeScan`] is a compile error here until the author decides which half it folds into —
    /// structural (a clause below) or kind-dependent (an arm in [`Self::accepts_kinded`], where
    /// `pattern` lives). A new *variant* is a non-exhaustive-match compile error across every
    /// predicate at once.
    #[must_use]
    pub fn accepts_structural(&self, relative: &ScanPath) -> bool {
        match self {
            // `pattern` lives here only to discharge the destructure; its gate is the kinded half.
            Self::Subtree(SubtreeScan { hidden, exclude, pattern: _, max_depth }) => {
                if max_depth.is_some_and(|max| relative.depth() > max.get()) {
                    return false;
                }
                if !*hidden && relative.name().starts_with('.') {
                    return false;
                }
                if exclude.iter().any(|g| g.matches_path(relative.as_path())) {
                    return false;
                }
                true
            }
            // The positional test is the whole arm: `matches_at` already folds the depth bound
            // (beyond-terminus ⇒ false).
            Self::MatchChain(chain) => chain.matches_at(relative.depth(), relative.name()),
        }
    }

    /// The kind-dependent half of [`Self::accepts`]: the residual gate that needs to know whether
    /// the entry is a directory. For `Subtree`, the `pattern` arm — files must match the pattern
    /// when one is set; directories are always covered (the walker descends through them, and
    /// coverage checks them as intermediate prefixes). For `MatchChain`, the positional kind rule —
    /// an intermediate chain position names a directory the walk descends through, so a mid-chain
    /// non-dir is out of scope; the terminus admits any kind (a match terminates there regardless).
    ///
    /// One home for both consumers: [`Self::accepts`] passes `kind == Dir`, and the walker calls
    /// this directly post-`lstat` with the freshly-observed `is_dir` — the two agree because
    /// `ResourceKind` folds every non-directory (symlinks included) to `File`, so `kind != Dir` ⟺
    /// `!is_dir` for every kind `accepts` can receive.
    #[must_use]
    pub fn accepts_kinded(&self, relative: &ScanPath, is_dir: bool) -> bool {
        match self {
            Self::Subtree(SubtreeScan { pattern, .. }) => {
                is_dir || pattern.as_ref().is_none_or(|g| g.matches_path(relative.as_path()))
            }
            Self::MatchChain(chain) => is_dir || relative.depth() >= chain.terminus_depth(),
        }
    }

    /// True iff the walk's coverage extends below a directory sitting at `child_depth` (anchor = 0,
    /// direct child = 1, …) — the recursion-edge decision, distinct from [`Self::accepts`]'s
    /// per-entry inclusion decision.
    ///
    /// The walker supplies `same_device` — its per-dirent observation that the child's device equals
    /// the recursion root's. The observation cannot originate here (a slot holds no device), but
    /// whether it *matters* is the shape's policy:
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

    /// The exclude globs this scan shape filters with — `Subtree`'s `exclude` list; the empty slice
    /// for shapes that carry none — so no reader destructures the shape for them.
    #[must_use]
    pub fn exclude_globs(&self) -> &[GlobPattern] {
        match self {
            Self::Subtree(SubtreeScan { exclude, .. }) => exclude,
            Self::MatchChain(_) => &[],
        }
    }

    /// The scan iff this is the `Subtree` shape: what a firing Profile's identity was built from.
    #[must_use]
    pub const fn subtree(&self) -> Option<&SubtreeScan> {
        match self {
            Self::Subtree(scan) => Some(scan),
            Self::MatchChain(_) => None,
        }
    }

    /// The chain iff this is the `MatchChain` shape: the discovery discriminant.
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

/// Where an entry lies under a Profile's anchor, as the scope predicates read it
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

    /// Back to the anchor, the buffers kept.
    pub fn clear(&mut self) {
        self.path.clear();
        self.starts.clear();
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

/// What a directory the walk could not read means to a shape's proof object, and so what a proof
/// that still cannot read it does at its ceiling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    /// The proof object is content, and a denied directory is a hole in it: the proof refuses.
    Hole,
    /// The proof object is the set of matches the daemon may read, and a denied directory bounds
    /// it: the proof goes on over what was read, as a shell glob goes on past a directory it may
    /// not list.
    Bound,
}

/// Why [`GlobPattern::compile`] refuses a glob source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GlobError {
    /// `globset` rejected the glob source (e.g. unbalanced brackets, malformed alternation).
    /// `message` is the rendered `globset::Error` text (the original is not `Clone`).
    Invalid { source: String, message: String },
    /// The glob is syntactically valid per `globset` but cannot match any non-empty relative path
    /// in the walker's semantics. Surfaced at the [`GlobPattern::compile`] floor so a typo (`target/`
    /// vs `target/**`) or a misunderstanding (leading `/` in a relative-path glob) fails fast rather
    /// than silently doing nothing. `reason` is an operator-facing explanation of the specific shape
    /// that's unreachable.
    Unreachable { source: String, reason: String },
}

/// Reject globs that `globset` would happily compile but that cannot match any non-empty relative
/// path the walker produces. The four shapes are empirically derived against `globset` 0.4 — each
/// parses as a valid `Glob`, but their matchers return false on every plausible input. Catching them
/// here is the cheapest way to give the operator a "this glob does nothing" error instead of a silent
/// no-op.
///
/// Universal-match globs (`**`, `**/*`) are deliberately not rejected: they're equivalent to no
/// pattern, which is sometimes the intended shape (e.g. for the exclude list's "match everything
/// below" form `<name>/**`).
fn validate_source_reachability(source: &str) -> Result<(), GlobError> {
    // The tail-`/` arm rejects any glob whose last byte is `/`. `ends_with('/')` is a cheap
    // single-byte test and needs no companion guard: `**` (universal-match) and `<name>/**` (the
    // valid exclude shape) end in `*`, not `/`, so they can never reach this arm in the first place.
    let reason = match source {
        "" => Some("glob is empty — matches no entry"),
        "." | ".." => Some(
            "lone `.` or `..` matches nothing — globs are matched against entry paths \
             relative to the anchor, which never equal `.` or `..`",
        ),
        s if s.starts_with('/') => Some(
            "leading `/` makes the glob absolute, but glob patterns are matched against \
             paths relative to the watch anchor — drop the `/` (e.g. `foo/**`, not `/foo/**`)",
        ),
        s if s.ends_with('/') => Some(
            "trailing `/` matches no entry — use `<name>/**` to exclude contents, or \
             `<name>` to match the directory itself (gitignore-style `target/` is not supported)",
        ),
        _ => None,
    };
    if let Some(reason) = reason {
        return Err(GlobError::Unreachable {
            source: source.to_owned(),
            reason: reason.to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{GlobError, GlobPattern, ResourceKind, ScanConfig, ScanPath, SubtreeScan};
    use crate::pattern::PatternSpec;
    use std::num::NonZeroU32;
    use std::path::Path;

    fn glob(source: &str) -> GlobPattern {
        GlobPattern::compile(source).expect("test glob compiles")
    }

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

    #[test]
    fn glob_compile_failure_returns_invalid_glob() {
        let error = GlobPattern::compile("[invalid").expect_err("malformed glob must fail");
        let GlobError::Invalid { source, message } = error else {
            panic!("expected Invalid, got {error:?}");
        };
        assert_eq!(source, "[invalid");
        assert_ne!(message, "");
    }

    #[test]
    fn glob_eq_over_source_only() {
        let first = glob("*.rs");
        let second = glob("*.rs");
        assert_eq!(first, second);
        assert_eq!(first.cmp(&second), std::cmp::Ordering::Equal);
    }

    #[test]
    fn glob_matches_path() {
        let glob = glob("*.rs");
        assert!(glob.matches_path(std::path::Path::new("foo.rs")));
        assert!(!glob.matches_path(std::path::Path::new("foo.txt")));
    }

    #[test]
    fn excludes_sorted_at_build_regardless_of_insertion_order() {
        let scan =
            SubtreeScan::builder().exclude(glob("z")).exclude(glob("a")).exclude(glob("m")).build();
        let sources: Vec<&str> = scan.exclude.iter().map(GlobPattern::source).collect();
        assert_eq!(sources, vec!["a", "m", "z"]);
    }

    #[test]
    fn empty_builder_yields_default_shaped_config() {
        let SubtreeScan { hidden, exclude, pattern, max_depth } = SubtreeScan::builder().build();
        assert!(!hidden);
        assert_eq!(exclude.as_slice(), []);
        assert!(pattern.is_none());
        assert!(max_depth.is_none());
    }

    /// Duplicate excludes collapse at `build()`: `["a", "a", "z"]` and `["a", "z"]` build one scan.
    #[test]
    fn build_collapses_duplicate_excludes() {
        let with_dup =
            SubtreeScan::builder().exclude(glob("a")).exclude(glob("a")).exclude(glob("z")).build();
        let without_dup = SubtreeScan::builder().exclude(glob("a")).exclude(glob("z")).build();

        let sources: Vec<&str> = with_dup.exclude.iter().map(GlobPattern::source).collect();
        assert_eq!(sources, vec!["a", "z"], "duplicate dropped at build");
        assert_eq!(with_dup, without_dup);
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

        let subtree = ScanConfig::from(SubtreeScan::builder().build());
        assert!(subtree.descends_into(1, true));
        assert!(
            !subtree.descends_into(1, false),
            "Subtree keeps the cross-device refusal under the widened signature",
        );
    }

    /// Fold-completeness ratchet for [`ScanConfig::accepts`]: a fully-populated [`SubtreeScan`] plus
    /// a neutral target; toggling each filter field must move at least one `accepts` verdict on a
    /// small test grid.
    ///
    /// The exhaustive destructure inside `accepts_structural` makes a new field a *compile error*
    /// until folded; this test makes the fold *discriminate*, so the ratchet cannot be satisfied by
    /// folding a new field as a constant.
    ///
    /// Not itself ratcheted: a new field still needs a new mutation here. The compile error from
    /// the destructure is the forcing function that drives the author to add it; this test then
    /// guards that the fold actually discriminates.
    #[test]
    fn accepts_reads_every_field() {
        fn populated() -> SubtreeScan {
            SubtreeScan::builder()
                .hidden(true)
                .exclude(glob("excluded"))
                .pattern(glob("*.rs"))
                .max_depth(NonZeroU32::new(7))
                .build()
        }

        fn verdicts(scan: SubtreeScan, probes: &[(&str, ResourceKind)]) -> Vec<bool> {
            let config = ScanConfig::from(scan);
            probes.iter().map(|(path, kind)| config.accepts(&relative(path), *kind)).collect()
        }

        // Grid of probes: (path, kind). Each probe is chosen so a *single* field toggle shifts its
        // verdict — the other fields are picked to "pass" so the predicate stops on the field under
        // test. Verdicts overlap by design (the predicate short-circuits), so a probe that's already
        // rejected by a *different* field cannot discriminate.
        let probes: &[(&str, ResourceKind)] = &[
            (".hidden_dir", ResourceKind::Dir),
            ("a/b/c/d/e/f/foo.rs", ResourceKind::File),
            ("excluded", ResourceKind::Dir),
            ("foo.txt", ResourceKind::File),
        ];
        let base_verdicts = verdicts(populated(), probes);
        let shifted = |mutate: fn(&mut SubtreeScan)| {
            let mut scan = populated();
            mutate(&mut scan);
            verdicts(scan, probes) != base_verdicts
        };

        assert!(shifted(|scan| scan.hidden = false), "hidden must discriminate");
        assert!(shifted(|scan| scan.exclude.clear()), "exclude must discriminate");
        assert!(shifted(|scan| scan.pattern = None), "pattern must discriminate");
        assert!(shifted(|scan| scan.max_depth = NonZeroU32::new(6)), "max_depth must discriminate");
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
