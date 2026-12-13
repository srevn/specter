//! What a watch is asked to be — its target, its scan knobs and what it runs, said once — and the
//! watches an operator wants, whole.
//!
//! A request ([`SubAttachRequest`]) is addressed to one anchor or to every match of a pattern
//! ([`SubAttachTarget`]). What it runs ([`SubParameters`]) is a program at a scope ([`SpawnSpec`]):
//! a CFG-shaped op IR — [`ActionProgram`] holds a `Box<[ProgramOp]>` walked by a `u32` cursor at
//! the actuator. The surface syntax (validation-side `Action` tree, lives in `specter-config`) folds
//! into the program at validation time; the engine and actuator see only the lowered form.
//!
//! The surface is argv-only — no shell variant.

use crate::path::AttachPath;
use crate::pattern::PatternSpec;
use crate::program::ActionProgram;
use crate::scan::SubtreeScan;
use crate::watcher::ClassSet;
use compact_str::CompactString;
use std::sync::Arc;
use std::time::Duration;

/// What a watch launches when its tree settles: the program and its scope.
///
/// Construction-sealed: [`Self::new`] derives `needs_diff` once from the scope and the program's
/// placeholder set, and private fields make a desynced `needs_diff` unconstructable — there is no
/// way to swap `program` or `scope` without re-deriving. One derivation per *spec*: a request's is
/// sealed at config lowering, and every copy of it is a clone of the sealed value — an Arc bump plus
/// `Copy` fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpawnSpec {
    program: Arc<ActionProgram>,
    scope: EffectScope,
    needs_diff: bool,
}

impl SpawnSpec {
    #[must_use]
    pub fn new(program: Arc<ActionProgram>, scope: EffectScope) -> Self {
        let needs_diff = scope == EffectScope::PerStableFile || program.references_diff_derived();
        Self { program, scope, needs_diff }
    }

    /// The lowered bytecode IR. Borrowed as the `Arc`, so each [`crate::Effect`] takes a refcount
    /// bump — one allocation per validated watch, never re-wrapped.
    #[must_use]
    pub const fn program(&self) -> &Arc<ActionProgram> {
        &self.program
    }

    #[must_use]
    pub const fn scope(&self) -> EffectScope {
        self.scope
    }

    /// Whether emitted Effects need the tree [`crate::Diff`]: true iff `scope` is `PerStableFile`
    /// or the program references a diff-derived placeholder. Derived once at [`Self::new`]; never
    /// re-evaluated.
    #[must_use]
    pub const fn needs_diff(&self) -> bool {
        self.needs_diff
    }
}

/// What a watch runs: its debounce and what it launches — the unit an edit of its parameters
/// replaces.
///
/// Carries no Profile-identity field, so a Sub cannot express (or leak) a sibling Profile's
/// config/mask — demonstrated unrepresentable:
///
/// ```compile_fail
/// use specter_core::SubParameters;
/// let _ = |p: SubParameters| p.events;
/// ```
///
/// ```
/// use specter_core::SubParameters;
/// let _ = |p: SubParameters| p.settle;
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubParameters {
    /// The Sub's debounce. Unlike the request's `max_settle`, it is no part of its Profile's
    /// identity: Subs whose settles alone differ share one Profile.
    pub settle: Duration,
    pub spawn: SpawnSpec,
}

/// What a request is addressed to — the one sum a `[[watch]]` is.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SubAttachTarget {
    /// One anchor, at its path, on disk or not yet: the Sub fires there.
    Path(AttachPath),
    /// Every match of a pattern: the Sub is a template, anchored at the pattern's prefix, that mints
    /// a Sub at each match.
    Pattern(PatternSpec),
}

impl SubAttachTarget {
    /// Where the request attaches: the anchor's own path, or the pattern's prefix.
    #[must_use]
    pub const fn path(&self) -> &AttachPath {
        match self {
            Self::Path(path) => path,
            Self::Pattern(pattern) => &pattern.prefix,
        }
    }
}

/// Public-API request to attach a Sub: its target, and a watch's knobs said once.
///
/// At an anchor the knobs describe the one Sub the request attaches; for a pattern, each Sub its
/// template mints, while the template's own Profile takes its identity from the pattern alone. The
/// identity of the Profile a Sub fires on travels as its preimage — a subtree scan, a ceiling and a
/// mask — so no request seats a firing Sub on a chain. A request cannot say "minted": it names no
/// template.
#[derive(Clone, Debug)]
pub struct SubAttachRequest {
    pub name: CompactString,
    pub target: SubAttachTarget,
    pub scan: SubtreeScan,
    pub max_settle: Duration,
    pub events: ClassSet,
    pub parameters: SubParameters,
}

/// The watches an operator wants, whole: one request a name, in the names' order.
#[derive(Clone, Debug, Default)]
pub struct WatchSet {
    requests: Vec<Arc<SubAttachRequest>>,
}

impl WatchSet {
    /// The request of `name`, where the set holds one.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Arc<SubAttachRequest>> {
        let index =
            self.requests.binary_search_by(|request| request.name.as_str().cmp(name)).ok()?;
        Some(&self.requests[index])
    }

    /// Each request, in the names' order.
    pub fn iter(&self) -> impl Iterator<Item = &Arc<SubAttachRequest>> {
        self.requests.iter()
    }
}

/// In the names' order; of two requests of one name the later is kept, as a map keeps a key's.
impl FromIterator<Arc<SubAttachRequest>> for WatchSet {
    fn from_iter<I: IntoIterator<Item = Arc<SubAttachRequest>>>(requests: I) -> Self {
        let mut requests: Vec<_> = requests.into_iter().collect();
        // Reversed, the stable sort puts the later of two requests of one name first, and the dedup
        // keeps the first.
        requests.reverse();
        requests.sort_by(|a, b| a.name.cmp(&b.name));
        requests.dedup_by(|a, b| a.name == b.name);
        Self { requests }
    }
}

/// Hot-reload diff, computed by the TOML loader.
///
/// Name-keyed: `removed` carries operator watch names; `added`, `modified_identity`, and
/// `modified_parameters` carry pre-id [`SubAttachRequest`]s, each naming its Sub. The engine resolves
/// each name to its [`SubId`](crate::SubId) as it applies the diff: resolving a name is the
/// registry's, not the loader's.
///
/// **The `modified` bucket is split.** Two semantically distinct transformations live behind a
/// "modified watch":
///
/// - **Identity change** (`modified_identity`): the target, the scan, `max_settle` or the events
///   mask differs from the prior spec, for either kind of target. Any of these moves the Sub to
///   another Profile, so the Sub is replaced.
/// - **Params change** (`modified_parameters`): the target and identity are unchanged; only the
///   [`SubParameters`] differ. The live Sub is rebound in place, a template with the set it minted,
///   keeping its Profile.
///
/// The four buckets are name-disjoint by diff construction.
#[derive(Clone, Debug, Default)]
pub struct SubRegistryDiff {
    /// Fresh attaches.
    pub added: Vec<SubAttachRequest>,
    /// Detaches by operator watch name.
    pub removed: Vec<CompactString>,
    /// Identity changes: each replaces the Sub of its name.
    pub modified_identity: Vec<SubAttachRequest>,
    /// Params changes: each rebinds the Sub of its name in place.
    pub modified_parameters: Vec<SubAttachRequest>,
}

impl SubRegistryDiff {
    /// True iff every bucket is empty — the "no Sub-side changes" short-circuit the reload pipeline
    /// tests before handing the diff to the engine. Single point of truth: every bucket future or
    /// present is named here.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.modified_identity.is_empty()
            && self.modified_parameters.is_empty()
    }
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub enum EffectScope {
    #[default]
    SubtreeRoot,
    PerStableFile,
}

crate::words!(EffectScope { SubtreeRoot: "subtree_root", PerStableFile: "per_stable_file" });

#[cfg(test)]
mod tests {
    use super::{
        EffectScope, SpawnSpec, SubAttachRequest, SubAttachTarget, SubParameters, SubRegistryDiff,
        WatchSet,
    };
    use crate::path::AttachPath;
    use crate::program::{ActionProgram, ArgPart, ArgTemplate, Placeholder};
    use crate::scan::SubtreeScan;
    use crate::testkit::single_exec_program;
    use crate::watcher::ClassSet;
    use compact_str::CompactString;
    use std::sync::Arc;
    use std::time::Duration;

    /// A program whose one argument is `placeholder`.
    fn program_with(placeholder: Placeholder) -> Arc<ActionProgram> {
        single_exec_program([ArgTemplate::new([ArgPart::Placeholder(placeholder)])], Duration::MAX)
    }

    /// A request of `name` at `/a`, debounced at `settle`.
    fn request(name: &str, settle: Duration) -> SubAttachRequest {
        SubAttachRequest {
            name: name.into(),
            target: SubAttachTarget::Path(AttachPath::parse("/a").expect("absolute")),
            scan: SubtreeScan::builder().build(),
            max_settle: Duration::from_hours(1),
            events: ClassSet::DEFAULT_SUBTREE_ROOT,
            parameters: SubParameters {
                settle,
                spawn: SpawnSpec::new(program_with(Placeholder::Path), EffectScope::SubtreeRoot),
            },
        }
    }

    #[test]
    fn needs_diff_set_for_per_stable_file_scope() {
        let spec = SpawnSpec::new(program_with(Placeholder::Path), EffectScope::PerStableFile);
        assert!(spec.needs_diff());
    }

    #[test]
    fn needs_diff_set_for_diff_placeholder_in_subtree_scope() {
        let spec = SpawnSpec::new(program_with(Placeholder::Created), EffectScope::SubtreeRoot);
        assert!(spec.needs_diff());
    }

    #[test]
    fn needs_diff_false_for_anchor_subtree_combo() {
        let spec = SpawnSpec::new(program_with(Placeholder::Path), EffectScope::SubtreeRoot);
        assert!(!spec.needs_diff());
    }

    /// Diff is plain data — pins the `Default` shape and the [`SubRegistryDiff::is_empty`] contract
    /// in one place. **Each** of the four buckets independently flips the predicate, so a future
    /// bucket addition that forgets to extend `is_empty` is caught here.
    #[test]
    fn sub_registry_diff_is_empty_per_bucket() {
        assert!(SubRegistryDiff::default().is_empty(), "default is empty");

        let request = request("a", Duration::ZERO);

        for (label, diff) in [
            ("added", SubRegistryDiff { added: vec![request.clone()], ..Default::default() }),
            (
                "removed",
                SubRegistryDiff { removed: vec![CompactString::from("a")], ..Default::default() },
            ),
            (
                "modified_identity",
                SubRegistryDiff { modified_identity: vec![request.clone()], ..Default::default() },
            ),
            (
                "modified_parameters",
                SubRegistryDiff { modified_parameters: vec![request], ..Default::default() },
            ),
        ] {
            assert!(!diff.is_empty(), "populating `{label}` must flip is_empty to false");
        }
    }

    /// A set holds one request a name, in the names' order: of two of one name, the later.
    #[test]
    fn a_set_holds_the_later_request_of_a_name_in_the_names_order() {
        let ms = Duration::from_millis;
        let set: WatchSet = [request("b", ms(1)), request("a", ms(1)), request("b", ms(2))]
            .into_iter()
            .map(Arc::new)
            .collect();
        let held: Vec<(&str, Duration)> =
            set.iter().map(|request| (request.name.as_str(), request.parameters.settle)).collect();
        assert_eq!(held, [("a", ms(1)), ("b", ms(2))]);
        assert_eq!(set.get("b").map(|request| request.parameters.settle), Some(ms(2)));
        assert!(set.get("c").is_none());
    }
}
