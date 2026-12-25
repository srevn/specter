//! What a watch is asked to be — its target, its scan knobs and what it runs, said once — and the
//! watches an operator wants, whole.
//!
//! A request ([`WatchRequest`]) is addressed to one anchor or to every match of a pattern
//! ([`WatchTarget`]). What it runs ([`WatchParameters`]) is how its bursts are timed ([`SettleSpec`])
//! and a program at a scope ([`SpawnSpec`]): a CFG-shaped op IR — [`ActionProgram`] holds a
//! `Box<[ProgramOp]>` walked by a `u32` cursor at the actuator. The surface syntax (validation-side
//! `Action` tree, lives in `specter-config`) folds into the program at validation time; the engine
//! and actuator see only the lowered form.
//!
//! The surface is argv-only — no shell variant.

use crate::path::AttachPath;
use crate::pattern::PatternSpec;
use crate::program::ActionProgram;
use crate::scan::SubtreeScan;
use crate::watcher::ClassSet;
use std::sync::Arc;
use std::time::Duration;

/// What a watch's bursts are timed by: the quiet a window waits for, and the bound a burst that finds
/// none is concluded at.
///
/// Neither field bounds the other: a config's validation holds the order it accepts, and a bound
/// inside its window concludes the burst at the bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SettleSpec {
    pub settle: Duration,
    pub max_settle: Duration,
}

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

/// What a watch runs: how its bursts are timed and what it launches — the unit an edit of its
/// parameters replaces.
///
/// Carries none of what a watch's tree is read under, so a watch's parameters cannot express (or
/// leak) a sibling watch's scan or mask — demonstrated unrepresentable:
///
/// ```compile_fail
/// use specter_core::WatchParameters;
/// let _ = |p: WatchParameters| p.events;
/// ```
///
/// ```
/// use specter_core::WatchParameters;
/// let _ = |p: WatchParameters| p.settle;
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchParameters {
    pub settle: SettleSpec,
    pub spawn: SpawnSpec,
}

/// What a request is addressed to — the one sum a `[[watch]]` is.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WatchTarget {
    /// One anchor, at its path, on disk or not yet: the watch fires there.
    Path(AttachPath),
    /// Every match of a pattern: the watch is a dynamic watch, anchored at the pattern's prefix,
    /// that mints a watch at each match.
    Pattern(PatternSpec),
}

impl WatchTarget {
    /// Where the request attaches: the anchor's own path, or the pattern's prefix.
    #[must_use]
    pub const fn path(&self) -> &AttachPath {
        match self {
            Self::Path(path) => path,
            Self::Pattern(pattern) => &pattern.prefix,
        }
    }

    /// [`Self::path`], to move where the request attaches: a pattern keeps its chain.
    #[must_use]
    pub const fn path_mut(&mut self) -> &mut AttachPath {
        match self {
            Self::Path(path) => path,
            Self::Pattern(pattern) => &mut pattern.prefix,
        }
    }
}

/// One watch an operator wants, by its name: its target, and its knobs said once.
///
/// At an anchor the knobs describe the one watch the request attaches; for a pattern, each match
/// its dynamic watch mints, while the dynamic watch's own walk reads the pattern alone. The scan a
/// watch that runs is read under travels as its preimage, a subtree scan, so no request seats a watch
/// that runs on a chain. A request cannot say "minted": it names no dynamic watch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchRequest {
    pub name: Arc<str>,
    pub target: WatchTarget,
    pub scan: SubtreeScan,
    pub events: ClassSet,
    pub parameters: WatchParameters,
}

/// The watches an operator wants, whole: one request a name, in the names' order.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WatchSet {
    requests: Vec<Arc<WatchRequest>>,
}

impl WatchSet {
    /// The request of `name`, where the set holds one.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Arc<WatchRequest>> {
        let index = self.requests.binary_search_by(|request| (*request.name).cmp(name)).ok()?;
        Some(&self.requests[index])
    }

    /// Each request, in the names' order.
    pub fn iter(&self) -> impl Iterator<Item = &Arc<WatchRequest>> {
        self.requests.iter()
    }

    /// How many requests it holds.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.requests.len()
    }

    /// Whether it holds none.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.requests.is_empty()
    }
}

/// In the names' order; of two requests of one name the later is kept, as a map keeps a key's.
impl FromIterator<Arc<WatchRequest>> for WatchSet {
    fn from_iter<I: IntoIterator<Item = Arc<WatchRequest>>>(requests: I) -> Self {
        let mut requests: Vec<_> = requests.into_iter().collect();
        // Reversed, the stable sort puts the later of two requests of one name first, and the dedup
        // keeps the first.
        requests.reverse();
        requests.sort_by(|a, b| a.name.cmp(&b.name));
        requests.dedup_by(|a, b| a.name == b.name);
        Self { requests }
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
        EffectScope, SettleSpec, SpawnSpec, WatchParameters, WatchRequest, WatchSet, WatchTarget,
    };
    use crate::path::AttachPath;
    use crate::program::{ActionProgram, ArgPart, ArgTemplate, Placeholder};
    use crate::scan::SubtreeScan;
    use crate::testkit::single_exec_program;
    use crate::watcher::ClassSet;
    use std::sync::Arc;
    use std::time::Duration;

    /// A program whose one argument is `placeholder`.
    fn program_with(placeholder: Placeholder) -> Arc<ActionProgram> {
        single_exec_program([ArgTemplate::new([ArgPart::Placeholder(placeholder)])], Duration::MAX)
    }

    /// A request of `name` at `/a`, debounced at `settle`.
    fn request(name: &str, settle: Duration) -> WatchRequest {
        WatchRequest {
            name: name.into(),
            target: WatchTarget::Path(AttachPath::parse("/a").expect("absolute")),
            scan: SubtreeScan::builder().build(),
            events: ClassSet::DEFAULT_SUBTREE_ROOT,
            parameters: WatchParameters {
                settle: SettleSpec { settle, max_settle: Duration::from_hours(1) },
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

    /// A set holds one request a name, in the names' order: of two of one name, the later.
    #[test]
    fn a_set_holds_the_later_request_of_a_name_in_the_names_order() {
        let ms = Duration::from_millis;
        let set: WatchSet = [request("b", ms(1)), request("a", ms(1)), request("b", ms(2))]
            .into_iter()
            .map(Arc::new)
            .collect();
        let held: Vec<(&str, Duration)> =
            set.iter().map(|request| (&*request.name, request.parameters.settle.settle)).collect();
        assert_eq!(held, [("a", ms(1)), ("b", ms(2))]);
        assert_eq!(set.get("b").map(|request| request.parameters.settle.settle), Some(ms(2)));
        assert!(set.get("c").is_none());
    }
}
