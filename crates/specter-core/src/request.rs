//! What a watch is asked to be — its target, its scan knobs and what it runs, said once — and the
//! watches an operator wants, whole.
//!
//! A request ([`WatchRequest`]) is addressed to one anchor or to every match of a pattern
//! ([`WatchTarget`]). What it runs ([`WatchParameters`]) is how its bursts are timed ([`SettleSpec`])
//! and its actions at a scope ([`SpawnSpec`]).

use crate::action::Action;
use crate::name::WatchName;
use crate::path::AttachPath;
use crate::pattern::PatternSpec;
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

/// What a watch launches when its tree settles: its actions, and what they run over.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpawnSpec {
    /// Shared with each [`crate::Effect`] of its runs.
    pub actions: Arc<[Action]>,
    pub scope: EffectScope,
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
    pub name: WatchName,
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
    use crate::scan::SubtreeScan;
    use crate::testkit::{true_actions, watch_name};
    use crate::watcher::ClassSet;
    use std::sync::Arc;
    use std::time::Duration;

    /// A request of `name` at `/a`, debounced at `settle`.
    fn request(name: &str, settle: Duration) -> WatchRequest {
        WatchRequest {
            name: watch_name(name),
            target: WatchTarget::Path(AttachPath::parse("/a").expect("absolute")),
            scan: SubtreeScan::builder().build(),
            events: ClassSet::DEFAULT_SUBTREE_ROOT,
            parameters: WatchParameters {
                settle: SettleSpec { settle, max_settle: Duration::from_hours(1) },
                spawn: SpawnSpec { actions: true_actions(), scope: EffectScope::SubtreeRoot },
            },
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
            set.iter().map(|request| (&*request.name, request.parameters.settle.settle)).collect();
        assert_eq!(held, [("a", ms(1)), ("b", ms(2))]);
        assert_eq!(set.get("b").map(|request| request.parameters.settle.settle), Some(ms(2)));
        assert!(set.get("c").is_none());
    }
}
