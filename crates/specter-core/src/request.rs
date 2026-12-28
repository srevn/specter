//! What a watch is asked to be — its target, its scan knobs and what it runs, said once — and the
//! watches an operator wants, whole, each its request beside where its path leads.
//!
//! A request ([`WatchRequest`]) is addressed to one anchor or to every match of a pattern
//! ([`WatchTarget`]). What it runs ([`WatchParameters`]) is how its bursts are timed ([`SettleSpec`])
//! and its actions at a scope ([`SpawnSpec`]).

use crate::action::Action;
use crate::name::WatchName;
use crate::path::AttachPath;
use crate::pattern::{MatchChain, PatternSpec};
use crate::scan::SubtreeScan;
use crate::watcher::ClassSet;
use std::collections::BTreeMap;
use std::fmt;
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

/// What a watch runs: how its bursts are timed and what it launches.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchParameters {
    pub settle: SettleSpec,
    pub spawn: SpawnSpec,
}

/// What a request is addressed to — the one sum a `[[watch]]` is.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WatchTarget {
    /// One anchor, where its path leads, on disk or not yet: the watch fires there.
    Path(AttachPath),
    /// Every match of a pattern: the watch is a dynamic watch, anchored where the pattern's prefix
    /// leads, that mints a watch at each match.
    Pattern(PatternSpec),
}

impl WatchTarget {
    /// Its path, or its pattern's up to the first glob, as the request writes it. Where that leads,
    /// and so where a watch stands, is no word of the request's ([`WantedWatch::anchor`]).
    #[must_use]
    pub const fn written_path(&self) -> &AttachPath {
        match self {
            Self::Path(path) => path,
            Self::Pattern(pattern) => &pattern.prefix,
        }
    }

    /// What it matches below that path: a pattern's chain, and nothing for one anchor.
    #[must_use]
    pub const fn chain(&self) -> Option<&Arc<MatchChain>> {
        match self {
            Self::Path(_) => None,
            Self::Pattern(pattern) => Some(&pattern.chain),
        }
    }
}

/// The path a `[[watch]]` writes, a pattern whole.
impl fmt::Display for WatchTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(path) => f.write_str(path.as_str()),
            Self::Pattern(pattern) => pattern.fmt(f),
        }
    }
}

/// What one watch is asked to be, by its name: its target, and its knobs said once.
///
/// At an anchor the knobs describe the one watch the request attaches; for a pattern, each match
/// its dynamic watch mints, while the dynamic watch's own walk reads the pattern alone. The scan is
/// a subtree's by its type, so no request seats a watch that runs on a chain. A request cannot say
/// "minted": it names no dynamic watch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchRequest {
    pub name: WatchName,
    pub target: WatchTarget,
    pub scan: SubtreeScan,
    pub events: ClassSet,
    pub parameters: WatchParameters,
}

/// A watch wanted: what it is asked to be, and where its path leads. The file says the one and the
/// disk the other, so a link that comes to lead elsewhere moves the anchor and no word of the
/// request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WantedWatch {
    /// Shared: one value from the file to the watch that runs it.
    pub request: Arc<WatchRequest>,
    /// Where the watch attaches: where [`WatchTarget::written_path`] leads.
    pub anchor: AttachPath,
}

/// The watches an operator wants, whole: one a name, in the names' order.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WatchSet(BTreeMap<WatchName, WantedWatch>);

impl WatchSet {
    /// The watch wanted under `name`, where the set holds one.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&WantedWatch> {
        self.0.get(name)
    }

    /// Each watch wanted, in the names' order.
    pub fn iter(&self) -> impl Iterator<Item = &WantedWatch> {
        self.0.values()
    }
}

/// Each under its request's name; of two of one name the later is kept, as a map keeps a key's.
impl FromIterator<WantedWatch> for WatchSet {
    fn from_iter<I: IntoIterator<Item = WantedWatch>>(watches: I) -> Self {
        Self(watches.into_iter().map(|watch| (watch.request.name.clone(), watch)).collect())
    }
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub enum EffectScope {
    #[default]
    SubtreeRoot,
    PerStableFile,
}

crate::words!(EffectScope { SubtreeRoot: "subtree-root", PerStableFile: "per-stable-file" });
