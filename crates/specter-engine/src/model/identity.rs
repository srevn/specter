//! A Profile's identity: the scan, the ceiling and the mask it is founded under.
//!
//! An identity is built from either shape of scan: [`ProfileIdentity::new`] from a subtree scan,
//! the identity of a Profile that fires, and [`ProfileIdentity::discovery`] from a pattern's chain
//! alone, whose mask and ceiling it fixes.

use specter_core::{ClassSet, MatchChain, ScanConfig, SubtreeScan};
use std::sync::Arc;
use std::time::Duration;

/// A template's debounce.
///
/// Never a watch's own `settle`, which debounces its reaction: a `settle = "30s"` must not become
/// thirty seconds of mint latency. 150 ms coalesces an untar-style burst of entries into one pass.
pub(super) const DISCOVERY_SETTLE: Duration = Duration::from_millis(150);
/// A discovery Profile's ceiling: it bounds mint latency under sustained chain churn.
const DISCOVERY_MAX_SETTLE: Duration = Duration::from_secs(2);
// A walk whose settle passed its ceiling would meet its deadline before its window closed.
const _: () = assert!(DISCOVERY_SETTLE.as_nanos() <= DISCOVERY_MAX_SETTLE.as_nanos());

/// The scan, the ceiling and the mask a Profile is founded under, frozen for its lifetime.
///
/// Its fields are private: each of its two constructors pairs a shape of scan with the mask and the
/// ceiling it is read under, a subtree's the request's and a chain's its own.
///
/// `config` sits behind an `Arc`, so an identity, and the scan it ships onto every probe, travels
/// as a refcount bump, never a deep copy; the other fields are `Copy`, so `ProfileIdentity: Clone`
/// is cheap by construction.
#[derive(Clone, Debug)]
pub(crate) struct ProfileIdentity {
    config: Arc<ScanConfig>,
    max_settle: Duration,
    events: ClassSet,
}

impl ProfileIdentity {
    /// A firing Profile's identity: a subtree scan under a ceiling and a mask.
    #[must_use]
    pub(crate) fn new(scan: SubtreeScan, max_settle: Duration, events: ClassSet) -> Self {
        Self { config: Arc::new(ScanConfig::Subtree(scan)), max_settle, events }
    }

    /// The identity of the Profile that walks `chain`: its mask is the chain's witness classes and
    /// its ceiling the discovery pair's, whatever the watch over it says, so settle-window silence
    /// witnesses its match set.
    #[must_use]
    pub(crate) fn discovery(chain: Arc<MatchChain>) -> Self {
        Self {
            config: Arc::new(ScanConfig::MatchChain(chain)),
            max_settle: DISCOVERY_MAX_SETTLE,
            events: ClassSet::MEMBERSHIP_CHANGES,
        }
    }

    /// The frozen [`ScanConfig`] axis. Borrow for the shape predicates (`match_chain`,
    /// `exclude_globs`, the witness classes); consumers never take ownership through this. Not
    /// `const`: the read derefs through the `Arc`.
    #[must_use]
    pub(super) fn config(&self) -> &ScanConfig {
        &self.config
    }

    /// The same frozen [`ScanConfig`] behind its sharing handle — for carriers that ship the config
    /// onward as a refcount bump (the Profile's `config_shared`, and through it the probe wire).
    /// Every plain reader borrows through [`Self::config`] instead.
    #[must_use]
    pub(super) const fn config_shared(&self) -> &Arc<ScanConfig> {
        &self.config
    }

    /// The settle-deadline ceiling axis.
    #[must_use]
    pub(crate) const fn max_settle(&self) -> Duration {
        self.max_settle
    }

    /// The user-declared event-class mask axis.
    #[must_use]
    pub(crate) const fn events(&self) -> ClassSet {
        self.events
    }

    /// Whether [`Self::new`] built this identity from `scan`, `max_settle` and `events`.
    #[must_use]
    pub(crate) fn seals(&self, scan: &SubtreeScan, max_settle: Duration, events: ClassSet) -> bool {
        // Whole: a new axis is compared before it compiles.
        let Self { config, max_settle: sealed_max_settle, events: sealed_events } = self;
        config.subtree() == Some(scan)
            && *sealed_max_settle == max_settle
            && *sealed_events == events
    }
}

#[cfg(test)]
mod tests {
    use super::ProfileIdentity;
    use specter_core::{ClassSet, MatchChain, PatternSpec, ScanConfig, SubtreeScan};
    use std::sync::Arc;
    use std::time::Duration;

    /// The chain `pattern` matches below its prefix.
    fn chain(pattern: &str) -> Arc<MatchChain> {
        PatternSpec::parse(pattern).expect("test pattern parses").chain
    }

    /// An identity seals the knobs that built it, and no knob set with one of its axes moved.
    #[test]
    fn seals_discriminates_every_axis() {
        let scan = SubtreeScan::builder().build();
        let max_settle = Duration::from_secs(7);
        let events = ClassSet::CONTENT | ClassSet::METADATA;
        let identity = ProfileIdentity::new(scan.clone(), max_settle, events);

        assert!(identity.seals(&scan, max_settle, events), "the knobs that built it");
        let hidden = SubtreeScan::builder().hidden(true).build();
        assert!(!identity.seals(&hidden, max_settle, events), "the scan must discriminate");
        let longer = Duration::from_secs(8);
        assert!(!identity.seals(&scan, longer, events), "max_settle must discriminate");
        assert!(!identity.seals(&scan, max_settle, ClassSet::CONTENT), "events must discriminate");
    }

    /// A chain's identity is the chain alone: STRUCTURE, the classes that witness a match set, under
    /// the discovery ceiling.
    #[test]
    fn discovery_identity_is_the_chain_under_its_own_mask_and_ceiling() {
        let identity = ProfileIdentity::discovery(chain("/srv/*/log"));
        assert_eq!(identity.config(), &ScanConfig::MatchChain(chain("/srv/*/log")));
        assert_eq!(identity.events(), ClassSet::STRUCTURE);
        assert_eq!(identity.max_settle(), Duration::from_secs(2));
    }
}
