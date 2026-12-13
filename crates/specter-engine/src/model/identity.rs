//! A Profile's identity: the scan, the ceiling and the mask Subs share a Profile by, sealed over
//! their canonical hash.
//!
//! The hash folds the scan's own bytes ([`ScanConfig::encode_into`]), then the ceiling, then the
//! mask. A new field of a scan is a compile error at the encoder's exhaustive destructure until it
//! is written; a new axis of the identity is one at the seal's struct literal until it holds a field,
//! and folds beside it — the fold-completeness ratchet.
//!
//! An identity is built from either shape of scan: [`ProfileIdentity::new`] from a subtree scan,
//! the identity of a Profile that fires, and [`ProfileIdentity::discovery`] from a pattern's chain
//! alone, whose mask and ceiling it fixes.

use specter_core::hash::hasher;
use specter_core::{ClassSet, MatchChain, ScanConfig, SubtreeScan};
use std::sync::Arc;
use std::time::Duration;

/// The settle a discovery Profile is founded at, and a template's debounce.
///
/// Never a watch's own `settle`, which debounces its reaction: a `settle = "30s"` must not become
/// thirty seconds of mint latency. 150 ms coalesces an untar-style burst of entries into one pass.
pub(super) const DISCOVERY_SETTLE: Duration = Duration::from_millis(150);
/// A discovery Profile's ceiling: it bounds mint latency under sustained chain churn.
const DISCOVERY_MAX_SETTLE: Duration = Duration::from_secs(2);
// The order `Profile::new` asserts of every Profile: no settle above its ceiling.
const _: () = assert!(DISCOVERY_SETTLE.as_nanos() <= DISCOVERY_MAX_SETTLE.as_nanos());

/// The Profile partition key's config half, reified.
///
/// The inputs whose canonical hash decides which Profile a Sub joins (equal hash ⇒ shared
/// Profile/snapshot/burst). Deliberately neither `Hash` nor `Eq`/`Ord`: [`Self::config_hash`] is
/// the partition's key, and a structural derive would be a second key that could diverge from it.
/// [`Self::seals`] asks another question, whether given knobs built this identity, and parts from
/// the key only where two knob sets share one hash.
///
/// Sealed: private fields, two constructors, and the hash computed once inside them. "The hash agrees
/// with its preimage" is thereby a structural property, not a documented convention — no construction
/// or mutation path can produce an identity whose `hash` disagrees with its axes, so every carrier
/// reads the same precomputed key instead of re-deriving it.
///
/// `config` sits behind an `Arc`, so an identity, and the scan it ships onto every probe, travels
/// as a refcount bump, never a deep copy; the other fields are `Copy`, so `ProfileIdentity: Clone`
/// is cheap by construction.
#[derive(Clone, Debug)]
pub(crate) struct ProfileIdentity {
    config: Arc<ScanConfig>,
    max_settle: Duration,
    events: ClassSet,
    /// The Profile partition key itself: the three axes above, folded once at construction.
    hash: u64,
}

impl ProfileIdentity {
    /// A firing Profile's identity: a subtree scan under a ceiling and a mask.
    #[must_use]
    pub(crate) fn new(scan: SubtreeScan, max_settle: Duration, events: ClassSet) -> Self {
        Self::seal(ScanConfig::Subtree(scan), max_settle, events)
    }

    /// The identity of the Profile that walks `chain`: its mask is the chain's witness classes and
    /// its ceiling the discovery pair's, so one chain is one Profile at an anchor whatever the
    /// watches over it say, and settle-window silence witnesses its match set.
    #[must_use]
    pub(crate) fn discovery(chain: Arc<MatchChain>) -> Self {
        Self::seal(
            ScanConfig::MatchChain(chain),
            DISCOVERY_MAX_SETTLE,
            ClassSet::MEMBERSHIP_CHANGES,
        )
    }

    /// Freeze the three identity axes and seal their canonical hash in one step: the scan's bytes,
    /// then the ceiling, then the mask.
    fn seal(config: ScanConfig, max_settle: Duration, events: ClassSet) -> Self {
        let mut hasher = hasher();
        config.encode_into(&mut hasher);
        // Fold-completeness ratchet, identity tier: a new axis is a compile error at this literal
        // until it holds a field, and silently merges Profiles until it also folds here, which no
        // compiler checks: `hash_discriminates_every_axis` fails, given its line.
        hasher.put_u128(max_settle.as_nanos());
        hasher.put_u8(events.bits());
        Self { config: Arc::new(config), max_settle, events, hash: hasher.finish_u64() }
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

    /// The settle-deadline ceiling axis (folds into [`Self::config_hash`]).
    #[must_use]
    pub(crate) const fn max_settle(&self) -> Duration {
        self.max_settle
    }

    /// The user-declared event-class mask axis (folds into [`Self::config_hash`]).
    #[must_use]
    pub(crate) const fn events(&self) -> ClassSet {
        self.events
    }

    /// Whether [`Self::new`] built this identity from `scan`, `max_settle` and `events`: by the
    /// preimage, so two knob sets under one key are told apart.
    #[must_use]
    pub(crate) fn seals(&self, scan: &SubtreeScan, max_settle: Duration, events: ClassSet) -> bool {
        // Whole, as `seal` writes it: a new axis is compared before it compiles.
        let Self { config, max_settle: sealed_max_settle, events: sealed_events, hash: _ } = self;
        config.subtree() == Some(scan)
            && *sealed_max_settle == max_settle
            && *sealed_events == events
    }

    /// Canonical hash of this identity — the single public hashing route for Profile partitioning.
    /// A field read: the fold ran once, when the identity was built.
    #[must_use]
    pub(crate) const fn config_hash(&self) -> u64 {
        self.hash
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

    const SETTLE: Duration = Duration::from_secs(6);
    const NO_EVENTS: ClassSet = ClassSet::EMPTY;

    #[test]
    fn hash_distinguishes_max_settle() {
        let config_hash = |max_settle| {
            ProfileIdentity::new(SubtreeScan::builder().build(), max_settle, NO_EVENTS)
                .config_hash()
        };
        assert_ne!(config_hash(Duration::from_secs(1)), config_hash(Duration::from_secs(2)));
    }

    /// `events` is part of `config_hash`. Two Subs differing only on the class mask must fork
    /// separate Profiles ("Profile-union infection" defence).
    #[test]
    fn hash_distinguishes_events_mask() {
        let config_hash = |events| {
            ProfileIdentity::new(SubtreeScan::builder().build(), SETTLE, events).config_hash()
        };
        let empty = config_hash(ClassSet::EMPTY);
        let content = config_hash(ClassSet::CONTENT);
        let metadata = config_hash(ClassSet::METADATA);
        let content_metadata = config_hash(ClassSet::CONTENT | ClassSet::METADATA);
        // Pairwise distinct — every distinct mask produces a distinct hash.
        assert_ne!(empty, content);
        assert_ne!(empty, metadata);
        assert_ne!(empty, content_metadata);
        assert_ne!(content, metadata);
        assert_ne!(content, content_metadata);
        assert_ne!(metadata, content_metadata);
    }

    /// The partition key is order-stable across `events` mask: the canonical bit representation
    /// determines the fold, not call order.
    #[test]
    fn hash_events_is_canonical_over_or_order() {
        let config_hash = |events| {
            ProfileIdentity::new(SubtreeScan::builder().build(), SETTLE, events).config_hash()
        };
        let content_first = ClassSet::CONTENT | ClassSet::METADATA;
        let metadata_first = ClassSet::METADATA | ClassSet::CONTENT;
        assert_eq!(config_hash(content_first), config_hash(metadata_first));
    }

    /// The identity tier's complement to its struct literal, which forces a new axis a field but
    /// not a fold: from a base with every axis set, toggling any one must move the partition key. A
    /// scan is one axis here; its fields are its bytes' to tell apart
    /// (`hash_discriminates_every_populated_field`).
    ///
    /// Not itself ratcheted: a new axis still needs a new `assert_ne!` line here.
    #[test]
    fn hash_discriminates_every_axis() {
        let config_hash =
            |scan, max_settle, events| ProfileIdentity::new(scan, max_settle, events).config_hash();
        let scan = SubtreeScan::builder().build();
        let max_settle = Duration::from_secs(7);
        let events = ClassSet::CONTENT | ClassSet::METADATA;

        let base_hash = config_hash(scan.clone(), max_settle, events);

        assert_ne!(
            base_hash,
            config_hash(SubtreeScan::builder().hidden(true).build(), max_settle, events),
            "the scan must discriminate"
        );
        assert_ne!(
            base_hash,
            config_hash(scan.clone(), Duration::from_secs(8), events),
            "max_settle must discriminate"
        );
        assert_ne!(
            base_hash,
            config_hash(scan, max_settle, ClassSet::CONTENT),
            "events must discriminate"
        );
    }

    /// `seals` beside `seal`: an identity seals the knobs that built it, and no knob set with one
    /// of its axes moved.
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
    /// the discovery ceiling. Two parses of one chain are one Profile.
    #[test]
    fn discovery_identity_is_the_chain_under_its_own_mask_and_ceiling() {
        let identity = ProfileIdentity::discovery(chain("/srv/*/log"));
        assert_eq!(identity.config(), &ScanConfig::MatchChain(chain("/srv/*/log")));
        assert_eq!(identity.events(), ClassSet::STRUCTURE);
        assert_eq!(identity.max_settle(), Duration::from_secs(2));
        assert_eq!(
            identity.config_hash(),
            ProfileIdentity::discovery(chain("/srv/*/log")).config_hash(),
        );
    }

    /// Golden test — pins the partition key of a default scan under a one-second ceiling and an empty
    /// mask: the scan's bytes, then the ceiling, then the mask. Drift here changes every Profile's
    /// `config_hash` this binary computes; update only this constant after a deliberate review.
    #[test]
    fn profile_identity_config_hash_matches_golden() {
        let identity = ProfileIdentity::new(
            SubtreeScan::builder().build(),
            Duration::from_secs(1),
            ClassSet::EMPTY,
        );
        assert_eq!(identity.config_hash(), GOLDEN_HASH);
    }

    const GOLDEN_HASH: u64 = 0x49FE_0EB9_4F17_13E0;
}
