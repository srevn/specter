//! What a watch does when its tree settles, and what that keeps: a watch that runs a command keeps
//! what its runs left and its `absorb` window, and a dynamic watch, which holds a watch a match of
//! its chain, keeps what it stamps on each and where its enumeration stands.

use crate::model::burst::RunEnd;
use specter_core::{
    AbsorbMode, ClassSet, MintEntry, ScanConfig, SubtreeScan, WatchId, WatchParameters,
};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A dynamic watch's own debounce, its walk's.
///
/// Never what a match runs, which debounces its reaction: a `settle = "30s"` must not become thirty
/// seconds of mint latency. 150 ms coalesces an untar-style burst of entries into one pass.
pub(super) const DISCOVERY_SETTLE: Duration = Duration::from_millis(150);
/// A dynamic watch's own ceiling: it bounds mint latency under sustained chain churn.
pub(super) const DISCOVERY_MAX_SETTLE: Duration = Duration::from_secs(2);
// A walk whose settle passed its ceiling would meet its deadline before its window closed.
const _: () = assert!(DISCOVERY_SETTLE.as_nanos() <= DISCOVERY_MAX_SETTLE.as_nanos());

/// What a watch does when its tree settles, and what that keeps at rest: the one discriminant of a
/// watch's kind.
///
/// Its variants' fields are as open as the enum, by the language: what keeps a writer out is the
/// watch's private field that holds it, lent shared ([`crate::model::Watch::reaction`]).
#[derive(Debug)]
pub(crate) enum Reaction {
    /// It runs a command where its view differs from its baseline.
    Spawn { origin: WatchOrigin, state: SpawnState },
    /// A dynamic watch: it holds a watch a match of its chain, and runs nothing.
    Mint { spec: MintSpec, state: MintState },
}

impl Reaction {
    /// The dynamic watch that minted its watch; `None` for a watch a request declared.
    #[must_use]
    pub(super) const fn minted_by(&self) -> Option<WatchId> {
        match self {
            Self::Spawn { origin: WatchOrigin::Minted { template }, .. } => Some(*template),
            Self::Spawn { origin: WatchOrigin::Declared(_), .. } | Self::Mint { .. } => None,
        }
    }

    /// What a watch that runs keeps, for `edge`, which writes it: a dynamic watch keeps none, and
    /// runs nothing, so an edge that reaches one is a breach of its caller, loud in a debug build.
    pub(super) fn spawn_state_mut(&mut self, edge: &str) -> Option<&mut SpawnState> {
        match self {
            Self::Spawn { state, .. } => Some(state),
            Self::Mint { .. } => {
                debug_assert!(false, "{edge} reached a dynamic watch, which runs no command");
                None
            }
        }
    }

    /// What a dynamic watch keeps, for `edge`, which writes it — [`Self::spawn_state_mut`]'s twin:
    /// a watch that runs keeps none.
    pub(super) fn mint_state_mut(&mut self, edge: &str) -> Option<&mut MintState> {
        match self {
            Self::Mint { state, .. } => Some(state),
            Self::Spawn { .. } => {
                debug_assert!(false, "{edge} reached a watch that runs, which mints nothing");
                None
            }
        }
    }

    /// [`crate::model::Watch::rebind`]'s write: the parameters an edit replaces, a declared watch's
    /// own or those a dynamic watch stamps, take `parameters` where they differ; returns whether
    /// they moved. A match holds none of its own, so one handed here is a breach, loud in a debug
    /// build, and moves nothing.
    pub(super) fn rebind(&mut self, parameters: &WatchParameters) -> bool {
        let held = match self {
            Self::Spawn { origin: WatchOrigin::Declared(held), .. } => held,
            Self::Mint { spec, .. } => &mut spec.parameters,
            Self::Spawn { origin: WatchOrigin::Minted { .. }, .. } => {
                debug_assert!(false, "a rebind is handed a match, which runs its dynamic watch's");
                return false;
            }
        };
        // By value: a program lowered again is equal by its ops, one shared by its pointer first.
        if *held == *parameters {
            return false;
        }
        held.clone_from(parameters);
        true
    }
}

/// Whose parameters a watch that runs reads.
#[derive(Debug)]
pub(crate) enum WatchOrigin {
    /// A request declared it: its parameters are its own.
    Declared(WatchParameters),
    /// The dynamic watch numbered `template` minted it: it reads what that watch stamps
    /// ([`crate::model::Watches::parameters`]). Inside `Spawn`, a match that mints is
    /// unrepresentable, and a removal's cascade is one deep.
    Minted { template: WatchId },
}

/// What a watch that runs keeps at rest: what its runs left, its `absorb` window, and the bursts it
/// folded or that owed no run.
#[derive(Debug, Default)]
pub(crate) struct SpawnState {
    history: FireHistory,
    /// The operator's `absorb` window, `None` where none is armed: the intent each burst consults
    /// once, at its birth, to latch its fold ([`crate::model::PreFireBurst::fold_latched`]). Lent
    /// only while live, so an expired window needs no clearing.
    absorb: Option<AbsorbWindow>,
    /// The bursts an `absorb` folded, the mirror of [`FireHistory::fire_count`].
    absorb_count: u64,
    /// The bursts something asked for quiet that concluded on the baseline, owing no run:
    /// `absorb_count`'s twin, the decision being the watch's as a fold is.
    suppressed_count: u64,
}

impl SpawnState {
    /// What its runs left.
    #[must_use]
    pub(crate) const fn history(&self) -> &FireHistory {
        &self.history
    }

    /// Its `absorb` window, where one is live at `now` (`now < expiry`): the one home of the liveness
    /// test, read without `&mut`, so an expired window stays until it is replaced.
    #[must_use]
    pub(super) fn absorb_window_if_live(&self, now: Instant) -> Option<&AbsorbWindow> {
        self.absorb.as_ref().filter(|window| now < window.expiry)
    }

    /// The bursts an `absorb` folded.
    #[must_use]
    pub(crate) const fn absorb_count(&self) -> u64 {
        self.absorb_count
    }

    /// The bursts something asked for quiet that owed no run.
    #[must_use]
    pub(crate) const fn suppressed_count(&self) -> u64 {
        self.suppressed_count
    }

    /// A fire emitted `count` Effects at `now`: [`FireHistory::fire_count`] bumped by `count`,
    /// saturating, and [`FireHistory::last_fired_at`] stamped. `count` is a subtree run's `1`, or a
    /// per-file run's files.
    pub(super) fn record_fired(&mut self, count: NonZeroU32, now: Instant) {
        self.history.fire_count = self.history.fire_count.saturating_add(u64::from(count.get()));
        self.history.last_fired_at = Some(now);
    }

    /// A run ended as `end` at `now`: [`FireHistory::last_run`].
    pub(super) const fn record_ended(&mut self, end: RunEnd, now: Instant) {
        self.history.last_run = Some((now, end));
    }

    /// Arm the window, or re-arm it: last writer wins, over its mode and its expiry alike.
    pub(super) const fn arm_absorb(&mut self, expiry: Instant, mode: AbsorbMode) {
        self.absorb = Some(AbsorbWindow { expiry, mode });
    }

    /// A burst folded: counted whether or not the window is still live, since the latch, frozen at
    /// the burst's birth, folds all the same; and a [`AbsorbMode::ConsumeOnFirst`] window, by the
    /// mode it holds now, is spent. Saturating.
    pub(super) const fn note_absorb_fold(&mut self) {
        self.absorb_count = self.absorb_count.saturating_add(1);
        if matches!(self.absorb, Some(AbsorbWindow { mode: AbsorbMode::ConsumeOnFirst, .. })) {
            self.absorb = None;
        }
    }

    /// A burst asked for quiet concluded on the baseline: counted, saturating.
    pub(super) const fn note_suppressed(&mut self) {
        self.suppressed_count = self.suppressed_count.saturating_add(1);
    }
}

/// What a watch's own runs leave for the operator to read; `Default` is "never run". Whether a burst
/// runs is its watch's to decide, by the baseline: nothing here decides.
///
/// Kept apart from [`WatchParameters`]: parameters are what an edit replaces, and a dynamic watch's
/// are what each of its matches runs, while each watch keeps its own history through both.
#[derive(Debug, Default)]
pub struct FireHistory {
    /// The engine's instant of the watch's last Effect emission; `None` until the first.
    pub last_fired_at: Option<Instant>,
    /// Cumulative Effect emissions across the watch's lifetime — `SubtreeRoot` increments by 1 per
    /// fire, `PerStableFile` by the per-file count of the emission pass. Saturating.
    pub fire_count: u64,
    /// How the watch's last run ended, at the engine instant its last command completed; `None` until
    /// a first run has ended. A run dropped mid-way, its watch's anchor refused, ends nowhere, so
    /// it can be older than [`Self::last_fired_at`] with no run in flight.
    pub last_run: Option<(Instant, RunEnd)>,
}

/// Operator `absorb` window — the per-watch record of intent that *outlives* individual bursts (a
/// long replication transfer can outlast many settle windows).
///
/// Plain data: a window past its `expiry` is inert, and lent only while live. No timer backs it —
/// an un-consumed window needs no wake-up to go inert.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct AbsorbWindow {
    /// The instant at or past which the window is inert.
    pub expiry: Instant,
    /// Retirement discipline — see [`AbsorbMode`].
    pub mode: AbsorbMode,
}

/// What a dynamic watch stamps on each match: the scan, the mask and the ceiling its tree is read
/// under, and the parameters it runs, which each match reads through it
/// ([`crate::model::Watches::parameters`]).
///
/// Built once, from a request's knobs ([`Self::new`]): its scan is a subtree's, so no match sits on
/// a chain. An edit of what it stamps replaces the dynamic watch, where an edit of the parameters
/// rebinds them ([`crate::model::Watch::rebind`]).
#[derive(Debug)]
pub(crate) struct MintSpec {
    /// Behind its sharing handle: each match takes it as a refcount bump.
    scan_config: Arc<ScanConfig>,
    events: ClassSet,
    max_settle: Duration,
    parameters: WatchParameters,
}

impl MintSpec {
    /// What a dynamic watch stamps from its request's knobs: `scan` under `max_settle` and `events`,
    /// and `parameters`.
    #[must_use]
    pub(super) fn new(
        scan: SubtreeScan, max_settle: Duration, events: ClassSet, parameters: WatchParameters,
    ) -> Self {
        Self { scan_config: Arc::new(ScanConfig::Subtree(scan)), events, max_settle, parameters }
    }

    /// The scan each match's tree is read under.
    #[must_use]
    pub(super) const fn scan_config(&self) -> &Arc<ScanConfig> {
        &self.scan_config
    }

    /// The mask each match hears its tree by.
    #[must_use]
    pub(crate) const fn events(&self) -> ClassSet {
        self.events
    }

    /// The ceiling each match's bursts are bounded by.
    #[must_use]
    pub(crate) const fn max_settle(&self) -> Duration {
        self.max_settle
    }

    /// What each match runs.
    #[must_use]
    pub(crate) const fn parameters(&self) -> &WatchParameters {
        &self.parameters
    }
}

/// A line a dynamic watch makes once in its lifetime ([`MintState::narrate_once`]).
#[derive(Clone, Copy, Debug)]
pub(crate) enum MintNarration {
    /// [`specter_core::Diagnostic::DiscoveryFanoutThreshold`]: its matches grew past the warning
    /// threshold.
    FanoutThreshold,
    /// [`specter_core::Diagnostic::DiscoveryUnsupportedAnchorKind`]: a match whose kind can anchor
    /// no watch.
    UnsupportedAnchorKind,
}

impl MintNarration {
    /// This narration's bit in [`MintState`]'s record.
    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// What a dynamic watch keeps beside its [`MintSpec`]: how its next miss enters, and which lines it
/// has made. It lives as long as the watch, and changes through its own edges alone.
#[derive(Debug)]
pub(crate) struct MintState {
    /// How a terminus the dynamic watch has not minted enters its set, in a branch the daemon had
    /// read: `Enumerated` until it holds a certified set — a completed pass's, or the empty one of
    /// a prefix seen absent — and `Appeared` ever after. It never reopens: the matches it is read
    /// against outlive anchor loss, overflow and baseline clears, so a miss after a blind window
    /// did appear in it.
    miss: MintEntry,
    /// The [`MintNarration`]s made, one bit each.
    narrated: u8,
}

impl MintState {
    /// A dynamic watch's state at its founding: its enumeration open, no line made.
    pub(super) const fn new() -> Self {
        Self { miss: MintEntry::Enumerated, narrated: 0 }
    }

    /// How a terminus the dynamic watch has not minted enters its set, where the daemon had read
    /// the branch it sits in.
    #[must_use]
    pub(crate) const fn miss(&self) -> MintEntry {
        self.miss
    }

    /// Whether the dynamic watch makes `what` now: `true` the first time, `false` ever after — the
    /// check and the record are one edge, so a line is made once in its lifetime by construction.
    pub(super) const fn narrate_once(&mut self, what: MintNarration) -> bool {
        let first = self.narrated & what.bit() == 0;
        self.narrated |= what.bit();
        first
    }

    /// The dynamic watch holds a certified set: from now on a miss in a branch the daemon had read
    /// is an appearance ([`Self::miss`]). Idempotent. A set is certified by a pass that walked a
    /// certified snapshot, or by a prefix seen absent — the empty set; a pass that walked nothing
    /// established none.
    pub(super) const fn close_enumeration(&mut self) {
        self.miss = MintEntry::Appeared;
    }
}

#[cfg(test)]
mod tests {
    use super::{MintEntry, MintNarration, MintState, SpawnState};
    use std::num::NonZeroU32;
    use std::time::{Duration, Instant};

    /// `record_fired` accumulates per-pass counts into `fire_count` and stamps `last_fired_at` with
    /// the supplied instant.
    #[test]
    fn record_fired_bumps_count_and_stamps_last_fired() {
        let mut state = SpawnState::default();
        let t0 = Instant::now();
        state.record_fired(NonZeroU32::MIN, t0);
        assert_eq!(state.history().fire_count, 1, "first fire bumps count by 1");
        assert_eq!(state.history().last_fired_at, Some(t0), "first fire stamps timestamp");

        // A PerStableFile-style aggregation: count=3 adds to the running total, timestamp advances.
        let t1 = t0 + Duration::from_millis(10);
        state.record_fired(NonZeroU32::new(3).expect("three"), t1);
        assert_eq!(state.history().fire_count, 4, "second fire aggregates: 1 + 3 = 4");
        assert_eq!(state.history().last_fired_at, Some(t1), "timestamp advances");
    }

    /// Each line is made once in a dynamic watch's lifetime, and making one leaves the other unmade.
    #[test]
    fn narrate_once_makes_each_line_once() {
        let mut state = MintState::new();
        assert!(state.narrate_once(MintNarration::FanoutThreshold));
        assert!(!state.narrate_once(MintNarration::FanoutThreshold));
        assert!(state.narrate_once(MintNarration::UnsupportedAnchorKind));
        assert!(!state.narrate_once(MintNarration::UnsupportedAnchorKind));
    }

    /// A fresh dynamic watch's miss is an enumeration; closing its enumeration makes every later
    /// miss an appearance, for good.
    #[test]
    fn close_enumeration_makes_a_miss_an_appearance_for_good() {
        let mut state = MintState::new();
        assert_eq!(state.miss(), MintEntry::Enumerated);
        state.close_enumeration();
        assert_eq!(state.miss(), MintEntry::Appeared);
        state.close_enumeration();
        assert_eq!(state.miss(), MintEntry::Appeared);
    }
}
