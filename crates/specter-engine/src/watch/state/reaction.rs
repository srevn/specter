//! What a watch does when its tree settles, and what that keeps: a watch that runs a command keeps
//! what its runs left and its `absorb` window, and a dynamic watch, which holds a watch a match of
//! its chain, keeps what it stamps on each and where its enumeration stands.

use crate::watch::state::burst::RunEnd;
use specter_core::{AbsorbMode, ClassSet, MintEntry, ScanConfig, SettleSpec, SubtreeScan};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// What a dynamic watch's own bursts, its walk's, are timed by.
///
/// Never what a match runs, which times its reaction: a `settle = "30s"` must not become thirty
/// seconds of mint latency. 150 ms coalesces an untar-style burst of entries into one pass, and 2 s
/// bounds mint latency under sustained chain churn.
pub(in crate::watch) const DISCOVERY_SETTLE: SettleSpec =
    SettleSpec { settle: Duration::from_millis(150), max_settle: Duration::from_secs(2) };

/// What a watch does when its tree settles, and what that keeps at rest: the one discriminant of a
/// watch's kind.
///
/// Its variants' fields are as open as the enum, by the language: what keeps a writer out is the
/// private field of the watch's state that holds it, lent shared
/// ([`crate::watch::WatchState::reaction`]).
#[derive(Debug)]
pub(crate) enum Reaction {
    /// It runs a command where its view differs from its baseline.
    Spawn(SpawnState),
    /// A dynamic watch: it holds a watch a match of its chain, and runs nothing.
    Mint { spec: MintSpec, state: MintState },
}

impl Reaction {
    /// The anchor appeared: a dynamic watch holds a certified set, the empty one, so a match its
    /// pass finds in a branch that stood appeared ([`MintState::close_enumeration`]).
    pub(in crate::watch) const fn note_appeared(&mut self) {
        // Its pass could not read this off its Seed: a cold Seed an event interrupts has its window
        // opened too.
        if let Self::Mint { state, .. } = self {
            state.close_enumeration();
        }
    }
}

/// What a watch that runs keeps at rest: what its runs left, its `absorb` window, and the bursts it
/// folded or that owed no run.
#[derive(Debug, Default)]
pub(crate) struct SpawnState {
    history: FireHistory,
    /// The operator's `absorb` window, `None` where none was armed or a fold spent it. One that
    /// lapsed stays until another replaces it: a burst it takes in may outlast it
    /// ([`crate::watch::WatchState::folds`]).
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
    pub(in crate::watch) const fn history(&self) -> &FireHistory {
        &self.history
    }

    /// Its `absorb` window, where it is live at `at`, now or an instant past (`at < expiry`): the
    /// one home of the liveness test.
    #[must_use]
    pub(in crate::watch) fn absorb_window_if_live(&self, at: Instant) -> Option<&AbsorbWindow> {
        self.absorb.as_ref().filter(|window| at < window.expiry)
    }

    /// The bursts an `absorb` folded.
    #[must_use]
    pub(in crate::watch) const fn absorb_count(&self) -> u64 {
        self.absorb_count
    }

    /// The bursts something asked for quiet that owed no run.
    #[must_use]
    pub(in crate::watch) const fn suppressed_count(&self) -> u64 {
        self.suppressed_count
    }

    /// A fire emitted `count` Effects at `now`: [`FireHistory::fire_count`] bumped by `count`,
    /// saturating, and [`FireHistory::last_fired_at`] stamped. `count` is a subtree run's `1`, or a
    /// per-file run's files.
    pub(in crate::watch) fn record_fired(&mut self, count: NonZeroU32, now: Instant) {
        self.history.fire_count = self.history.fire_count.saturating_add(u64::from(count.get()));
        self.history.last_fired_at = Some(now);
    }

    /// A run ended as `end` at `now`: [`FireHistory::last_run`].
    pub(in crate::watch) const fn record_ended(&mut self, end: RunEnd, now: Instant) {
        self.history.last_run = Some((now, end));
    }

    /// Arm the window, or re-arm it: last writer wins, over its mode and its expiry alike.
    pub(in crate::watch) const fn arm_absorb(&mut self, expiry: Instant, mode: AbsorbMode) {
        self.absorb = Some(AbsorbWindow { expiry, mode });
    }

    /// A burst folded: counted, saturating, and a [`AbsorbMode::ConsumeOnFirst`] window, by the mode
    /// it holds now, is spent.
    pub(in crate::watch) const fn note_absorb_fold(&mut self) {
        self.absorb_count = self.absorb_count.saturating_add(1);
        if matches!(self.absorb, Some(AbsorbWindow { mode: AbsorbMode::ConsumeOnFirst, .. })) {
            self.absorb = None;
        }
    }

    /// A burst asked for quiet concluded on the baseline: counted, saturating.
    pub(in crate::watch) const fn note_suppressed(&mut self) {
        self.suppressed_count = self.suppressed_count.saturating_add(1);
    }
}

/// What a watch's own runs leave for the operator to read; `Default` is "never run". Whether a burst
/// runs is its watch's to decide, by the baseline: nothing here decides.
///
/// Kept apart from [`specter_core::WatchParameters`]: parameters are what an edit replaces, and a
/// dynamic watch's are what each of its matches runs, while each watch keeps its own history through
/// both.
#[derive(Debug, Default)]
pub struct FireHistory {
    /// The engine's instant of the watch's last Effect emission; `None` until the first.
    pub last_fired_at: Option<Instant>,
    /// Cumulative Effect emissions across the watch's lifetime — `SubtreeRoot` increments by 1 per
    /// fire, `PerStableFile` by the per-file count of the emission pass. Saturating.
    pub fire_count: u64,
    /// How the watch's last run ended, at the engine instant its last command completed; `None` until
    /// a first run has ended. Older than [`Self::last_fired_at`] while a run is in flight.
    pub last_run: Option<(Instant, RunEnd)>,
}

/// Operator `absorb` window — the per-watch record of intent that *outlives* individual bursts (a
/// long replication transfer can outlast many settle windows).
///
/// Plain data, lent only while live. Nothing is due at its expiry: an un-consumed window needs no
/// wake-up to go inert.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct AbsorbWindow {
    /// The instant it ends: a burst woken then or after is not taken in.
    pub expiry: Instant,
    /// Retirement discipline — see [`AbsorbMode`].
    pub mode: AbsorbMode,
}

/// What a dynamic watch stamps on each match: the scan its tree is read under, and the mask it hears
/// it by. Written at its founding alone, and copied by each match at its own. What a match runs is
/// no part of it: an edit moves that, and a match reads it through its dynamic watch
/// ([`crate::watch::Watches::parameters`]).
///
/// Built from a request's knobs ([`Self::new`]): its scan is a subtree's, so no match sits on a
/// chain.
#[derive(Debug)]
pub(crate) struct MintSpec {
    /// Behind its sharing handle: each match takes it as a refcount bump.
    scan_config: Arc<ScanConfig>,
    events: ClassSet,
}

impl MintSpec {
    /// What a dynamic watch stamps from its request's knobs: `scan` and `events`.
    #[must_use]
    pub(in crate::watch) fn new(scan: SubtreeScan, events: ClassSet) -> Self {
        Self { scan_config: Arc::new(ScanConfig::Subtree(scan)), events }
    }

    /// The scan each match's tree is read under.
    #[must_use]
    pub(in crate::watch) const fn scan_config(&self) -> &Arc<ScanConfig> {
        &self.scan_config
    }

    /// The mask each match hears its tree by.
    #[must_use]
    pub(in crate::watch) const fn events(&self) -> ClassSet {
        self.events
    }
}

/// A line a dynamic watch makes once in its lifetime ([`MintState::narrate_once`]).
#[derive(Clone, Copy, Debug)]
pub(in crate::watch) enum MintNarration {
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

/// A dynamic watch's state at its founding: its enumeration open, no line made.
impl Default for MintState {
    fn default() -> Self {
        Self { miss: MintEntry::Enumerated, narrated: 0 }
    }
}

impl MintState {
    /// How a terminus the dynamic watch has not minted enters its set, where the daemon had read
    /// the branch it sits in.
    #[must_use]
    pub(crate) const fn miss(&self) -> MintEntry {
        self.miss
    }

    /// Whether the dynamic watch makes `what` now: `true` the first time, `false` ever after — the
    /// check and the record are one edge, so a line is made once in its lifetime by construction.
    pub(in crate::watch) const fn narrate_once(&mut self, what: MintNarration) -> bool {
        let first = self.narrated & what.bit() == 0;
        self.narrated |= what.bit();
        first
    }

    /// The dynamic watch holds a certified set: from now on a miss in a branch the daemon had read
    /// is an appearance ([`Self::miss`]). Idempotent. A set is certified by a pass that walked a
    /// certified snapshot, or by a prefix seen absent — the empty set; a pass that walked nothing
    /// established none.
    pub(in crate::watch) const fn close_enumeration(&mut self) {
        self.miss = MintEntry::Appeared;
    }
}

#[cfg(test)]
mod tests {
    use super::{AbsorbMode, MintEntry, MintNarration, MintState, SpawnState};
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

    /// A fold is counted whatever window took it in, or none, and spends the window where the mode
    /// it holds then is [`AbsorbMode::ConsumeOnFirst`]: one that persists stands.
    #[test]
    fn a_fold_is_counted_and_spends_a_one_shot_window_alone() {
        let now = Instant::now();
        let expiry = now + Duration::from_millis(10);
        for (mode, stands) in [
            (Some(AbsorbMode::ConsumeOnFirst), false),
            (Some(AbsorbMode::PersistUntil), true),
            (None, false),
        ] {
            let mut state = SpawnState::default();
            if let Some(mode) = mode {
                state.arm_absorb(expiry, mode);
            }

            state.note_absorb_fold();

            assert_eq!(state.absorb_count(), 1, "{mode:?}");
            assert_eq!(state.absorb_window_if_live(now).is_some(), stands, "{mode:?}");
        }
    }

    /// Each line is made once in a dynamic watch's lifetime, and making one leaves the other unmade.
    #[test]
    fn narrate_once_makes_each_line_once() {
        let mut state = MintState::default();
        assert!(state.narrate_once(MintNarration::FanoutThreshold));
        assert!(!state.narrate_once(MintNarration::FanoutThreshold));
        assert!(state.narrate_once(MintNarration::UnsupportedAnchorKind));
        assert!(!state.narrate_once(MintNarration::UnsupportedAnchorKind));
    }

    /// A fresh dynamic watch's miss is an enumeration; closing its enumeration makes every later
    /// miss an appearance, for good.
    #[test]
    fn close_enumeration_makes_a_miss_an_appearance_for_good() {
        let mut state = MintState::default();
        assert_eq!(state.miss(), MintEntry::Enumerated);
        state.close_enumeration();
        assert_eq!(state.miss(), MintEntry::Appeared);
        state.close_enumeration();
        assert_eq!(state.miss(), MintEntry::Appeared);
    }
}
