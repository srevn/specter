//! What a watch says of itself when asked, in the words and the numbers the operator is told.

use crate::diagnostic::{AbsorbMode, LossyPath, WindowTrigger};
use crate::name::WatchName;
use crate::snapshot::UnwatchableKind;
use crate::watcher::ClassSet;
use compact_str::CompactString;
use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;
use std::time::Duration;

/// A watch's state by its word alone, as `list` says it: a [`StateAccount`] without what it waits
/// for.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum StateLabel {
    Idle,
    Parked,
    Pending,
    Batching,
    Verifying,
    Draining,
    Awaiting,
    Rebasing,
}

crate::words!(StateLabel {
    Idle: "idle",
    Parked: "parked",
    Pending: "pending",
    Batching: "batching",
    Verifying: "verifying",
    Draining: "draining",
    Awaiting: "awaiting",
    Rebasing: "rebasing"
});

/// A watch's state, and what it waits for.
///
/// It is told under its label's word ([`Self::label`]), which serde takes from the variant's name:
/// the binary's `the_pinned_blocks_say_every_state_and_reaction_in_its_word` holds the two together.
/// A duration counts from the instant the answer was made; a burst and its run are the watch's.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum StateAccount {
    /// At rest: `left_unread` is what a read that could not be taken left, which the next change's
    /// burst reads.
    Idle { left_unread: Option<ScopeAccount> },
    /// Its path met a refusal: a change in `resumes_at`, the directory of its path it stands on,
    /// resumes it (none where it stands on none).
    Parked { resumes_at: Option<LossyPath> },
    /// The anchor's path is not there yet: its next name, `awaits`, is not under `under`, or holds
    /// what no watch is put on (`unwatchable`).
    Pending { awaits: CompactString, under: LossyPath, unwatchable: Option<UnwatchableKind> },
    /// Resting for its next read, due in `reads_in_ms`: a deadline that falls first takes it.
    Batching {
        #[serde(flatten)]
        burst: BurstAccount,
        reads_in_ms: u64,
    },
    /// A read in flight for `read_ms`.
    Verifying {
        #[serde(flatten)]
        burst: BurstAccount,
        read_ms: u64,
    },
    /// Settled, its run held back by the watches `held_by`.
    Draining {
        #[serde(flatten)]
        burst: BurstAccount,
        held_by: Sample<Holder>,
    },
    /// Its run's `commands`, `ended` of them answered.
    Awaiting { commands: NonZeroU32, ended: u32 },
    /// The read after its run, in flight for `read_ms`.
    Rebasing { read_ms: u64 },
}

impl StateAccount {
    /// The label it is told under.
    #[must_use]
    pub const fn label(&self) -> StateLabel {
        match self {
            Self::Idle { .. } => StateLabel::Idle,
            Self::Parked { .. } => StateLabel::Parked,
            Self::Pending { .. } => StateLabel::Pending,
            Self::Batching { .. } => StateLabel::Batching,
            Self::Verifying { .. } => StateLabel::Verifying,
            Self::Draining { .. } => StateLabel::Draining,
            Self::Awaiting { .. } => StateLabel::Awaiting,
            Self::Rebasing { .. } => StateLabel::Rebasing,
        }
    }
}

/// What a burst before its run holds, whatever its phase: its window, the settle the window opens
/// for, its deadline, `0` once reached, and the directories it had cause to read and could not.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BurstAccount {
    /// `None` where nothing has asked the burst for quiet.
    #[serde(flatten)]
    pub opened: Option<WindowAccount>,
    pub window_ms: u64,
    pub deadline_in_ms: u64,
    pub unread: Sample<LossyPath>,
}

/// When a burst's window last opened, by what, and at which entry, counted back from the answer's
/// instant.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WindowAccount {
    pub quiet_ms: u64,
    pub opened_by: WindowTrigger,
    pub opened_path: Option<LossyPath>,
}

/// A watch's `absorb` window, for as long as it takes a change in: how long it goes on, `0` once it
/// has ended and what came inside it has still to settle.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AbsorbAccount {
    pub left_ms: u64,
    pub mode: AbsorbMode,
}

/// Paths owed a read, or the whole tree.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "of", rename_all = "snake_case")]
pub enum ScopeAccount {
    Whole,
    Paths(Sample<LossyPath>),
}

/// A watch that holds a draining one's run back, by name: one the daemon holds, or one removed while
/// its commands run.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Holder {
    Watch(WatchName),
    Removed(WatchName),
}

/// What of a watch's tree goes on unwatched: the classes of change no event announces at any of its
/// entries, and the entries the kernel refused a watch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UnwatchedAccount {
    pub unannounced: ClassSet,
    #[serde(flatten)]
    pub entries: Sample<LossyPath>,
}

/// So many, the first few named: how many there are, and the first few of them.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Sample<T> {
    pub count: usize,
    pub first: Vec<T>,
}

impl<T> Sample<T> {
    /// How many are named.
    const FIRST: usize = 3;

    /// `items`, counted, the first few named by `name`: the rest are only counted, so naming costs
    /// no more for a million than for a few.
    #[must_use]
    pub fn new<U>(items: impl IntoIterator<Item = U>, name: impl FnMut(U) -> T) -> Self {
        let mut items = items.into_iter();
        let first: Vec<T> = items.by_ref().take(Self::FIRST).map(name).collect();
        Self { count: first.len() + items.count(), first }
    }

    /// How many it counts beyond those it names.
    #[must_use]
    pub const fn unnamed(&self) -> usize {
        self.count.saturating_sub(self.first.len())
    }
}

/// A duration as an answer says it: whole milliseconds, the most a `u64` holds past that.
#[must_use]
pub fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::Sample;

    /// So many are counted, and the first three named: the rest are counted unnamed.
    #[test]
    fn a_sample_names_the_first_three_of_what_it_counts() {
        let five = Sample::new(1..=5, |n: u32| n * 10);
        assert_eq!(five, Sample { count: 5, first: vec![10, 20, 30] });
        assert_eq!(five.unnamed(), 2);
        assert_eq!(Sample::new(1..=2, |n: u32| n).unnamed(), 0);
    }
}
