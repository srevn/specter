//! The engine's read door: a watch, found by its name, and what it says of itself when asked.

use crate::Engine;
use crate::coverage::{holding_descendants, holding_runs};
use crate::tree::ClaimKey;
use crate::watch::Watch;
use crate::watch::state::{
    AbsorbWindow, ActiveBurst, AnchorState, Baseline, Deadline, DescentFinding, FireHistory,
    PathScope, PostFirePhase, PreFireBurst, PreFirePhase, Reaction, TreeSnapshot, ViewDebt,
    WindowOpening,
};
use specter_core::{
    BurstAccount, ClassSet, Holder, LossyPath, ResourceId, Sample, ScanConfig, ScanPath,
    ScopeAccount, SettleSpec, StateAccount, StateLabel, UnwatchedAccount, WatchId, WatchParameters,
    WatchRef, WindowAccount, millis,
};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

impl Engine {
    /// The watch `name` names, a match of a dynamic watch among them; `None` where no watch does.
    #[must_use]
    pub fn watch(&self, name: &str) -> Option<WatchAccount<'_>> {
        WatchAccount::new(self, self.watches.find_by_name(name)?)
    }

    /// Every watch the engine holds, in the registry's order.
    pub fn watches(&self) -> impl Iterator<Item = WatchAccount<'_>> {
        self.watches.iter().map(|(id, watch)| WatchAccount { engine: self, id, watch })
    }

    /// How many watches are at work — in a burst, or waiting for a name of their path — and how many
    /// runs are kept past their watches, whose commands are still out.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.watches.active_count()
    }
}

/// A watch the engine holds, read off the engine as it stands, for the life of one answer.
///
/// What it holds of its tree — [`Self::view`], [`Self::baseline`], [`Self::scan_config`] and
/// [`Self::is_probing`] — is what an instrument reads to set against the disk.
#[derive(Clone, Copy)]
pub struct WatchAccount<'e> {
    engine: &'e Engine,
    id: WatchId,
    watch: &'e Watch,
}

impl<'e> WatchAccount<'e> {
    /// The watch numbered `id`; `None` where the registry holds none under the number.
    fn new(engine: &'e Engine, id: WatchId) -> Option<Self> {
        Some(Self { engine, id, watch: engine.watches.get(id)? })
    }

    #[must_use]
    pub fn name(self) -> &'e str {
        &self.watch.seat.name
    }

    /// The path it watches, there or not: a pending watch's and a lost one's are said as a present
    /// one's.
    #[must_use]
    pub fn anchor(self) -> Arc<Path> {
        Arc::clone(&self.watch.seat.path)
    }

    /// What its bursts are timed by: a match's is its dynamic watch's, and a dynamic watch's its
    /// walk's.
    #[must_use]
    pub fn settle_spec(self) -> SettleSpec {
        self.engine.watches.settle_spec(self.watch)
    }

    /// Its state by its word alone: [`Self::state`] without what it waits for.
    #[must_use]
    pub const fn label(self) -> StateLabel {
        self.watch.state.anchor.label()
    }

    /// Its state and what it waits for, each duration counted from `now`.
    #[must_use]
    pub fn state(self, now: Instant) -> StateAccount {
        let tree = &self.engine.tree;
        // Each slot it names is of the watch's path, and goes with the anchor's alone, a live slot's
        // ancestors being live. The empty path stands in for one the Tree lost.
        debug_assert!(
            tree.get(self.watch.seat.anchor).is_some(),
            "state: the anchor's slot is gone (watch = {:?})",
            self.id,
        );
        let path = |slot| LossyPath::from(tree.path_of(slot).unwrap_or_else(empty_path));
        let awaiting = |name: ResourceId, unwatchable| StateAccount::Pending {
            awaits: tree.name(name).unwrap_or_default().into(),
            under: tree.parent(name).map_or_else(|| empty_path().into(), path),
            unwatchable,
        };
        match &self.watch.state.anchor {
            AnchorState::Pending(descent) => match descent.finding() {
                Some(DescentFinding::Absent(name)) => awaiting(name, None),
                Some(DescentFinding::Unwatchable(name, kind)) => awaiting(name, Some(kind)),
                Some(
                    DescentFinding::Failed(..)
                    | DescentFinding::Refused(_)
                    | DescentFinding::Denied(_),
                ) => StateAccount::Parked { resumes_at: self.watch.state.prefix().map(path) },
                // It has taken no look yet, which a step's round always takes: it waits for its
                // anchor.
                None => awaiting(self.watch.seat.anchor, None),
            },
            AnchorState::Held(held) => match held.burst() {
                None => StateAccount::Idle { left_unread: left_unread(held.debt().owed()) },
                Some(ActiveBurst::PreFire(burst)) => {
                    let settle = self.settle_spec().settle;
                    let account = burst_account(burst, held.debt(), settle, now);
                    match burst.phase() {
                        PreFirePhase::Batching { until } => {
                            // What moves the read the burst rests for leaves `until`: a note or a
                            // longer settle that moves it later rests the burst again there, and a
                            // shorter settle sends the read there. It is sent at the later of the
                            // two.
                            let (_, at) = burst.rest(held.debt(), settle);
                            StateAccount::Batching {
                                burst: account,
                                reads_in_ms: millis(
                                    (*until).max(at).saturating_duration_since(now),
                                ),
                            }
                        }
                        PreFirePhase::Verifying { walk, .. } => StateAccount::Verifying {
                            burst: account,
                            read_ms: millis(now.saturating_duration_since(walk.sent)),
                        },
                        PreFirePhase::Draining => {
                            StateAccount::Draining { burst: account, held_by: self.held_by() }
                        }
                    }
                }
                Some(ActiveBurst::PostFire(burst)) => match burst.phase() {
                    PostFirePhase::Awaiting(run) => StateAccount::Awaiting {
                        commands: run.len(),
                        ended: run.len().get().saturating_sub(run.outstanding()),
                    },
                    PostFirePhase::Rebasing { walk, .. } => StateAccount::Rebasing {
                        read_ms: millis(now.saturating_duration_since(walk.sent)),
                    },
                },
            },
        }
    }

    /// What no kernel watch speaks for on its tree: the classes no event announces at any of its
    /// entries, and the entries the kernel refused a watch, counted, the first few named. One whose
    /// object left, or that an overflow lost word of, is no such entry: the read that shows it asks
    /// for its watch again.
    #[must_use]
    pub fn unwatched(self) -> UnwatchedAccount {
        let (tree, key) = (&self.engine.tree, ClaimKey::Entry(self.id));
        let refused = tree
            .refused()
            .filter_map(|slot| tree.get(slot))
            .filter(|resource| resource.claims().contains_key(&key));
        UnwatchedAccount {
            unannounced: self.watch.seat.unannounced(),
            entries: Sample::new(refused, |resource| Arc::clone(resource.path()).into()),
        }
    }

    /// What it does when its tree settles, and what that has left.
    #[must_use]
    pub fn reaction(self) -> ReactionAccount<'e> {
        let parameters = self.engine.watches.parameters(self.watch);
        match &self.watch.state.reaction {
            Reaction::Spawn(state) => ReactionAccount::Spawn {
                parameters,
                events: self.watch.seat.events,
                history: state.history(),
                suppressed_count: state.suppressed_count(),
                absorb_count: state.absorb_count(),
            },
            Reaction::Mint { spec, .. } => ReactionAccount::Mint {
                parameters,
                events: spec.events(),
                minted_count: self.engine.watches.minted(self.id).len(),
            },
        }
    }

    /// The `absorb` windows live at `now` on the trees it fires on: its own, or, a dynamic watch's,
    /// each of its matches', in their slots' order.
    pub fn absorb_windows(self, now: Instant) -> impl Iterator<Item = &'e AbsorbWindow> {
        let watches = &self.engine.watches;
        watches.firing(self.id).filter_map(move |watch| match &watches.get(watch)?.state.reaction {
            Reaction::Spawn(state) => state.absorb_window_if_live(now),
            Reaction::Mint { .. } => None,
        })
    }

    /// The dynamic watch it is a match of; `None` for a watch a request declared.
    #[must_use]
    pub fn template(self) -> Option<Self> {
        Self::new(self.engine, self.watch.origin.minted_by()?)
    }

    /// The number of the dynamic watch it is a match of; `None` for a watch a request declared.
    #[must_use]
    pub const fn minted_by(self) -> Option<WatchId> {
        self.watch.origin.minted_by()
    }

    /// Its number, which a verb's input, an answer and a line carry.
    #[must_use]
    pub const fn id(self) -> WatchId {
        self.id
    }

    /// Who a line about it names: what a reader sets a step's lines against.
    #[must_use]
    pub fn reference(self) -> WatchRef {
        self.watch.reference(self.id)
    }

    /// Its tree as last read, where the engine holds one.
    #[must_use]
    pub fn view(self) -> Option<TreeSnapshot> {
        self.watch.state.view().cloned()
    }

    /// What its view is measured against.
    #[must_use]
    pub const fn baseline(self) -> &'e Baseline {
        &self.watch.state.baseline
    }

    /// The scan its tree is read under.
    #[must_use]
    pub const fn scan_config(self) -> &'e Arc<ScanConfig> {
        &self.watch.seat.scan_config
    }

    /// Whether a read of its tree is in flight.
    #[must_use]
    pub const fn is_probing(self) -> bool {
        matches!(self.watch.state.held(), Some(held) if held.walk().is_some())
    }

    /// What holds its run back, one name a holder: a watch's ([`holding_descendants`]), or, where a
    /// watch left while its commands still run, the run's, said removed ([`holding_runs`]).
    fn held_by(self) -> Sample<Holder> {
        let Engine { tree, watches, .. } = self.engine;
        let descendants = holding_descendants(tree, watches, self.watch, ScanPath::default())
            .map(|(_, holder)| (Holder::Watch as fn(_) -> _, &holder.seat.name));
        let runs = holding_runs(tree, watches, self.watch, ScanPath::default())
            .map(|run| (Holder::Removed as fn(_) -> _, &run.watch.name));
        // Each holder borrowed beside its kind: a name is cloned where the sample names it.
        Sample::new(descendants.chain(runs), |(holder, name)| holder(Arc::clone(name)))
    }
}

/// Names the watch: a derive would print the whole engine it borrows.
impl std::fmt::Debug for WatchAccount<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchAccount")
            .field("name", &self.watch.seat.name)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// What a watch does when its tree settles, and what that has left.
#[derive(Debug)]
pub enum ReactionAccount<'e> {
    /// It runs `parameters` over a tree heard by `events`. `history` is what its own runs left;
    /// `suppressed_count` counts the bursts that woke and owed no run, and `absorb_count` those an
    /// `absorb` folded, both its watch's.
    Spawn {
        parameters: &'e WatchParameters,
        events: ClassSet,
        history: &'e FireHistory,
        suppressed_count: u64,
        absorb_count: u64,
    },
    /// A dynamic watch: it mints a watch a match, each running `parameters` over a tree heard by
    /// `events`, and holds `minted_count` of them.
    Mint { parameters: &'e WatchParameters, events: ClassSet, minted_count: usize },
}

/// What [`WatchAccount::state`] says where there is no path to say: the directory of `/`, which is
/// in none, and a slot the Tree lost.
fn empty_path() -> Arc<Path> {
    Arc::from(Path::new(""))
}

/// What `burst`, a watch's burst before its run, holds at `now`: its window, the `settle` it opens
/// for and its deadline; and, off `debt`, the directories it could not read.
fn burst_account(
    burst: &PreFireBurst, debt: &ViewDebt, settle: Duration, now: Instant,
) -> BurstAccount {
    BurstAccount {
        opened: burst.opened().map(|WindowOpening { at, origin }| WindowAccount {
            quiet_ms: millis(now.saturating_duration_since(*at)),
            opened_by: origin.by,
            opened_path: origin.path.clone(),
        }),
        window_ms: millis(settle),
        deadline_in_ms: match burst.deadline() {
            Deadline::Armed(at) => millis(at.saturating_duration_since(now)),
            Deadline::Reached => 0,
        },
        unread: Sample::new(debt.unread().iter(), |path| Arc::clone(path).into()),
    }
}

/// What a read that could not be taken left `owed`, which the next change's burst reads; `None` where
/// nothing is owed.
fn left_unread(owed: &PathScope) -> Option<ScopeAccount> {
    match owed {
        PathScope::Whole => Some(ScopeAccount::Whole),
        PathScope::Paths(paths) => (!paths.is_empty()).then(|| {
            ScopeAccount::Paths(Sample::new(paths.iter(), |path| Arc::clone(path).into()))
        }),
    }
}
