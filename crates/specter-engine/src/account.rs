//! The engine's read door: a watch, found by its name, and what it says of itself when asked.

use crate::burst::UnwatchedEntries;
use crate::coverage::holding_descendants;
use crate::engine::Engine;
use crate::path::empty_path;
use specter_core::{
    AbsorbWindow, ActiveBurst, Baseline, BurstAccount, ClassSet, Deadline, FireHistory, Holder,
    LossyPath, PathScope, PostFirePhase, PreFireBurst, PreFirePhase, Profile, ProfileId,
    ProfileState, Reaction, Sample, ScanConfig, ScanPath, ScopeAccount, StateLabel, Sub, SubId,
    SubParameters, TreeSnapshot, UnwatchedAccount, WatchState, WindowAccount, millis,
};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

impl Engine {
    /// The watch `name` names, a match of a dynamic watch among them; `None` where no watch does.
    #[must_use]
    pub fn watch(&self, name: &str) -> Option<Watch<'_>> {
        Watch::new(self, self.subs.find_by_name(name)?)
    }

    /// Every watch the engine holds, in the registry's order.
    pub fn watches(&self) -> impl Iterator<Item = Watch<'_>> {
        self.subs.iter().filter_map(|(id, _)| Watch::new(self, id))
    }

    /// How many Profiles are at work ([`specter_core::ProfileMap::active_count`]).
    #[must_use]
    pub fn active_profile_count(&self) -> usize {
        self.profiles.active_count()
    }
}

/// A watch the engine holds, read off the engine as it stands, for the life of one answer.
///
/// Its state, its view and its counts are its Profile's, which every watch on its tree shares; its
/// name, its settle and its runs are its own.
#[derive(Clone, Copy)]
pub struct Watch<'e> {
    engine: &'e Engine,
    id: SubId,
    sub: &'e Sub,
    profile: &'e Profile,
}

impl<'e> Watch<'e> {
    /// The watch `id` is, joined to its Profile. `None` where the registry holds no such id, or where
    /// the watch's Profile is gone, which the attach and detach edges forbid: a watch in that breach
    /// is none to every reader, and a match whose dynamic watch is in it has no [`Self::template`].
    fn new(engine: &'e Engine, id: SubId) -> Option<Self> {
        let sub = engine.subs.get(id)?;
        let profile = engine.profiles.get(sub.profile())?;
        Some(Self { engine, id, sub, profile })
    }

    #[must_use]
    pub fn name(self) -> &'e str {
        &self.sub.name
    }

    /// The path it watches, there or not: a pending watch's and a lost one's are said as a present
    /// one's.
    #[must_use]
    pub fn anchor(self) -> Arc<Path> {
        self.engine.anchor_path(self.profile.resource())
    }

    /// Its own settle; a dynamic watch's is its walk's. A tree several watches share opens its
    /// windows for the least of theirs.
    #[must_use]
    pub const fn settle(self) -> Duration {
        self.sub.settle()
    }

    /// Its state by its word alone: [`Self::state`] without what it waits for.
    #[must_use]
    pub const fn label(self) -> StateLabel {
        self.profile.state().label()
    }

    /// Its state and what it waits for, each duration counted from `now`.
    #[must_use]
    pub fn state(self, now: Instant) -> WatchState {
        // A parked watch's parent and a descent's prefix are held by claims of its Profile; where
        // the Tree holds no path, the empty path stands in, as at the engine's other held slots.
        let path =
            |slot| LossyPath::from(self.engine.tree.path_of(slot).unwrap_or_else(empty_path));
        match self.profile.state() {
            ProfileState::Idle => {
                WatchState::Idle { left_unread: left_unread(self.profile.standing_obligation()) }
            }
            ProfileState::Parked => {
                WatchState::Parked { resumes_at: self.profile.watch_root_parent().map(path) }
            }
            ProfileState::Pending(descent) => WatchState::Pending {
                awaits: descent.remaining_segments().head().clone(),
                under: path(descent.current_prefix()),
                unwatchable: descent.unwatchable(),
            },
            ProfileState::Active(ActiveBurst::PreFire(burst), _) => {
                // Never `None`, the floor folding this watch's own settle; a breach, loud in a debug
                // build, degrades to that settle: the floor of a tree the watch held alone.
                let settle =
                    self.engine.settle_floor(self.profile()).unwrap_or_else(|| self.settle());
                let account = self.burst_account(burst, settle, now);
                match &burst.phase {
                    PreFirePhase::Batching { timer, .. } => {
                        // A note that moves the window's close past the armed timer leaves it, and
                        // its pop rests the burst again; a floor that falls under it leaves it too,
                        // and its pop sends the read: the read is sent at the later of the two.
                        let (_, at) = burst.rest(settle);
                        let read = self.engine.timers.due(*timer).map_or(at, |due| due.max(at));
                        WatchState::Batching {
                            burst: account,
                            reads_in_ms: millis(read.saturating_duration_since(now)),
                        }
                    }
                    PreFirePhase::Verifying { sent, .. } => WatchState::Verifying {
                        burst: account,
                        read_ms: millis(now.saturating_duration_since(*sent)),
                    },
                    PreFirePhase::Draining => {
                        WatchState::Draining { burst: account, held_by: self.held_by() }
                    }
                }
            }
            ProfileState::Active(ActiveBurst::PostFire(burst), _) => match &burst.phase {
                PostFirePhase::Awaiting(run) => WatchState::Awaiting {
                    commands: run.len(),
                    ended: run.len().get().saturating_sub(run.outstanding()),
                },
                PostFirePhase::Rebasing { sent, .. } => {
                    WatchState::Rebasing { read_ms: millis(now.saturating_duration_since(*sent)) }
                }
            },
        }
    }

    /// What no kernel watch speaks for on its tree: the classes no event announces at any of its
    /// entries, and the entries that hold no kernel watch, counted, the first few named.
    #[must_use]
    pub fn unwatched(self) -> UnwatchedAccount {
        let UnwatchedEntries { unannounced, entries } =
            self.engine.unwatched_entries(self.profile());
        UnwatchedAccount {
            unannounced,
            entries: Sample::new(entries, |path| Arc::clone(path).into()),
        }
    }

    /// What it does when its tree settles, and what that has left.
    #[must_use]
    pub fn reaction(self) -> WatchReaction<'e> {
        match self.sub.reaction() {
            Reaction::Spawn { parameters, history, .. } => WatchReaction::Spawn {
                parameters,
                max_settle: self.profile.max_settle(),
                events: self.profile.events(),
                history,
                suppressed_count: self.profile.suppressed_count(),
                absorb_count: self.profile.absorb_count(),
            },
            Reaction::Mint { spec, .. } => WatchReaction::Mint {
                parameters: spec.parameters(),
                max_settle: spec.identity().max_settle(),
                events: spec.identity().events(),
                minted_count: self.engine.subs.minted(self.id).len(),
            },
        }
    }

    /// The `absorb` windows live at `now` on the trees it fires on: its own, or, a dynamic watch's,
    /// each of its matches' ([`specter_core::SubRegistry::firing_profiles`]), in that order.
    pub fn absorb_windows(self, now: Instant) -> impl Iterator<Item = &'e AbsorbWindow> {
        let profiles = &self.engine.profiles;
        self.engine
            .subs
            .firing_profiles(self.id)
            .filter_map(move |profile| profiles.get(profile)?.absorb_window_if_live(now))
    }

    /// The dynamic watch it is a match of; `None` for a watch a request declared.
    #[must_use]
    pub fn template(self) -> Option<Self> {
        Self::new(self.engine, self.sub.minted_by()?)
    }

    /// Its number, which a verb's input and a line carry.
    #[must_use]
    pub const fn id(self) -> SubId {
        self.id
    }

    /// Its Profile's number, which an answer carries beside its own.
    #[must_use]
    pub const fn profile(self) -> ProfileId {
        self.sub.profile()
    }

    /// Its tree as last read, where the engine holds one.
    #[must_use]
    pub fn view(self) -> Option<TreeSnapshot> {
        self.profile.view()
    }

    /// What its view is measured against.
    #[must_use]
    pub const fn baseline(self) -> &'e Baseline {
        self.profile.baseline()
    }

    /// The scan its tree is read under.
    #[must_use]
    pub const fn scan_config(self) -> &'e Arc<ScanConfig> {
        self.profile.config_shared()
    }

    /// Whether a read of its tree is in flight.
    #[must_use]
    pub const fn is_probing(self) -> bool {
        self.profile.state().probe_correlation().is_some()
    }

    /// What `burst`, its tree's burst before its run, holds at `now`: its window, the `settle` it
    /// opens for, its deadline and the directories it could not read.
    fn burst_account(self, burst: &PreFireBurst, settle: Duration, now: Instant) -> BurstAccount {
        BurstAccount {
            opened: burst.opened.as_ref().map(|opened| WindowAccount {
                quiet_ms: millis(now.saturating_duration_since(opened.at)),
                opened_by: opened.by,
                opened_path: opened.path.as_ref().map(|path| Arc::clone(path).into()),
            }),
            window_ms: millis(settle),
            deadline_in_ms: match burst.deadline {
                Deadline::Armed(timer) => self
                    .engine
                    .timers
                    .due(timer)
                    .map_or(0, |deadline| millis(deadline.saturating_duration_since(now))),
                Deadline::Reached => 0,
            },
            unread: Sample::new(burst.unread.iter(), |path| Arc::clone(path).into()),
        }
    }

    /// The watches that hold its run back ([`holding_descendants`]), by name: each holder's, or,
    /// where a holder's last watch left while its run's commands still run, the run's, removed. One
    /// that left while it reads after its run is named by no one: it holds for that read alone.
    fn held_by(self) -> Sample<Holder> {
        let Engine { tree, profiles, subs, .. } = self.engine;
        let holders = holding_descendants(tree, profiles, self.profile(), ScanPath::default());
        let names = holders.flat_map(|holder| {
            let held = subs.at(holder);
            let removed = profiles
                .get(holder)
                .filter(|_| held.is_empty())
                .and_then(Profile::post_fire_burst)
                .and_then(|burst| match &burst.phase {
                    PostFirePhase::Awaiting(run) => Some(run.subs()),
                    PostFirePhase::Rebasing { .. } => None,
                });
            held.iter()
                .filter_map(|&sub| subs.get(sub))
                .map(|sub| Holder::Watch(sub.name.clone()))
                .chain(removed.into_iter().flatten().map(|sub| Holder::Removed(sub.name.clone())))
        });
        Sample::new(names, std::convert::identity)
    }
}

/// Names the watch: a derive would print the whole engine it borrows.
impl std::fmt::Debug for Watch<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Watch")
            .field("name", &self.sub.name)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// What a watch does when its tree settles, and what that has left.
#[derive(Debug)]
pub enum WatchReaction<'e> {
    /// It runs its program (`parameters`) over a tree read under `max_settle` and `events`. `history`
    /// is what its own runs left; `suppressed_count` counts the bursts that woke and owed no run,
    /// and `absorb_count` those an `absorb` folded, both its Profile's.
    Spawn {
        parameters: &'e SubParameters,
        max_settle: Duration,
        events: ClassSet,
        history: &'e FireHistory,
        suppressed_count: u64,
        absorb_count: u64,
    },
    /// A dynamic watch: it mints a watch a match, each running `parameters` over a tree read under
    /// `max_settle` and `events`, and holds `minted_count` of them.
    Mint {
        parameters: &'e SubParameters,
        max_settle: Duration,
        events: ClassSet,
        minted_count: usize,
    },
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

#[cfg(test)]
mod tests {
    use crate::Engine;
    use crate::input::Input;
    use crate::testkit::{
        DEFAULT_EVENTS, anchor_request, attach_request, drain_due, pre_place_dir, seed_to_idle,
    };
    use specter_core::testkit::dir_snapshot;
    use specter_core::{
        ClassSet, EntryKind, FsEvent, ResourceId, SubAttachAnchor, SubAttachRequest, SubParameters,
        SubRegistryDiff, WatchState,
    };
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    /// The watch `w` on `/w`, which a write to any file under it wakes, settling at `settle`.
    fn watch(settle: Duration) -> SubAttachRequest {
        let request = anchor_request("w", SubAttachAnchor::Path(PathBuf::from("/w")));
        SubAttachRequest {
            events: DEFAULT_EVENTS,
            parameters: SubParameters { settle, ..request.parameters },
            ..request
        }
    }

    /// `w`, settling at 100 ms, at rest over its file `a` until a write to `a` wakes it: `a`'s slot,
    /// and the instant it woke.
    fn woken() -> (Engine, ResourceId, Instant) {
        let mut engine = Engine::new();
        let anchor = pre_place_dir(&mut engine, &["w"]);
        let now = Instant::now();
        let (_, profile, _) = attach_request(&mut engine, watch(Duration::from_millis(100)), now);
        let t0 =
            seed_to_idle(&mut engine, profile, &dir_snapshot(&[("a", EntryKind::File, 1)]), now);
        let a = engine.tree.find(Some(anchor), "a").expect("the file's slot");
        let _ = engine
            .step(Input::FsEvent { resource: a, event: FsEvent::Changed(ClassSet::CONTENT) }, t0);
        (engine, a, t0)
    }

    /// What `w`, resting, says of its next read at `now`.
    fn reads_in_ms(engine: &Engine, now: Instant) -> u64 {
        match engine.watch("w").expect("w").state(now) {
            WatchState::Batching { reads_in_ms, .. } => reads_in_ms,
            other => panic!("expected w batching, got {other:?}"),
        }
    }

    /// A resting burst says its next read is due when the read is sent: after a second event, at
    /// its rest's instant, past its armed timer's; after its settle is shortened, at the armed
    /// timer's, past its rest's.
    #[test]
    fn a_resting_burst_says_when_its_read_is_sent() {
        let ms = Duration::from_millis;

        let (mut engine, a, t0) = woken();
        let _ = engine.step(
            Input::FsEvent { resource: a, event: FsEvent::Changed(ClassSet::CONTENT) },
            t0 + ms(50),
        );
        assert_eq!(reads_in_ms(&engine, t0 + ms(60)), 90, "a second event");
        let _ = drain_due(&mut engine, t0 + ms(149));
        assert!(!engine.watch("w").expect("w").is_probing(), "a second event: rests again");
        let _ = drain_due(&mut engine, t0 + ms(150));
        assert!(engine.watch("w").expect("w").is_probing(), "a second event: its read sent");
        let _ = engine.cancel_all_probes();

        let (mut engine, _, t0) = woken();
        let shortened = SubRegistryDiff {
            modified_parameters: vec![watch(ms(25))],
            ..SubRegistryDiff::default()
        };
        let _ = engine.step(Input::ConfigDiff(shortened), t0 + ms(50));
        assert_eq!(reads_in_ms(&engine, t0 + ms(60)), 40, "a settle shortened");
        let _ = drain_due(&mut engine, t0 + ms(99));
        assert!(!engine.watch("w").expect("w").is_probing(), "a settle shortened: rests on");
        let _ = drain_due(&mut engine, t0 + ms(100));
        assert!(engine.watch("w").expect("w").is_probing(), "a settle shortened: its read sent");
        let _ = engine.cancel_all_probes();
    }
}
