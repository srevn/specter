//! One fire cycle of a Profile: its two sides across the fire, their phases and timers, and the
//! verdict a walk's answer folds to.

use crate::diff::{Diff, EntryRef};
use crate::ids::{CorrelationId, ResourceId, TimerId};
use crate::input::FsEvent;
use crate::op::{ProofAuthority, ProofObligation};
use crate::probe::ProbeSlot;
use crate::snapshot::EntryKind;
use crate::snapshot::tree::{ChildEntry, LeafEntry, TreeSnapshot};
use crate::sub::ClassSet;
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// One fire cycle, split by the fire-transition boundary.
///
/// A burst lives `Idle → Active(ActiveBurst) → Idle`. The fire transition (`Verifying → Awaiting`)
/// is a typed move from [`PreFireBurst`] to [`PostFireBurst`]: the two sides have disjoint mutators,
/// timers, probe responses and accumulators, so a field with no post-fire reader — the window, the
/// deadline — cannot cross the boundary.
///
/// **Pre-fire** (`Batching | Verifying | Draining`): the burst waits out its window, reads, and folds
/// each answer by [`quiescence_verdict`] — the answer's certificate, the burst's [`Deadline`] and
/// the [`Window`] the answer met.
///
/// **Post-fire** (`Awaiting | Rebasing | Settling`): the actuator gate, then the rebase — a
/// `WholeSubtree` read of the *post-command* tree that concludes on its first fully read answer;
/// one that could not read waits in `Settling` and reads again, bounded by its own [`CeilingState`].
/// Nothing of the pre-fire burst's window crosses the fire. Its one accumulator, the fire-tail
/// residual, is not a proof-obligation source (the `WholeSubtree` walk observes everything
/// regardless), only the restart seed, reset at every `Rebasing` re-entry so a concluding rebase
/// restarts only on the genuine final-window race.
///
/// Each side is boxed: a burst is the one large state a Profile holds, and holds only while it runs,
/// so an idle Profile is the size of its other states.
#[derive(Debug)]
pub enum ActiveBurst {
    PreFire(Box<PreFireBurst>),
    PostFire(Box<PostFireBurst>),
}

/// What an event, or a bind's or a walk's finding, says of an entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Noted {
    /// A directory's entry list moved.
    Listing(Arc<Path>),
    /// A file changed.
    File(Arc<Path>),
    /// An entry left its name: its object was removed or renamed, a bind found another there or none,
    /// or a walk found none at its root.
    Gone(Arc<Path>),
}

impl Noted {
    /// What `event` at `path` says. A change that holds `structure` is a listing's, for a directory
    /// registers no other class and a file never that one; any other change is a file's. So a slot
    /// whose kind is not yet known is noted truly.
    #[must_use]
    pub const fn new(path: Arc<Path>, event: &FsEvent) -> Self {
        match event {
            FsEvent::Changed(classes) if classes.contains(ClassSet::STRUCTURE) => {
                Self::Listing(path)
            }
            FsEvent::Changed(_) => Self::File(path),
            FsEvent::Gone(_) => Self::Gone(path),
        }
    }
}

/// A set of paths in component order.
///
/// Its paths are the chains a walk must read afresh, and their component-LCA bounds where the walk
/// may root. `Path` orders by component (std's `impl Ord for Path` compares `components()`), so every
/// member shares whatever leading components the first and the last share.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PathSet(BTreeSet<Arc<Path>>);

impl PathSet {
    /// An empty set. `const` for the burst constructors and the typed post-fire move.
    #[must_use]
    pub const fn new() -> Self {
        Self(BTreeSet::new())
    }

    /// Add `path`, and say whether it was new: a path named again is held once.
    pub fn insert(&mut self, path: Arc<Path>) -> bool {
        self.0.insert(path)
    }

    /// Nothing named yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `path` is held.
    #[must_use]
    pub fn contains(&self, path: &Path) -> bool {
        self.0.contains(path)
    }

    /// Add every path `other` holds, the two merged in order ([`BTreeSet::append`]): a path added
    /// alone is a search by its components, and ten thousand of them hold an engine step for
    /// milliseconds where a merge walks the two once.
    pub fn union(&mut self, mut other: Self) {
        self.0.append(&mut other.0);
    }

    /// Every path, in component order.
    pub fn iter(&self) -> impl Iterator<Item = &Arc<Path>> + '_ {
        self.0.iter()
    }

    /// The component-wise lowest common ancestor: the deepest path every member is at or under, the
    /// components the first and the last share — so `/a` is never an ancestor of `/ab` — or `None`
    /// for an empty set. A lone path, the common single-file edit, is its own, returned with no
    /// allocation.
    #[must_use]
    pub fn lca(&self) -> Option<Arc<Path>> {
        let (first, last) = (self.0.first()?, self.0.last()?);
        let shared = first.components().zip(last.components()).take_while(|(a, b)| a == b).count();
        match first.components().count() - shared {
            0 => Some(Arc::clone(first)),
            below => first.ancestors().nth(below).map(Arc::from),
        }
    }
}

impl IntoIterator for PathSet {
    type Item = Arc<Path>;
    type IntoIter = std::collections::btree_set::IntoIter<Arc<Path>>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl FromIterator<Arc<Path>> for PathSet {
    fn from_iter<I: IntoIterator<Item = Arc<Path>>>(paths: I) -> Self {
        Self(paths.into_iter().collect())
    }
}

impl From<PathSet> for BTreeSet<Arc<Path>> {
    fn from(set: PathSet) -> Self {
        set.0
    }
}

/// What events and findings said since the last walk was sent, by what was said.
///
/// The three ask for different reads and announce different things ([`reopens`]): a listing that
/// moved and an entry that left its name leave the view short of entries until they are read; a file
/// that changed is known, and its last state is read once, by the closing read.
#[derive(Debug, Default)]
pub struct Named {
    /// The directories whose entry list moved.
    pub listings: PathSet,
    /// The files that changed.
    pub files: PathSet,
    /// The entries that left their names.
    pub gone: PathSet,
}

impl Named {
    /// Note what `noted` says, beside what was said before.
    pub fn note(&mut self, noted: Noted) {
        match noted {
            Noted::Listing(path) => self.listings.insert(path),
            Noted::File(path) => self.files.insert(path),
            Noted::Gone(path) => self.gone.insert(path),
        };
    }

    /// Note all `other` says as well.
    pub fn union(&mut self, other: Self) {
        self.listings.union(other.listings);
        self.files.union(other.files);
        self.gone.union(other.gone);
    }

    /// Nothing said.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.listings.is_empty() && self.files.is_empty() && self.gone.is_empty()
    }

    /// Whether a look is owed: a listing moved, or an entry left its name.
    #[must_use]
    pub fn owes_look(&self) -> bool {
        !self.listings.is_empty() || !self.gone.is_empty()
    }

    /// What a walk of `reach` covers, taken: a look the listings that moved and the entries that
    /// left, a file's last state being the closing read's; a closing read all that was said.
    #[must_use]
    pub fn take(&mut self, reach: Reach) -> Self {
        match reach {
            Reach::Look => Self {
                listings: std::mem::take(&mut self.listings),
                files: PathSet::new(),
                gone: std::mem::take(&mut self.gone),
            },
            Reach::Close => std::mem::take(self),
        }
    }

    /// The chain a walk reads afresh for each thing said: the listing that moved, the file that
    /// changed, the listing that held what left — its own name holds nothing to read.
    #[must_use]
    pub fn chains(&self) -> PathSet {
        self.look_chains().chain(self.files.iter().map(Arc::clone)).collect()
    }

    /// The chains of what a look takes ([`Self::take`]): the listings that moved, and those that
    /// held what left.
    fn look_chains(&self) -> impl Iterator<Item = Arc<Path>> + '_ {
        // A departure noted is never the root's: an anchor's is its loss.
        let held =
            self.gone.iter().map(|path| path.parent().map_or_else(|| Arc::clone(path), Arc::from));
        self.listings.iter().map(Arc::clone).chain(held)
    }
}

/// Paths owed something, or the whole subtree.
///
/// A burst owes them a read by every closing read, beyond what [`Named`] holds, each path's chain
/// read afresh; a run that failed them owes them a run, the baseline keeping their state
/// ([`PostFireBurst::failed`]).
#[derive(Debug)]
pub enum Owed {
    Paths(PathSet),
    Whole,
}

impl Default for Owed {
    fn default() -> Self {
        Self::Paths(PathSet::new())
    }
}

impl Owed {
    /// Owe `paths` as well; the whole subtree holds them already.
    pub fn owe(&mut self, paths: PathSet) {
        if let Self::Paths(owed) = self {
            owed.union(paths);
        }
    }

    /// Owe all `other` owes as well.
    pub fn union(&mut self, other: Self) {
        match other {
            Self::Paths(paths) => self.owe(paths),
            Self::Whole => *self = Self::Whole,
        }
    }

    /// Nothing owed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Paths(paths) if paths.is_empty())
    }
}

/// Sealed monotone fold latch — the frozen "this burst folds instead of fires" decision, owned by
/// [`PreFireBurst`] only. Born from the operator's birth consult, set (never cleared) by the
/// reverse-race retro-latch [`PreFireBurst::latch_fold`], and read at verdict time via
/// [`crate::ProfileState::burst_fold_latched`].
///
/// The newtype *is* the seal: the inner `bool` is private and the constructor / mutator / reader
/// are all `pub(crate)`, so the engine's blanket cat-a `&mut` cannot flip the latch outside the
/// retro-latch edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FoldLatch(bool);

impl FoldLatch {
    /// The birth value — the operator's `absorb` window state consulted at the burst's birth instant
    /// ([`crate::Profile::absorb_window_live`]). `true` iff a window was already live, so the burst
    /// is born folding; the reverse race (operator arms *after* birth) is handled by [`Self::latch`].
    #[must_use]
    pub(crate) const fn born(consulted_live: bool) -> Self {
        Self(consulted_live)
    }

    /// Set the latch — monotone (set-only) and idempotent under re-arm. The sole in-life mutation,
    /// driven by the [`ActiveBurst::latch_fold`] cascade for the reverse race.
    pub(crate) const fn latch(&mut self) {
        self.0 = true;
    }

    /// Whether this burst folds its terminal verdict instead of firing.
    #[must_use]
    pub(crate) const fn is_latched(self) -> bool {
        self.0
    }
}

/// Pre-fire lifecycle — every phase before the fire transition.
///
/// The burst rests until the read it takes next ([`Self::rest`]): a look, where a listing moved or
/// an entry left its name and its pace allows ([`Self::next_read`]), before its window closes; its
/// closing read otherwise, when the window closes a `settle` after what last asked it for quiet
/// ([`Self::opened`]). A walk takes what it covers of what was said ([`Self::named`]), and its answer
/// is judged against that and what was said while it ran ([`reopens`]); what it covered, read, is
/// owed every later closing read ([`Self::owed`]). A closing read's answer is folded by
/// [`quiescence_verdict`] over the burst's [`Self::deadline`] and the [`Window`] the walk met between
/// its send and its answer ([`Self::window`]) — once the engine has written here what the answer
/// said: a commit that reopened the window, or a directory a walk could not read. A look's answer
/// is never folded.
///
/// Every field but `phase` lives the burst's whole pre-fire life; the typed move to [`PostFireBurst`]
/// keeps `intent` alone.
#[derive(Debug)]
pub struct PreFireBurst {
    /// The burst's bound. Reached, the next answer of a closing read that read is the burst's last.
    pub deadline: Deadline,
    pub phase: PreFirePhase,
    pub intent: BurstIntent,
    /// What events and findings said that no walk has taken ([`Named::take`]): its trigger, each
    /// later note, and what a walk that could not read gave back. Paths, not slots, so a reaped
    /// trigger leaves its chain.
    pub named: Named,
    /// What every closing read of this burst reads beyond [`Self::named`]: all its walks covered,
    /// what a commit showed that no event announced, what an earlier burst parked, and the whole
    /// subtree where its view is not to be stood on — none yet, or one in doubt from its birth or
    /// since an overflow. It only grows.
    pub owed: Owed,
    /// The directories this burst's walks had cause to read and could not, since a closing read last
    /// read all it was sent for: each is named once, as it joins. A look leaves it: it is not sent
    /// for them.
    pub unread: PathSet,
    /// When the window last opened, and by what: an event, or a commit that reopened it. `None` where
    /// nothing has asked the burst for quiet: its window is closed.
    pub opened: Option<Opened>,
    /// The earliest instant the burst's next read may start: its birth, a look's rest, counted from
    /// the look's answer, or a `settle` after a walk that could not read.
    pub next_read: Instant,
    /// The commits that reopened the window by a surprise since the burst last noted an event, read
    /// at a forced conclusion for its narration.
    pub surprised: u32,
    /// Frozen "fold instead of fire" decision — see [`FoldLatch`] for the sealed monotone-latch
    /// contract. When set, a would-be-firing verdict is overridden to a silent baseline advance
    /// ([`crate::Diagnostic::QuiescenceAbsorbed`]).
    ///
    /// **Orthogonal to [`Self::intent`]**: a fold-latched burst still reads in full and changes only
    /// the *terminal consequence*. **Dropped by omission** at [`Self::into_post_fire`] — a fold
    /// replaces the fire, so a latched burst must never cross the boundary; the move debug-asserts
    /// `!latched` as the structural dual of the verdict-time override.
    pub(crate) fold_latched: FoldLatch,
}

/// Pre-fire phase discriminator.
///
/// `Batching` holds the read the burst rests for and the timer it rests on, `Verifying` the walk in
/// flight — a [`ProbeSlot`] with what the walk was sent for and when — so a verify in flight without
/// a correlation or a target is unconstructable and I5 ("at most one outstanding probe") is a
/// representability property of the single slot. `Draining` holds nothing: its exit is a fresh query
/// over the live tree ([`crate::ProfileState::in_active_standard_burst`]), swept at every
/// `finish_burst_to_idle`.
#[derive(Debug)]
pub enum PreFirePhase {
    /// No walk in flight: the burst rests for a read of `reach` until `timer`, armed at the instant
    /// [`PreFireBurst::rest`] gave as it began to rest.
    Batching { reach: Reach, timer: TimerId },
    /// A walk in flight.
    ///
    /// `reach` is which read the walk is. `slot` holds the correlation the response must echo;
    /// consuming the response disarms it exactly once — the structural consume-once guarantee.
    /// `target` is the walk's root, where its answer is committed, and `obligation` what the walker
    /// was told to read afresh: one value, built from what the walk reads when it was sent. `covers`
    /// is what the walk took of [`PreFireBurst::named`]: its answer's announcements, beside what
    /// was noted while it ran. `sent` is when the walk was sent: an answer meets the window open
    /// where anything opened it less than a `settle` before then, or since
    /// ([`PreFireBurst::window`]).
    ///
    /// Constructing the variant *requires* every field, so a verify phase without a correlation or
    /// without a target cannot exist:
    ///
    /// ```compile_fail
    /// use specter_core::{PreFirePhase, ProbeSlot};
    /// // Missing `reach`, `target`, `covers`, `obligation` and `sent` — the struct literal is
    /// // incomplete.
    /// let _ = PreFirePhase::Verifying { slot: ProbeSlot::empty() };
    /// ```
    ///
    /// ```
    /// use specter_core::{Named, PreFirePhase, ProbeSlot, ProofObligation, Reach, ResourceId};
    /// let _ = PreFirePhase::Verifying {
    ///     reach: Reach::Close,
    ///     slot: ProbeSlot::empty(),
    ///     target: ResourceId::default(),
    ///     covers: Named::default(),
    ///     obligation: ProofObligation::WholeSubtree,
    ///     sent: Instant::now(),
    /// };
    /// ```
    Verifying {
        reach: Reach,
        slot: ProbeSlot,
        target: ResourceId,
        covers: Named,
        obligation: ProofObligation,
        sent: Instant,
    },
    /// Self-stable; descendants pending. The stable snapshot lives on `Profile.current`, where the
    /// concluding answer was committed when it arrived, so the tree-reconcile / Watch side keeps a
    /// faithful baseline. The reconfirm read, taken once no covered descendant is still in an Active
    /// Standard burst, folds its own answer, so the verdict does not depend on the splice-mutated
    /// snapshot. Holding a duplicate `TreeSnapshot` on the variant would only invite drift between
    /// the two references.
    Draining,
}

/// Which read a pre-fire burst rests for, or has in flight.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Reach {
    /// What a listing's event or a departure asked for: the listings said to have moved, and no more.
    /// Its answer is committed and sorted, and never folded: it shows new entries, so they are
    /// watched and timed, and its "no difference" proves nothing.
    Look,
    /// The read a window closes on: all that events said, all that the burst owes, all that no watch
    /// speaks for. Its answer is folded.
    Close,
}

/// Post-fire lifecycle — the run, then the rebase over the *post-command* tree.
///
/// The rebase concludes on its first fully read answer; one that could not read waits a `settle`
/// past `last_event_time`, captured by `absorb_event_into_fire_tail` on every absorbed FsEvent, and
/// reads again, bounded by a [`CeilingState`], the post-fire twin of pre-fire's [`Deadline`]. Nothing
/// of the pre-fire burst's decision crosses the boundary ([`PreFireBurst::into_post_fire`] keeps
/// its `intent` alone): the ceiling opens [`CeilingState::NotStarted`] — the stale pre-fire deadline
/// timer lazy-drops via [`PostFireBurst::timer_token`]'s `Settle | BurstDeadline` arm — the residual
/// opens empty, and `last_event_time` opens `None`, so the absorb tail reckons from its own first
/// absorbed event. No probe target on the post-fire side: Rebasing always targets the Profile's
/// anchor (the variant carries the `ProbeSlot` only).
///
/// `intent: BurstIntent` survives post-fire so `dispatch_rebase_{vanished,failed}` can tag the
/// `ProbeVanished` / `ProbeFailed` diagnostic with it (Seed-driven drift rebases and Standard-driven
/// post-fire rebases both reach PostFire, and the diagnostic distinguishes them). It is also the
/// field [`crate::ProfileState::in_active_standard_burst`] reads — the reconfirm query treats a
/// post-fire Standard burst as still covering its ancestors for the burst's full lifetime. The
/// fire-tail residual restart is **not** gated on it: the reconfirm is a fresh query, not a
/// per-origin refcount, so a Seed origin restarts just as a Standard one does.
///
/// **Single construction seam.** Every `PostFireBurst` is born fresh — `ceiling:
/// CeilingState::NotStarted` — through [`Self::new`]; [`PreFireBurst::into_post_fire`] (the typed
/// fire move) is its only production caller. The post-command tree is a *different tree* than the
/// one the pre-fire burst observed, so no pre-fire fold input carries across the fire.
#[derive(Debug)]
pub struct PostFireBurst {
    pub intent: BurstIntent,
    pub phase: PostFirePhase,
    /// What of the run's input its failed Effects were handed: the file of each failed per-file
    /// Effect, or the whole subtree where a subtree Effect failed or the gate gave the run up. The
    /// baseline moves over none of it ([`crate::Profile::rebase_baseline`]).
    pub failed: Owed,
    /// The final-window restart seed — what was said during the post-fire tail (`Awaiting |
    /// Rebasing | Settling`), noted in `absorb_event_into_fire_tail` in `drive_burst`'s post-fire
    /// arm. Single-purpose: when the rebase concludes — on its first fully read answer, at its
    /// ceiling or before; both run the identical final-round-trip race window — on a `ReturnToIdle`
    /// burst with a non-empty residual, restart a fresh debounced Standard burst seeded from it
    /// (`into_pre_fire_residual` moves it whole, so the restarted burst is born with it named). The
    /// terminals that read nothing into the view (a rebase still unread at its ceiling, a
    /// ceiling-forced transient probe failure) park it into [`crate::Profile::park_burst_evidence`]'s
    /// standing obligation instead, for the next burst to re-prove. A zombie (`Reap`) burst or an
    /// empty residual drops it at `finish_burst_to_idle`. The restarted burst's settle window reckons
    /// from the rebase-response instant, not the absorbed events', a bounded ≤ one-`settle` extra
    /// re-fire latency.
    ///
    /// **Per-entry reset.** Cleared at *every* `Rebasing` entry (`transition_to_rebasing`, both the
    /// first `Awaiting → Rebasing` walk and each `Settling → Rebasing` re-read), so when the rebase
    /// concludes the residual holds only events from the **final** probe round-trip — the genuine
    /// final-window race (a change observed by the sensor's certifying walk's instant but after the
    /// engine could fold it). Without this per-entry reset, any tree-touching command would leave a
    /// non-empty residual and spuriously restart; with it the restart fires only for the real race.
    ///
    /// **Not a proof-obligation source.** The rebase probe walks `WholeSubtree`, so earlier-round
    /// absorbs are read by the walk directly — never read off this accumulator.
    pub final_window_residual: Named,
    /// Wall-clock instant of the most recent `FsEvent` absorbed into this post-fire burst by
    /// `absorb_event_into_fire_tail` (or the `Rebasing → Settling` transition instant via
    /// `transition_to_settling`, where the wait before the next read is reckoned from); born `None`
    /// (the absorb tail reckons from its own first absorbed event, not from the fire instant).
    ///
    /// **Writers** (cat-a, both `engine/burst.rs`):
    /// - `absorb_event_into_fire_tail` — on every absorbed event.
    /// - `transition_to_settling` — at the sole Settling entry (`Rebasing → Settling`, a rebase that
    ///   could not read), pinning `Some(now)` so the wait's quiet-check is anchored on the transition
    ///   instant rather than a stale absorb instant.
    ///
    /// **Reader.** `handle_post_fire_settle_expired` consumes the timestamp to decide reschedule vs
    /// transition.
    pub last_event_time: Option<Instant>,
    /// The rebase-loop ceiling lifecycle, the post-fire twin of [`PreFireBurst::deadline`]. See
    /// [`CeilingState`] for the three valid states and the algorithmic-edge writers.
    ///
    /// Read at the dispatch as `forced = matches!(self.ceiling, CeilingState::Reached)`, its one
    /// response-path reader; the [`Self::timer_token`] projection for [`TimerKind::RebaseCeiling`]
    /// reads the [`CeilingState::Armed`] payload.
    pub ceiling: CeilingState,
}

/// Post-fire phase discriminator.
///
/// `Awaiting` has no pre-fire peer (the actuator gate); `Settling ⇄ Rebasing` is the rebase loop,
/// bounded by [`PostFireBurst::ceiling`].
///
/// `Awaiting { run, gate_deadline }`: the fire's Effects are out, and each completion its [`Run`]
/// holds counts down; the last advances to `Rebasing` (or, when the burst carries
/// [`crate::BurstFinish::Reap`], finishes the burst). `gate_deadline` is the recovery timer for an
/// actuator that never reports completion: its expiry forces the burst into `Rebasing`, or a zombie
/// burst straight into [`crate::ProfileState::Idle`] via reap.
///
/// `Rebasing` carries a [`ProbeSlot`]: the post-fire baseline-capture probe's liveness *and* identity
/// live on the phase, so a rebase in flight without its correlation is unconstructable. A rebase
/// response that read all it was sent for moves the baseline to `current`, but for what the run
/// failed, and finishes (or restarts on a non-empty residual); one that could not loops back through
/// `Settling`.
///
/// `Settling { settle_timer }`: the settle-sized wait before a rebase that could not read reads again
/// — the `Rebasing ⇄ Settling` loop (the natural rebase entry is probe-first, so `Settling` waits
/// out only that loop, not the command's own event tail). No [`ProbeSlot`]: no probe is in flight
/// while it waits (the slot lives on `Rebasing`), only the settle timer.
/// `absorb_event_into_fire_tail` updates [`PostFireBurst::last_event_time`] on every absorbed
/// `FsEvent`; `handle_post_fire_settle_expired` reads the same field on expiry and either reschedules
/// (events arrived since the timer was scheduled) or transitions to `Rebasing`. `settle_timer` is
/// the phase's correlation token, exactly as `Batching`'s is.
#[derive(Debug)]
pub enum PostFirePhase {
    Awaiting {
        run: Run,
        gate_deadline: TimerId,
    },
    /// Post-fire baseline-capture probe at the anchor. The [`ProbeSlot`] holds the correlation the
    /// rebase response must echo while it is in flight; the single disarm at response dispatch is
    /// the consume-once guarantee. The variant requires the slot, so a rebase phase without a
    /// correlation is unrepresentable:
    ///
    /// ```compile_fail
    /// use specter_core::PostFirePhase;
    /// let _: PostFirePhase = PostFirePhase::Rebasing;
    /// ```
    Rebasing(ProbeSlot),
    /// The settle-sized wait before a rebase that could not read reads again (the `Rebasing ⇄
    /// Settling` loop). `settle_timer` is the live settle deadline; absorbed `FsEvent`s update
    /// [`PostFireBurst::last_event_time`], and on expiry `handle_post_fire_settle_expired`
    /// reschedules if events arrived since, otherwise drives `Settling → Rebasing` for the next read.
    /// No [`ProbeSlot`]: a stray `EffectComplete` / probe response here is a late, untracked arrival
    /// (folded to the same routing as `Rebasing`).
    Settling {
        settle_timer: TimerId,
    },
}

/// The rebase-loop ceiling lifecycle — three valid states.
///
/// The post-fire twin of pre-fire's [`Deadline`], with a state before it is armed: a timer held while
/// the ceiling is armed, then a terminal latch the next rebase response reads as `forced`.
///
/// **Two writers, one edge each.** Both cat-a in `engine/burst.rs`:
/// - `Engine::arm_rebase_loop_ceiling` — [`Self::NotStarted`] → [`Self::Armed`] at the natural
///   `Awaiting → Rebasing` entry. Single caller: `on_effect_complete::LastReached + ReturnToIdle`.
/// - `Engine::reach_rebase_loop_ceiling` — [`Self::Armed`] → [`Self::Reached`] (natural ceiling
///   expiry; the prior timer reference is dropped at the same write) or [`Self::NotStarted`] →
///   [`Self::Reached`] (gate-deadline-recovery latches the ceiling without an in-heap timer entry).
///
/// The single-source falsifiability grep is one line: `rg 'self\.ceiling = ' --type rust crates/` —
/// expect exactly the two writers plus the burst-fresh default in `PostFireBurst::new`.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum CeilingState {
    /// Pre-`Settling` entry — no ceiling timer exists yet. The burst-fresh default at
    /// [`PostFireBurst::new`].
    NotStarted,
    /// Ceiling timer live in the heap. Reachable only via `Engine::arm_rebase_loop_ceiling`'s sole
    /// edge, from [`Self::NotStarted`]. The payload is the [`TimerId`] the `Engine`'s `pop_expired`
    /// resolves the heap entry against; the post-fire [`PostFireBurst::timer_token`] projection for
    /// [`TimerKind::RebaseCeiling`] reads it.
    Armed(TimerId),
    /// Ceiling fired (`handle_rebase_ceiling`'s `reach_rebase_loop_ceiling` call, from
    /// [`Self::Armed`]) OR gate-deadline-recovery latched the ceiling without arming a timer
    /// (`handle_gate_deadline`'s non-zombie arm, from [`Self::NotStarted`]). Both routes land here;
    /// the next rebase response reads it as `forced`.
    Reached,
}

/// The Effects one fire emitted, as the consecutive correlations it minted for them, and how many
/// of them have not completed.
///
/// A completion counts once, and only toward the run holding its correlation. The run counts down
/// rather than ticking Effects off, so a completion delivered twice would end it early.
#[derive(Debug)]
pub struct Run {
    first: CorrelationId,
    len: NonZeroU32,
    outstanding: u32,
}

impl Run {
    /// The run of the `len` Effects whose correlations follow on from `first`, none of them
    /// completed.
    #[must_use]
    pub const fn new(first: CorrelationId, len: NonZeroU32) -> Self {
        Self { first, len, outstanding: len.get() }
    }

    /// How many of the run's Effects have not completed.
    #[must_use]
    pub const fn outstanding(&self) -> u32 {
        self.outstanding
    }

    /// Counts the completion of the Effect minted `correlation`: [`AwaitVerdict::Unawaited`] for
    /// one the run does not hold, or once every Effect of the run has completed.
    fn note(&mut self, correlation: CorrelationId) -> AwaitVerdict {
        let holds = correlation
            .as_u64()
            .checked_sub(self.first.as_u64())
            .is_some_and(|offset| offset < u64::from(self.len.get()));
        if !holds || self.outstanding == 0 {
            return AwaitVerdict::Unawaited;
        }
        self.outstanding -= 1;
        if self.outstanding == 0 { AwaitVerdict::LastReached } else { AwaitVerdict::Decremented }
    }
}

/// Verdict of one `EffectComplete` against the run a Profile awaits.
///
/// Three variants, not a `bool`, because the route is resolved from the same call: "counted, more
/// in flight" vs "the run's last" vs "no run awaits it" must each be representable.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum AwaitVerdict {
    /// Counted; the run has more in flight.
    Decremented,
    /// The run's last completion; the caller routes on.
    LastReached,
    /// No run awaits it: the Profile is not `Active(PostFire(Awaiting))`, or the run it awaits did
    /// not emit this Effect.
    Unawaited,
}

/// What last asked a burst for quiet.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Unsettled {
    /// The kernel spoke: an event, a bind's finding, or the listing a first-seen entry came by.
    Event,
    /// A read found what the kernel had not said.
    Surprise,
}

/// When a burst's window last opened, and by what. The window closes a `settle` after `at`.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Opened {
    pub at: Instant,
    pub by: Unsettled,
}

/// The window a walk's answer met: closed where it had closed by the time the walk was sent and
/// nothing reopened it since, open otherwise, by what last opened it ([`PreFireBurst::window`]).
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Window {
    Closed,
    Open(Unsettled),
}

/// A burst's bound, armed at its birth `max_settle` on. Reached, the next answer that read is the
/// burst's last, whatever arrives.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Deadline {
    Armed(TimerId),
    Reached,
}

/// How a commit reopens a burst's window, and what it leaves owed a read at the close.
#[derive(Debug, Eq, PartialEq)]
pub struct Reopened {
    /// A surprise where any difference went unannounced; an event where every one was, and an entry
    /// was seen for the first time.
    pub by: Unsettled,
    /// What the answer showed that no event announced, each owed a read by every later close.
    pub owed: PathSet,
}

/// What a commit shows that a burst's window reopens for, against what the burst was told and owes.
///
/// `diff` is the commit's, its entries read at `base`, between `prior`, the view there before the
/// commit, and `answer`; `heard` is what the walk was sent for and what was noted while it ran. What
/// was noted while one walk ran is heard by the next walk too, whose answer may already hold what
/// it said: a note is read only against a difference the answer shows, never where nothing differs.
/// `owed` is what the burst owes every later closing read: where it is the whole subtree, the answer
/// leaves nothing more owed, and the sort ends at its first surprise, which nothing after it can
/// move. `None` where every difference is a change an event announced at an entry the view held.
/// `proof` is the classes the shape's proof object holds: a difference in a class it does not hold
/// is none.
///
/// Each difference is sorted by one test, whether something said it:
///
/// | the answer shows | announced by | announced | not |
/// |---|---|---|---|
/// | a known file's size or mtime moved | an event at the file | nothing | a surprise; the file owed |
/// | the same, at a name whose object left | that departure | reopens, by an event | — |
/// | a known entry gone | its own departure, or an event at its directory | nothing | a surprise; the directory owed |
/// | a known entry under another name | its own departure, or an event at each of its two directories | nothing | a surprise; each directory unnamed owed |
/// | a renamed file whose size or mtime moved too | an event at the file, at either name | nothing | a surprise; the file owed at its new name |
/// | an entry for the first time | an event at its directory, or a departure at its own name | reopens, by an event | reopens, by a surprise; the directory owed |
///
/// An entry seen for the first time always reopens the window: an event can say its directory's
/// listing moved, never what the entry held before it was read. An entry under a directory that is
/// itself gone, first seen, or renamed with it under its own name went, came or moved with it, and
/// is that directory's — but for a renamed file's own bytes. A rename into a directory first seen
/// is half that directory's: nothing watched where it arrived, so only its departure is sorted; a
/// rename out of a directory gone is sorted whole, that directory's watch having held until it went.
/// A directory renamed in this diff is heard under its old name, the watch the kernel reports it by
/// until a commit claims the new. Over no view every entry is seen for the first time and none could
/// have been announced: the window reopens as an event's.
#[must_use]
pub fn reopens(
    diff: &Diff, base: &Path, prior: Option<&TreeSnapshot>, answer: &TreeSnapshot,
    heard: [&Named; 2], owed: &Owed, proof: ClassSet,
) -> Option<Reopened> {
    let Some(prior) = prior else {
        return (proof.contains(ClassSet::STRUCTURE) && !diff.created.is_empty())
            .then(|| Reopened { by: Unsettled::Event, owed: PathSet::new() });
    };
    let mut sort = Sort::new(diff, base, heard, owed);
    // A break only ends the sort early: what it tallied is the answer either way.
    let _ = sort.differences(diff, prior, answer, proof);
    let Sort { by, owed, .. } = sort;
    by.map(|by| Reopened { by, owed: owed.into_iter().collect() })
}

/// [`reopens`]' tally over one diff, its entries' relative paths read under `base`.
struct Sort<'a> {
    base: &'a Path,
    /// What was said, each path by the key the diff gives its entry ([`keyed`]).
    listings: BTreeSet<&'a str>,
    files: BTreeSet<&'a str>,
    gone: BTreeSet<&'a str>,
    /// The directories the diff deleted, and those it shows for the first time.
    deleted: BTreeSet<&'a str>,
    created: BTreeSet<&'a str>,
    /// The directories the diff renamed, from their new path to their old.
    moved: BTreeMap<&'a str, &'a str>,
    /// What the burst owes every later closing read.
    owes: &'a Owed,
    by: Option<Unsettled>,
    /// What nothing announced, as found: made a set once, where it is returned, for one path inserted
    /// at a time is a search apiece.
    owed: Vec<Arc<Path>>,
}

impl<'a> Sort<'a> {
    fn new(diff: &'a Diff, base: &'a Path, heard: [&'a Named; 2], owes: &'a Owed) -> Self {
        Self {
            base,
            listings: keyed(heard, |named| &named.listings, base),
            files: keyed(heard, |named| &named.files, base),
            gone: keyed(heard, |named| &named.gone, base),
            deleted: directories(&diff.deleted),
            created: directories(&diff.created),
            moved: diff
                .renamed
                .iter()
                .filter(|rename| rename.to.kind == EntryKind::Dir)
                .map(|rename| (rename.to.segment.as_str(), rename.from.segment.as_str()))
                .collect(),
            owes,
            by: None,
            owed: Vec::new(),
        }
    }

    /// Each difference of `diff` in the classes `proof` holds, sorted, until a surprise settles the
    /// sort ([`Self::surprise`]).
    fn differences(
        &mut self, diff: &'a Diff, prior: &TreeSnapshot, answer: &TreeSnapshot, proof: ClassSet,
    ) -> ControlFlow<()> {
        if proof.contains(ClassSet::STRUCTURE) {
            diff.deleted.iter().try_for_each(|entry| self.departed(&entry.segment))?;
            diff.created.iter().try_for_each(|entry| self.first_seen(&entry.segment))?;
            diff.renamed
                .iter()
                .try_for_each(|rename| self.renamed(&rename.from.segment, &rename.to.segment))?;
        }
        if proof.contains(ClassSet::CONTENT) {
            diff.renamed
                .iter()
                .filter(|rename| {
                    leaf_moved(prior, answer, &rename.from.segment, &rename.to.segment)
                })
                .try_for_each(|rename| self.rewritten(&rename.from.segment, &rename.to.segment))?;
            diff.modified.iter().try_for_each(|entry| self.modified(&entry.segment))?;
        }
        ControlFlow::Continue(())
    }

    /// A known entry gone, unless it went with its directory: its own departure, or an event at its
    /// directory, announces it.
    fn departed(&mut self, rel: &str) -> ControlFlow<()> {
        if !under(&self.deleted, rel) && !self.gone(rel) && !self.listing(parent(rel)) {
            return self.surprise(parent(rel).unwrap_or_default());
        }
        ControlFlow::Continue(())
    }

    /// An entry for the first time, unless it came with its directory: an event at its directory,
    /// or a departure at its own name whose object another replaced, announces it.
    fn first_seen(&mut self, rel: &str) -> ControlFlow<()> {
        if under(&self.created, rel) {
            return ControlFlow::Continue(());
        }
        if self.listing(parent(rel)) || self.gone(rel) {
            self.by.get_or_insert(Unsettled::Event);
            ControlFlow::Continue(())
        } else {
            self.surprise(parent(rel).unwrap_or_default())
        }
    }

    /// A known entry under another name, unless it moved with its directory: its own departure
    /// announces it, and otherwise an event at the directory it left and one at the directory it
    /// joined — where that came with it, nothing could have.
    fn renamed(&mut self, from: &str, to: &str) -> ControlFlow<()> {
        if self.carried(from, to) || self.gone(from) {
            return ControlFlow::Continue(());
        }
        if !self.listing(parent(from)) {
            self.surprise(parent(from).unwrap_or_default())?;
        }
        if !under(&self.created, to) && !self.listing(parent(to)) {
            self.surprise(parent(to).unwrap_or_default())?;
        }
        ControlFlow::Continue(())
    }

    /// A renamed file whose bytes moved too: an event at the file, at either name, announces it.
    fn rewritten(&mut self, from: &str, to: &str) -> ControlFlow<()> {
        if !self.files.contains(from) && !self.files.contains(to) {
            return self.surprise(to);
        }
        ControlFlow::Continue(())
    }

    /// A known file whose bytes moved: an event at it announces it; a departure at its name says
    /// another object took the number, seen for the first time.
    fn modified(&mut self, rel: &str) -> ControlFlow<()> {
        if self.gone(rel) {
            self.by.get_or_insert(Unsettled::Event);
        } else if !self.files.contains(rel) {
            return self.surprise(rel);
        }
        ControlFlow::Continue(())
    }

    /// Whether the entry renamed `from` → `to` moved with a directory the diff renamed, under its
    /// own name: its new directory is a renamed one whose old path holds `from`.
    fn carried(&self, from: &str, to: &str) -> bool {
        name(from) == name(to)
            && parent(to)
                .and_then(|dir| self.moved.get(dir))
                .is_some_and(|&old| parent(from) == Some(old))
    }

    /// Whether an event at the directory `dir` (`None`: `base`) was heard, under its path or under
    /// its old one.
    fn listing(&self, dir: Option<&str>) -> bool {
        let dir = dir.unwrap_or_default();
        self.listings.contains(dir)
            || self.moved.get(dir).is_some_and(|old| self.listings.contains(old))
    }

    /// Whether the entry at `rel` was heard to leave its name, under its path or under the old path
    /// of its directory.
    fn gone(&self, rel: &str) -> bool {
        self.gone.contains(rel)
            || parent(rel)
                .and_then(|dir| self.moved.get(dir))
                .is_some_and(|old| self.gone.contains(format!("{old}/{}", name(rel)).as_str()))
    }

    /// The path of `rel` under `base`; the empty `rel` is `base` itself (a file anchor's own leaf).
    fn at(&self, rel: &str) -> Arc<Path> {
        if rel.is_empty() { Arc::from(self.base) } else { Arc::from(self.base.join(rel)) }
    }

    /// A difference nothing announced: the window reopens by a surprise, and `rel` is owed a read.
    /// A burst that owes the whole subtree reads it anyway, so nothing is owed, and the sort is
    /// settled: no difference after a surprise can move it.
    fn surprise(&mut self, rel: &str) -> ControlFlow<()> {
        self.by = Some(Unsettled::Surprise);
        match self.owes {
            Owed::Paths(_) => {
                let owed = self.at(rel);
                self.owed.push(owed);
                ControlFlow::Continue(())
            }
            Owed::Whole => ControlFlow::Break(()),
        }
    }
}

/// The paths of `heard` that `said` holds under `base`, each by the key the diff gives its entry:
/// its path relative to `base`, the empty one `base` itself. A path outside `base` keys no entry,
/// nor one that is not UTF-8, as every key is.
fn keyed<'a>(
    heard: [&'a Named; 2], said: fn(&Named) -> &PathSet, base: &Path,
) -> BTreeSet<&'a str> {
    heard
        .into_iter()
        .flat_map(|named| said(named).iter())
        .filter_map(|path| path.strip_prefix(base).ok()?.to_str())
        .collect()
}

/// The directories among `entries`, by relative path.
fn directories(entries: &[EntryRef]) -> BTreeSet<&str> {
    entries
        .iter()
        .filter(|entry| entry.kind == EntryKind::Dir)
        .map(|entry| entry.segment.as_str())
        .collect()
}

/// Whether `rel` lies directly in one of `directories`.
fn under(directories: &BTreeSet<&str>, rel: &str) -> bool {
    parent(rel).is_some_and(|dir| directories.contains(dir))
}

/// The directory `rel` lies in, `None` where it is `base`.
fn parent(rel: &str) -> Option<&str> {
    rel.rsplit_once('/').map(|(dir, _)| dir)
}

/// The last component of `rel`.
fn name(rel: &str) -> &str {
    rel.rsplit_once('/').map_or(rel, |(_, name)| name)
}

/// Whether the leaf renamed `from` → `to` moved its size or mtime too, read in the two views.
fn leaf_moved(prior: &TreeSnapshot, answer: &TreeSnapshot, from: &str, to: &str) -> bool {
    match (leaf_at(prior, from), leaf_at(answer, to)) {
        (Some(before), Some(after)) => before.leaf_hash() != after.leaf_hash(),
        _ => false,
    }
}

/// The leaf at `rel` in `view`; a file anchor's view holds no entry beneath it.
fn leaf_at<'v>(view: &'v TreeSnapshot, rel: &str) -> Option<&'v LeafEntry> {
    match view {
        TreeSnapshot::Dir(listing) => match listing.entry_at(rel)?.1 {
            ChildEntry::Leaf(leaf) => Some(leaf),
            ChildEntry::Dir(_) => None,
        },
        TreeSnapshot::File(_) => None,
    }
}

/// Why a [`QuiescenceVerdict::Stable`] concluded: its window closed, or its deadline cut the window
/// short, by what last opened it.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum StableReason {
    Natural,
    Forced(Unsettled),
}

/// Verdict of one answer, [`quiescence_verdict`]'s projection of `(certificate × deadline × window)`,
/// and built nowhere else.
///
/// - [`Self::Stable`] — the walk read all it was sent for, and its window had closed, or its deadline
///   is reached.
/// - [`Self::Retry`] — not yet: the window is open, or the walk could not read a directory it had
///   cause to, and the deadline is armed. What the burst waits for is already written on it.
/// - [`Self::Abandon`] — the deadline is reached and the walk still could not read a directory it
///   had cause to, `first_unread` the first in path order. Nothing commits: an unread region must
///   never become the dedup / Seed baseline.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum QuiescenceVerdict {
    Stable(StableReason),
    Retry,
    Abandon { first_unread: Arc<Path> },
}

/// Fold an answer into a [`QuiescenceVerdict`]: its certificate, the burst's deadline, and the window
/// it met. Total and pure.
///
/// A walk that could not read what it was sent for blocks the verdict whatever the window: the burst
/// retries until its deadline is reached, then abandons. A fully read answer that met the window
/// closed concludes; one that met it open retries, or, the deadline reached, is the burst's last,
/// forced by what kept the window open.
#[must_use]
pub fn quiescence_verdict(
    authority: &ProofAuthority, deadline: &Deadline, window: Window,
) -> QuiescenceVerdict {
    match (authority, deadline, window) {
        (ProofAuthority::Undischarged { .. }, Deadline::Armed(_), _) => QuiescenceVerdict::Retry,
        (ProofAuthority::Undischarged { denied }, Deadline::Reached, _) => {
            QuiescenceVerdict::Abandon { first_unread: Arc::clone(denied.first()) }
        }
        (ProofAuthority::Authoritative, _, Window::Closed) => {
            QuiescenceVerdict::Stable(StableReason::Natural)
        }
        (ProofAuthority::Authoritative, Deadline::Armed(_), Window::Open(_)) => {
            QuiescenceVerdict::Retry
        }
        (ProofAuthority::Authoritative, Deadline::Reached, Window::Open(by)) => {
            QuiescenceVerdict::Stable(StableReason::Forced(by))
        }
    }
}

impl PreFireBurst {
    /// The `TimerId` armed on this burst for `kind`, or `None` if the pre-fire shape doesn't carry
    /// a slot for `kind`.
    ///
    /// Pre-fire owns:
    /// - [`TimerKind::Settle`] — lives on [`PreFirePhase::Batching`] only; the field is absent in
    ///   `Verifying`/`Draining` and the arm returns `None`.
    /// - [`TimerKind::BurstDeadline`] — held by [`Deadline::Armed`]; `None` once
    ///   [`Deadline::Reached`].
    /// - [`TimerKind::AwaitGateDeadline`] / [`TimerKind::PostFireSettle`] /
    ///   [`TimerKind::RebaseCeiling`] — type-impossible here (these fields live on [`PostFireBurst`]
    ///   only); the arms return `None` to encode the structural absence.
    ///
    /// Consumed via the [`ActiveBurst`] / [`crate::ProfileState`] delegation chain by the engine's
    /// stale-timer filter; each layer only enumerates the kinds its data shape can actually carry,
    /// so the type-impossible pairs fold to `None` at the leaf without a wildcard fallthrough.
    #[must_use]
    pub const fn timer_token(&self, kind: TimerKind) -> Option<TimerId> {
        match kind {
            TimerKind::Settle => match &self.phase {
                PreFirePhase::Batching { timer, .. } => Some(*timer),
                PreFirePhase::Verifying { .. } | PreFirePhase::Draining => None,
            },
            TimerKind::BurstDeadline => match self.deadline {
                Deadline::Armed(timer) => Some(timer),
                Deadline::Reached => None,
            },
            TimerKind::AwaitGateDeadline | TimerKind::PostFireSettle | TimerKind::RebaseCeiling => {
                None
            }
        }
    }

    /// Construct a pre-fire burst — the single construction seam: born at `born`, its deadline armed
    /// on the `deadline` timer, told `named`, owing `owed`, its window `opened` by what asked it
    /// for quiet, if anything did. It rests for its first read by the rule every later rest takes
    /// ([`Self::rest`], under `settle`), on the timer `arm` schedules at the instant that read is
    /// due; a burst that reads at its birth sends that read over its first rest.
    ///
    /// Born fresh, always: it may read from its birth (`next_read`), has read nothing unreadable,
    /// and has been surprised by nothing. Those fields take no parameter precisely because *no*
    /// construction path may seed them — the no-bypass discipline applied to construction, mirroring
    /// [`PostFireBurst::new`].
    ///
    /// `fold_latched` *is* a parameter — the operator's birth consult
    /// ([`crate::Profile::absorb_window_live`] at the burst's birth instant), a computed construction
    /// value like `intent`; its only in-life writer is the reverse-race retro-latch
    /// [`Self::latch_fold`].
    #[must_use]
    pub fn new(
        deadline: TimerId, intent: BurstIntent, named: Named, owed: Owed, opened: Option<Opened>,
        born: Instant, fold_latched: bool, settle: Duration, arm: impl FnOnce(Instant) -> TimerId,
    ) -> Self {
        let (reach, at) = rest(&named, opened, born, settle);
        Self {
            deadline: Deadline::Armed(deadline),
            phase: PreFirePhase::Batching { reach, timer: arm(at) },
            intent,
            named,
            owed,
            unread: PathSet::new(),
            opened,
            next_read: born,
            surprised: 0,
            fold_latched: FoldLatch::born(fold_latched),
        }
    }

    /// The read the burst rests for, and the instant it is due: a look at [`Self::next_read`], where
    /// one is owed ([`Named::owes_look`]) and comes before the window's close; the closing read at
    /// the close otherwise — a `settle` after the window last opened, and never before `next_read`;
    /// `next_read` itself where nothing has opened it. A look its pace holds past the close is the
    /// closing read's to take, which reads all that was said.
    #[must_use]
    pub fn rest(&self, settle: Duration) -> (Reach, Instant) {
        rest(&self.named, self.opened, self.next_read, settle)
    }

    /// The window an answer to the walk `sent` then meets: open, by what last opened it, where that
    /// was less than a `settle` before the walk was sent — the deadline took the walk early — or
    /// since; closed otherwise. A walk sent at its window's close whose answer reopened nothing meets
    /// it closed.
    #[must_use]
    pub fn window(&self, sent: Instant, settle: Duration) -> Window {
        match self.opened {
            Some(Opened { at, by }) if at + settle > sent => Window::Open(by),
            Some(_) | None => Window::Closed,
        }
    }

    /// What a look sent now reads afresh: the chains of what it takes of [`Self::named`], the
    /// listings that moved and those that held what left.
    #[must_use]
    pub fn look(&self) -> Owed {
        Owed::Paths(self.named.look_chains().collect())
    }

    /// What a closing read sent now reads afresh: every chain [`Self::named`] holds, all the burst
    /// owes, and what the view holds that no watch speaks for — asked of `unwatched` only where the
    /// burst owes less than the whole subtree.
    #[must_use]
    pub fn closing_read(&self, unwatched: impl FnOnce() -> Owed) -> Owed {
        match &self.owed {
            Owed::Paths(owed) => {
                let mut read = unwatched();
                read.owe(owed.clone());
                read.owe(self.named.chains());
                read
            }
            Owed::Whole => Owed::Whole,
        }
    }

    /// Set the fold latch — the retro-latch leaf of the [`ActiveBurst::latch_fold`] cascade. Set-only
    /// (monotone) and idempotent: an operator arming a window over an already-running pre-fire burst
    /// flips it once and a re-arm is a no-op. The sole in-life writer of `Self::fold_latched`;
    /// construction sets the field directly from the birth consult. Total `&mut self`, no phase gate
    /// — the latch's lifetime is the burst's lifetime.
    pub const fn latch_fold(&mut self) {
        self.fold_latched.latch();
    }

    /// Typed move from pre-fire to post-fire — the fire transition.
    ///
    /// Drops, by leaving them out of the [`PostFireBurst::new`] construction this delegates to:
    /// - `deadline` — an armed timer lazy-drops by [`PostFireBurst::timer_token`]'s `None` arm once
    ///   it expires post-fire; the post-fire loop has its own ceiling, a disjoint decision over the
    ///   post-command tree.
    /// - Pre-fire probe target — homed on [`PreFirePhase::Verifying`]'s payload, so it dies with
    ///   the pre-fire phase. Rebasing always targets the anchor.
    /// - `named`, `owed` and `unread` — pre-fire-only. Post-fire opens a *fresh, empty*
    ///   `final_window_residual` (the fire-tail residual); what a forced fire left unread is not
    ///   owed across it.
    /// - `opened`, `next_read` and `surprised` — the pre-fire window and pace. Post-fire opens its
    ///   own `last_event_time = None`; the absorb tail reckons from its own first absorbed event,
    ///   not the fire instant.
    /// - `fold_latched` — pre-fire-only. A fold *replaces* the fire, so a latched burst must never
    ///   reach this move; the entry `debug_assert` is the structural dual of the verdict-time
    ///   `AbsorbFold` override, fail-stopping a classify-routing bug. Post-fire has no latch.
    ///
    /// `intent` is preserved (read by `dispatch_rebase_*` for the diagnostic).
    ///
    /// `run` holds at least one Effect, so a post-fire burst is born awaiting a completion.
    ///
    /// Sole production caller: `transition_to_awaiting` in `burst.rs`.
    #[must_use]
    pub fn into_post_fire(self, run: Run, gate_deadline: TimerId) -> PostFireBurst {
        debug_assert!(
            !self.fold_latched.is_latched(),
            "into_post_fire: fold-latched burst must not fire — a latched \
             verdict folds to AbsorbFold (silent baseline advance), never \
             crosses the fire boundary",
        );
        PostFireBurst::new(
            self.intent,
            PostFirePhase::Awaiting { run, gate_deadline },
            Named::default(),
        )
    }
}

/// [`PreFireBurst::rest`]'s rule, over the fields it reads: one body, so a burst is born resting by
/// it before the burst exists to ask.
fn rest(
    named: &Named, opened: Option<Opened>, next_read: Instant, settle: Duration,
) -> (Reach, Instant) {
    let close = opened.map_or(next_read, |opened| (opened.at + settle).max(next_read));
    if named.owes_look() && next_read < close {
        (Reach::Look, next_read)
    } else {
        (Reach::Close, close)
    }
}

impl PostFireBurst {
    /// The `TimerId` armed on this burst for `kind`, or `None` if the post-fire shape doesn't carry
    /// a slot for `kind`.
    ///
    /// Post-fire owns:
    /// - [`TimerKind::AwaitGateDeadline`] — lives on [`PostFirePhase::Awaiting`]'s `gate_deadline`
    ///   field; `None` once the burst leaves `Awaiting` (the field doesn't exist on `Rebasing` /
    ///   `Settling`).
    /// - [`TimerKind::PostFireSettle`] — lives on [`PostFirePhase::Settling`]'s `settle_timer` field;
    ///   `None` in `Awaiting` / `Rebasing` (no settle window in flight).
    /// - [`TimerKind::RebaseCeiling`] — lives on the [`Self::ceiling`] field as the
    ///   [`CeilingState::Armed`] payload. The other two states ([`CeilingState::NotStarted`] /
    ///   [`CeilingState::Reached`]) hold no live timer and fold to `None` — covering both the pre-arm
    ///   state (no `Settling` entry yet) and the post-fire latched state (timer consumed by
    ///   `pop_expired`, the terminal bit now structurally [`CeilingState::Reached`]). The
    ///   just-expired ceiling id lazy-drops either way — `timer_token` is `&self`, it does not
    ///   observe the consume.
    /// - [`TimerKind::Settle`] / [`TimerKind::BurstDeadline`] — type-impossible here (the fields
    ///   were dropped at [`PreFireBurst::into_post_fire`]); the arm returns `None` to encode the
    ///   structural absence.
    #[must_use]
    pub const fn timer_token(&self, kind: TimerKind) -> Option<TimerId> {
        match kind {
            TimerKind::AwaitGateDeadline => match &self.phase {
                PostFirePhase::Awaiting { gate_deadline, .. } => Some(*gate_deadline),
                PostFirePhase::Rebasing(_) | PostFirePhase::Settling { .. } => None,
            },
            TimerKind::PostFireSettle => match &self.phase {
                PostFirePhase::Settling { settle_timer } => Some(*settle_timer),
                PostFirePhase::Awaiting { .. } | PostFirePhase::Rebasing(_) => None,
            },
            TimerKind::RebaseCeiling => match self.ceiling {
                CeilingState::Armed(t) => Some(t),
                CeilingState::NotStarted | CeilingState::Reached => None,
            },
            TimerKind::Settle | TimerKind::BurstDeadline => None,
        }
    }

    /// Construct a post-fire burst — the single construction seam.
    ///
    /// Born fresh, always: its run has failed nothing, `ceiling` is [`CeilingState::NotStarted`]
    /// (no ceiling timer armed yet, no terminal latched) and `last_event_time` is `None` (the absorb
    /// tail reckons from its own first absorbed event, not from the fire instant). Those
    /// invariant-bearing fields take no parameter precisely because *no* construction path may seed
    /// them — the only mutations are the cat-a engine helpers (`arm_rebase_loop_ceiling`,
    /// `reach_rebase_loop_ceiling`, `transition_to_settling`, `absorb_event_into_fire_tail` — each
    /// documented at its production writer), the no-bypass discipline applied to construction.
    ///
    /// Sole production caller: [`PreFireBurst::into_post_fire`] (the typed fire move).
    #[must_use]
    pub const fn new(
        intent: BurstIntent, phase: PostFirePhase, final_window_residual: Named,
    ) -> Self {
        Self {
            intent,
            phase,
            failed: Owed::Paths(PathSet::new()),
            final_window_residual,
            last_event_time: None,
            ceiling: CeilingState::NotStarted,
        }
    }

    /// Empty the fire-tail residual, at a `Rebasing` entry: the `WholeSubtree` walk it starts reads
    /// whatever the residual named, so a concluding rebase restarts only on what its final walk
    /// missed. [`PreFireBurst`] has no analogue: no edge drops a fire-bearing burst's paths.
    pub fn reset_residual(&mut self) {
        self.final_window_residual = Named::default();
    }

    /// Apply the completion of the Effect minted `correlation`, which failed over `failed` (nothing
    /// for one that exited Ok), returning its verdict: the awaited [`Run`] counts it, and what it
    /// failed joins [`Self::failed`]; `Rebasing` / `Settling` await none, and a completion no run
    /// awaits joins nothing.
    #[must_use]
    pub fn note_effect_completion(
        &mut self, correlation: CorrelationId, failed: Owed,
    ) -> AwaitVerdict {
        let verdict = match &mut self.phase {
            PostFirePhase::Awaiting { run, .. } => run.note(correlation),
            PostFirePhase::Rebasing(_) | PostFirePhase::Settling { .. } => AwaitVerdict::Unawaited,
        };
        if verdict != AwaitVerdict::Unawaited {
            self.failed.union(failed);
        }
        verdict
    }

    /// Typed move from post-fire back to a fresh pre-fire `Batching` burst — the symmetric inverse
    /// of [`PreFireBurst::into_post_fire`].
    ///
    /// Consumes the post-fire burst at the rebase-ok boundary and re-arms a Standard debounce burst,
    /// moving the `final_window_residual` over whole: what `absorb_event_into_fire_tail` noted while
    /// the rebase probe was already in flight. Without this the residual has no consumer — it drops
    /// when the post-fire burst is torn down, so a descendant change that landed during the rebase
    /// round-trip is seen only by the next unrelated event. The restarted burst is born with it
    /// named, so its reads cover it and its announcements stand.
    ///
    /// **In-place move, never finish-then-start.** The typed `PostFire → PreFire` move preserves
    /// the watched anchor: it neither installs nor releases a contribution, so the restarted burst
    /// keeps the original burst's kernel-watch state without a finish/start round-trip. The single
    /// balancing `Unwatch` (if any) still runs at the restarted burst's eventual reap.
    ///
    /// **Origin-agnostic.** `intent` is *set* (not inherited) to `Standard` because a restarted
    /// debounce burst *is* Standard by definition. This is precisely where a Seed-origin fire-tail
    /// residual (Seed drift → fire → rebase, with events absorbed while the rebase probe was in
    /// flight) rejoins the Standard debounce lifecycle rather than being dropped — the closed
    /// Seed-residual event-loss. The reconfirm machinery is a fresh query over the live tree, not a
    /// refcount, so there is no per-origin balance to preserve and no origin gate.
    ///
    /// The restarted burst's window opens at `now` — the rebase-response instant, not the absorbed
    /// events' (those timestamps are discarded at absorb) — by an event, so it carries a bounded ≤
    /// one-`settle` extra re-fire latency in exchange for never losing the residual. It rests for
    /// its first read as every burst is born to ([`PreFireBurst::new`], on the timer `arm`
    /// schedules), so no probe is in flight: a look at once where the residual holds a listing that
    /// moved or an entry that left, its window's close otherwise. The post-fire ceiling is dropped
    /// by omission; the restarted burst arms its own `deadline`, as a fresh `start_standard_burst`
    /// does.
    ///
    /// `fold_latched` is **threaded, not dropped** — it is a fresh birth consult (a construction
    /// param like `deadline` / `now`), because the restart *is* the next pre-fire burst's birth.
    /// This is what lets an operator arm a window during post-fire and have it apply to the residual
    /// restart that carries the final-window-race events: the caller passes the live window's birth
    /// consult for the restart instant.
    ///
    /// `parked` is the caller's drained standing obligation
    /// ([`crate::Profile::take_standing_obligation`]) — every pre-fire burst birth begins from the
    /// drained obligation, this one included — and the restarted burst owes it. Parks pair with burst
    /// finishes, so in every current sequence it is empty by the time a live post-fire burst
    /// restarts; draining it here regardless keeps the birth rule uniform across the three
    /// constructors, and a future park edge cannot strand evidence.
    ///
    /// Sole production caller: `restart_burst_from_fire_tail_residual` in `burst.rs`.
    #[must_use]
    pub fn into_pre_fire_residual(
        self, parked: Owed, deadline: TimerId, now: Instant, fold_latched: bool, settle: Duration,
        arm: impl FnOnce(Instant) -> TimerId,
    ) -> PreFireBurst {
        debug_assert!(
            !self.final_window_residual.is_empty(),
            "into_pre_fire_residual: empty residual — the restart has no \
             seed; the caller must gate on a non-empty fire-tail residual",
        );
        PreFireBurst::new(
            deadline,
            BurstIntent::Standard,
            self.final_window_residual,
            parked,
            Some(Opened { at: now, by: Unsettled::Event }),
            now,
            fold_latched,
            settle,
            arm,
        )
    }
}

impl ActiveBurst {
    /// Delegate to the lifecycle-side projection. [`Self::PreFire`] and [`Self::PostFire`] carry
    /// disjoint timer fields by construction; this dispatcher routes to whichever side the burst is
    /// currently on without re-enumerating the type-impossible cross-pairs.
    #[must_use]
    pub const fn timer_token(&self, kind: TimerKind) -> Option<TimerId> {
        match self {
            Self::PreFire(pre) => pre.timer_token(kind),
            Self::PostFire(post) => post.timer_token(kind),
        }
    }

    /// The burst's [`BurstIntent`]. `intent` is a field on **both** [`PreFireBurst`] and
    /// [`PostFireBurst`] (it survives the fire transition); this is the lifecycle-side projection
    /// that reads it without re-enumerating the cross-pairs — same wildcard-free PreFire/PostFire
    /// shape as [`Self::timer_token`]. Sole consumer:
    /// [`crate::ProfileState::in_active_standard_burst`].
    #[must_use]
    pub const fn intent(&self) -> BurstIntent {
        match self {
            Self::PreFire(pre) => pre.intent,
            Self::PostFire(post) => post.intent,
        }
    }

    /// Delegate to the post-fire run; [`Self::PreFire`] carries no fire, folding to
    /// [`AwaitVerdict::Unawaited`] — same shape-fold as [`Self::timer_token`], no wildcard.
    #[must_use]
    pub fn note_effect_completion(
        &mut self, correlation: CorrelationId, failed: Owed,
    ) -> AwaitVerdict {
        match self {
            Self::PostFire(post) => post.note_effect_completion(correlation, failed),
            Self::PreFire(_) => AwaitVerdict::Unawaited,
        }
    }

    /// Take what the live burst was told and owes, leaving it empty — `PreFire ⇒` its `named`, its
    /// `owed` and what a walk in flight covers, `PostFire ⇒` its fire-tail residual — as one
    /// obligation: what an earlier burst was told is not the next one's announcement. The lifecycle
    /// layer of the park cascade ([`crate::Profile::park_burst_evidence`]); wildcard-free dispatch
    /// with both variants taking (each side owns an evidence store), the same layered shape as
    /// [`Self::timer_token`]. Crate-private: the only legitimate reader is the park edge — the take
    /// runs immediately before the burst finish, so the emptied store never feeds another verify.
    #[must_use]
    pub(crate) fn take_evidence(&mut self) -> Owed {
        match self {
            Self::PreFire(pre) => {
                let mut evidence = std::mem::take(&mut pre.owed);
                evidence.owe(std::mem::take(&mut pre.named).chains());
                if let PreFirePhase::Verifying { covers, .. } = &mut pre.phase {
                    evidence.owe(std::mem::take(covers).chains());
                }
                evidence
            }
            Self::PostFire(post) => {
                Owed::Paths(std::mem::take(&mut post.final_window_residual).chains())
            }
        }
    }

    /// Drive the fold latch onto the live pre-fire burst — the lifecycle layer of the retro-latch
    /// cascade. **Asymmetric**, the mirror image of [`Self::note_effect_completion`]: the latch lives
    /// on [`PreFireBurst`] only, so `PreFire ⇒ set` and `PostFire ⇒ no-op` (a post-fire burst has
    /// already crossed the fire boundary — there is no pre-fire consequence left to fold).
    /// Wildcard-free, so a future [`Self`] variant is a compile error, not a silent miss.
    pub const fn latch_fold(&mut self) {
        match self {
            Self::PreFire(pre) => pre.latch_fold(),
            Self::PostFire(_) => {}
        }
    }
}

/// `Standard` — event-driven burst; preserves baseline; fires Effect on stable. `Seed` — fresh
/// Profile or post-Effect rebase; sets baseline; no Effect.
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum BurstIntent {
    #[default]
    Standard,
    Seed,
}

/// Discriminator for a scheduled timer's role within a Burst's lifecycle.
///
/// `Settle` — the timer a pre-fire burst rests on in [`PreFirePhase::Batching`], armed at its next
/// read, a look or its closing read ([`PreFireBurst::rest`]). Expiry reads, or re-arms where the
/// read moved later. `BurstDeadline` — the burst's bound, armed at its birth and held by
/// [`Deadline::Armed`]. Expiry reaches the deadline and dispatches by current phase. Once the burst
/// crosses [`PreFireBurst::into_post_fire`] no field holds it, and a stale fire is filtered out by
/// the [`PostFireBurst::timer_token`] projection (the engine's stale-drain consumes the projection
/// through [`crate::ProfileState::timer_token`]). `AwaitGateDeadline` — recovery timer armed at
/// [`PostFirePhase::Awaiting`] entry. Expiry indicates the actuator is taking longer than expected
/// (likely a hung child); the engine force-transitions to `Rebasing` to re-establish a baseline
/// against disk reality. `PostFireSettle` — the post-fire mirror of `Settle`: the wait armed during
/// [`PostFirePhase::Settling`] before a rebase that could not read reads again. On expiry,
/// `Engine::handle_post_fire_settle_expired` decides whether to reschedule (events arrived since
/// the timer was scheduled) or drive `Settling → Rebasing` for the next read — the post-fire analogue
/// of pre-fire's `on_settle_expired`. Carried on [`PostFireBurst`]; structurally `None` on pre-fire
/// (the post-fire analogue of how `Settle` is `None` on `Verifying`/`Draining`). `RebaseCeiling` —
/// the post-fire mirror of `BurstDeadline`: the rebase loop's max bound, armed once at the natural
/// `Awaiting → Rebasing` entry and tracked on the `rebase_ceiling` lifecycle. Expiry latches the
/// loop's terminal, applied at the next `Rebasing` response. Like `BurstDeadline`, it is filtered
/// to `None` once consumed (here: once `Reached`), so the stale entry lazy-drops.
///
/// Carried alongside [`TimerId`] on the engine's heap entry and on
/// [`crate::input::Input::TimerExpired`] so dispatch routes directly on the kind without re-deriving
/// from Profile state. The [`TimerId`] continues to act as the lazy-invalidation epoch — `kind` only
/// narrows the validation slot, it does not replace it.
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TimerKind {
    #[default]
    Settle,
    BurstDeadline,
    AwaitGateDeadline,
    PostFireSettle,
    RebaseCeiling,
}

#[cfg(test)]
mod tests {
    use super::{
        ActiveBurst, AwaitVerdict, BurstIntent, Deadline, Named, Noted, Opened, Owed, PathSet,
        PostFireBurst, PostFirePhase, PreFireBurst, PreFirePhase, QuiescenceVerdict, Reach, Run,
        StableReason, TimerKind, Unsettled, Window, quiescence_verdict,
    };
    use crate::ids::{CorrelationId, TimerId};
    use crate::op::{ProofAuthority, ProofObligation};
    use crate::probe::ProbeSlot;
    use crate::resource::ResourceRole;
    use crate::tree::Tree;
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const SETTLE: Duration = Duration::from_millis(100);

    fn tid(n: u64) -> TimerId {
        TimerId::from(n)
    }

    /// The run of `len` Effects whose correlations follow on from `first`.
    fn run(first: u64, len: u32) -> Run {
        Run::new(CorrelationId::from(first), NonZeroU32::new(len).expect("a run holds an Effect"))
    }

    /// Inline twin of `testkit::path_set` — the `testkit` feature is off for `cargo nextest run -p
    /// specter-core`, so the canonical fixture is unreachable from this module's build. Paths must
    /// be absolute, as production's are: an LCA is shared from the root down, so a relative path is
    /// a fixture bug, caught loudly in dev/CI and inert in release.
    fn path_set(paths: &[&str]) -> PathSet {
        paths
            .iter()
            .map(|path| {
                debug_assert!(path.starts_with('/'), "path_set: '{path}' must be an absolute path");
                Arc::from(Path::new(path))
            })
            .collect()
    }

    /// What `set` holds, in its order.
    fn held(set: &PathSet) -> Vec<&Path> {
        set.iter().map(AsRef::as_ref).collect()
    }

    // `PathSet`'s LCA, where a walk over paths may root, pinned on the type: the engine's
    // `pre_fire_walk` pins reach it only through a listing.

    #[test]
    fn path_set_lca_is_component_wise_not_byte_prefix() {
        // `/w/a` is NOT a prefix of `/w/ab`: a byte-prefix LCA would root the walk at `/w/a` and
        // clip `/w/ab`. Component-wise, the only shared ancestor is `/w`.
        let lca = |paths: &[&str]| path_set(paths).lca();
        assert_eq!(lca(&["/w/a", "/w/ab"]).as_deref(), Some(Path::new("/w")));
        // A divergent pair reduces to its real ancestor, and a set to its first's and last's.
        assert_eq!(lca(&["/w/x/a", "/w/y/b"]).as_deref(), Some(Path::new("/w")));
        assert_eq!(lca(&["/w/a/x", "/w/a/y", "/w/b"]).as_deref(), Some(Path::new("/w")));
        // A member every other is under is the LCA itself.
        assert_eq!(lca(&["/w/a/b", "/w"]).as_deref(), Some(Path::new("/w")));
    }

    #[test]
    fn path_set_lca_of_one_is_itself_of_none_is_none() {
        // The dominant single-file-edit case: a lone path is its own LCA, returned without
        // reallocating — pinned via pointer identity.
        let only: Arc<Path> = Arc::from(Path::new("/w/deep/file.rs"));
        let mut set = PathSet::new();
        set.insert(Arc::clone(&only));
        let lca = set.lca().expect("non-empty");
        assert!(Arc::ptr_eq(&lca, &only), "a lone path is returned, not reallocated");

        assert!(PathSet::new().lca().is_none(), "empty ⇒ None");
    }

    /// A Standard burst told nothing, resting for its close on `timer`.
    fn batching_burst(timer: TimerId, deadline: TimerId) -> PreFireBurst {
        PreFireBurst::new(
            deadline,
            BurstIntent::Standard,
            Named::default(),
            Owed::default(),
            None,
            Instant::now(),
            false,
            Duration::ZERO,
            |_| timer,
        )
    }

    fn unit_pre(phase: PreFirePhase, deadline: TimerId) -> PreFireBurst {
        PreFireBurst { phase, ..batching_burst(deadline, deadline) }
    }

    /// Settle on Batching returns the carried token.
    #[test]
    fn timer_token_settle_on_batching_returns_its_timer() {
        let pre = batching_burst(tid(7), tid(99));
        assert_eq!(pre.timer_token(TimerKind::Settle), Some(tid(7)));
    }

    /// BurstDeadline on any pre-fire phase returns the burst's deadline while it is armed, and
    /// nothing once it is reached.
    #[test]
    fn timer_token_burst_deadline_lives_on_every_prefire_phase_until_reached() {
        let mut tree = Tree::new();
        let r = tree.ensure_root("anchor", ResourceRole::User);
        let sent = Instant::now();
        for phase in [
            PreFirePhase::Batching { reach: Reach::Close, timer: tid(1) },
            PreFirePhase::Verifying {
                reach: Reach::Close,
                slot: ProbeSlot::empty(),
                target: r,
                covers: Named::default(),
                obligation: ProofObligation::WholeSubtree,
                sent,
            },
            PreFirePhase::Draining,
        ] {
            let mut pre = unit_pre(phase, tid(42));
            assert_eq!(pre.timer_token(TimerKind::BurstDeadline), Some(tid(42)));
            pre.deadline = Deadline::Reached;
            assert_eq!(pre.timer_token(TimerKind::BurstDeadline), None);
        }
    }

    /// Settle on non-Batching pre-fire phases returns None — the field is structurally absent.
    #[test]
    fn timer_token_settle_is_none_on_verifying_or_draining() {
        let mut tree = Tree::new();
        let r = tree.ensure_root("anchor", ResourceRole::User);
        for phase in [
            PreFirePhase::Verifying {
                reach: Reach::Close,
                slot: ProbeSlot::empty(),
                target: r,
                covers: Named::default(),
                obligation: ProofObligation::WholeSubtree,
                sent: Instant::now(),
            },
            PreFirePhase::Draining,
        ] {
            let pre = unit_pre(phase, tid(42));
            assert!(pre.timer_token(TimerKind::Settle).is_none());
        }
    }

    /// AwaitGateDeadline is type-impossible on pre-fire — returns None.
    #[test]
    fn timer_token_await_gate_is_none_on_prefire() {
        let pre = batching_burst(tid(1), tid(2));
        assert!(pre.timer_token(TimerKind::AwaitGateDeadline).is_none());
    }

    /// AwaitGateDeadline on Awaiting returns the carried token.
    #[test]
    fn timer_token_await_gate_on_awaiting_returns_gate_deadline() {
        let post = PostFireBurst::new(
            BurstIntent::Standard,
            PostFirePhase::Awaiting { run: run(1, 1), gate_deadline: tid(55) },
            Named::default(),
        );
        assert_eq!(post.timer_token(TimerKind::AwaitGateDeadline), Some(tid(55)));
    }

    /// AwaitGateDeadline on Rebasing returns None — the field doesn't exist on that variant.
    #[test]
    fn timer_token_await_gate_is_none_on_rebasing() {
        let post = PostFireBurst::new(
            BurstIntent::Standard,
            PostFirePhase::Rebasing(ProbeSlot::empty()),
            Named::default(),
        );
        assert!(post.timer_token(TimerKind::AwaitGateDeadline).is_none());
    }

    /// Settle / BurstDeadline are type-impossible on post-fire — None for both phases.
    #[test]
    fn timer_token_settle_and_burst_deadline_are_none_on_postfire() {
        for phase in [
            PostFirePhase::Awaiting { run: run(1, 1), gate_deadline: tid(99) },
            PostFirePhase::Rebasing(ProbeSlot::empty()),
            PostFirePhase::Settling { settle_timer: tid(77) },
        ] {
            let post = PostFireBurst::new(BurstIntent::Standard, phase, Named::default());
            assert!(post.timer_token(TimerKind::Settle).is_none());
            assert!(post.timer_token(TimerKind::BurstDeadline).is_none());
        }
    }

    /// `PostFireSettle` is the post-fire `Settle`: it lives only on `Settling`'s `settle_timer`,
    /// `None` on the other phases.
    #[test]
    fn timer_token_post_fire_settle_lives_only_on_settling() {
        let settling = PostFireBurst::new(
            BurstIntent::Standard,
            PostFirePhase::Settling { settle_timer: tid(31) },
            Named::default(),
        );
        assert_eq!(settling.timer_token(TimerKind::PostFireSettle), Some(tid(31)));

        for phase in [
            PostFirePhase::Awaiting { run: run(1, 1), gate_deadline: tid(1) },
            PostFirePhase::Rebasing(ProbeSlot::empty()),
        ] {
            let post = PostFireBurst::new(BurstIntent::Standard, phase, Named::default());
            assert!(post.timer_token(TimerKind::PostFireSettle).is_none());
        }
    }

    /// [`quiescence_verdict`]'s five rows: a walk that could not read retries while the deadline is
    /// armed and abandons, naming the first directory in path order, once it is reached — whatever
    /// the window; a fully read answer concludes where it met the window closed, deadline or not,
    /// retries where it met it open, and is forced by what opened it once the deadline is reached.
    #[test]
    fn quiescence_verdict_folds_five_rows() {
        let undischarged = ProofAuthority::certify(
            ["b/denied", "a/denied"].into_iter().map(|p| Arc::from(Path::new(p))).collect(),
        );
        let (armed, reached) = (Deadline::Armed(tid(1)), Deadline::Reached);
        let open = Window::Open(Unsettled::Surprise);
        for window in [Window::Closed, open] {
            assert_eq!(quiescence_verdict(&undischarged, &armed, window), QuiescenceVerdict::Retry);
            assert_eq!(
                quiescence_verdict(&undischarged, &reached, window),
                QuiescenceVerdict::Abandon { first_unread: Arc::from(Path::new("a/denied")) },
            );
        }
        let read = ProofAuthority::Authoritative;
        for deadline in [armed, reached] {
            assert_eq!(
                quiescence_verdict(&read, &deadline, Window::Closed),
                QuiescenceVerdict::Stable(StableReason::Natural),
            );
        }
        assert_eq!(quiescence_verdict(&read, &armed, open), QuiescenceVerdict::Retry);
        assert_eq!(
            quiescence_verdict(&read, &reached, open),
            QuiescenceVerdict::Stable(StableReason::Forced(Unsettled::Surprise)),
        );
    }

    /// ActiveBurst delegates to the held inner type.
    #[test]
    fn active_burst_timer_token_dispatches_by_lifecycle() {
        let pre = ActiveBurst::PreFire(Box::new(batching_burst(tid(3), tid(4))));
        assert_eq!(pre.timer_token(TimerKind::Settle), Some(tid(3)));
        assert_eq!(pre.timer_token(TimerKind::BurstDeadline), Some(tid(4)));
        assert!(pre.timer_token(TimerKind::AwaitGateDeadline).is_none());

        let post = ActiveBurst::PostFire(Box::new(PostFireBurst::new(
            BurstIntent::Standard,
            PostFirePhase::Awaiting { run: run(1, 1), gate_deadline: tid(9) },
            Named::default(),
        )));
        assert_eq!(post.timer_token(TimerKind::AwaitGateDeadline), Some(tid(9)));
        assert!(post.timer_token(TimerKind::Settle).is_none());
        assert!(post.timer_token(TimerKind::BurstDeadline).is_none());
    }

    fn awaiting_post(run: Run) -> PostFireBurst {
        PostFireBurst::new(
            BurstIntent::Standard,
            PostFirePhase::Awaiting { run, gate_deadline: tid(9) },
            Named::default(),
        )
    }

    /// A run counts its own Effects' completions down to its last. Any other — minted before its
    /// first or after its last, or one of its own once all have completed — counts nothing.
    #[test]
    fn note_effect_completion_counts_only_its_own_run() {
        let mut post = awaiting_post(run(5, 3));
        let mut ok = |n| post.note_effect_completion(CorrelationId::from(n), Owed::default());
        assert_eq!(ok(4), AwaitVerdict::Unawaited, "before its first");
        assert_eq!(ok(8), AwaitVerdict::Unawaited, "after its last");
        assert_eq!(ok(6), AwaitVerdict::Decremented);
        assert_eq!(ok(5), AwaitVerdict::Decremented);
        assert_eq!(ok(7), AwaitVerdict::LastReached);
        assert_eq!(ok(7), AwaitVerdict::Unawaited, "all completed");
    }

    /// What a completion failed joins what the run failed only where the run counts it.
    #[test]
    fn note_effect_completion_joins_what_failed_where_its_run_counts_it() {
        let c = CorrelationId::from;
        let mut post = awaiting_post(run(5, 3));
        let _ = post.note_effect_completion(c(5), Owed::Paths(path_set(&["/w/a"])));
        let _ = post.note_effect_completion(c(9), Owed::Paths(path_set(&["/w/stray"])));
        let _ = post.note_effect_completion(c(6), Owed::default());
        assert!(
            matches!(&post.failed, Owed::Paths(failed) if held(failed) == [Path::new("/w/a")]),
            "one no run awaits joins nothing: {:?}",
            post.failed,
        );
        let _ = post.note_effect_completion(c(7), Owed::Whole);
        assert!(matches!(post.failed, Owed::Whole));
    }

    /// `Rebasing` awaits no run, so a completion there counts nothing.
    #[test]
    fn note_effect_completion_on_rebasing_is_unawaited() {
        let mut post = PostFireBurst::new(
            BurstIntent::Standard,
            PostFirePhase::Rebasing(ProbeSlot::empty()),
            Named::default(),
        );
        assert_eq!(
            post.note_effect_completion(CorrelationId::from(1), Owed::default()),
            AwaitVerdict::Unawaited
        );
    }

    fn rebasing_post(intent: BurstIntent, residual: Named) -> PostFireBurst {
        PostFireBurst::new(intent, PostFirePhase::Rebasing(ProbeSlot::empty()), residual)
    }

    /// What was said of `/w/<file>` for each of `files`: the residual a fire's tail notes.
    fn files_said(files: &[&str]) -> Named {
        let mut named = Named::default();
        for file in files {
            named.note(Noted::File(Arc::from(Path::new("/w").join(file))));
        }
        named
    }

    /// A look takes the listings that moved and the entries that left, and leaves the files, whose
    /// last state is the closing read's; either alone owes it.
    #[test]
    fn a_look_takes_the_listings_and_the_departures() {
        let at = |path: &str| Arc::from(Path::new(path));
        let mut named = Named::default();
        named.note(Noted::Listing(at("/w/d")));
        named.note(Noted::File(at("/w/f")));
        let mut gone = Named::default();
        gone.note(Noted::Gone(at("/w/g")));
        assert!(gone.owes_look(), "a departure owes a look");
        named.union(gone);

        let looked = named.take(Reach::Look);

        assert_eq!(held(&looked.listings), [Path::new("/w/d")]);
        assert_eq!(held(&looked.gone), [Path::new("/w/g")]);
        assert!(looked.files.is_empty(), "a file stays the closing read's");
        assert_eq!(held(&named.files), [Path::new("/w/f")]);
        assert!(!named.owes_look(), "no look is owed once one took them");
    }

    /// [`PreFireBurst::rest`]'s rule, row by row: a look at the pace where one is owed and comes
    /// before the window's close, and the close otherwise, never before the pace.
    #[test]
    fn rest_takes_a_look_where_one_is_owed_before_the_close() {
        let born = Instant::now();
        let mut pre = batching_burst(tid(1), tid(2));
        pre.next_read = born;
        pre.opened = Some(Opened { at: born, by: Unsettled::Event });
        assert_eq!(pre.rest(SETTLE), (Reach::Close, born + SETTLE), "no look owed: the close");

        pre.named.note(Noted::Listing(Arc::from(Path::new("/w"))));
        assert_eq!(pre.rest(SETTLE), (Reach::Look, born), "a look owed, before the close");

        pre.next_read = born + SETTLE * 2;
        assert_eq!(
            pre.rest(SETTLE),
            (Reach::Close, born + SETTLE * 2),
            "a look the pace holds past the close is the close's, at the pace",
        );
    }

    /// A burst is born resting by the rule: told a listing's event, for a look at once.
    #[test]
    fn a_burst_told_a_listing_is_born_resting_for_a_look_at_once() {
        let born = Instant::now();
        let mut named = Named::default();
        named.note(Noted::Listing(Arc::from(Path::new("/w"))));
        let mut armed = None;

        let pre = PreFireBurst::new(
            tid(1),
            BurstIntent::Standard,
            named,
            Owed::default(),
            Some(Opened { at: born, by: Unsettled::Event }),
            born,
            false,
            SETTLE,
            |at| {
                armed = Some(at);
                tid(2)
            },
        );

        assert!(
            matches!(pre.phase, PreFirePhase::Batching { reach: Reach::Look, timer } if timer == tid(2))
        );
        assert_eq!(armed, Some(born));
    }

    /// The residual seeds the restart: the typed move re-arms a fresh Standard burst on the
    /// engine-minted timers, told what the residual says, so its first closing read reads it; told
    /// files alone, it rests for its window's close.
    #[test]
    fn into_pre_fire_residual_seeds_a_fresh_batching_burst() {
        let now = Instant::now();
        let mut armed = None;

        let pre = rebasing_post(BurstIntent::Standard, files_said(&["c1", "c2"]))
            .into_pre_fire_residual(Owed::default(), tid(7), now, false, SETTLE, |at| {
                armed = Some(at);
                tid(8)
            });

        assert_eq!(pre.deadline, Deadline::Armed(tid(7)));
        assert!(
            matches!(pre.phase, PreFirePhase::Batching { reach: Reach::Close, timer } if timer == tid(8))
        );
        assert_eq!(
            armed,
            Some(now + SETTLE),
            "the close, a settle after the restart's window opened"
        );
        assert_eq!(pre.intent, BurstIntent::Standard);
        assert_eq!(
            held(&pre.named.files),
            [Path::new("/w/c1"), Path::new("/w/c2")],
            "the move tells the restarted burst what the residual says",
        );
        assert_eq!(pre.opened, Some(Opened { at: now, by: Unsettled::Event }));
    }

    /// A Seed-origin residual restarts just as a Standard one does: the move is origin-agnostic and
    /// *sets* `intent: Standard` (a restarted debounce burst is Standard by definition), so a Seed
    /// drift → fire → rebase with absorbed events rejoins the Standard debounce lifecycle instead
    /// of being dropped.
    #[test]
    fn into_pre_fire_residual_seed_origin_restarts_as_standard() {
        let pre = rebasing_post(BurstIntent::Seed, files_said(&["c1"])).into_pre_fire_residual(
            Owed::default(),
            tid(1),
            Instant::now(),
            false,
            SETTLE,
            |_| tid(2),
        );
        assert_eq!(
            pre.intent,
            BurstIntent::Standard,
            "Seed origin is rewritten to Standard — a restarted debounce burst is Standard",
        );
        assert!(
            matches!(pre.phase, PreFirePhase::Batching { reach: Reach::Close, timer } if timer == tid(2))
        );
        assert_eq!(pre.deadline, Deadline::Armed(tid(1)));
        assert_eq!(held(&pre.named.files), [Path::new("/w/c1")]);
    }

    /// An empty residual is a misuse — the restart would have no seed and would mask a caller that
    /// failed to gate on a non-empty fire-tail.
    #[test]
    #[should_panic(expected = "empty residual")]
    fn into_pre_fire_residual_empty_residual_trips_assert() {
        let _ = rebasing_post(BurstIntent::Standard, Named::default()).into_pre_fire_residual(
            Owed::default(),
            tid(1),
            Instant::now(),
            false,
            SETTLE,
            |_| tid(2),
        );
    }

    /// A fold *replaces* the fire, so a latched pre-fire burst must never reach the fire move.
    /// `into_post_fire`'s entry `debug_assert` is the structural dual of the verdict-time
    /// `AbsorbFold` override — reaching it means a classify-routing bug let a latched burst cross
    /// the fire boundary. Debug-only: the assert is compiled out in release.
    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "fold-latched burst must not fire")]
    fn into_post_fire_panics_on_latched_burst_in_debug() {
        let mut pre = batching_burst(tid(7), tid(99));
        pre.latch_fold();
        let _ = pre.into_post_fire(run(1, 1), tid(55));
    }

    /// The fire-tail restart **threads** `fold_latched` — a still-live absorb window's latch survives
    /// the move so the restarted Standard burst keeps folding; the restarts above thread `false`.
    #[test]
    fn into_pre_fire_residual_threads_fold_latched() {
        let pre = rebasing_post(BurstIntent::Standard, files_said(&["c1"])).into_pre_fire_residual(
            Owed::default(),
            tid(1),
            Instant::now(),
            true,
            SETTLE,
            |_| tid(2),
        );
        assert!(
            pre.fold_latched.is_latched(),
            "the restart threads the latch — a live absorb window keeps folding the restarted burst",
        );
    }

    /// The fire-tail restart begins from the caller's drained standing obligation: the restarted
    /// burst owes what an earlier burst parked, beside what the residual tells it.
    #[test]
    fn into_pre_fire_residual_owes_what_was_parked() {
        let parked = Owed::Paths(path_set(&["/w/c1"]));

        let pre = rebasing_post(BurstIntent::Standard, files_said(&["c2"])).into_pre_fire_residual(
            parked,
            tid(1),
            Instant::now(),
            false,
            SETTLE,
            |_| tid(2),
        );
        assert!(
            matches!(&pre.owed, Owed::Paths(owed) if held(owed) == [Path::new("/w/c1")]),
            "the restarted burst owes the parked path: {:?}",
            pre.owed,
        );
        assert_eq!(held(&pre.named.files), [Path::new("/w/c2")], "and is told the residual");
    }

    /// [`super::reopens`]' table, row by row, over the diffs `diff_dir_pair` makes of two listings
    /// of `/w`.
    mod reopens {
        use super::super::{Named, Noted, Owed, Reopened, Unsettled, reopens};
        use crate::diff::Diff;
        use crate::fs_id::FsIdentity;
        use crate::snapshot::EntryKind;
        use crate::snapshot::tree::{
            ChildEntry, DirChild, DirMeta, DirSnapshot, LeafEntry, TreeSnapshot, diff_dir_pair,
        };
        use crate::sub::ClassSet;
        use compact_str::CompactString;
        use std::path::Path;
        use std::sync::Arc;
        use std::time::UNIX_EPOCH;

        /// A file of identity `inode`, `size` bytes long.
        fn file(inode: u64, size: u64) -> ChildEntry {
            ChildEntry::Leaf(LeafEntry::synthetic(
                EntryKind::File,
                size,
                UNIX_EPOCH,
                FsIdentity::synthetic(inode, 0),
            ))
        }

        /// A read directory of identity `inode` listing `children`.
        fn dir(inode: u64, children: &[(&str, ChildEntry)]) -> ChildEntry {
            ChildEntry::Dir(DirChild::Covered(listing(inode, children)))
        }

        fn listing(inode: u64, children: &[(&str, ChildEntry)]) -> Arc<DirSnapshot> {
            Arc::new(DirSnapshot::new(
                DirMeta::synthetic(UNIX_EPOCH, FsIdentity::synthetic(inode, 0)),
                0,
                children
                    .iter()
                    .map(|(name, child)| (CompactString::new(name), child.clone()))
                    .collect(),
            ))
        }

        /// The path of `rel` under `/w`; the empty `rel` is `/w`.
        fn at(rel: &str) -> Arc<Path> {
            Arc::from(Path::new("/w").join(rel).as_path())
        }

        /// What `reopens` makes of `/w` read as `prior` and then as `answer`, the walk told `told`,
        /// on a shape whose proof holds `proof`, of a burst that owes `owed`.
        fn sorted_on(
            proof: ClassSet, owed: &Owed, prior: &[(&str, ChildEntry)],
            answer: &[(&str, ChildEntry)], told: impl IntoIterator<Item = Noted>,
        ) -> Option<Reopened> {
            let (prior, answer) = (listing(1, prior), listing(1, answer));
            let diff = diff_dir_pair(&prior, &answer);
            let mut heard = Named::default();
            for noted in told {
                heard.note(noted);
            }
            reopens(
                &diff,
                Path::new("/w"),
                Some(&TreeSnapshot::Dir(prior)),
                &TreeSnapshot::Dir(answer),
                [&heard, &Named::default()],
                owed,
                proof,
            )
        }

        fn sorted(
            prior: &[(&str, ChildEntry)], answer: &[(&str, ChildEntry)],
            told: impl IntoIterator<Item = Noted>,
        ) -> Option<Reopened> {
            sorted_on(ClassSet::SUBTREE_CHANGES, &Owed::default(), prior, answer, told)
        }

        fn by_an_event() -> Reopened {
            Reopened { by: Unsettled::Event, owed: super::PathSet::new() }
        }

        fn by_a_surprise(owed: &[&str]) -> Reopened {
            Reopened { by: Unsettled::Surprise, owed: owed.iter().map(|rel| at(rel)).collect() }
        }

        /// A known file's bytes moved: an event at it announces the change; a listing's event does
        /// not, and the file is owed.
        #[test]
        fn a_modified_file_is_announced_by_its_own_event() {
            let (before, after) = ([("f", file(2, 1))], [("f", file(2, 2))]);
            assert_eq!(sorted(&before, &after, [Noted::File(at("f"))]), None);
            assert_eq!(
                sorted(&before, &after, [Noted::Listing(at(""))]),
                Some(by_a_surprise(&["f"]))
            );
        }

        /// A known file's bytes moved at a name whose object left: the kernel gave the old number
        /// to what took the name, seen for the first time.
        #[test]
        fn a_modified_file_whose_name_was_left_is_first_seen() {
            let (before, after) = ([("f", file(2, 1))], [("f", file(2, 2))]);
            assert_eq!(sorted(&before, &after, [Noted::Gone(at("f"))]), Some(by_an_event()));
        }

        /// A known entry gone: its own departure, or its directory's event, announces it; another
        /// directory's event does not, and its own directory is owed.
        #[test]
        fn a_deleted_entry_is_announced_by_its_departure_or_its_directory() {
            let (before, after) = ([("d", dir(3, &[("f", file(2, 1))]))], [("d", dir(3, &[]))]);
            assert_eq!(sorted(&before, &after, [Noted::Gone(at("d/f"))]), None);
            assert_eq!(sorted(&before, &after, [Noted::Listing(at("d"))]), None);
            assert_eq!(
                sorted(&before, &after, [Noted::Listing(at(""))]),
                Some(by_a_surprise(&["d"]))
            );
        }

        /// A known entry under another name: its own departure announces both halves; otherwise each
        /// directory needs its own event, and one that had none is owed.
        #[test]
        fn a_renamed_entry_is_announced_by_its_departure_or_both_directories() {
            let before = [("a", dir(3, &[("f", file(2, 1))])), ("b", dir(4, &[]))];
            let after = [("a", dir(3, &[])), ("b", dir(4, &[("f", file(2, 1))]))];
            assert_eq!(sorted(&before, &after, [Noted::Gone(at("a/f"))]), None);
            let both = [Noted::Listing(at("a")), Noted::Listing(at("b"))];
            assert_eq!(sorted(&before, &after, both), None);
            assert_eq!(
                sorted(&before, &after, [Noted::Listing(at("a"))]),
                Some(by_a_surprise(&["b"]))
            );
        }

        /// A renamed file whose bytes moved too: an event at the file, under either name, announces
        /// the bytes; its departure does not, and its new name is owed.
        #[test]
        fn a_renamed_file_that_grew_is_announced_at_either_name() {
            let (before, after) = ([("f.part", file(2, 1))], [("f", file(2, 5))]);
            let left = || Noted::Gone(at("f.part"));
            assert_eq!(sorted(&before, &after, [left(), Noted::File(at("f.part"))]), None);
            assert_eq!(sorted(&before, &after, [left(), Noted::File(at("f"))]), None);
            assert_eq!(sorted(&before, &after, [left()]), Some(by_a_surprise(&["f"])));
        }

        /// An entry seen for the first time always reopens: by an event where its directory's event,
        /// or a departure at its own name, announces it; by a surprise, its directory owed, where
        /// nothing did.
        #[test]
        fn a_first_seen_entry_always_reopens() {
            let (before, after) = ([("d", dir(3, &[]))], [("d", dir(3, &[("f", file(2, 1))]))]);
            assert_eq!(sorted(&before, &after, [Noted::Listing(at("d"))]), Some(by_an_event()));
            assert_eq!(sorted(&before, &after, [Noted::Gone(at("d/f"))]), Some(by_an_event()));
            assert_eq!(sorted(&before, &after, []), Some(by_a_surprise(&["d"])));
        }

        /// What a directory held went, came or moved with it: a directory gone, first seen or renamed
        /// is sorted as itself alone.
        #[test]
        fn a_directory_carries_what_it_held() {
            let held = || dir(3, &[("f", file(2, 1)), ("s", dir(4, &[("g", file(5, 1))]))]);
            assert_eq!(sorted(&[("d", held())], &[], [Noted::Gone(at("d"))]), None);
            assert_eq!(
                sorted(&[], &[("d", held())], [Noted::Listing(at(""))]),
                Some(by_an_event())
            );
            assert_eq!(sorted(&[("d", held())], &[("e", held())], [Noted::Gone(at("d"))]), None);
        }

        /// A directory moved out of a renamed one is no longer what that one carried: it is sorted
        /// alone, by its own departure or both its directories' events.
        #[test]
        fn a_directory_moved_out_of_a_renamed_one_is_sorted_alone() {
            let before =
                [("d", dir(3, &[("s", dir(4, &[("g", file(5, 1))]))])), ("x", dir(6, &[]))];
            let after = [("e", dir(3, &[])), ("x", dir(6, &[("s", dir(4, &[("g", file(5, 1))]))]))];
            let renamed = || Noted::Gone(at("d"));
            assert_eq!(sorted(&before, &after, [renamed(), Noted::Gone(at("d/s"))]), None);
            assert_eq!(sorted(&before, &after, [renamed()]), Some(by_a_surprise(&["d", "x"])));
        }

        /// A renamed directory's watch reports under its old name until a commit claims the new: an
        /// event heard there announces what arrived in it, and a departure heard there what left.
        #[test]
        fn a_renamed_directory_is_heard_under_its_old_name() {
            let before = [("d", dir(3, &[("f", file(2, 1))]))];
            let added = [("e", dir(3, &[("f", file(2, 1)), ("g", file(7, 1))]))];
            let renamed = || Noted::Gone(at("d"));
            assert_eq!(
                sorted(&before, &added, [renamed(), Noted::Listing(at("d"))]),
                Some(by_an_event())
            );
            assert_eq!(sorted(&before, &added, [renamed()]), Some(by_a_surprise(&["e"])));

            let replaced = [("e", dir(3, &[("f", file(9, 1))]))];
            let left = [renamed(), Noted::Gone(at("d/f"))];
            assert_eq!(sorted(&before, &replaced, left), Some(by_an_event()));
        }

        /// A rename into a directory first seen is half that directory's: nothing watched where it
        /// arrived, so only its departure is sorted — at the walk's root and below it alike. Into a
        /// directory the view held, both halves are sorted.
        #[test]
        fn a_rename_into_a_first_seen_directory_sorts_its_departure_alone() {
            let (before, after) = ([("f", file(2, 1))], [("n", dir(3, &[("f", file(2, 1))]))]);
            assert_eq!(sorted(&before, &after, [Noted::Listing(at(""))]), Some(by_an_event()));
            assert_eq!(sorted(&before, &after, []), Some(by_a_surprise(&[""])));

            let before = [("d", dir(4, &[("f", file(2, 1))]))];
            let after = [("d", dir(4, &[("n", dir(3, &[("f", file(2, 1))]))]))];
            assert_eq!(sorted(&before, &after, [Noted::Listing(at("d"))]), Some(by_an_event()));

            let before = [("f", file(2, 1)), ("n", dir(3, &[]))];
            let after = [("n", dir(3, &[("f", file(2, 1))]))];
            assert_eq!(
                sorted(&before, &after, [Noted::Listing(at(""))]),
                Some(by_a_surprise(&["n"]))
            );
        }

        /// A rename out of a directory gone is sorted whole: that directory's watch held until it
        /// went.
        #[test]
        fn a_rename_out_of_a_gone_directory_is_sorted_whole() {
            let before = [("d", dir(3, &[("f", file(2, 1))])), ("x", dir(4, &[]))];
            let after = [("x", dir(4, &[("f", file(2, 1))]))];
            let (gone, joined) = (|| Noted::Gone(at("d")), || Noted::Listing(at("x")));
            assert_eq!(sorted(&before, &after, [gone(), Noted::Listing(at("d")), joined()]), None);
            assert_eq!(sorted(&before, &after, [gone(), joined()]), Some(by_a_surprise(&["d"])));
        }

        /// A renamed directory carries only what kept its name under it: an entry renamed inside
        /// it, or moved into it from elsewhere, is sorted, its new directory heard under its old
        /// name.
        #[test]
        fn the_carry_holds_only_what_kept_its_name_under_the_renamed_directory() {
            let renamed = || Noted::Gone(at("d"));
            let before = [("d", dir(3, &[("a", file(2, 1))]))];
            let after = [("e", dir(3, &[("b", file(2, 1))]))];
            assert_eq!(sorted(&before, &after, [renamed(), Noted::Listing(at("d"))]), None);
            assert_eq!(sorted(&before, &after, [renamed()]), Some(by_a_surprise(&["d", "e"])));

            let before = [("d", dir(3, &[])), ("f", file(2, 1))];
            let after = [("e", dir(3, &[("f", file(2, 1))]))];
            let left = || Noted::Listing(at(""));
            assert_eq!(sorted(&before, &after, [renamed(), left(), Noted::Listing(at("d"))]), None);
            assert_eq!(sorted(&before, &after, [renamed(), left()]), Some(by_a_surprise(&["e"])));
        }

        /// A difference in a class the shape's proof does not hold is none: a matched file that grows
        /// moves nothing of a match set.
        #[test]
        fn a_match_sets_proof_holds_no_files_bytes() {
            let (before, after) = ([("f", file(2, 1))], [("f", file(2, 2))]);
            assert_eq!(
                sorted_on(ClassSet::MEMBERSHIP_CHANGES, &Owed::default(), &before, &after, []),
                None
            );
            assert_eq!(sorted(&before, &after, []), Some(by_a_surprise(&["f"])));
        }

        /// A burst that owes the whole subtree reads every entry at each close: what nothing
        /// announced reopens its window by a surprise and is owed nothing more, where a burst owing
        /// paths owes each.
        #[test]
        fn a_burst_owing_the_whole_subtree_is_owed_no_path() {
            let before = [("f", file(2, 1)), ("g", file(3, 1))];
            let after = [("f", file(2, 2)), ("g", file(3, 2))];
            let owing =
                |owed: &Owed| sorted_on(ClassSet::SUBTREE_CHANGES, owed, &before, &after, []);
            assert_eq!(owing(&Owed::default()), Some(by_a_surprise(&["f", "g"])));
            assert_eq!(owing(&Owed::Whole), Some(by_a_surprise(&[])));
        }

        /// Over no view every entry is seen for the first time and none could have been announced:
        /// the window reopens as an event's, owing nothing; a first read that shows nothing reopens
        /// nothing.
        #[test]
        fn a_read_over_no_view_reopens_by_an_event() {
            let over_none = |answer: Arc<DirSnapshot>| {
                reopens(
                    &Diff::all_created(&answer),
                    Path::new("/w"),
                    None,
                    &TreeSnapshot::Dir(answer),
                    [&Named::default(), &Named::default()],
                    &Owed::default(),
                    ClassSet::SUBTREE_CHANGES,
                )
            };
            assert_eq!(over_none(listing(1, &[("f", file(2, 1))])), Some(by_an_event()));
            assert_eq!(over_none(listing(1, &[])), None);
        }
    }
}
