//! The registry of live Subs: each Sub's reaction and the state it keeps at rest, and the indices
//! that find a Sub by its Profile, its name and its template.
//!
//! A `Sub` is a *reaction declaration*: it names what to watch and what should happen when the
//! watched tree settles. At rest the reaction is a two-variant sum ([`Reaction`]): `Spawn` runs the
//! parameters its request gave it, `Mint` mints a Sub per matched chain terminus (discovery).

use crate::model::burst::RunEnd;
use crate::model::identity::{DISCOVERY_SETTLE, ProfileIdentity};
use compact_str::CompactString;
use slotmap::SlotMap;
use smallvec::SmallVec;
use specter_core::{ClassSet, MintEntry, ProfileId, SpawnSpec, SubId, SubParameters, SubtreeScan};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

/// What a template stamps onto each Sub it mints: the identity of the Profile the Sub fires on, and
/// its parameters there.
///
/// Sealed by the engine, once per template attach, from the request's knobs ([`Self::new`]): the
/// identity is built from a subtree scan, so no minted Sub sits on a chain. It is the mint dedup's
/// key, and its sealed hash the Profile partition key, one source by construction; it is frozen for
/// the template's lifetime, and an edit of it replaces the template, where an edit of the parameters
/// rebinds them ([`SubRegistry::rebind`]).
#[derive(Debug)]
pub(crate) struct MintSpec {
    identity: ProfileIdentity,
    parameters: SubParameters,
}

impl MintSpec {
    /// The spec a template stamps: its minted Profiles' identity, from `scan` under `max_settle`
    /// and `events`, and the parameters each Sub it mints runs.
    #[must_use]
    pub(crate) fn new(
        scan: SubtreeScan, max_settle: Duration, events: ClassSet, parameters: SubParameters,
    ) -> Self {
        Self { identity: ProfileIdentity::new(scan, max_settle, events), parameters }
    }

    /// The identity of the Profile each minted Sub fires on.
    #[must_use]
    pub(crate) const fn identity(&self) -> &ProfileIdentity {
        &self.identity
    }

    /// The parameters each minted Sub runs.
    #[must_use]
    pub(crate) const fn parameters(&self) -> &SubParameters {
        &self.parameters
    }
}

/// Per-Sub run history — what a Sub's own runs leave for the operator to read; `Default` is "never
/// run". Whether a burst runs is its Profile's to decide, by the baseline: nothing here decides.
///
/// Kept apart from [`SubParameters`]: parameters are what an edit replaces and a template stamps
/// onto each Sub it mints, while each Sub keeps its own history through both — state and spec must
/// not share a struct. It lives as long as its Sub.
#[derive(Debug, Default)]
pub struct FireHistory {
    /// The engine's instant of this Sub's last Effect emission; `None` until the first.
    pub last_fired_at: Option<Instant>,
    /// Cumulative Effect emissions across this Sub's lifetime — `SubtreeRoot` increments by 1 per
    /// fire, `PerStableFile` by the per-file count of the emission pass. Saturating.
    pub fire_count: u64,
    /// How this Sub's last run ended, at the engine instant its last command completed; `None` until
    /// a first run has ended. A run dropped mid-way, its Profile's anchor refused, ends nowhere, so
    /// it can be older than [`Self::last_fired_at`] with no run in flight.
    pub last_run: Option<(Instant, RunEnd)>,
}

/// A line a template makes once in its lifetime ([`SubRegistry::narrate_once`]).
#[derive(Clone, Copy, Debug)]
pub(crate) enum MintNarration {
    /// [`specter_core::Diagnostic::DiscoveryFanoutThreshold`]: its minted set grew past the warning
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

/// A template's state beside its [`MintSpec`]: how its next miss enters, and which lines it has made.
///
/// It lives as long as the template's slotmap entry and changes only through the registry's edges
/// ([`SubRegistry::close_enumeration`], [`SubRegistry::narrate_once`]).
#[derive(Debug)]
pub(crate) struct MintState {
    /// How a terminus the template has not minted enters its set, in a branch the daemon had read:
    /// `Enumerated` until the template holds a certified set — a completed pass's, or the empty one
    /// of a prefix seen absent — and `Appeared` ever after. It never reopens: the minted set it is
    /// read against outlives anchor loss, overflow and baseline clears, so a miss after a blind
    /// window did appear in it.
    miss: MintEntry,
    /// The [`MintNarration`]s made, one bit each.
    narrated: u8,
}

impl MintState {
    const fn new() -> Self {
        Self { miss: MintEntry::Enumerated, narrated: 0 }
    }

    /// How a terminus this template has not minted enters its set, where the daemon had read the
    /// branch it sits in.
    #[must_use]
    pub(crate) const fn miss(&self) -> MintEntry {
        self.miss
    }
}

/// A live Sub's reaction: the parameters it runs or the spec it stamps, and the state it carries at
/// rest — a fire history on the spawn side, a [`MintState`] on the mint side.
///
/// A spawn field is reached through this sum alone — matched, or through one of [`Sub`]'s
/// projections, `None` on the other side — so the template case cannot be forgotten: a `Mint` Sub
/// has no `scope`, `program`, or fire history of its own (the minted Subs' reaction lives on its
/// spec; the mint never fires an Effect).
#[derive(Debug)]
pub(crate) enum Reaction {
    Spawn {
        parameters: SubParameters,
        /// The template that minted this Sub — written by [`Sub::minted`] alone; `None` for a Sub a
        /// request declared. Living inside `Spawn`, a minted template is unrepresentable and the
        /// detach cascade is depth one: a minted Sub mints nothing.
        minted_by: Option<SubId>,
        history: FireHistory,
    },
    Mint {
        spec: MintSpec,
        state: MintState,
    },
}

impl Reaction {
    /// The parameters an edit of this Sub replaces: a firing Sub's own, or those a template stamps.
    const fn parameters(&self) -> &SubParameters {
        match self {
            Self::Spawn { parameters, .. } => parameters,
            Self::Mint { spec, .. } => &spec.parameters,
        }
    }

    /// Mutable counterpart to [`Self::parameters`].
    const fn parameters_mut(&mut self) -> &mut SubParameters {
        match self {
            Self::Spawn { parameters, .. } => parameters,
            Self::Mint { spec, .. } => &mut spec.parameters,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Sub {
    pub(crate) name: CompactString,
    /// The Profile this Sub attaches to: the one its anchor's slot holds under the scan, the ceiling
    /// and the mask it is read under ([`crate::model::ProfileIdentity`]).
    ///
    /// **Write-once** at construction: re-assigning this would orphan [`SubRegistry::by_profile`]
    /// (the secondary index by `ProfileId`), break the `Sub`-to-`Profile` lifetime presupposition
    /// every dispatcher reads, and silently re-target fire history. The invariant is held by
    /// encapsulation — module-private with no setter — matching the discipline on
    /// [`crate::model::Profile::resource`] (the same write-once join axis on the Profile side).
    profile: ProfileId,
    /// What this Sub does when its Profile settles. Module-private: external consumers read through
    /// [`Self::reaction`] and the typed projections ([`Self::settle`] / [`Self::minted_by`] /
    /// [`Self::is_template`] / [`Self::spawn_spec`] / [`Self::mint_spec`]), and every mutation flows
    /// through its registry edge (fire history, the template's state, rebind — the registry holds
    /// the sole `&mut Sub`).
    reaction: Reaction,
}

impl Sub {
    /// A Sub a request declared at one anchor: it runs `parameters`, and starts never fired. The
    /// slotmap key is the Sub's identity authority — there is no `id` field.
    #[must_use]
    pub(crate) fn declared(
        profile: ProfileId, name: CompactString, parameters: SubParameters,
    ) -> Self {
        Self {
            name,
            profile,
            reaction: Reaction::Spawn {
                parameters,
                minted_by: None,
                history: FireHistory::default(),
            },
        }
    }

    /// A template a request declared for a pattern: it mints under `spec`, its enumeration open.
    #[must_use]
    pub(crate) const fn template(profile: ProfileId, name: CompactString, spec: MintSpec) -> Self {
        Self { name, profile, reaction: Reaction::Mint { spec, state: MintState::new() } }
    }

    /// A Sub `template` minted: it runs the parameters the template stamps, and starts never fired.
    /// The one constructor that names a template, so a Sub's provenance is the engine's mint entry's
    /// to write, never a request's.
    #[must_use]
    pub(crate) fn minted(
        profile: ProfileId, name: CompactString, template: SubId, spec: &MintSpec,
    ) -> Self {
        Self {
            name,
            profile,
            reaction: Reaction::Spawn {
                parameters: spec.parameters.clone(),
                minted_by: Some(template),
                history: FireHistory::default(),
            },
        }
    }

    /// The Profile this Sub attaches to. Write-once at construction; see the field rustdoc for the
    /// load-bearing invariant.
    #[must_use]
    pub(crate) const fn profile(&self) -> ProfileId {
        self.profile
    }

    /// This Sub's reaction, whole; [`Self::spawn_spec`] and [`Self::mint_spec`] each project one
    /// variant's field, `None` for the other.
    #[must_use]
    pub(crate) const fn reaction(&self) -> &Reaction {
        &self.reaction
    }

    /// This Sub's debounce: its parameters', or — a template's reaction being its Profile's walk —
    /// the discovery debounce ([`DISCOVERY_SETTLE`]).
    #[must_use]
    pub(crate) const fn settle(&self) -> Duration {
        match &self.reaction {
            Reaction::Spawn { parameters, .. } => parameters.settle,
            Reaction::Mint { .. } => DISCOVERY_SETTLE,
        }
    }

    /// The discovery template that minted this Sub — `None` for operator-declared Subs, discovery
    /// templates included. Written once, at [`Self::minted`]: the registry files the Sub under it,
    /// in its template's minted set ([`SubRegistry::minted`]).
    #[must_use]
    pub(crate) const fn minted_by(&self) -> Option<SubId> {
        match &self.reaction {
            Reaction::Spawn { minted_by, .. } => *minted_by,
            Reaction::Mint { .. } => None,
        }
    }

    /// Whether this Sub is a discovery template — its reaction is minting Subs, never firing Effects.
    /// A template comes from a request's [`specter_core::SubAttachTarget::Pattern`] alone, which
    /// seats it on the chain Profile its pattern names.
    #[must_use]
    const fn is_template(&self) -> bool {
        matches!(self.reaction, Reaction::Mint { .. })
    }

    /// The spawn payload when this Sub's reaction is `Spawn` — `None` for a `Mint` Sub, which has
    /// no program or scope of its own.
    #[must_use]
    pub(crate) const fn spawn_spec(&self) -> Option<&SpawnSpec> {
        match &self.reaction {
            Reaction::Spawn { parameters, .. } => Some(&parameters.spawn),
            Reaction::Mint { .. } => None,
        }
    }

    /// What this template stamps onto each Sub it mints — `None` for a `Spawn` Sub.
    #[must_use]
    pub(crate) const fn mint_spec(&self) -> Option<&MintSpec> {
        match &self.reaction {
            Reaction::Mint { spec, .. } => Some(spec),
            Reaction::Spawn { .. } => None,
        }
    }
}

/// Slotmap-backed Sub store with three secondary indices.
///
/// Each index keys on a field no edge writes after [`Self::insert`] — a Sub's `profile`, `name` and
/// `minted_by` — so `insert` and [`Self::remove`] are the only writers of every index.
///
/// - `by_profile` groups Subs by `ProfileId` (insertion order within a Profile).
/// - `by_name` resolves an operator-facing or synthesised name to its `SubId`. Indexes **every**
///   Sub regardless of provenance: the config validator reserves the `@` byte, so a `[[watch]].name`
///   never carries one and a minted `<template_name>@<matched_path>` always does — the two
///   populations are disjoint by construction and their union is unique. Callers that tell them apart
///   read [`Sub::minted_by`] on the resolved Sub, as [`Self::requested`] and [`Self::find_requested`]
///   do.
/// - `by_template` holds each template's minted set ([`Self::minted`]), keyed on the `minted_by`
///   every minted Sub carries. An entry leaves with its last member, or with its template, whose
///   removal hands the members back ([`RemovedSub::orphans`]).
///
/// A duplicate name is loud in dev — `insert`'s `debug_assert!` — and unreachable in correct
/// operation: a set of watches holds one request a name, attached only where no Sub a request made
/// holds it (static side), the discovery reconcile's dedup does the same for a template's matches
/// (dynamic side), and the `@`-disjointness keeps the two construction sites from racing each other.
/// A release-mode breach is contained by `remove`'s id-checked clear of `by_name`: the index is
/// last-writer-wins, so the name resolves to the later id, and the id-check refuses to clear that
/// mapping when the earlier (shadowed) id is removed — the *mapping* stays 1:1, the wrong name→id
/// edge never forms. The shadowed Sub is **not** inert, though: its slotmap entry stays in
/// `by_profile` and keeps firing on its Profile's verdicts until that Profile is reaped — it is
/// merely unreachable by name. Containment bounds the damage; it does not erase the duplicate.
#[derive(Debug, Default)]
pub(crate) struct SubRegistry {
    subs: SlotMap<SubId, Sub>,
    by_profile: BTreeMap<ProfileId, SmallVec<[SubId; 2]>>,
    by_name: BTreeMap<CompactString, SubId>,
    by_template: BTreeMap<SubId, BTreeSet<SubId>>,
}

/// What [`SubRegistry::remove`] took out: the Sub, and what it minted.
#[derive(Debug)]
#[must_use = "a removed template hands back the Subs it minted; the caller owes their detach"]
pub(crate) struct RemovedSub {
    pub(crate) sub: Sub,
    /// The Subs that name `sub` their template ([`Sub::minted_by`]), in id order — still registered,
    /// their template gone. Empty for any Sub that minted nothing.
    pub(crate) orphans: BTreeSet<SubId>,
}

impl SubRegistry {
    /// Insert a Sub and file it in every index; the returned slotmap [`SubId`] is its identity
    /// authority (the Sub carries no `id` field).
    pub(crate) fn insert(&mut self, sub: Sub) -> SubId {
        let profile = sub.profile;
        let name = sub.name.clone();
        let template = sub.minted_by();
        let id = self.subs.insert(sub);
        self.by_profile.entry(profile).or_default().push(id);
        debug_assert!(
            !self.by_name.contains_key(&name),
            "duplicate Sub name escaped registration: {name:?}",
        );
        self.by_name.insert(name, id);
        if let Some(template) = template {
            self.by_template.entry(template).or_default().insert(id);
        }
        id
    }

    /// Remove a Sub by id and clear it from every index; `None` for a stale id. A template leaves
    /// with its minted set: the members stay registered and come back as [`RemovedSub::orphans`],
    /// whose detach the caller owes.
    #[must_use]
    pub(crate) fn remove(&mut self, id: SubId) -> Option<RemovedSub> {
        let sub = self.subs.remove(id)?;
        if let Some(subs) = self.by_profile.get_mut(&sub.profile) {
            subs.retain(|other| *other != id);
            if subs.is_empty() {
                self.by_profile.remove(&sub.profile);
            }
        }
        if self.by_name.get(&sub.name) == Some(&id) {
            self.by_name.remove(&sub.name);
        }
        // No entry is an orphan's: its template's removal already took the set it was filed in.
        if let Some(template) = sub.minted_by()
            && let Some(minted) = self.by_template.get_mut(&template)
        {
            minted.remove(&id);
            if minted.is_empty() {
                self.by_template.remove(&template);
            }
        }
        let orphans = self.by_template.remove(&id).unwrap_or_default();
        Some(RemovedSub { sub, orphans })
    }

    #[must_use]
    pub(crate) fn get(&self, id: SubId) -> Option<&Sub> {
        self.subs.get(id)
    }

    /// Subs attached to `profile`, in insertion order. Empty slice if none.
    #[must_use]
    pub(crate) fn at(&self, profile: ProfileId) -> &[SubId] {
        self.by_profile.get(&profile).map_or(&[], |v| v.as_slice())
    }

    /// The Subs `template` minted, in id order; empty for a Sub that minted nothing.
    pub(crate) fn minted(&self, template: SubId) -> impl ExactSizeIterator<Item = SubId> {
        self.by_template.get(&template).map_or_default(BTreeSet::iter).copied()
    }

    /// The Sub `template` minted on `profile`, read off the one or two Subs the Profile holds — the
    /// mint dedup. Another Sub sharing the Profile, an operator's or another template's, is no
    /// answer.
    #[must_use]
    pub(crate) fn minted_at(&self, template: SubId, profile: ProfileId) -> Option<SubId> {
        self.at(profile)
            .iter()
            .copied()
            .find(|&id| self.subs.get(id).is_some_and(|s| s.minted_by() == Some(template)))
    }

    /// The Profiles `id`'s watch fires on, in the minted Subs' id order: a firing Sub's own; for a
    /// template, whose own Profile reconciles and never fires, the Profile each Sub it minted sits
    /// on — one per Sub, by the mint dedup ([`Self::minted_at`]). Empty for a stale id.
    pub(crate) fn firing_profiles(&self, id: SubId) -> impl Iterator<Item = ProfileId> {
        let own = self.subs.get(id).filter(|s| !s.is_template());
        let minted = self
            .minted(id)
            .map(|minted| self.subs.get(minted).expect("a minted set holds live Subs"));
        own.into_iter().chain(minted).map(Sub::profile)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (SubId, &Sub)> {
        self.subs.iter()
    }

    /// Each Sub a request made, by name: a template among them, and no Sub a template minted.
    pub(crate) fn requested(&self) -> impl Iterator<Item = (SubId, &Sub)> {
        self.by_name
            .values()
            .map(|&id| (id, self.subs.get(id).expect("by_name and the slotmap move in lockstep")))
            .filter(|(_, sub)| sub.minted_by().is_none())
    }

    /// The Sub a request made under `name`; `None` where none holds it, or a minted one does.
    #[must_use]
    pub(crate) fn find_requested(&self, name: &str) -> Option<SubId> {
        let id = self.find_by_name(name)?;
        let sub = self.subs.get(id).expect("by_name and the slotmap move in lockstep");
        sub.minted_by().is_none().then_some(id)
    }

    /// Resolve a user-facing `name` to its [`SubId`] in O(log N) via `by_name`. `None` if no Sub
    /// holds `name`.
    ///
    /// A declared Sub's name and a minted one resolve alike — callers that tell them apart read
    /// [`Sub::minted_by`] on the resolved Sub. The config validator reserves the `@` byte, so a
    /// declared name and a minted `<template_name>@<matched_path>` cannot collide; uniqueness across
    /// the union is structural.
    #[must_use]
    pub(crate) fn find_by_name(&self, name: &str) -> Option<SubId> {
        self.by_name.get(name).copied()
    }

    /// The `Spawn` arm's mutable run history for `id`. Two misses, two loudnesses: a stale id is a
    /// silent `None` (the history already died with the slotmap entry — a benign detach race), while
    /// a `Mint` hit is a **debug-loud** `None` (a run recorded on a template is a routing logic error
    /// — discovery fires attachments, never Effects). `edge` names the calling edge in the assert.
    fn spawn_history_mut(&mut self, id: SubId, edge: &str) -> Option<&mut FireHistory> {
        match &mut self.subs.get_mut(id)?.reaction {
            Reaction::Spawn { history, .. } => Some(history),
            Reaction::Mint { .. } => {
                debug_assert!(
                    false,
                    "{edge} reached a template — discovery fires attachments, never Effects \
                     (sub = {id:?})",
                );
                None
            }
        }
    }

    /// The `Mint` arm's mutable state for `id` — the shared body of the template edges, and the dual
    /// of [`Self::spawn_history_mut`]: a stale id is a silent `None` (the template died with its
    /// slotmap entry — a benign detach race), a `Spawn` hit a **debug-loud** `None` (a template's
    /// state lives only on `Mint`). `edge` names the calling edge in the assert.
    fn mint_state_mut(&mut self, id: SubId, edge: &str) -> Option<&mut MintState> {
        match &mut self.subs.get_mut(id)?.reaction {
            Reaction::Mint { state, .. } => Some(state),
            Reaction::Spawn { .. } => {
                debug_assert!(
                    false,
                    "{edge} reached a Spawn Sub — a template's state lives only on Mint \
                     (sub = {id:?})",
                );
                None
            }
        }
    }

    /// Record `count` successful Effect emissions on `id` at `now`. Bumps [`FireHistory::fire_count`]
    /// by `count` (saturating) and writes [`FireHistory::last_fired_at`] = `Some(now)`.
    ///
    /// Called at most once per Sub per emission pass. `count` is `1` for a `SubtreeRoot` emission
    /// and the per-file count for a `PerStableFile` emission. A stale `SubId` is a silent no-op —
    /// the counter already died with the slotmap entry.
    pub(crate) fn record_fired(&mut self, id: SubId, count: NonZeroU32, now: Instant) {
        if let Some(history) = self.spawn_history_mut(id, "record_fired") {
            history.fire_count = history.fire_count.saturating_add(u64::from(count.get()));
            history.last_fired_at = Some(now);
        }
    }

    /// Record that `id`'s run ended as `end` at `now`: [`FireHistory::last_run`]. A stale `SubId`
    /// is a silent no-op, as at [`Self::record_fired`]: a Sub detached mid-run keeps no history.
    pub(crate) fn record_ended(&mut self, id: SubId, end: RunEnd, now: Instant) {
        if let Some(history) = self.spawn_history_mut(id, "record_ended") {
            history.last_run = Some((now, end));
        }
    }

    /// Have `id` run `parameters`, and each Sub it minted with it, so no Sub of a template's set
    /// runs parameters its template no longer holds. `Some` where they moved: the Sub, rebound.
    /// `None` where it runs them already, or `id` names no Sub.
    ///
    /// **Preserves**: every [`SubId`], `profile`, `name` and `minted_by`, every [`FireHistory`], a
    /// template's [`MintState`], and its spec's identity — the edge is handed none, so the mint
    /// dedup's key outlives every rebind. Ids and Profile joins are invariants of a Sub's lifetime,
    /// and parameters carry no provenance to change `minted_by` with; `name` is the key the caller
    /// found `id` by. A Sub's run history records its runs under its operator-facing name, which a
    /// program swap leaves. A template's enumeration stands as it was, so a match that appears after
    /// the edit is still an appearance.
    ///
    /// **Replaces**: the [`SubParameters`] wholesale — a firing Sub's own, or a template's spec's
    /// and each of its minted Subs' copy. The sealed [`SpawnSpec`] carries `needs_diff` pre-derived
    /// at [`SpawnSpec::new`], so there is no recompute here to forget.
    #[must_use]
    pub(crate) fn rebind(&mut self, id: SubId, parameters: &SubParameters) -> Option<&Sub> {
        // By value: a program lowered again is equal by its ops, one shared by its pointer first.
        if self.subs.get(id)?.reaction.parameters() == parameters {
            return None;
        }
        for &minted in self.by_template.get(&id).into_iter().flatten() {
            self.subs
                .get_mut(minted)
                .expect("a minted set holds live Subs")
                .reaction
                .parameters_mut()
                .clone_from(parameters);
        }
        let rebound = self.subs.get_mut(id).expect("read live above");
        rebound.reaction.parameters_mut().clone_from(parameters);
        Some(rebound)
    }

    /// The least settle of the Subs on `profile` — the floor its Profile debounces at; `None` for a
    /// Profile with no Sub. Loud, not filtered: `insert` and `remove` keep `by_profile` and the
    /// slotmap in lockstep, so an id one holds and the other does not is a breach of this registry's
    /// own invariant, and a floor folded past it would be silently too high.
    #[must_use]
    pub(crate) fn settle_floor(&self, profile: ProfileId) -> Option<Duration> {
        self.at(profile)
            .iter()
            .map(|&id| {
                self.subs.get(id).expect("by_profile and the slotmap move in lockstep").settle()
            })
            .min()
    }

    /// Whether `template` makes `what` now: `true` the first time, `false` ever after — the check
    /// and the record are one edge, so a line is made once per template lifetime by construction. A
    /// stale id is `false`.
    pub(crate) fn narrate_once(&mut self, template: SubId, what: MintNarration) -> bool {
        self.mint_state_mut(template, "narrate_once").is_some_and(|state| {
            let first = state.narrated & what.bit() == 0;
            state.narrated |= what.bit();
            first
        })
    }

    /// `template` holds a certified set: from now on a miss in a branch the daemon had read is an
    /// appearance ([`MintState::miss`]). Idempotent. A set is certified by a pass that walked a
    /// certified snapshot, or by a prefix seen absent — the empty set; a pass that walked nothing
    /// established none.
    pub(crate) fn close_enumeration(&mut self, template: SubId) {
        if let Some(state) = self.mint_state_mut(template, "close_enumeration") {
            state.miss = MintEntry::Appeared;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MintEntry, MintNarration, MintSpec, Reaction, Sub, SubRegistry};
    use specter_core::testkit::{key, single_exec_program};
    use specter_core::{
        ActionProgram, ArgPart, ArgTemplate, ClassSet, EffectScope, Placeholder, ProfileId,
        SpawnSpec, SubId, SubParameters, SubtreeScan,
    };
    use std::num::NonZeroU32;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const SETTLE: Duration = Duration::from_millis(100);

    fn anchor_only_program() -> Arc<ActionProgram> {
        single_exec_program(
            [ArgTemplate::new([
                ArgPart::literal("/bin/build"),
                ArgPart::Placeholder(Placeholder::Path),
            ])],
            Duration::MAX,
        )
    }

    /// What a fixture Sub runs: `program` at `scope`, debounced at `SETTLE`.
    fn params(program: Arc<ActionProgram>, scope: EffectScope) -> SubParameters {
        SubParameters { settle: SETTLE, spawn: SpawnSpec::new(program, scope) }
    }

    /// A Sub a request declared on `profile`, running the fixture program.
    fn declared(profile: ProfileId, name: &str) -> Sub {
        Sub::declared(profile, name.into(), params(anchor_only_program(), EffectScope::SubtreeRoot))
    }

    /// A freshly built Sub has run nothing: `record_fired` is the history's only writer, so a fresh
    /// Sub never carries a slotmap slot's prior occupant's.
    #[test]
    fn fresh_sub_starts_unfired() {
        let sub = declared(ProfileId::default(), "build");
        let Reaction::Spawn { history, .. } = sub.reaction() else {
            panic!("a declared Sub runs a program");
        };
        assert!(history.last_fired_at.is_none(), "no fire timestamp");
        assert_eq!(history.fire_count, 0, "no cumulative fires");
    }

    /// `record_fired` accumulates per-pass counts into `fire_count` and stamps `last_fired_at` with
    /// the supplied instant.
    #[test]
    fn record_fired_bumps_count_and_stamps_last_fired() {
        let mut reg = SubRegistry::default();
        let profile = ProfileId::default();
        let sub = reg.insert(declared(profile, "build"));
        let t0 = Instant::now();
        reg.record_fired(sub, NonZeroU32::MIN, t0);
        let Some(Reaction::Spawn { history, .. }) = reg.get(sub).map(Sub::reaction) else {
            panic!("the Sub is live and runs a program");
        };
        assert_eq!(history.fire_count, 1, "first fire bumps count by 1");
        assert_eq!(history.last_fired_at, Some(t0), "first fire stamps timestamp");

        // A PerStableFile-style aggregation: count=3 adds to the running total, timestamp advances.
        let t1 = t0 + Duration::from_millis(10);
        reg.record_fired(sub, NonZeroU32::new(3).expect("three"), t1);
        let Some(Reaction::Spawn { history, .. }) = reg.get(sub).map(Sub::reaction) else {
            panic!("the Sub is live and runs a program");
        };
        assert_eq!(history.fire_count, 4, "second fire aggregates: 1 + 3 = 4");
        assert_eq!(history.last_fired_at, Some(t1), "timestamp advances");

        // Stale id is a silent no-op.
        let _ = reg.remove(sub).expect("removed");
        reg.record_fired(sub, NonZeroU32::MIN, t1); // would otherwise panic on missing entry
    }

    #[test]
    fn registry_at_groups_by_profile() {
        let mut reg = SubRegistry::default();
        let profile = ProfileId::default();

        let sub1 = reg.insert(declared(profile, "a"));
        let sub2 = reg.insert(declared(profile, "b"));

        let mut got = reg.at(profile).to_vec();
        got.sort();
        let mut expected = vec![sub1, sub2];
        expected.sort();
        assert_eq!(got, expected);
    }

    #[test]
    fn registry_at_empty_for_unknown_profile() {
        let reg = SubRegistry::default();
        assert_eq!(reg.at(ProfileId::default()), []);
    }

    /// After a multi-insert/remove sequence, every key `iter()` yields re-looks-up via `get` to the
    /// same Sub, and `at(profile)` equals the live key set. The slotmap key is the sole identity
    /// authority (a `Sub` carries no `id`).
    #[test]
    fn registry_iter_keys_round_trip_through_get() {
        let mut reg = SubRegistry::default();
        let profile = ProfileId::default();
        let declared_sub = |name: &str| declared(profile, name);
        let a = reg.insert(declared_sub("a"));
        let b = reg.insert(declared_sub("b"));
        let c = reg.insert(declared_sub("c"));
        let _ = reg.remove(b);

        let mut iter_keys: Vec<SubId> = reg
            .iter()
            .map(|(id, sub)| {
                assert_eq!(
                    reg.get(id).expect("iter key resolves via get").name,
                    sub.name,
                    "get(id) returns the same entry iter yielded",
                );
                id
            })
            .collect();
        iter_keys.sort();

        let mut want = vec![a, c];
        want.sort();
        assert_eq!(iter_keys, want, "iter yields exactly the live keys");

        let mut at = reg.at(profile).to_vec();
        at.sort();
        assert_eq!(at, want, "at(profile) agrees with the live key set");

        assert!(reg.get(b).is_none(), "removed key no longer resolves");
    }

    #[test]
    fn find_by_name_returns_some_for_match() {
        let mut reg = SubRegistry::default();
        let profile = ProfileId::default();
        let id = reg.insert(declared(profile, "build"));
        assert_eq!(reg.find_by_name("build"), Some(id));
    }

    #[test]
    fn find_by_name_returns_none_for_absent() {
        let reg = SubRegistry::default();
        assert!(reg.find_by_name("missing").is_none());
    }

    #[test]
    fn find_by_name_returns_none_after_remove() {
        let mut reg = SubRegistry::default();
        let profile = ProfileId::default();
        let id = reg.insert(declared(profile, "build"));
        let _ = reg.remove(id);
        assert!(reg.find_by_name("build").is_none());
    }

    /// `by_name` indexes every Sub regardless of provenance — both an operator's name and a minted
    /// `<template_name>@<matched_path>` resolve through `find_by_name`. The two populations are
    /// disjoint by the config validator's `@`-byte reservation, so their indexed union is unique.
    #[test]
    fn by_name_indexes_declared_and_minted_subs() {
        let mut reg = SubRegistry::default();
        let profile = ProfileId::default();
        let declared = reg.insert(declared(profile, "foo"));
        let minted = reg.insert(minted(profile, "p@/tmp/x", SubId::default()));

        assert_eq!(reg.find_by_name("foo"), Some(declared), "a declared name resolves");
        assert_eq!(
            reg.find_by_name("p@/tmp/x"),
            Some(minted),
            "a synthesised minted name resolves",
        );
        assert!(reg.find_by_name("nope").is_none(), "absent name yields None");
    }

    /// The Subs a request made are each declared Sub and each template, by name, and no Sub a
    /// template minted, whichever way it is looked for.
    #[test]
    fn requested_leaves_out_what_a_template_minted() {
        let mut reg = SubRegistry::default();
        let profile = ProfileId::default();
        let disc = reg.insert(template(profile, "disc"));
        let x = reg.insert(minted(profile, "disc@/x", disc));
        let build = reg.insert(declared(profile, "build"));

        let requested: Vec<SubId> = reg.requested().map(|(id, _)| id).collect();
        assert_eq!(requested, [build, disc], "by name");
        assert_eq!(reg.find_requested("disc"), Some(disc));
        assert_eq!(reg.find_by_name("disc@/x"), Some(x), "premise: the match holds its name");
        assert_eq!(reg.find_requested("disc@/x"), None, "a match");
    }

    /// `remove` drops a minted Sub's `by_name` entry just like a declared one's — and `by_profile`
    /// accounting is symmetric across the two.
    #[test]
    fn remove_clears_by_name_for_minted_sub() {
        let mut reg = SubRegistry::default();
        let profile = ProfileId::default();
        let minted = reg.insert(minted(profile, "p@/tmp/x", SubId::default()));
        assert_eq!(reg.find_by_name("p@/tmp/x"), Some(minted));

        let _ = reg.remove(minted).expect("minted removed");
        assert!(
            reg.find_by_name("p@/tmp/x").is_none(),
            "the minted Sub's by_name entry dropped on remove",
        );
        assert!(reg.at(profile).is_empty(), "by_profile bucket dropped when last Sub leaves");
    }

    #[test]
    fn registry_remove_clears_by_profile_and_drops_empty_bucket() {
        let mut reg = SubRegistry::default();
        let profile = ProfileId::default();
        let sub = reg.insert(declared(profile, "build"));

        let removed = reg.remove(sub);
        assert!(removed.is_some());
        assert!(reg.get(sub).is_none());
        assert_eq!(reg.at(profile), []);
    }

    /// The minted set follows the two edges: `insert` files a minted Sub under its template and
    /// `remove` takes it out; a template's removal hands back what it still minted — registered until
    /// its detach — and no entry outlives the Subs it holds.
    #[test]
    fn minted_set_follows_insert_and_remove_and_leaves_with_its_template() {
        let mut reg = SubRegistry::default();
        let profile = ProfileId::default();
        let template = reg.insert(template(profile, "disc"));
        let a = reg.insert(minted(profile, "disc@/a", template));
        let b = reg.insert(minted(profile, "disc@/b", template));
        let _ = reg.insert(declared(profile, "build"));
        assert_eq!(reg.minted(template).collect::<Vec<_>>(), [a, b]);

        let removed = reg.remove(a).expect("live");
        assert!(removed.orphans.is_empty(), "a minted Sub mints nothing");
        assert_eq!(reg.minted(template).collect::<Vec<_>>(), [b]);

        let removed = reg.remove(template).expect("live");
        assert_eq!(
            removed.orphans.into_iter().collect::<Vec<_>>(),
            [b],
            "the template leaves with what it still minted",
        );
        assert_eq!(reg.minted(template).len(), 0);
        assert!(reg.get(b).is_some(), "an orphan stays registered until its detach");

        let _ = reg.remove(b).expect("live");
        assert!(reg.by_template.is_empty(), "no entry outlives the Subs it holds");
    }

    /// `minted_at` answers with the template's own Sub on a Profile: an operator's Sub or another
    /// template's mint there is no answer, and a Profile the template never minted on has none.
    #[test]
    fn minted_at_reads_only_the_templates_own_sub_on_a_profile() {
        let (discovery, shared) = (key(1), key(2));
        let mut reg = SubRegistry::default();
        let alpha = reg.insert(template(discovery, "alpha"));
        let beta = reg.insert(template(discovery, "beta"));
        let _ = reg.insert(declared(shared, "build"));
        assert_eq!(reg.minted_at(alpha, shared), None, "an operator's Sub");
        let beta_mint = reg.insert(minted(shared, "beta@/x", beta));
        assert_eq!(reg.minted_at(alpha, shared), None, "another template's mint");
        assert_eq!(reg.minted_at(beta, shared), Some(beta_mint));
        let alpha_mint = reg.insert(minted(shared, "alpha@/x", alpha));
        assert_eq!(reg.minted_at(alpha, shared), Some(alpha_mint));
        assert_eq!(reg.minted_at(alpha, discovery), None, "nothing minted there");
    }

    /// The spawn program is reference-counted: cloning it bumps the strong count without copying
    /// the inner [`ActionProgram`].
    #[test]
    fn sub_program_is_arc_wrapped() {
        let sub = declared(ProfileId::default(), "build");

        let program = sub.spawn_spec().expect("spawn reaction").program();
        let initial = Arc::strong_count(program);
        let bumped = Arc::clone(program);
        assert_eq!(
            Arc::strong_count(program),
            initial + 1,
            "Arc::clone increments strong_count on the spec",
        );
        assert!(
            Arc::ptr_eq(&bumped, program),
            "the clone and the spec point at the same allocation",
        );
    }

    /// `Sub::declared` does not re-wrap the program: the caller's Arc is the same allocation the
    /// Sub stores. The minted Arc from the config layer's `lower_to_program` flows through without
    /// churn.
    #[test]
    fn sub_new_does_not_rewrap_program_arc() {
        let program = anchor_only_program();
        let before = Arc::as_ptr(&program);
        let sub = Sub::declared(
            ProfileId::default(),
            "build".into(),
            params(Arc::clone(&program), EffectScope::SubtreeRoot),
        );
        assert!(
            std::ptr::eq(before, Arc::as_ptr(sub.spawn_spec().expect("spawn reaction").program())),
            "Sub::declared must not allocate a new ActionProgram",
        );
    }

    /// `SubRegistry::rebind` replaces the params and preserves the structural fields and the run
    /// history: a program swap changes *what runs*, not what ran.
    #[test]
    fn rebind_replaces_per_sub_fields_and_preserves_the_run_history() {
        let mut reg = SubRegistry::default();
        let profile = ProfileId::default();
        let sub = reg.insert(declared(profile, "build"));
        let fired_at = Instant::now();
        reg.record_fired(sub, NonZeroU32::new(7).expect("seven"), fired_at);

        let new_program = anchor_only_program();
        let new_settle = SETTLE + SETTLE;
        let rebound = reg
            .rebind(
                sub,
                &SubParameters {
                    settle: new_settle,
                    spawn: SpawnSpec::new(Arc::clone(&new_program), EffectScope::PerStableFile),
                },
            )
            .expect("a live Sub rebinds");

        let Reaction::Spawn { history, .. } = rebound.reaction() else {
            panic!("the rebound Sub runs a program");
        };
        assert_eq!(
            history.last_fired_at,
            Some(fired_at),
            "last_fired_at preserved — operator-facing fire history",
        );
        assert_eq!(history.fire_count, 7, "fire_count preserved across rebind");
        assert_eq!(rebound.name, "build", "name preserved");
        assert_eq!(rebound.profile, profile, "profile preserved");
        assert!(rebound.minted_by().is_none(), "minted_by preserved");
        let spec = rebound.spawn_spec().expect("spawn reaction carries a spec");
        assert_eq!(spec.scope(), EffectScope::PerStableFile, "scope replaced");
        assert_eq!(rebound.settle(), new_settle, "settle replaced");
        assert!(Arc::ptr_eq(spec.program(), &new_program), "program Arc replaced (no rewrap)");
        assert!(
            spec.needs_diff(),
            "needs_diff travels with the sealed spec — PerStableFile alone sets it true",
        );
    }

    /// A rebind to the parameters a Sub runs moves nothing, its program lowered again equal by its
    /// ops; nor does one of a stale id.
    #[test]
    fn rebind_of_the_parameters_a_sub_runs_or_of_a_stale_id_moves_nothing() {
        let mut reg = SubRegistry::default();
        let sub = reg.insert(declared(ProfileId::default(), "build"));
        let runs = params(anchor_only_program(), EffectScope::SubtreeRoot);
        assert!(reg.rebind(sub, &runs).is_none(), "the parameters it runs");
        let _ = reg.remove(sub).expect("removed");
        let moved = params(anchor_only_program(), EffectScope::PerStableFile);
        assert!(reg.rebind(sub, &moved).is_none(), "a stale id");
    }

    /// A mint spec over an arbitrary subtree scan, its mints running the fixture program at `scope`
    /// — these pins exercise registry mechanics only.
    fn mint_spec(scope: EffectScope) -> MintSpec {
        MintSpec::new(
            SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
            SETTLE * 4,
            ClassSet::EMPTY,
            params(anchor_only_program(), scope),
        )
    }

    /// A template on `profile` whose mints run the fixture program.
    fn template(profile: ProfileId, name: &str) -> Sub {
        Sub::template(profile, name.into(), mint_spec(EffectScope::SubtreeRoot))
    }

    /// A Sub `template` minted on `profile`.
    fn minted(profile: ProfileId, name: &str, template: SubId) -> Sub {
        Sub::minted(profile, name.into(), template, &mint_spec(EffectScope::SubtreeRoot))
    }

    /// Each line is made once per template lifetime, and making one leaves the other unmade.
    #[test]
    fn narrate_once_makes_each_line_once() {
        let mut reg = SubRegistry::default();
        let sub = reg.insert(template(ProfileId::default(), "disc"));
        assert!(reg.narrate_once(sub, MintNarration::FanoutThreshold));
        assert!(!reg.narrate_once(sub, MintNarration::FanoutThreshold));
        assert!(reg.narrate_once(sub, MintNarration::UnsupportedAnchorKind));
        assert!(!reg.narrate_once(sub, MintNarration::UnsupportedAnchorKind));
    }

    /// A template edge aimed at a `Spawn` Sub is a routing error: loud in a debug build, and in a
    /// release build no line is made.
    #[test]
    #[cfg_attr(debug_assertions, should_panic(expected = "reached a Spawn Sub"))]
    fn narrate_once_on_a_spawn_sub_is_loud_in_debug_and_makes_no_line() {
        let mut reg = SubRegistry::default();
        let plain = reg.insert(declared(ProfileId::default(), "build"));
        assert!(!reg.narrate_once(plain, MintNarration::FanoutThreshold));
    }

    /// A stale id makes no line, quietly: the template died with its slotmap entry.
    #[test]
    fn narrate_once_makes_no_line_for_a_stale_id() {
        let mut reg = SubRegistry::default();
        let sub = reg.insert(template(ProfileId::default(), "disc"));
        let _ = reg.remove(sub).expect("removed");
        assert!(!reg.narrate_once(sub, MintNarration::FanoutThreshold));
    }

    /// A fresh template's miss is an enumeration; closing its enumeration makes every later miss an
    /// appearance, for good.
    #[test]
    fn close_enumeration_makes_a_miss_an_appearance_for_good() {
        let mut reg = SubRegistry::default();
        let sub = reg.insert(template(ProfileId::default(), "disc"));
        let miss = |reg: &SubRegistry| match reg.get(sub).map(Sub::reaction) {
            Some(Reaction::Mint { state, .. }) => state.miss(),
            _ => panic!("the template is live"),
        };
        assert_eq!(miss(&reg), MintEntry::Enumerated);
        reg.close_enumeration(sub);
        assert_eq!(miss(&reg), MintEntry::Appeared);
        reg.close_enumeration(sub);
        assert_eq!(miss(&reg), MintEntry::Appeared);
    }

    /// A template's rebind gives the params to its spec and to every Sub it minted, and to no other
    /// Sub on their Profiles — an operator's, or another template's mint; the template's identity
    /// and state stand, as does each minted Sub's history.
    #[test]
    fn rebind_of_a_template_reaches_what_it_minted_and_nothing_beside() {
        let (discovery, at_a, at_b) = (key(1), key(2), key(3));
        let mut reg = SubRegistry::default();
        let disc = reg.insert(template(discovery, "disc"));
        let other = reg.insert(template(discovery, "other"));
        let a = reg.insert(minted(at_a, "disc@/a", disc));
        let b = reg.insert(minted(at_b, "disc@/b", disc));
        let beside =
            [reg.insert(minted(at_a, "other@/a", other)), reg.insert(declared(at_a, "op"))];
        reg.record_fired(a, NonZeroU32::MIN, Instant::now());
        reg.close_enumeration(disc);
        let identity = |reg: &SubRegistry| {
            let spec = reg.get(disc).and_then(Sub::mint_spec).expect("live template");
            spec.identity().config_hash()
        };
        let frozen = identity(&reg);

        let program = anchor_only_program();
        let rebound = reg.rebind(
            disc,
            &SubParameters {
                settle: SETTLE * 2,
                spawn: SpawnSpec::new(Arc::clone(&program), EffectScope::SubtreeRoot),
            },
        );

        assert!(rebound.is_some_and(Sub::is_template), "the template comes back, rebound");
        let runs = |sub| {
            reg.get(sub)
                .and_then(Sub::spawn_spec)
                .is_some_and(|spec| Arc::ptr_eq(spec.program(), &program))
        };
        assert!(runs(a) && runs(b), "every Sub it minted runs the new program");
        assert_eq!(
            [a, b].map(|sub| reg.get(sub).map(Sub::settle)),
            [Some(SETTLE * 2); 2],
            "and the new settle",
        );
        assert!(!beside.into_iter().any(runs), "no other Sub on their Profiles moves");
        let stamped = reg.get(disc).and_then(Sub::mint_spec).expect("live template");
        assert!(
            Arc::ptr_eq(stamped.parameters().spawn.program(), &program),
            "the template stamps the new parameters from now on",
        );
        assert_eq!(identity(&reg), frozen, "its identity stands");
        let Some(Reaction::Mint { state, .. }) = reg.get(disc).map(Sub::reaction) else {
            panic!("the template is live");
        };
        assert_eq!(state.miss(), MintEntry::Appeared, "its state stands");
        let Some(Reaction::Spawn { history, .. }) = reg.get(a).map(Sub::reaction) else {
            panic!("the minted Sub is live and runs a program");
        };
        assert_eq!(history.fire_count, 1, "a minted Sub's history stands");
    }
}
