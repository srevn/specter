//! Subscription and `EffectScope`.
//!
//! A `Sub` is a *reaction declaration*: it names what to watch and what should happen when the
//! watched tree settles. A request ([`SubAttachRequest`]) is addressed to one anchor or to every
//! match of a pattern ([`SubAttachTarget`]) and says a watch's knobs once. At rest the reaction is
//! a two-variant sum ([`Reaction`]): `Spawn` runs a program (a CFG-shaped op IR — [`ActionProgram`]
//! holds a `Box<[ProgramOp]>` walked by a `u32` cursor at the actuator), `Mint` mints a Sub per
//! matched chain terminus (discovery). The surface syntax (validation-side `Action` tree, lives in
//! `specter-config`) folds into the program at validation time; the engine and actuator see only
//! the lowered form.
//!
//! The surface is argv-only — no shell variant.

use crate::burst::RunEnd;
use crate::diagnostic::MintEntry;
use crate::ids::{ProfileId, ResourceId, SubId};
use crate::pattern::PatternSpec;
use crate::program::ActionProgram;
use crate::scan::{DISCOVERY_SETTLE, ProfileIdentity, SubtreeScan};
use compact_str::CompactString;
use serde::de::{Error as _, SeqAccess, Unexpected, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use slotmap::SlotMap;
use smallvec::SmallVec;
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Where a Sub anchors.
///
/// `Resource` names a slot the caller has already materialised; the engine trusts it after an O(1)
/// liveness check. `Path` names an absolute path the engine resolves at attach time — immediate when
/// every component already exists, otherwise pending descent until the anchor materialises and a
/// Seed burst establishes the baseline.
#[derive(Clone, Debug)]
pub enum SubAttachAnchor {
    Resource(ResourceId),
    Path(PathBuf),
}

/// What a `Spawn` reaction launches when its Profile settles: the program and its scope.
///
/// Construction-sealed: [`Self::new`] derives `needs_diff` once from the scope and the program's
/// placeholder set, and private fields make a desynced `needs_diff` unconstructable — there is no
/// way to swap `program` or `scope` without re-deriving. One derivation per *spec*: a request's is
/// sealed at config lowering, and a template stamps it onto every Sub it mints as a clone of the
/// sealed value — an Arc bump plus `Copy` fields.
#[derive(Clone, Debug)]
pub struct SpawnSpec {
    program: Arc<ActionProgram>,
    scope: EffectScope,
    needs_diff: bool,
}

impl SpawnSpec {
    #[must_use]
    pub fn new(program: Arc<ActionProgram>, scope: EffectScope) -> Self {
        let needs_diff = scope == EffectScope::PerStableFile || program.references_diff_derived();
        Self { program, scope, needs_diff }
    }

    /// The lowered bytecode IR. Borrowed as the `Arc` so emit sites refcount-bump straight onto each
    /// [`crate::Effect`] — one allocation per validated Sub, never re-wrapped.
    #[must_use]
    pub const fn program(&self) -> &Arc<ActionProgram> {
        &self.program
    }

    #[must_use]
    pub const fn scope(&self) -> EffectScope {
        self.scope
    }

    /// Whether emitted Effects need the tree [`crate::Diff`]: true iff `scope` is `PerStableFile`
    /// or the program references a diff-derived placeholder. Derived once at [`Self::new`]; never
    /// re-evaluated.
    #[must_use]
    pub const fn needs_diff(&self) -> bool {
        self.needs_diff
    }
}

/// What a template stamps onto each Sub it mints: the identity of the Profile the Sub fires on, and
/// its parameters there.
///
/// Sealed by the engine, once per template attach, from the request's knobs ([`Self::new`]): the
/// identity is built from a subtree scan, so no minted Sub sits on a chain. It is the mint dedup's
/// key, and its sealed hash the Profile partition key, one source by construction; it is frozen for
/// the template's lifetime, and an edit of it replaces the template, where an edit of the parameters
/// rebinds them ([`SubRegistry::rebind`]).
#[derive(Debug)]
pub struct MintSpec {
    identity: ProfileIdentity,
    parameters: SubParameters,
}

impl MintSpec {
    /// The spec a template stamps: its minted Profiles' identity, from `scan` under `max_settle`
    /// and `events`, and the parameters each Sub it mints runs.
    #[must_use]
    pub fn new(
        scan: SubtreeScan, max_settle: Duration, events: ClassSet, parameters: SubParameters,
    ) -> Self {
        Self { identity: ProfileIdentity::new(scan, max_settle, events), parameters }
    }

    /// The identity of the Profile each minted Sub fires on.
    #[must_use]
    pub const fn identity(&self) -> &ProfileIdentity {
        &self.identity
    }

    /// The parameters each minted Sub runs.
    #[must_use]
    pub const fn parameters(&self) -> &SubParameters {
        &self.parameters
    }
}

/// Per-Sub run history — what a Sub's own runs leave for the operator to read; `Default` is "never
/// run". Whether a burst runs is its Profile's to decide, by the baseline: nothing here decides.
///
/// Lives on the `Spawn` reaction variant, not in [`SubParameters`]: parameters are what an edit
/// replaces and a template stamps onto each Sub it mints, while each Sub keeps its own history
/// through both — state and spec must not share a struct. Written only through
/// [`SubRegistry::record_fired`] and [`SubRegistry::record_ended`] (the registry holds the sole `&mut
/// Sub`); its lifetime *is* the slotmap entry's.
#[derive(Copy, Clone, Debug, Default)]
pub struct FireHistory {
    /// Engine instant of this Sub's last Effect emission; `None` until the first. Rendered by the
    /// operator-facing `list` through the bin's `start_instant`/`start_wall` reference pair.
    pub last_fired_at: Option<Instant>,
    /// Cumulative Effect emissions across this Sub's lifetime — `SubtreeRoot` increments by 1 per
    /// fire, `PerStableFile` by the per-file count of the emission pass. Saturating.
    pub fire_count: u64,
    /// How this Sub's last run ended, at the engine instant its last command completed; `None` until
    /// a first run has ended. A run its Profile's park dropped mid-way ends nowhere, so it can be
    /// older than [`Self::last_fired_at`] with no run in flight.
    pub last_run: Option<(Instant, RunEnd)>,
}

/// A line a template makes once in its lifetime ([`SubRegistry::narrate_once`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MintNarration {
    /// [`crate::Diagnostic::DiscoveryFanoutThreshold`]: its minted set grew past the warning
    /// threshold.
    FanoutThreshold,
    /// [`crate::Diagnostic::DiscoveryUnsupportedAnchorKind`]: a match whose kind can anchor no watch.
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
pub struct MintState {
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
    pub const fn miss(&self) -> MintEntry {
        self.miss
    }
}

/// What a firing Sub runs: its debounce and what it launches — the unit an edit of its parameters
/// replaces, and what a template stamps onto each Sub it mints.
///
/// Carries no Profile-identity field, so a Sub cannot express (or leak) a sibling Profile's
/// config/mask — demonstrated unrepresentable:
///
/// ```compile_fail
/// use specter_core::SubParameters;
/// let _ = |p: SubParameters| p.events;
/// ```
///
/// ```
/// use specter_core::SubParameters;
/// let _ = |p: SubParameters| p.settle;
/// ```
#[derive(Clone, Debug)]
pub struct SubParameters {
    /// The Sub's debounce — the least on a Profile is its floor ([`SubRegistry::settle_floor`]).
    /// Distinct from `max_settle`, which is identity (folds into `config_hash`) and lives on
    /// [`ProfileIdentity`].
    pub settle: Duration,
    pub spawn: SpawnSpec,
}

/// What a request is addressed to — the one sum a `[[watch]]` is.
#[derive(Clone, Debug)]
pub enum SubAttachTarget {
    /// One anchor: the Sub fires there.
    At(SubAttachAnchor),
    /// Every match of a pattern: the Sub is a template, anchored at the pattern's literal prefix,
    /// that mints a Sub at each match.
    Pattern(Arc<PatternSpec>),
}

/// Public-API request to attach a Sub: its target, and a watch's knobs said once.
///
/// At an anchor the knobs describe the one Sub the request attaches; for a pattern, each Sub its
/// template mints, while the template's own Profile takes its identity from the pattern alone
/// ([`ProfileIdentity::discovery`]). The identity of the Profile a Sub fires on travels as its
/// preimage — a subtree scan, a ceiling and a mask — so no request seats a firing Sub on a chain,
/// and the engine seals a template's [`MintSpec`] from these same fields. A request cannot say
/// "minted": a minted Sub comes only from [`Sub::minted`], at the engine's mint entry.
///
/// Lives in `core::sub` (not `engine`) so [`SubRegistryDiff`] can carry pre-id requests via
/// [`crate::Input::ConfigDiff`] without a `core → engine` cycle.
#[derive(Clone, Debug)]
pub struct SubAttachRequest {
    pub name: CompactString,
    pub target: SubAttachTarget,
    pub scan: SubtreeScan,
    pub max_settle: Duration,
    pub events: ClassSet,
    pub parameters: SubParameters,
}

/// Hot-reload diff. Computed by the TOML loader; consumed by `Engine::step(Input::ConfigDiff(_))`.
///
/// Name-keyed: `removed` carries operator watch names; `added`, `modified_identity`, and
/// `modified_parameters` carry pre-id [`SubAttachRequest`]s, each naming its Sub. The engine resolves
/// name → [`SubId`] at apply time through its own authoritative `by_name` index — identity resolution
/// is a registry-owner operation, not the loader's.
///
/// **The `modified` bucket is split.** Two semantically distinct transformations live behind a
/// "modified watch":
///
/// - **Identity change** (`modified_identity`): the target, the scan, `max_settle` or the events
///   mask differs from the prior spec, for either kind of target. Any of these moves a Sub to a
///   different Profile partition (the partition key is `(anchor_resource,
///   ProfileIdentity::config_hash())`). The engine asks the attach's gate first, then performs
///   `detach_old → attach_new`; a refused target leaves the old Sub in place — structural rollback
///   at the composition layer.
/// - **Params change** (`modified_parameters`): the target and identity are unchanged; only the
///   [`SubParameters`] differ. The engine rebinds the live Sub in place, a template with the set it
///   minted ([`SubRegistry::rebind`]): no Profile churn, no kernel-watch flap, no baseline loss. On
///   the rare case where the prior attach failed and the Sub never entered the registry, the engine
///   degrades the entry to a fresh attach ([`crate::Diagnostic::ConfigDiffRebindFallbackAttach`]
///   narrates the reason).
///
/// Engine processes `removed → modified_parameters → modified_identity → added` atomically in one
/// step. The four buckets are name-disjoint by diff construction.
#[derive(Clone, Debug, Default)]
pub struct SubRegistryDiff {
    /// Fresh attaches.
    pub added: Vec<SubAttachRequest>,
    /// Detaches by operator watch name.
    pub removed: Vec<CompactString>,
    /// Identity changes: each replaces the Sub of its name.
    pub modified_identity: Vec<SubAttachRequest>,
    /// Params changes: each rebinds the Sub of its name in place.
    pub modified_parameters: Vec<SubAttachRequest>,
}

impl SubRegistryDiff {
    /// True iff every bucket is empty — the "no Sub-side changes" short-circuit the reload pipeline
    /// tests before handing the diff to the engine. Single point of truth: every bucket future or
    /// present is named here.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.modified_identity.is_empty()
            && self.modified_parameters.is_empty()
    }
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub enum EffectScope {
    #[default]
    SubtreeRoot,
    PerStableFile,
}

crate::words!(EffectScope { SubtreeRoot: "subtree_root", PerStableFile: "per_stable_file" });

/// User-facing event-class set on a [`Sub`] — the surface of the event filtering primitive.
///
/// A class set names *what kinds of change* a watch cares about, in backend-agnostic vocabulary.
/// The kqueue translator (sensor side) is the only place that maps the set onto `NOTE_*` fflags;
/// inotify gets a sibling translator. Engine and core never see backend bits.
///
/// Three classes:
/// - **STRUCTURE** — directory entries added / removed / renamed (Dir-only).
/// - **CONTENT**   — a file's bytes written or truncated, or its modification time set by hand,
///   *or* file identity changed (delete / rename / revoke). File-only.
/// - **METADATA**  — a file's attributes changed: permissions, owner, extended attributes, link
///   count. File-only: a directory's own attributes fold into no proof object, so no directory watch
///   registers them.
///
/// The set is backed by a `u8` bitmask — `bits()` is the canonical representation folded into the
/// Profile config hash via [`ProfileIdentity::config_hash`] (two Subs differing only on classes fork
/// separate Profiles).
///
/// A mask is told as its classes' words, in [`Self::WORDS`]' order (`["structure", "content"]`),
/// and is read back from that list alone: each class once, in that order.
#[derive(Copy, Clone, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct ClassSet(u8);

impl ClassSet {
    pub const EMPTY: Self = Self(0);
    pub const STRUCTURE: Self = Self(1 << 0);
    pub const CONTENT: Self = Self(1 << 1);
    pub const METADATA: Self = Self(1 << 2);

    /// Each class beside the word it is told by, in the order a set of several lists them.
    pub const WORDS: [(Self, &'static str); 3] =
        [(Self::STRUCTURE, "structure"), (Self::CONTENT, "content"), (Self::METADATA, "metadata")];

    /// Default for [`EffectScope::SubtreeRoot`] — STRUCTURE | CONTENT. CONTENT implies per-file FDs,
    /// so in-place edits surface as events instead of going unseen until the next probe.
    pub const DEFAULT_SUBTREE_ROOT: Self = Self(0b011);

    /// Default for [`EffectScope::PerStableFile`]: a file's attributes are part of its state, and
    /// its directory's STRUCTURE is what hears it arrive.
    pub const DEFAULT_PER_FILE: Self = Self(Self::DEFAULT_SUBTREE_ROOT.0 | Self::METADATA.0);

    /// The classes a subtree's proof object holds: its entries' coming and going (`structure`) and
    /// their files' bytes (`content`) — what a closing read must hear announced to stand on a watch,
    /// for the shape whose proof is a content hash (`ScanConfig::Subtree`). What a mask lacks of
    /// them it leaves unannounced ([`crate::Profile::unannounced`]).
    ///
    /// **Kernel-event-vocabulary assumption.** An in-place write is announced only where the kernel
    /// surfaces it as a `content` event (`NOTE_WRITE` / `NOTE_EXTEND` on kqueue, `IN_MODIFY` /
    /// `IN_CLOSE_WRITE` on inotify). A store through a shared mapping raises none of its own. On
    /// kqueue it is told when its pages are written back — at `msync`, or by the pager — which is
    /// also when the file's stamps move (`bsd/vfs/kpi_vfs.c VNOP_PAGEOUT`). On inotify the stamps
    /// move at the store's write fault (`mm/memory.c fault_dirty_shared_page`, or the file system's
    /// own `page_mkwrite`), and its one record is `IN_CLOSE_WRITE` when the file's last reference
    /// goes (`fs/file_table.c __fput`), which the mapping holds: at the close, at the `munmap` where
    /// the descriptor closed first, at the writer's exit, or when a process it left behind lets go
    /// — so a command's own such write in a file a process it left holds past its exit is told after
    /// the run, and run on. Async-I/O completions and `splice(2)` zero-copy paths may not satisfy
    /// this on every supported platform; what such a writer moves is still found by a read, as a
    /// change nothing announced.
    ///
    /// **A read compares lstat identity, not bytes**: a walk's `leaf_hash` folds `(kind, size, mtime,
    /// fs_id)`, so a same-size in-place write landing inside one mtime-granularity window is
    /// invisible to any walk — an inherent platform limit, not a mask choice.
    pub const SUBTREE_CHANGES: Self = Self(0b011);

    /// The classes a match set's proof object holds: its members' coming and going at chain positions
    /// (`structure`), for the shape whose proof is a match set (`ScanConfig::MatchChain`). A matched
    /// file's bytes are no part of it.
    ///
    /// **HAZARD — an "equal hash ⇒ skip reconcile" shortcut has two obstructions.** The load-bearing
    /// one is registry-delta starvation: a discovery template can join its Profile with no tree event
    /// in sight (hot reload, mid-life join), and its mints are then owed on an *unchanged* tree — a
    /// hash gate would skip exactly the pass that owes them. The template's [`MintState::miss`] does
    /// not disarm it: an appearance says the template holds a certified set, not that a pass ran
    /// for it. A template that joins a descent whose prefix is then seen absent holds the empty set,
    /// and a prefix found again with the content its settled hash recorded would skip that template's
    /// first pass; a gate needs its own record of which templates a pass has reconciled. The second
    /// obstruction is hash noise: a matched *file* terminus still folds `{mtime, size, leaf_hash}`
    /// into the pruned snapshot hash, so an unwatched in-place append moves the hash without an event
    /// — reconciliation depends only on names and kinds, so the drift is cosmetic baseline noise,
    /// but it keeps "equal hash" needlessly strict until terminus leaves fold identity-only.
    pub const MEMBERSHIP_CHANGES: Self = Self::STRUCTURE;

    /// True iff every bit in `other` is set in `self` AND `other` is non-empty.
    ///
    /// The `other.0 != 0` clause sidesteps the `bitflags`-crate footgun where `contains(EMPTY) ==
    /// true` for every set: at every call site the question being asked is "do we hold this
    /// *specific*, non-empty class?", and reporting "yes" for `EMPTY` would silently green-light a
    /// no-class translator branch.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0 && other.0 != 0
    }

    /// True iff `self` and `other` share at least one bit. `EMPTY` intersects nothing (including
    /// itself).
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Canonical bit representation — folded into `config_hash`.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The words of its classes, in [`Self::WORDS`]' order.
    pub fn words(self) -> impl Iterator<Item = &'static str> {
        Self::WORDS
            .into_iter()
            .filter(move |&(class, _)| self.contains(class))
            .map(|(_, word)| word)
    }

    /// The class `word` names.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::WORDS.into_iter().find(|&(_, known)| known == word).map(|(class, _)| class)
    }
}

impl std::fmt::Debug for ClassSet {
    /// The classes by name, `ClassSet(STRUCTURE | CONTENT)`, or `ClassSet(EMPTY)`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut names = [
            (Self::STRUCTURE, "STRUCTURE"),
            (Self::CONTENT, "CONTENT"),
            (Self::METADATA, "METADATA"),
        ]
        .into_iter()
        .filter(|&(class, _)| self.contains(class))
        .map(|(_, name)| name);
        f.write_str("ClassSet(")?;
        f.write_str(names.next().unwrap_or("EMPTY"))?;
        for name in names {
            write!(f, " | {name}")?;
        }
        f.write_str(")")
    }
}

impl Serialize for ClassSet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.words())
    }
}

impl<'de> Deserialize<'de> for ClassSet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ClassSetVisitor;

        impl<'de> Visitor<'de> for ClassSetVisitor {
            type Value = ClassSet;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("event classes, each once and in their order")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<ClassSet, A::Error> {
                // Read against the classes that remain in `WORDS`' order: a repeat, a class out of
                // its order and a word of none each find nothing. A word is read owned: what holds
                // a mask is read back buffered, its strings owned already.
                let mut remaining = ClassSet::WORDS.iter();
                let mut classes = ClassSet::EMPTY;
                while let Some(word) = list.next_element::<String>()? {
                    let &(class, _) = remaining
                        .find(|(_, known)| *known == word)
                        .ok_or_else(|| A::Error::invalid_value(Unexpected::Str(&word), &self))?;
                    classes |= class;
                }
                Ok(classes)
            }
        }

        deserializer.deserialize_seq(ClassSetVisitor)
    }
}

impl std::ops::BitOr for ClassSet {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl std::ops::BitOrAssign for ClassSet {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl std::ops::BitAnd for ClassSet {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl std::ops::BitAndAssign for ClassSet {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl std::ops::Sub for ClassSet {
    type Output = Self;
    /// The classes `self` holds and `rhs` does not.
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 & !rhs.0)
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
pub enum Reaction {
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
    const fn parameters_mut(&mut self) -> &mut SubParameters {
        match self {
            Self::Spawn { parameters, .. } => parameters,
            Self::Mint { spec, .. } => &mut spec.parameters,
        }
    }
}

#[derive(Debug)]
pub struct Sub {
    pub name: CompactString,
    /// The Profile this Sub attaches to — the join axis of the per-Sub fire bookkeeping onto a
    /// `(Resource, ScanConfig)` partition.
    ///
    /// **Write-once** at construction: re-assigning this would orphan [`SubRegistry::by_profile`]
    /// (the secondary index by `ProfileId`), break the `Sub`-to-`Profile` lifetime presupposition
    /// every dispatcher reads, and silently re-target fire history. The invariant is held by
    /// encapsulation — module-private with no setter — matching the discipline on
    /// [`crate::Profile::resource`] (the same write-once join axis on the Profile side).
    profile: ProfileId,
    /// What this Sub does when its Profile settles. Module-private: external consumers read through
    /// [`Self::reaction`] and the typed projections ([`Self::settle`] / [`Self::minted_by`] /
    /// [`Self::is_template`] / [`Self::spawn_spec`] / [`Self::fire_history`] / [`Self::mint_spec`]
    /// / [`Self::mint_state`]), and every mutation flows through its registry edge (fire history,
    /// the template's state, rebind — the registry holds the sole `&mut Sub`).
    reaction: Reaction,
}

impl Sub {
    /// A Sub a request declared at one anchor: it runs `parameters`, and starts never fired. The
    /// slotmap key is the Sub's identity authority — there is no `id` field.
    #[must_use]
    pub fn declared(profile: ProfileId, name: CompactString, parameters: SubParameters) -> Self {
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
    pub const fn template(profile: ProfileId, name: CompactString, spec: MintSpec) -> Self {
        Self { name, profile, reaction: Reaction::Mint { spec, state: MintState::new() } }
    }

    /// A Sub `template` minted: it runs the parameters the template stamps, and starts never fired.
    /// The one constructor that names a template, so a Sub's provenance is the engine's mint entry's
    /// to write, never a request's.
    #[must_use]
    pub fn minted(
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
    pub const fn profile(&self) -> ProfileId {
        self.profile
    }

    /// This Sub's reaction, for a reader of both variants; a reader of one takes its projection
    /// ([`Self::spawn_spec`], [`Self::mint_spec`]), `None` for the other.
    #[must_use]
    pub const fn reaction(&self) -> &Reaction {
        &self.reaction
    }

    /// This Sub's debounce: its parameters', or — a template's reaction being its Profile's walk —
    /// the discovery debounce ([`DISCOVERY_SETTLE`]).
    #[must_use]
    pub const fn settle(&self) -> Duration {
        match &self.reaction {
            Reaction::Spawn { parameters, .. } => parameters.settle,
            Reaction::Mint { .. } => DISCOVERY_SETTLE,
        }
    }

    /// The discovery template that minted this Sub — `None` for operator-declared Subs, discovery
    /// templates included. Written once, at [`Self::minted`]: the registry files the Sub under it,
    /// in its template's minted set ([`SubRegistry::minted`]).
    #[must_use]
    pub const fn minted_by(&self) -> Option<SubId> {
        match &self.reaction {
            Reaction::Spawn { minted_by, .. } => *minted_by,
            Reaction::Mint { .. } => None,
        }
    }

    /// Whether this Sub is a discovery template — its reaction is minting Subs, never firing Effects.
    /// A template comes from a request's [`SubAttachTarget::Pattern`] alone, which seats it on the
    /// chain Profile its pattern names.
    #[must_use]
    pub const fn is_template(&self) -> bool {
        matches!(self.reaction, Reaction::Mint { .. })
    }

    /// The spawn payload when this Sub's reaction is `Spawn` — `None` for a `Mint` Sub, which has
    /// no program or scope of its own.
    #[must_use]
    pub const fn spawn_spec(&self) -> Option<&SpawnSpec> {
        match &self.reaction {
            Reaction::Spawn { parameters, .. } => Some(&parameters.spawn),
            Reaction::Mint { .. } => None,
        }
    }

    /// This Sub's fire history — `None` for a `Mint` Sub (discovery fires attachments, never
    /// Effects).
    #[must_use]
    pub const fn fire_history(&self) -> Option<&FireHistory> {
        match &self.reaction {
            Reaction::Spawn { history, .. } => Some(history),
            Reaction::Mint { .. } => None,
        }
    }

    /// What this template stamps onto each Sub it mints — `None` for a `Spawn` Sub.
    #[must_use]
    pub const fn mint_spec(&self) -> Option<&MintSpec> {
        match &self.reaction {
            Reaction::Mint { spec, .. } => Some(spec),
            Reaction::Spawn { .. } => None,
        }
    }

    /// This template's state — `None` for a `Spawn` Sub.
    #[must_use]
    pub const fn mint_state(&self) -> Option<&MintState> {
        match &self.reaction {
            Reaction::Mint { state, .. } => Some(state),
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
///   read [`Sub::minted_by`] on the resolved Sub. The index is load-bearing — hot-reload resolves
///   every `removed`/`modified` name to an id through [`Self::find_by_name`] (O(log N)).
/// - `by_template` holds each template's minted set ([`Self::minted`]), keyed on the `minted_by`
///   every minted Sub carries. An entry leaves with its last member, or with its template, whose
///   removal hands the members back ([`RemovedSub::orphans`]).
///
/// A duplicate name is loud in dev — `insert`'s `debug_assert!` — and unreachable in correct
/// operation: the validator (static side) and the discovery reconcile's dedup (dynamic side) prevent
/// it, and the `@`-disjointness keeps the two construction sites from racing each other. A
/// release-mode breach is contained by `remove`'s id-checked clear of `by_name`: the index is
/// last-writer-wins, so the name resolves to the later id, and the id-check refuses to clear that
/// mapping when the earlier (shadowed) id is removed — the *mapping* stays 1:1, the wrong name→id
/// edge never forms. The shadowed Sub is **not** inert, though: its slotmap entry stays in
/// `by_profile` and keeps firing on its Profile's verdicts until that Profile is reaped — it is
/// merely unreachable by name. Containment bounds the damage; it does not erase the duplicate.
#[derive(Debug, Default)]
pub struct SubRegistry {
    subs: SlotMap<SubId, Sub>,
    by_profile: BTreeMap<ProfileId, SmallVec<[SubId; 2]>>,
    by_name: BTreeMap<CompactString, SubId>,
    by_template: BTreeMap<SubId, BTreeSet<SubId>>,
}

/// What [`SubRegistry::remove`] took out: the Sub, and what it minted.
#[derive(Debug)]
#[must_use = "a removed template hands back the Subs it minted; the caller owes their detach"]
pub struct RemovedSub {
    pub sub: Sub,
    /// The Subs that name `sub` their template ([`Sub::minted_by`]), in id order — still registered,
    /// their template gone. Empty for any Sub that minted nothing.
    pub orphans: BTreeSet<SubId>,
}

impl SubRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a Sub and file it in every index; the returned slotmap [`SubId`] is its identity
    /// authority (the Sub carries no `id` field).
    pub fn insert(&mut self, sub: Sub) -> SubId {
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
    pub fn remove(&mut self, id: SubId) -> Option<RemovedSub> {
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
    pub fn get(&self, id: SubId) -> Option<&Sub> {
        self.subs.get(id)
    }

    /// Subs attached to `profile`, in insertion order. Empty slice if none.
    #[must_use]
    pub fn at(&self, profile: ProfileId) -> &[SubId] {
        self.by_profile.get(&profile).map_or(&[], |v| v.as_slice())
    }

    /// The Subs `template` minted, in id order; empty for a Sub that minted nothing.
    pub fn minted(&self, template: SubId) -> impl ExactSizeIterator<Item = SubId> {
        self.by_template.get(&template).map_or_default(BTreeSet::iter).copied()
    }

    /// The Sub `template` minted on `profile`, read off the one or two Subs the Profile holds — the
    /// mint dedup. Another Sub sharing the Profile, an operator's or another template's, is no
    /// answer.
    #[must_use]
    pub fn minted_at(&self, template: SubId, profile: ProfileId) -> Option<SubId> {
        self.at(profile)
            .iter()
            .copied()
            .find(|&id| self.subs.get(id).is_some_and(|s| s.minted_by() == Some(template)))
    }

    /// The Profiles `id`'s watch fires on, in the minted Subs' id order: a firing Sub's own; for a
    /// template, whose own Profile reconciles and never fires, the Profile each Sub it minted sits
    /// on — one per Sub, by the mint dedup ([`Self::minted_at`]). Empty for a stale id.
    pub fn firing_profiles(&self, id: SubId) -> impl Iterator<Item = ProfileId> {
        let own = self.subs.get(id).filter(|s| !s.is_template());
        let minted = self
            .minted(id)
            .map(|minted| self.subs.get(minted).expect("a minted set holds live Subs"));
        own.into_iter().chain(minted).map(Sub::profile)
    }

    pub fn iter(&self) -> impl Iterator<Item = (SubId, &Sub)> {
        self.subs.iter()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.subs.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.subs.is_empty()
    }

    /// Resolve a user-facing `name` to its [`SubId`] in O(log N) via `by_name`. `None` if no Sub
    /// holds `name`.
    ///
    /// A declared Sub's name and a minted one resolve alike — callers that tell them apart read
    /// [`Sub::minted_by`] on the resolved Sub. The config validator reserves the `@` byte, so a
    /// declared name and a minted `<template_name>@<matched_path>` cannot collide; uniqueness across
    /// the union is structural.
    ///
    /// Load-bearing: the engine's hot-reload shim resolves every `removed`/`modified` name through
    /// here.
    #[must_use]
    pub fn find_by_name(&self, name: &str) -> Option<SubId> {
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
    pub fn record_fired(&mut self, id: SubId, count: NonZeroU32, now: Instant) {
        if let Some(history) = self.spawn_history_mut(id, "record_fired") {
            history.fire_count = history.fire_count.saturating_add(u64::from(count.get()));
            history.last_fired_at = Some(now);
        }
    }

    /// Record that `id`'s run ended as `end` at `now`: [`FireHistory::last_run`]. A stale `SubId`
    /// is a silent no-op, as at [`Self::record_fired`]: a Sub detached mid-run keeps no history.
    pub fn record_ended(&mut self, id: SubId, end: RunEnd, now: Instant) {
        if let Some(history) = self.spawn_history_mut(id, "record_ended") {
            history.last_run = Some((now, end));
        }
    }

    /// Replace `id`'s parameters in place, and those of every Sub it minted — the
    /// `modified_parameters` arm of hot-reload's [`SubRegistryDiff`] split. A template's edit reaches
    /// its minted set in the one edge, so no Sub of the set runs parameters its template no longer
    /// holds.
    ///
    /// **Preserves**: every [`SubId`], `profile`, `name` and `minted_by`, every [`FireHistory`], a
    /// template's [`MintState`], and its spec's identity — the edge is handed none, so the mint
    /// dedup's key outlives every rebind. Ids and Profile joins are invariants of a Sub's lifetime,
    /// and a request carries no provenance to change `minted_by` with; `name` is the key the caller
    /// found `id` by ([`Self::find_by_name`]), and parameters carry none. A Sub's run history records
    /// its runs under its operator-facing name, which a program swap leaves. A template's enumeration
    /// stands as it was, so a match that appears after the edit is still an appearance.
    ///
    /// **Replaces**: the [`SubParameters`] wholesale — a firing Sub's own, or a template's spec's
    /// and each of its minted Subs' copy. The sealed [`SpawnSpec`] carries `needs_diff` pre-derived
    /// at [`SpawnSpec::new`], so there is no recompute here to forget.
    ///
    /// Returns the Sub, rebound; `None` for a stale id.
    #[must_use]
    pub fn rebind(&mut self, id: SubId, parameters: SubParameters) -> Option<&Sub> {
        for &minted in self.by_template.get(&id).into_iter().flatten() {
            self.subs
                .get_mut(minted)
                .expect("a minted set holds live Subs")
                .reaction
                .parameters_mut()
                .clone_from(&parameters);
        }
        let rebound = self.subs.get_mut(id)?;
        *rebound.reaction.parameters_mut() = parameters;
        Some(rebound)
    }

    /// The least settle of the Subs on `profile` — the floor its Profile debounces at; `None` for a
    /// Profile with no Sub. Loud, not filtered: `insert` and `remove` keep `by_profile` and the
    /// slotmap in lockstep, so an id one holds and the other does not is a breach of this registry's
    /// own invariant, and a floor folded past it would be silently too high.
    #[must_use]
    pub fn settle_floor(&self, profile: ProfileId) -> Option<Duration> {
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
    pub fn narrate_once(&mut self, template: SubId, what: MintNarration) -> bool {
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
    pub fn close_enumeration(&mut self, template: SubId) {
        if let Some(state) = self.mint_state_mut(template, "close_enumeration") {
            state.miss = MintEntry::Appeared;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ActionProgram, ClassSet, EffectScope, MintEntry, MintNarration, MintSpec, MintState,
        SpawnSpec, Sub, SubAttachAnchor, SubAttachRequest, SubAttachTarget, SubParameters,
        SubRegistry, SubRegistryDiff, SubtreeScan,
    };
    use crate::ids::{ProfileId, SubId};
    use crate::program::{ArgPart, ArgTemplate, Placeholder};
    use crate::testkit::{key, single_exec_program};
    use compact_str::CompactString;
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

    fn program_with(placeholder: Placeholder) -> Arc<ActionProgram> {
        single_exec_program([ArgTemplate::new([ArgPart::Placeholder(placeholder)])], Duration::MAX)
    }

    /// What a fixture Sub runs: `program` at `scope`, debounced at `SETTLE`.
    fn params(program: Arc<ActionProgram>, scope: EffectScope) -> SubParameters {
        SubParameters { settle: SETTLE, spawn: SpawnSpec::new(program, scope) }
    }

    /// A Sub a request declared on `profile`, running the fixture program.
    fn declared(profile: ProfileId, name: &str) -> Sub {
        Sub::declared(profile, name.into(), params(anchor_only_program(), EffectScope::SubtreeRoot))
    }

    #[test]
    fn references_diff_derived_for_each_diff_placeholder() {
        for placeholder in [
            Placeholder::Created,
            Placeholder::Deleted,
            Placeholder::Modified,
            Placeholder::RenamedFrom,
            Placeholder::RenamedTo,
        ] {
            assert!(
                program_with(placeholder).references_diff_derived(),
                "references_diff_derived must be true for {placeholder:?}"
            );
        }
    }

    #[test]
    fn references_diff_derived_false_for_anchor_only_program() {
        assert!(!anchor_only_program().references_diff_derived());
        // The full non-diff-derived set: every single-value placeholder PLUS `Excluded` (multi-value
        // but not diff-derived). Including `Excluded` here is the load-bearing assertion of the
        // `is_multivalue` / `is_diff_derived` split — using the `Excluded` variant in a template
        // must NOT ratchet `Sub.needs_diff` true.
        for placeholder in [
            Placeholder::Path,
            Placeholder::Relative,
            Placeholder::Anchor,
            Placeholder::Watch,
            Placeholder::Parent,
            Placeholder::Time,
            Placeholder::Excluded,
        ] {
            assert!(
                !program_with(placeholder).references_diff_derived(),
                "references_diff_derived must be false for non-diff-derived {placeholder:?}"
            );
        }
    }

    #[test]
    fn needs_diff_set_for_per_stable_file_scope() {
        let spec = SpawnSpec::new(anchor_only_program(), EffectScope::PerStableFile);
        assert!(spec.needs_diff());
    }

    #[test]
    fn needs_diff_set_for_diff_placeholder_in_subtree_scope() {
        let spec = SpawnSpec::new(program_with(Placeholder::Created), EffectScope::SubtreeRoot);
        assert!(spec.needs_diff());
    }

    #[test]
    fn needs_diff_false_for_anchor_subtree_combo() {
        let spec = SpawnSpec::new(anchor_only_program(), EffectScope::SubtreeRoot);
        assert!(!spec.needs_diff());
    }

    /// A freshly built Sub has run nothing: `record_fired` is the history's only writer, so a fresh
    /// Sub never carries a slotmap slot's prior occupant's.
    #[test]
    fn fresh_sub_starts_unfired() {
        let sub = declared(ProfileId::default(), "build");
        let history = sub.fire_history().expect("spawn reaction carries history");
        assert!(history.last_fired_at.is_none(), "no fire timestamp");
        assert_eq!(history.fire_count, 0, "no cumulative fires");
    }

    /// `record_fired` accumulates per-pass counts into `fire_count` and stamps `last_fired_at` with
    /// the supplied instant.
    #[test]
    fn record_fired_bumps_count_and_stamps_last_fired() {
        let mut reg = SubRegistry::new();
        let profile = ProfileId::default();
        let sub = reg.insert(declared(profile, "build"));
        let t0 = Instant::now();
        reg.record_fired(sub, NonZeroU32::MIN, t0);
        let first_history = reg.get(sub).and_then(Sub::fire_history).expect("Sub alive");
        assert_eq!(first_history.fire_count, 1, "first fire bumps count by 1");
        assert_eq!(first_history.last_fired_at, Some(t0), "first fire stamps timestamp");

        // A PerStableFile-style aggregation: count=3 adds to the running total, timestamp advances.
        let t1 = t0 + Duration::from_millis(10);
        reg.record_fired(sub, NonZeroU32::new(3).expect("three"), t1);
        let second_history = reg.get(sub).and_then(Sub::fire_history).expect("Sub alive");
        assert_eq!(second_history.fire_count, 4, "second fire aggregates: 1 + 3 = 4");
        assert_eq!(second_history.last_fired_at, Some(t1), "timestamp advances");

        // Stale id is a silent no-op.
        let _ = reg.remove(sub).expect("removed");
        reg.record_fired(sub, NonZeroU32::MIN, t1); // would otherwise panic on missing entry
    }

    #[test]
    fn registry_at_groups_by_profile() {
        let mut reg = SubRegistry::new();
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
        let reg = SubRegistry::new();
        assert_eq!(reg.at(ProfileId::default()), []);
    }

    /// After a multi-insert/remove sequence, every key `iter()` yields re-looks-up via `get` to the
    /// same Sub, and `at(profile)` equals the live key set. The slotmap key is the sole identity
    /// authority (a `Sub` carries no `id`).
    #[test]
    fn registry_iter_keys_round_trip_through_get() {
        let mut reg = SubRegistry::new();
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
        assert_eq!(reg.len(), 2);
    }

    #[test]
    fn find_by_name_returns_some_for_match() {
        let mut reg = SubRegistry::new();
        let profile = ProfileId::default();
        let id = reg.insert(declared(profile, "build"));
        assert_eq!(reg.find_by_name("build"), Some(id));
    }

    #[test]
    fn find_by_name_returns_none_for_absent() {
        let reg = SubRegistry::new();
        assert!(reg.find_by_name("missing").is_none());
    }

    #[test]
    fn find_by_name_returns_none_after_remove() {
        let mut reg = SubRegistry::new();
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
        let mut reg = SubRegistry::new();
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

    /// `remove` drops a minted Sub's `by_name` entry just like a declared one's — and `by_profile`
    /// accounting is symmetric across the two.
    #[test]
    fn remove_clears_by_name_for_minted_sub() {
        let mut reg = SubRegistry::new();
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
        let mut reg = SubRegistry::new();
        let profile = ProfileId::default();
        let sub = reg.insert(declared(profile, "build"));

        let removed = reg.remove(sub);
        assert!(removed.is_some());
        assert!(reg.get(sub).is_none());
        assert_eq!(reg.at(profile), []);
        assert_eq!(reg.len(), 0);
    }

    /// The minted set follows the two edges: `insert` files a minted Sub under its template and
    /// `remove` takes it out; a template's removal hands back what it still minted — registered until
    /// its detach — and no entry outlives the Subs it holds.
    #[test]
    fn minted_set_follows_insert_and_remove_and_leaves_with_its_template() {
        let mut reg = SubRegistry::new();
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
        let mut reg = SubRegistry::new();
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

    /// Diff is plain data — pins the `Default` shape and the [`SubRegistryDiff::is_empty`] contract
    /// in one place. **Each** of the four buckets independently flips the predicate, so a future
    /// bucket addition that forgets to extend `is_empty` is caught here.
    #[test]
    fn sub_registry_diff_is_empty_per_bucket() {
        assert!(SubRegistryDiff::default().is_empty(), "default is empty");

        let request = || SubAttachRequest {
            name: "a".into(),
            target: SubAttachTarget::At(SubAttachAnchor::Path("/a".into())),
            scan: SubtreeScan::builder().build(),
            max_settle: Duration::from_hours(1),
            events: ClassSet::DEFAULT_SUBTREE_ROOT,
            parameters: params(anchor_only_program(), EffectScope::SubtreeRoot),
        };

        for (label, diff) in [
            ("added", SubRegistryDiff { added: vec![request()], ..Default::default() }),
            (
                "removed",
                SubRegistryDiff { removed: vec![CompactString::from("a")], ..Default::default() },
            ),
            (
                "modified_identity",
                SubRegistryDiff { modified_identity: vec![request()], ..Default::default() },
            ),
            (
                "modified_parameters",
                SubRegistryDiff { modified_parameters: vec![request()], ..Default::default() },
            ),
        ] {
            assert!(!diff.is_empty(), "populating `{label}` must flip is_empty to false");
        }
    }

    /// `SubRegistry::rebind` replaces the params and preserves the structural fields and the run
    /// history: a program swap changes *what runs*, not what ran.
    #[test]
    fn rebind_replaces_per_sub_fields_and_preserves_the_run_history() {
        let mut reg = SubRegistry::new();
        let profile = ProfileId::default();
        let sub = reg.insert(declared(profile, "build"));
        let fired_at = Instant::now();
        reg.record_fired(sub, NonZeroU32::new(7).expect("seven"), fired_at);

        let new_program = program_with(Placeholder::Created);
        let new_settle = SETTLE + SETTLE;
        let rebound = reg
            .rebind(
                sub,
                SubParameters {
                    settle: new_settle,
                    spawn: SpawnSpec::new(Arc::clone(&new_program), EffectScope::PerStableFile),
                },
            )
            .expect("a live Sub rebinds");

        let history = rebound.fire_history().expect("spawn reaction carries history");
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

    /// Stale `SubId` returns `None`. The dispatcher resolves through `find_by_name` in the same step
    /// as the rebind, so this surface is rarely hit in production; the engine wraps it in a
    /// `RebindUnknownSub` diagnostic when it does.
    #[test]
    fn rebind_returns_none_on_stale_sub_id() {
        let mut reg = SubRegistry::new();
        let profile = ProfileId::default();
        let sub = reg.insert(declared(profile, "build"));
        let _ = reg.remove(sub).expect("removed");
        let rebound = reg.rebind(sub, params(anchor_only_program(), EffectScope::SubtreeRoot));
        assert!(rebound.is_none(), "stale SubId yields None");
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
        let mut reg = SubRegistry::new();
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
        let mut reg = SubRegistry::new();
        let plain = reg.insert(declared(ProfileId::default(), "build"));
        assert!(!reg.narrate_once(plain, MintNarration::FanoutThreshold));
    }

    /// A stale id makes no line, quietly: the template died with its slotmap entry.
    #[test]
    fn narrate_once_makes_no_line_for_a_stale_id() {
        let mut reg = SubRegistry::new();
        let sub = reg.insert(template(ProfileId::default(), "disc"));
        let _ = reg.remove(sub).expect("removed");
        assert!(!reg.narrate_once(sub, MintNarration::FanoutThreshold));
    }

    /// A fresh template's miss is an enumeration; closing its enumeration makes every later miss an
    /// appearance, for good.
    #[test]
    fn close_enumeration_makes_a_miss_an_appearance_for_good() {
        let mut reg = SubRegistry::new();
        let sub = reg.insert(template(ProfileId::default(), "disc"));
        let miss = |reg: &SubRegistry| reg.get(sub).unwrap().mint_state().unwrap().miss();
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
        let mut reg = SubRegistry::new();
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

        let program = program_with(Placeholder::Created);
        let rebound = reg.rebind(
            disc,
            SubParameters {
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
        assert_eq!(
            reg.get(disc).and_then(Sub::mint_state).map(MintState::miss),
            Some(MintEntry::Appeared),
            "its state stands",
        );
        assert_eq!(
            reg.get(a).and_then(Sub::fire_history).map(|h| h.fire_count),
            Some(1),
            "a minted Sub's history stands",
        );
    }

    mod class_set {
        use super::super::ClassSet;
        use serde::Deserialize;
        use serde::de::value::{Error, SeqDeserializer};

        #[test]
        fn empty_is_default() {
            assert_eq!(ClassSet::default(), ClassSet::EMPTY);
            assert_eq!(ClassSet::EMPTY.bits(), 0);
            assert!(ClassSet::EMPTY.is_empty());
        }

        #[test]
        fn distinct_bit_positions() {
            // All four named values pairwise distinct: each occupies its own bit position (verifies
            // the constants haven't drifted).
            let all = [ClassSet::EMPTY, ClassSet::STRUCTURE, ClassSet::CONTENT, ClassSet::METADATA];
            for (first_index, first) in all.iter().enumerate() {
                for (second_index, second) in all.iter().enumerate() {
                    if first_index != second_index {
                        assert_ne!(first, second, "bit constants must be pairwise distinct");
                    }
                }
            }
        }

        #[test]
        fn or_combines_bits() {
            let set = ClassSet::STRUCTURE | ClassSet::CONTENT;
            assert!(set.intersects(ClassSet::STRUCTURE));
            assert!(set.intersects(ClassSet::CONTENT));
            assert!(!set.intersects(ClassSet::METADATA));
        }

        #[test]
        fn or_assign_combines_in_place() {
            let mut set = ClassSet::STRUCTURE;
            set |= ClassSet::CONTENT;
            assert_eq!(set, ClassSet::STRUCTURE | ClassSet::CONTENT);
        }

        #[test]
        fn and_intersects_bits() {
            let set = ClassSet::STRUCTURE | ClassSet::CONTENT;
            assert_eq!(set & ClassSet::STRUCTURE, ClassSet::STRUCTURE);
            assert_eq!(set & ClassSet::METADATA, ClassSet::EMPTY);
        }

        #[test]
        fn and_assign_intersects_in_place() {
            let mut set = ClassSet::STRUCTURE | ClassSet::CONTENT;
            set &= ClassSet::CONTENT | ClassSet::METADATA;
            assert_eq!(set, ClassSet::CONTENT);
        }

        #[test]
        fn contains_requires_full_membership() {
            let set = ClassSet::STRUCTURE | ClassSet::CONTENT;
            assert!(set.contains(ClassSet::STRUCTURE));
            assert!(set.contains(ClassSet::CONTENT));
            assert!(set.contains(ClassSet::STRUCTURE | ClassSet::CONTENT));
            assert!(!set.contains(ClassSet::METADATA));
            assert!(!set.contains(ClassSet::CONTENT | ClassSet::METADATA));
        }

        /// `contains(EMPTY)` returns `false` — guards against the bitflags footgun where
        /// `contains(EMPTY) == true` for every set.
        #[test]
        fn contains_empty_is_false() {
            assert!(!ClassSet::EMPTY.contains(ClassSet::EMPTY));
            assert!(!ClassSet::STRUCTURE.contains(ClassSet::EMPTY));
            let full = ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA;
            assert!(!full.contains(ClassSet::EMPTY));
        }

        #[test]
        fn intersects_empty_is_false() {
            assert!(!ClassSet::EMPTY.intersects(ClassSet::EMPTY));
            assert!(!ClassSet::EMPTY.intersects(ClassSet::STRUCTURE));
            assert!(!ClassSet::STRUCTURE.intersects(ClassSet::EMPTY));
        }

        #[test]
        fn intersects_overlap_is_true() {
            let set = ClassSet::STRUCTURE | ClassSet::CONTENT;
            assert!(set.intersects(ClassSet::STRUCTURE));
            assert!(set.intersects(ClassSet::STRUCTURE | ClassSet::METADATA));
            assert!(!set.intersects(ClassSet::METADATA));
        }

        /// A set debugs as the names of its classes, the way a log line shows an event's.
        #[test]
        fn a_set_debugs_as_its_classes_by_name() {
            assert_eq!(format!("{:?}", ClassSet::EMPTY), "ClassSet(EMPTY)");
            assert_eq!(format!("{:?}", ClassSet::CONTENT), "ClassSet(CONTENT)");
            let all = ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA;
            assert_eq!(format!("{all:?}"), "ClassSet(STRUCTURE | CONTENT | METADATA)");
        }

        #[test]
        fn bits_round_trip_through_or() {
            // Each case pairs a `ClassSet` with an *independently spelled* bitmask. Asserting the
            // exact `u8` (not popcount) catches a bit-position swap in the constants or `BitOr` —
            // an equal-popcount pair such as 0b011 / 0b101 would hide it.
            let cases: [(ClassSet, u8); 8] = [
                (ClassSet::EMPTY, 0b000),
                (ClassSet::STRUCTURE, 0b001),
                (ClassSet::CONTENT, 0b010),
                (ClassSet::METADATA, 0b100),
                (ClassSet::STRUCTURE | ClassSet::CONTENT, 0b011),
                (ClassSet::CONTENT | ClassSet::METADATA, 0b110),
                (ClassSet::STRUCTURE | ClassSet::METADATA, 0b101),
                (ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA, 0b111),
            ];
            for (set, expected) in cases {
                assert_eq!(set.bits(), expected, "{set:?} must encode as {expected:#05b}");
            }
        }

        /// A mask reads back from the words it writes, and a list it never writes is refused: the
        /// classes out of their order, one twice, a word of no class, a change's word.
        #[test]
        fn a_mask_off_its_canonical_form_is_refused() {
            let read = |words: &[&str]| -> Result<ClassSet, Error> {
                ClassSet::deserialize(SeqDeserializer::new(words.iter().copied()))
            };
            let all = ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA;
            assert_eq!(read(&all.words().collect::<Vec<_>>()), Ok(all));
            for words in [
                ["content", "structure"].as_slice(),
                &["content", "content"],
                &["contents"],
                &["content_changed"],
            ] {
                assert!(read(words).is_err(), "{words:?} admitted");
            }
        }

        /// Pinned defaults — drift here is a user-facing semantic change.
        #[test]
        fn defaults_pin_expected_classes() {
            assert_eq!(
                ClassSet::DEFAULT_SUBTREE_ROOT,
                ClassSet::STRUCTURE | ClassSet::CONTENT,
                "subtree-root default must include STRUCTURE+CONTENT \
                 (CONTENT drives the per-file FDs that surface in-place edits)"
            );
            assert_eq!(
                ClassSet::DEFAULT_PER_FILE,
                ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA,
                "per-stable-file default must include STRUCTURE+CONTENT+METADATA \
                 (STRUCTURE hears a file arrive)"
            );
        }
    }
}
