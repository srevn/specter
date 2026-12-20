//! Pure resolver — turns the substitution-domain projection on [`Effect`] plus one stage's
//! [`ExecAction`] into the [`StageSpec`] its spawner runs: the program, its arguments and the
//! standard `SPECTER_*` env-var set.
//!
//! Lives next to the actuator because resolution runs immediately before `spawner.spawn` — an Effect
//! waits in its watch's slot until its turn, so resolving at submit time would hold its bytes the
//! whole wait; resolving at spawn time preserves "render late" as the architectural invariant.
//!
//! Pure data work — no `std::env`, no `std::process`, no I/O.
//!
//! # The `(Effect, ExecAction)` split
//!
//! Per-Effect-stable values live on [`Effect`]; the per-stage argv template lives on [`ExecAction`].
//! The caller resolves each stage of the op at `effect.program.ops()[cursor]` in turn.
//!
//! # The paths a command is told
//!
//! `${specter.path}`, `${specter.anchor}` and `${specter.parent}` are absolute, the first
//! [`Effect::target_path`]. An entry — a per-file Effect's file, each list's, the diff file's — is
//! said by its path from the directory the command runs in ([`render_relative`]).
//!
//! # `SPECTER_DIFF_PATH` slots in alphabetically
//!
//! The pool materialises the diff temp file at plan start (its path depends on the actuator process's
//! pid, so it can't be derived purely) and passes the resulting `&Path` to [`resolve_stage`] as
//! `diff_path`. The resolver inserts `SPECTER_DIFF_PATH` at its alphabetical position in the env
//! vec rather than relying on the caller to append after the fact. The env-order golden test
//! (`tests::env_order_is_alphabetical`) is then a guarantee about the bytes the spawned child sees,
//! not just a property of the resolver's standalone output.
//!
//! # Argv substitution semantics
//!
//! Each [`ArgTemplate`] in `ExecAction.argv` produces one or more argv slots. The walk is single-pass
//! with a prefix accumulator:
//!
//! - **Literals** and **single-value placeholders** (`${specter.path}`, `${specter.relative}`,
//!   `${specter.anchor}`, `${specter.watch}`, `${specter.parent}`, `${specter.time}`) append to the
//!   prefix.
//! - **Multi-value placeholders** (`${specter.created}`, `${specter.deleted}`, `${specter.modified}`,
//!   `${specter.renamed_from}`, `${specter.renamed_to}`, `${specter.excluded}`) emit one argv slot
//!   per source entry, each prefixed by the accumulated prefix; then the accumulator resets to empty.
//!   The first five source from `Diff`; `${specter.excluded}` sources from `effect.exclude`.
//! - At end-of-template: if anything was ever emitted from a multi-value, any remaining accumulator
//!   becomes a standalone trailing slot. If nothing was emitted (no multi-value found), the
//!   single-slot prefix is the one slot for this template.
//! - An [`ArgTemplate`] containing a multi-value placeholder that yields zero entries (empty diff
//!   list, `diff = None`, or empty exclude list) produces zero argv slots — there's no value to emit,
//!   and dropping the surrounding prefix is the principle-of-least-surprise (`["fmt",
//!   "${specter.created}"]` with no created entries is just `["fmt"]`).
//!
//! Two multi-value placeholders within one template (exotic; e.g. `["mv
//! ${specter.renamed_from} ${specter.renamed_to}"]` as one quoted arg) expand **independently** —
//! no parallel zip. Users wanting per-pair semantics use `EffectScope::PerStableFile`.
//!
//! # Env catalog
//!
//! Every multi-value placeholder has an env-var counterpart whose value is the same source list
//! joined by `\n` (no trailing newline). Empty list (or absent diff) renders as the empty string —
//! unlike the argv path, which drops the surrounding slot. Always-emit avoids `set -u` surprises
//! and lets shell scripts iterate uniformly with `while IFS= read -r ...`. The mapping is:
//!
//! | Placeholder              | Env var                |
//! |--------------------------|------------------------|
//! | `${specter.created}`     | `SPECTER_CREATED`      |
//! | `${specter.deleted}`     | `SPECTER_DELETED`      |
//! | `${specter.modified}`    | `SPECTER_MODIFIED`     |
//! | `${specter.renamed_from}`| `SPECTER_RENAMED_FROM` |
//! | `${specter.renamed_to}`  | `SPECTER_RENAMED_TO`   |
//! | `${specter.excluded}`    | `SPECTER_EXCLUDED`     |
//!
//! The env-side surface carries paths alone — inodes and rename pairing live in the line-oriented
//! `SPECTER_DIFF_PATH` temp file.
//!
//! Segments carrying `\n` corrupt the newline-joined value — see [`crate::temp`]'s module-level note
//! on embedded delimiters.
//!
//! # Single-pass multi-value dispatch
//!
//! Both surfaces — argv prefix-tiling and env newline-joining — funnel through
//! [`for_each_multivalue`], which iterates a placeholder's source list once and yields each value
//! as `&str` via callback. The argv consumer ([`substitute_one`]) tiles a clone of the accumulated
//! prefix per emitted value; the env consumer ([`env_multivalue`]) newline-joins into one owned
//! `String`. The `Placeholder → source list` mapping has one definition — argv and env can't drift.
//!
//! # Single rendering pass per resolve
//!
//! Each single value both surfaces print is rendered once, at the top of [`resolve_stage`], into
//! [`DerivedValues`], which `substitute_argv` and `build_env` each read: a placeholder and its
//! `SPECTER_*` twin cannot print different bytes.

use crate::env::EnvSnapshot;
use crate::spawner::{EnvVar, StageSpec};
use compact_str::CompactString;
use jiff::Timestamp;
use specter_core::{
    ArgPart, ArgTemplate, Effect, EffectTarget, EntryPath, ExecAction, Placeholder, ResourceKind,
};
use std::borrow::Cow;
use std::path::Path;
use std::time::SystemTime;

/// A stage the resolver cannot render into a command, refused before any process of its step is
/// spawned. The pool fails the step as `SpawnFailureCause::Resolver` — "argv could not be rendered",
/// beside `SpawnFailureCause::OsSpawn`'s "binary could not be exec'd" — so its outcome is
/// `Failed(Termination::Internal)`, routed on the op's `on_failed` edge like any failure.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) enum ResolveError {
    /// `${env.<NAME>}` references an unset env var with no default literal. The captured snapshot
    /// returned `None` and the template carries `default: None`. Strict mode: a misconfigured TOML
    /// must not silently render the empty string — operators opt into lenient explicitly with
    /// `${env.NAME:-}` (empty default) or `${env.NAME:-fallback}` (literal default).
    UnsetEnvVar { name: CompactString },
    /// Every argv slot rendered to nothing — a multi-value placeholder alone in its slot over an
    /// empty list (`exec = ["${specter.created}"]` on a fire that created nothing) — so there is no
    /// program to run.
    EmptyArgv,
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsetEnvVar { name } => {
                write!(f, "env var `{name}` is unset and the placeholder has no `:-` default")
            }
            Self::EmptyArgv => f.write_str("argv rendered no slot, so there is no program to run"),
        }
    }
}

impl std::error::Error for ResolveError {}

/// What [`resolve_stage`] derives from its Effect once, for [`substitute_argv`] and [`build_env`]:
/// each single value the two print, and the base each list's entry is said under. A path's value
/// borrows where its source holds it whole, on the UTF-8 fast path — the anchor's path, the target's
/// where that is the anchor, a per-file Effect's file said as stored — and owns a path it joins.
struct DerivedValues<'a> {
    /// `${specter.path}` / `SPECTER_PATH`.
    path_lossy: Cow<'a, str>,
    /// `${specter.relative}` / `SPECTER_RELATIVE_PATH`: a per-file Effect's file as its command is
    /// told it ([`render_relative`]), empty for a subtree Effect.
    relative_lossy: Cow<'a, str>,
    /// `${specter.anchor}` / `SPECTER_ANCHOR`.
    anchor_lossy: Cow<'a, str>,
    /// `${specter.parent}` / `SPECTER_PARENT`. Empty when `target_path.parent()` is `None` (Subtree
    /// scope at filesystem root).
    parent_lossy: Cow<'a, str>,
    /// `${specter.time}` / `SPECTER_TIME` — RFC 3339 second-precision.
    time_str: String,
    /// The anchor's path from the directory the command runs in ([`resolve_cwd`]).
    base: Option<&'a Path>,
}

/// Resolve one stage's [`ExecAction`] against its owning [`Effect`] into the [`StageSpec`] its
/// spawner runs, or refuse it ([`ResolveError`]). See module docs.
///
/// `now` is sampled once per step, immediately before its spawn, and reused for the `${specter.time}`
/// argv slot AND the `SPECTER_TIME` env value — every stage of a step agrees on the wall-clock
/// instant immediately before the kernel runs the user's command. Tests inject a deterministic `now`;
/// production sources `SystemTime::now()`.
///
/// `diff_path` is the absolute path of the actuator-materialised diff temp file when the Effect
/// carries a [`specter_core::Diff`] AND the file write succeeded; otherwise `None`. The resolver
/// emits `SPECTER_DIFF_PATH` in alphabetical position iff this is `Some`, keeping env order total
/// across the spawn-time set the child observes.
pub(crate) fn resolve_stage<'a>(
    effect: &'a Effect, stage: &ExecAction, now: SystemTime, diff_path: Option<&'a Path>,
    env_snapshot: &EnvSnapshot,
) -> Result<StageSpec<'a>, ResolveError> {
    // The `path_lossy` / `parent_lossy` pair is rendered together so the input `Cow<'a, Path>`'s
    // borrow arm dispatches once — see [`render_target_paths`].
    let (path_lossy, parent_lossy) = render_target_paths(effect.target_path());
    let (_, base) = resolve_cwd(effect);
    let derived = DerivedValues {
        path_lossy,
        relative_lossy: effect.file().map_or(Cow::Borrowed(""), |file| render_relative(file, base)),
        anchor_lossy: effect.anchor_path.to_string_lossy(),
        parent_lossy,
        time_str: format_now(now),
        base,
    };

    let mut argv = substitute_argv(stage, effect, &derived, env_snapshot)?.into_iter();
    let program = argv.next().ok_or(ResolveError::EmptyArgv)?;
    // `build_env` consumes `derived` — each field moves into the env vec instead of being cloned at
    // the per-key push site.
    Ok(StageSpec { program, args: argv.collect(), env: build_env(effect, derived, diff_path) })
}

/// Render `target_path` and its parent as a `(path_lossy, parent_lossy)` pair of UTF-8-lossy `Cow<'a,
/// str>`s, preserving the input `Cow`'s borrow discipline.
///
/// - **`Cow::Borrowed`** (the target is the anchor, borrowed from `effect.anchor_path`): both
///   projections borrow with lifetime `'a` on the UTF-8 fast path (Unix paths are UTF-8 in practice),
///   so `SPECTER_PATH` and `SPECTER_PARENT` cost zero allocations.
/// - **`Cow::Owned`** (a per-file Effect's file below the anchor — `target_path` is the joined
///   `PathBuf` living only on the resolve stack): both projections allocate. `path_lossy` consumes
///   the `PathBuf` via `OsString::into_string()`, which transmutes the underlying `Vec<u8>` into a
///   `String` on valid UTF-8 (strictly cheaper than `.to_string_lossy().into_owned()`, which always
///   copies); `parent_lossy` falls through `to_string_lossy().into_owned()` on the parent slice
///   because the `PathBuf` itself is still needed for the path-side consume that follows.
///
/// Returning both projections from one match keeps the borrow analysis linear: the borrowed arm
/// yields the borrow once for both keys, so a future caller cannot split the arm across two helper
/// invocations and re-walk the same `Path` twice.
fn render_target_paths(target_path: Cow<'_, Path>) -> (Cow<'_, str>, Cow<'_, str>) {
    match target_path {
        Cow::Borrowed(path) => {
            (path.to_string_lossy(), path.parent().map_or(Cow::Borrowed(""), Path::to_string_lossy))
        }
        Cow::Owned(path) => {
            // Compute `parent_lossy` while `path` is still owned here — the closure copies the
            // slice's bytes into a fresh `String`, so once `map_or_else` returns, no borrow of `path`
            // remains and the consume below is unencumbered.
            let parent_lossy = path.parent().map_or_else(
                || Cow::Owned(String::new()),
                |p| Cow::Owned(p.to_string_lossy().into_owned()),
            );
            // Consume `path` for the path side. On valid UTF-8, `OsString::into_string()` reuses
            // the underlying `Vec<u8>` as the `String`'s buffer — zero additional allocation past
            // the `PathBuf` the caller already paid for. On non-UTF-8 we fall back to lossy-copy
            // with replacement chars.
            let path_lossy = match path.into_os_string().into_string() {
                Ok(s) => Cow::Owned(s),
                Err(os) => Cow::Owned(os.to_string_lossy().into_owned()),
            };
            (path_lossy, parent_lossy)
        }
    }
}

/// Where `effect`'s command runs, and its anchor's path from there: a directory anchor's command
/// runs in the anchor, which is no path from itself; a watched file's, in the directory that holds
/// it, from where the anchor is the file's name. `Command::current_dir` takes a directory alone.
///
/// The anchor's kind is read here alone, so the directory, the path an entry is said by
/// ([`render_relative`]) and the event kind cannot part. No Effect's is [`ResourceKind::Unknown`]:
/// a watch fires on an anchor it holds as a file or a directory, and the arm panics.
#[must_use]
pub(crate) fn resolve_cwd(effect: &Effect) -> (&Path, Option<&Path>) {
    let anchor_path: &Path = &effect.anchor_path;
    match effect.anchor_kind {
        ResourceKind::Dir => (anchor_path, None),
        ResourceKind::File => match (anchor_path.parent(), anchor_path.file_name()) {
            (Some(dir), Some(name)) if !dir.as_os_str().is_empty() => (dir, Some(Path::new(name))),
            // No anchor's path is relative, nor is `/` a file: were one, its command would be spawned
            // in the file itself, and fail there.
            _ => (anchor_path, None),
        },
        ResourceKind::Unknown => unreachable!("an Effect's anchor is a file or a directory"),
    }
}

/// `relative`, an entry under an Effect's anchor, as its command is told it: its path from the
/// directory the command runs in, never empty. `base` is the anchor's path from there
/// ([`resolve_cwd`]).
pub(crate) fn render_relative<'a>(relative: &'a EntryPath, base: Option<&'a Path>) -> Cow<'a, str> {
    match base {
        // The anchor's own entry, the directory itself: a directory that replaced a file lists the
        // file as deleted.
        None if relative.is_base() => Cow::Borrowed("."),
        None => Cow::Borrowed(relative.as_str()),
        // A watched file's own entry is its name; an entry below it is one a directory it replaced
        // held.
        Some(base) => match relative.under(base) {
            Cow::Borrowed(path) => path.to_string_lossy(),
            Cow::Owned(path) => match path.into_os_string().into_string() {
                Ok(path) => Cow::Owned(path),
                Err(path) => Cow::Owned(path.to_string_lossy().into_owned()),
            },
        },
    }
}

/// Initial capacity for the resolver's per-resolve scratch buffer ([`substitute_argv`]). Sized for
/// "typical short argv slot" — long enough that most slots accumulate in-place without growth, small
/// enough that the per-resolve baseline isn't wasteful. Slots longer than this grow scratch's
/// allocation once; the grown capacity persists across subsequent slot renders within the same
/// resolve.
const SUBSTITUTE_SCRATCH_CAPACITY: usize = 64;

/// Substitute placeholders into argv slots for one step.
///
/// Threads a single [`String`] scratch buffer through [`substitute_one`]. The buffer's allocation
/// is reused across slot renders within this call: short slots accumulate without growth, and the
/// slot pushed to `out` is a `clone` of scratch's current content (exact-size allocation, no
/// over-reserved trailing capacity).
fn substitute_argv(
    exec: &ExecAction, effect: &Effect, derived: &DerivedValues<'_>, env_snapshot: &EnvSnapshot,
) -> Result<Vec<String>, ResolveError> {
    let template = exec.argv();
    let mut argv = Vec::with_capacity(template.len());
    let mut scratch = String::with_capacity(SUBSTITUTE_SCRATCH_CAPACITY);
    for arg in template {
        substitute_one(arg, effect, derived, env_snapshot, &mut argv, &mut scratch)?;
    }
    Ok(argv)
}

/// Render one [`ArgTemplate`] into zero or more argv slots, appending to `argv`. Returns `Err` on
/// the first [`ArgPart::EnvVar`] that resolves to neither a snapshot entry nor a `:-` default literal
/// — short-circuits to the caller, which fails the plan with `EffectOutcome::Failed`.
///
/// `scratch` is a caller-owned [`String`] reused across calls. Cleared at the top; built up via
/// `push_str`; cloned (not moved) into `argv` at slot emission so the buffer's allocation survives
/// for the next call. The multi-value arm allocates a fresh slot per emitted entry — the shared
/// scratch prefix and the per-entry suffix are sized exactly so no growth pass is needed.
fn substitute_one(
    arg: &ArgTemplate, effect: &Effect, derived: &DerivedValues<'_>, env_snapshot: &EnvSnapshot,
    argv: &mut Vec<String>, scratch: &mut String,
) -> Result<(), ResolveError> {
    scratch.clear();
    let mut emitted_any = false;
    for part in arg.parts() {
        match part {
            ArgPart::Literal(s) => scratch.push_str(s),
            ArgPart::Placeholder(placeholder) => match placeholder {
                Placeholder::Path => scratch.push_str(&derived.path_lossy),
                Placeholder::Relative => scratch.push_str(&derived.relative_lossy),
                Placeholder::Anchor => scratch.push_str(&derived.anchor_lossy),
                Placeholder::Watch => scratch.push_str(&effect.watch_name),
                Placeholder::Parent => scratch.push_str(&derived.parent_lossy),
                Placeholder::Time => scratch.push_str(&derived.time_str),
                Placeholder::Created
                | Placeholder::Deleted
                | Placeholder::Modified
                | Placeholder::RenamedFrom
                | Placeholder::RenamedTo
                | Placeholder::Excluded => {
                    // Exact-size allocation per emitted entry. The scratch prefix is the accumulated
                    // literal+single-value content up to this point; `suffix` is the per-entry
                    // suffix. Sizing precisely here is one alloc per emitted slot, no growth.
                    for_each_multivalue(*placeholder, effect, derived.base, |suffix| {
                        let mut slot = String::with_capacity(scratch.len() + suffix.len());
                        slot.push_str(scratch);
                        slot.push_str(suffix);
                        argv.push(slot);
                        emitted_any = true;
                    });
                    scratch.clear();
                }
            },
            ArgPart::EnvVar { name, default } => {
                // Single-value substitution: append to `scratch`, identical to `Literal` /
                // single-value placeholder semantics. The lexer's grammar guarantees `name` is a
                // byte-identical match candidate against the snapshot's `BTreeMap` keys.
                let Some(value) = env_snapshot.get(name).or(default.as_deref()) else {
                    return Err(ResolveError::UnsetEnvVar { name: name.clone() });
                };
                scratch.push_str(value);
            }
        }
    }
    // If a multi-value placeholder emitted at least one slot, a non-empty trailing scratch becomes
    // its own standalone slot. Otherwise the scratch is the single slot for this ArgTemplate. The
    // clone keeps scratch's capacity alive for the next ArgTemplate.
    if emitted_any {
        if !scratch.is_empty() {
            argv.push(scratch.clone());
        }
    } else if has_multivalue(arg) {
        // A multi-value placeholder consumed but yielded zero entries: drop the entire ArgTemplate
        // (zero argv slots). Empty-diff / empty-exclude case.
    } else {
        argv.push(scratch.clone());
    }
    Ok(())
}

fn has_multivalue(arg: &ArgTemplate) -> bool {
    arg.parts().iter().any(ArgPart::is_multivalue)
}

/// Walk a multi-value placeholder's source list, yielding each value as `&str` via `emit`: each
/// pattern of `effect.exclude` (Excluded), or each entry of the Effect's diff (the five diff-derived
/// variants) as its command is told it under `base` ([`render_relative`]). An Effect without a diff
/// lists nothing from it. A value is borrowed in place but for an entry below a watched file.
///
/// The single-value arms (`Path`, `Relative`, `Anchor`, `Watch`, `Parent`, `Time`) are unreachable
/// by caller contract — argv routes only the six multi-value variants here, env's [`env_multivalue`]
/// likewise. The empty fallback satisfies Rust's exhaustiveness.
///
/// Argv ([`substitute_one`]) tiles a clone of the accumulated prefix per emitted value; env
/// ([`env_multivalue`]) newline-joins into one owned `String`. Both surfaces share this dispatch —
/// argv and env can't drift on the `Placeholder → source list` mapping.
fn for_each_multivalue(
    placeholder: Placeholder, effect: &Effect, base: Option<&Path>, mut emit: impl FnMut(&str),
) {
    match (placeholder, effect.diff()) {
        (Placeholder::Excluded, _) => {
            for glob in effect.exclude.iter() {
                emit(glob.source());
            }
        }
        (Placeholder::Created, Some(diff)) => {
            for entry in &diff.created {
                emit(&render_relative(&entry.relative, base));
            }
        }
        (Placeholder::Deleted, Some(diff)) => {
            for entry in &diff.deleted {
                emit(&render_relative(&entry.relative, base));
            }
        }
        (Placeholder::Modified, Some(diff)) => {
            for entry in &diff.modified {
                emit(&render_relative(&entry.relative, base));
            }
        }
        (Placeholder::RenamedFrom, Some(diff)) => {
            for rename in &diff.renamed {
                emit(&render_relative(&rename.from.relative, base));
            }
        }
        (Placeholder::RenamedTo, Some(diff)) => {
            for rename in &diff.renamed {
                emit(&render_relative(&rename.to.relative, base));
            }
        }
        (
            Placeholder::Created
            | Placeholder::Deleted
            | Placeholder::Modified
            | Placeholder::RenamedFrom
            | Placeholder::RenamedTo,
            None,
        )
        | (
            Placeholder::Path
            | Placeholder::Relative
            | Placeholder::Anchor
            | Placeholder::Watch
            | Placeholder::Parent
            | Placeholder::Time,
            _,
        ) => {}
    }
}

/// Newline-joined render of a multi-value placeholder's source list under `base`, no trailing
/// newline. An empty list (or an absent diff) short-circuits to `Cow::Borrowed("")`, one fewer
/// `String::new()` allocation per resolve in the common path where the program doesn't reference
/// diff-derived placeholders (five empty multi-value categories collapse to five borrowed empty
/// strings). Non-empty lists allocate one `String` and emit `Cow::Owned`.
///
/// Returns `Cow<'static, str>` because neither arm borrows from the caller's inputs: the empty arm
/// is `&'static str` and the non-empty arm is fully owned. The surrounding [`EnvVar<'a>`] field
/// coerces via the standard `'static: 'a` covariance.
fn env_multivalue(
    placeholder: Placeholder, effect: &Effect, base: Option<&Path>,
) -> Cow<'static, str> {
    let mut out: Option<String> = None;
    for_each_multivalue(placeholder, effect, base, |value| match &mut out {
        Some(joined) => {
            joined.push('\n');
            joined.push_str(value);
        }
        None => out = Some(value.to_owned()),
    });
    out.map_or(Cow::Borrowed(""), Cow::Owned)
}

/// Render `now` as RFC 3339 UTC second-precision (`2026-05-10T12:34:56Z`), total over `SystemTime`.
///
/// A pre-epoch reading clamps to the Unix epoch: a Unix wall clock before 1970 is a wedged clock,
/// not a time worth rendering, and years below 0000 have no RFC 3339 form at all. A reading past
/// [`Timestamp::MAX`] (late 9999) clamps to it — nothing later is representable. Production
/// `SystemTime::now()` hits neither edge on a sane host, but a hostile clock or a test fixture can
/// construct either, and the spawn path must not fail on one. The clamp emits a `tracing::warn!` at
/// the moment it fires so a wedged clock surfaces in the operator's journal instead of silently
/// rendering the clamped value for every spawn.
fn format_now(now: SystemTime) -> String {
    let timestamp = match Timestamp::try_from(now) {
        Ok(timestamp) if timestamp >= Timestamp::UNIX_EPOCH => timestamp,
        _ => {
            let clamped =
                if now < SystemTime::UNIX_EPOCH { Timestamp::UNIX_EPOCH } else { Timestamp::MAX };
            tracing::warn!(
                ?now,
                %clamped,
                "system clock outside the renderable range; clamping SPECTER_TIME",
            );
            clamped
        }
    };
    format!("{timestamp:.0}")
}

/// Unconditional `SPECTER_*` key count emitted by [`build_env`] — every key landing alphabetically
/// except the optional `SPECTER_DIFF_PATH`, which adds one when present. Used to pre-size the env
/// [`Vec`]; the env-order golden tests (`tests::env_order_is_alphabetical` and
/// `tests::env_order_with_diff_path_is_alphabetical`) pin the actual keys, so this constant is a
/// sizing hint, not a contract — drifting it from the push count would silently trigger one `Vec`
/// resize per resolve but not break correctness. Bump when adding or removing an unconditional
/// `env.push(EnvVar { … })` site below.
const SPECTER_ENV_BASE_COUNT: usize = 15;

/// Build the standard `SPECTER_*` env-var set. Keys land in alphabetical order by name — pinned by
/// `tests::env_order_is_alphabetical`.
///
/// `SPECTER_DIFF_PATH` slots into its alphabetical position when `diff_path` is `Some`; absent when
/// `None`. The env order is total across both cases — the spawned child observes alphabetical keys
/// regardless of whether a diff is present. Order is fixed for golden-test stability and operator
/// predictability (e.g., `env | sort` matches positional `getenv` reads).
///
/// Each of `derived`'s values ([`DerivedValues`]) moves into the env vec at its `SPECTER_*` push
/// site, so this function and [`substitute_argv`] emit identical bytes for the corresponding
/// placeholders.
///
/// Values are `Cow<'a, str>` so the resolver borrows whenever the byte sequence already lives
/// somewhere stable across the resolve call — `watch_name`, the `diff_path` argument, the static
/// `event_kind` / `SPECTER_FORCED` literals, the empty-multivalue short-circuit, and `derived`'s
/// values where they borrow. Owned strings are emitted only when synthesising bytes that did not
/// previously exist (`SPECTER_CORRELATION`'s decimal render, populated multi-value joins,
/// `SPECTER_TIME`'s RFC 3339 string), or where `derived`'s values own. Keys are always `&'static
/// str`.
fn build_env<'a>(
    effect: &'a Effect, derived: DerivedValues<'a>, diff_path: Option<&'a Path>,
) -> Vec<EnvVar<'a>> {
    let DerivedValues { path_lossy, relative_lossy, anchor_lossy, parent_lossy, time_str, base } =
        derived;
    // What `SPECTER_PATH` names: a subtree Effect's anchor, a file where its command runs in the
    // directory that holds it; a per-file Effect's file.
    let event_kind: &'static str = match (&effect.target, base) {
        (EffectTarget::Subtree { .. }, None) => "dir-subtree",
        (EffectTarget::Subtree { .. }, Some(_)) | (EffectTarget::PerFile { .. }, _) => "file",
    };
    let capacity = SPECTER_ENV_BASE_COUNT + usize::from(diff_path.is_some());
    let mut env: Vec<EnvVar<'a>> = Vec::with_capacity(capacity);
    env.push(EnvVar { key: "SPECTER_ANCHOR", value: anchor_lossy });
    env.push(EnvVar {
        key: "SPECTER_CORRELATION",
        value: Cow::Owned(effect.correlation.as_u64().to_string()),
    });
    env.push(EnvVar {
        key: "SPECTER_CREATED",
        value: env_multivalue(Placeholder::Created, effect, base),
    });
    env.push(EnvVar {
        key: "SPECTER_DELETED",
        value: env_multivalue(Placeholder::Deleted, effect, base),
    });
    if let Some(path) = diff_path {
        env.push(EnvVar { key: "SPECTER_DIFF_PATH", value: path.to_string_lossy() });
    }
    env.push(EnvVar { key: "SPECTER_EVENT_KIND", value: Cow::Borrowed(event_kind) });
    env.push(EnvVar {
        key: "SPECTER_EXCLUDED",
        value: env_multivalue(Placeholder::Excluded, effect, base),
    });
    env.push(EnvVar {
        key: "SPECTER_FORCED",
        value: Cow::Borrowed(if effect.forced { "1" } else { "0" }),
    });
    env.push(EnvVar {
        key: "SPECTER_MODIFIED",
        value: env_multivalue(Placeholder::Modified, effect, base),
    });
    env.push(EnvVar { key: "SPECTER_PARENT", value: parent_lossy });
    env.push(EnvVar { key: "SPECTER_PATH", value: path_lossy });
    env.push(EnvVar { key: "SPECTER_RELATIVE_PATH", value: relative_lossy });
    env.push(EnvVar {
        key: "SPECTER_RENAMED_FROM",
        value: env_multivalue(Placeholder::RenamedFrom, effect, base),
    });
    env.push(EnvVar {
        key: "SPECTER_RENAMED_TO",
        value: env_multivalue(Placeholder::RenamedTo, effect, base),
    });
    env.push(EnvVar { key: "SPECTER_TIME", value: Cow::Owned(time_str) });
    env.push(EnvVar { key: "SPECTER_WATCH", value: Cow::Borrowed(&effect.watch_name) });
    env
}

#[cfg(test)]
mod tests {
    //! Sibling unit tests for [`super::resolve_stage`]. Pure data work — all fixtures are inline;
    //! no I/O.

    use crate::env::EnvSnapshot;
    use crate::spawner::StageSpec;
    use compact_str::CompactString;
    use smallvec::smallvec;
    use specter_core::program::SpawnBody;
    use specter_core::testkit::{effect, entry_path, single_exec_program};
    use specter_core::{
        ArgPart, ArgTemplate, CorrelationId, Diff, Effect, EffectScope, EffectTarget, EntryKind,
        EntryRef, ExecAction, FsIdentity, GlobPattern, Placeholder, Rename, ResourceKind,
    };
    use std::borrow::Cow;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    /// An env snapshot that holds no variable: every `${env.<NAME>}` reads as unset.
    fn empty_env() -> EnvSnapshot {
        EnvSnapshot::from_vars_os([])
    }

    /// Convenience wrapper for tests that don't exercise `${specter.time}` / `SPECTER_TIME` rendering
    /// — pins `now` to the Unix epoch, omits the diff tmp file, and uses an empty env snapshot.
    /// Time-sensitive tests call [`super::resolve_stage`] directly with the instant they want;
    /// diff-tmp-aware tests pass `diff_path: Some(_)` directly; env-aware tests build a fresh
    /// snapshot inline.
    fn resolve(effect: &Effect) -> StageSpec<'_> {
        super::resolve_stage(effect, exec_of(effect), SystemTime::UNIX_EPOCH, None, &empty_env())
            .expect("test fixtures render a program and set every env var they read")
    }

    /// The argv a child of `spec` sees: its program, then its arguments.
    fn argv(spec: &StageSpec<'_>) -> Vec<String> {
        std::iter::once(&spec.program).chain(&spec.args).cloned().collect()
    }

    /// Borrow the single [`ExecAction`] inside an [`Effect`]'s program. Tests build effects with
    /// exactly one `SpawnBody::Exec` op; this is a fixture-side accessor, not a production API.
    fn exec_of(effect: &Effect) -> &ExecAction {
        match &effect.program.ops()[0].body() {
            SpawnBody::Exec(exec) => exec,
            SpawnBody::Pipe(_) => panic!("test fixtures use only Exec body"),
        }
    }

    /// The resolver derives `target_path` from the anchor and, for a per-file Effect, its file at
    /// spawn time. Tests pass the anchor and the file's path; the helper does no extra dispatch.
    ///
    /// `scope` selects the `EffectTarget` shape (Subtree ⇒ no per-file relative path, `PerStableFile`
    /// ⇒ per-file relative path); on the directory anchor it builds, the shape decides
    /// `SPECTER_EVENT_KIND`.
    fn make_effect(
        watch_name: &str, scope: EffectScope, argv: Vec<ArgTemplate>, anchor_path: &Path,
        relative: &str, forced: bool, correlation: CorrelationId, diff: Option<Arc<Diff>>,
    ) -> Effect {
        let target = match scope {
            EffectScope::SubtreeRoot => EffectTarget::Subtree { diff },
            EffectScope::PerStableFile => EffectTarget::PerFile {
                relative: entry_path(relative),
                // PerFile diff is mandatory. Callers that passed `None` did not reference a
                // diff-derived placeholder, which an empty `Diff::default()` renders as no diff
                // would.
                diff: diff.unwrap_or_default(),
            },
        };
        Effect {
            correlation,
            forced,
            watch_name: Arc::from(watch_name),
            program: single_exec_program(argv, Duration::MAX),
            anchor_path: Arc::from(anchor_path),
            target,
            ..effect()
        }
    }

    fn literal(text: &str) -> ArgPart {
        ArgPart::literal(text)
    }
    fn placeholder(placeholder: Placeholder) -> ArgPart {
        ArgPart::Placeholder(placeholder)
    }
    fn arg(parts: Vec<ArgPart>) -> ArgTemplate {
        ArgTemplate::new(parts)
    }

    fn entry_ref(relative: &str, inode: u64) -> EntryRef {
        EntryRef {
            relative: entry_path(relative),
            kind: EntryKind::File,
            fs_id: FsIdentity::synthetic(inode, 0),
        }
    }

    // ---------- argv substitution ----------

    #[test]
    fn resolve_simple_literal_passes_through() {
        let effect = make_effect(
            "build",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("make")])],
            Path::new("/proj"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        assert_eq!(argv(&resolve(&effect)), vec!["make".to_string()]);
    }

    #[test]
    fn resolve_with_path_placeholder() {
        let effect = make_effect(
            "fmt",
            EffectScope::PerStableFile,
            vec![arg(vec![literal("fmt")]), arg(vec![placeholder(Placeholder::Path)])],
            Path::new("/proj"),
            "src/a.c",
            false,
            CorrelationId::from(1),
            None,
        );
        assert_eq!(argv(&resolve(&effect)), vec!["fmt".to_string(), "/proj/src/a.c".to_string()]);
    }

    #[test]
    fn resolve_with_relative_placeholder() {
        let effect = make_effect(
            "log",
            EffectScope::PerStableFile,
            vec![arg(vec![literal("log")]), arg(vec![placeholder(Placeholder::Relative)])],
            Path::new("/proj"),
            "src/a.c",
            false,
            CorrelationId::from(1),
            None,
        );
        assert_eq!(argv(&resolve(&effect)), vec!["log".to_string(), "src/a.c".to_string()]);
    }

    #[test]
    fn resolve_with_anchor_placeholder() {
        let effect = make_effect(
            "build",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("build")]), arg(vec![placeholder(Placeholder::Anchor)])],
            Path::new("/proj"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        assert_eq!(argv(&resolve(&effect)), vec!["build".to_string(), "/proj".to_string()]);
    }

    // ---------- ${specter.excluded} / SPECTER_EXCLUDED ----------

    #[test]
    fn resolve_excluded_one_arg_per_pattern() {
        // `--exclude=${specter.excluded}` tiles the literal prefix per pattern, mirroring the
        // diff-derived multi-value behaviour.
        let mut effect = make_effect(
            "rsync",
            EffectScope::SubtreeRoot,
            vec![
                arg(vec![literal("rsync")]),
                arg(vec![literal("--exclude="), placeholder(Placeholder::Excluded)]),
                arg(vec![literal("/src/")]),
            ],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        effect.exclude = ["*.tmp", "cache/**", "**/.git/**"]
            .map(|source| GlobPattern::compile(source).expect("a glob"))
            .into();
        assert_eq!(
            argv(&resolve(&effect)),
            vec![
                "rsync".to_string(),
                "--exclude=*.tmp".to_string(),
                "--exclude=cache/**".to_string(),
                "--exclude=**/.git/**".to_string(),
                "/src/".to_string(),
            ]
        );
    }

    #[test]
    fn resolve_excluded_empty_drops_slot() {
        // Empty exclude list mirrors empty-diff: drop the entire `--exclude=${specter.excluded}`
        // slot rather than emit `--exclude=`.
        let effect = make_effect(
            "rsync",
            EffectScope::SubtreeRoot,
            vec![
                arg(vec![literal("rsync")]),
                arg(vec![literal("--exclude="), placeholder(Placeholder::Excluded)]),
                arg(vec![literal("/src/")]),
            ],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        // exclude defaults empty in make_effect.
        assert_eq!(
            argv(&resolve(&effect)),
            vec!["rsync".to_string(), "/src/".to_string()],
            "empty ${{specter.excluded}} drops the surrounding slot"
        );
    }

    #[test]
    fn env_exclude_newline_separated() {
        // Newline-separated source strings, no trailing newline. Survives any pattern content
        // (commas, spaces, apostrophes) that's legal in glob source strings.
        let mut effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("noop")])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        effect.exclude = ["*.tmp", "cache/**", "**/.git/**"]
            .map(|source| GlobPattern::compile(source).expect("a glob"))
            .into();
        let env = resolve(&effect).env;
        assert_eq!(
            env.iter().find(|e| e.key == "SPECTER_EXCLUDED").unwrap().value,
            "*.tmp\ncache/**\n**/.git/**",
            "no trailing newline; entries joined by single \\n",
        );
    }

    #[test]
    fn env_exclude_empty_is_empty_string() {
        // Empty exclude list ⇒ empty env value, NOT a blank line.
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("noop")])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let env = resolve(&effect).env;
        assert_eq!(env.iter().find(|e| e.key == "SPECTER_EXCLUDED").unwrap().value, "");
    }

    // ---------- ${specter.time} / SPECTER_TIME ----------

    /// Unix timestamp `1_700_000_000` = 2023-11-14T22:13:20Z. Chosen for readability in the assert;
    /// the format is RFC 3339 second-precision.
    const FIXED_NOW_SECS: u64 = 1_700_000_000;
    const FIXED_NOW_RFC3339: &str = "2023-11-14T22:13:20Z";

    #[test]
    fn resolve_time_uses_injected_now() {
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(FIXED_NOW_SECS);
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![placeholder(Placeholder::Time)])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let spec = super::resolve_stage(&effect, exec_of(&effect), now, None, &empty_env())
            .expect("test fixtures don\'t exercise the strict-env failure path");
        assert_eq!(argv(&spec), vec![FIXED_NOW_RFC3339.to_owned()]);
    }

    #[test]
    fn env_specter_time_uses_injected_now() {
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(FIXED_NOW_SECS);
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("noop")])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let env = super::resolve_stage(&effect, exec_of(&effect), now, None, &empty_env())
            .expect("test fixtures don\'t exercise the strict-env failure path")
            .env;
        assert_eq!(env.iter().find(|e| e.key == "SPECTER_TIME").unwrap().value, FIXED_NOW_RFC3339);
    }

    #[test]
    fn format_now_clamps_to_renderable_range() {
        // Production never reads a clock outside the renderable range on a sane Unix host, but tests
        // can construct one at either edge. The resolver clamps both so the spawn path can't fail
        // on a hostile clock.
        let pre_epoch = SystemTime::UNIX_EPOCH - std::time::Duration::from_secs(1);
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![placeholder(Placeholder::Time)])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let spec = super::resolve_stage(&effect, exec_of(&effect), pre_epoch, None, &empty_env())
            .expect("test fixtures don\'t exercise the strict-env failure path");
        assert_eq!(argv(&spec), vec!["1970-01-01T00:00:00Z".to_owned()]);

        // 10000-01-01T00:00:00Z — past jiff's `Timestamp::MAX`, which is the rendered ceiling.
        let past_ceiling = SystemTime::UNIX_EPOCH + std::time::Duration::from_hours(70_389_528);
        let spec =
            super::resolve_stage(&effect, exec_of(&effect), past_ceiling, None, &empty_env())
                .expect("test fixtures don\'t exercise the strict-env failure path");
        assert_eq!(argv(&spec), vec!["9999-12-30T22:00:00Z".to_owned()]);
    }

    // ---------- ${specter.parent} ----------
    //
    // Documented edge cases (see Placeholder::Parent rustdoc):
    //   PerFile  | /anchor  | foo.rs       | ${specter.parent} = /anchor
    //   PerFile  | /        | foo.rs       | ${specter.parent} = /        (NOT empty)
    //   Subtree  | /anchor  | n/a          | ${specter.parent} = /
    //   Subtree  | /        | n/a          | ${specter.parent} = ""       (only empty case)

    #[test]
    fn resolve_parent_is_target_dir_for_per_file() {
        // A per-file target is its file joined under the anchor; ${specter.parent} = the directory
        // immediately containing the file that triggered the fire.
        let effect = make_effect(
            "x",
            EffectScope::PerStableFile,
            vec![arg(vec![placeholder(Placeholder::Parent)])],
            Path::new("/anchor"),
            "foo.rs",
            false,
            CorrelationId::from(1),
            None,
        );
        assert_eq!(argv(&resolve(&effect)), vec!["/anchor".to_string()]);
    }

    #[test]
    fn resolve_parent_is_anchor_parent_for_subtree() {
        // Subtree target_path == anchor_path; ${specter.parent} = parent of the anchor (one level
        // above the watch root).
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![placeholder(Placeholder::Parent)])],
            Path::new("/proj/sub"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        assert_eq!(argv(&resolve(&effect)), vec!["/proj".to_string()]);
    }

    #[test]
    fn resolve_parent_for_per_file_at_root_is_root() {
        // Filesystem-root anchor with PerFile scope: target_path = "/foo.rs", parent = "/" (NOT
        // empty). Guards against the easy misreading that any anchor at root yields empty
        // ${specter.parent}.
        let effect = make_effect(
            "x",
            EffectScope::PerStableFile,
            vec![arg(vec![placeholder(Placeholder::Parent)])],
            Path::new("/"),
            "foo.rs",
            false,
            CorrelationId::from(1),
            None,
        );
        assert_eq!(argv(&resolve(&effect)), vec!["/".to_string()]);
    }

    #[test]
    fn resolve_parent_empty_only_for_subtree_at_root() {
        // The only configuration that yields an empty ${specter.parent}: Subtree scope anchored at
        // filesystem root (target_path = "/", which has no parent).
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![placeholder(Placeholder::Parent)])],
            Path::new("/"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        // Empty parent → ArgTemplate produces a single empty argv slot (single-value placeholders
        // never drop the slot, only multi-values with zero entries do).
        assert_eq!(argv(&resolve(&effect)), vec![String::new()]);
    }

    #[test]
    fn env_parent_empty_only_for_subtree_at_root() {
        // SPECTER_PARENT mirrors ${specter.parent}: empty string only at fs root for Subtree scope;
        // "/" everywhere else at the root level.
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("noop")])],
            Path::new("/"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let env = resolve(&effect).env;
        assert_eq!(env.iter().find(|e| e.key == "SPECTER_PARENT").unwrap().value, "");
    }

    #[test]
    fn env_parent_for_per_file_is_target_directory() {
        let effect = make_effect(
            "x",
            EffectScope::PerStableFile,
            vec![arg(vec![literal("noop")])],
            Path::new("/anchor"),
            "src/foo.rs",
            false,
            CorrelationId::from(1),
            None,
        );
        let env = resolve(&effect).env;
        assert_eq!(env.iter().find(|e| e.key == "SPECTER_PARENT").unwrap().value, "/anchor/src");
    }

    #[test]
    fn resolve_substitutes_watch_name() {
        // `${specter.watch}` substitutes `effect.watch_name` — mirrors `$SPECTER_WATCH` env value
        // but in argv form.
        let effect = make_effect(
            "build",
            EffectScope::SubtreeRoot,
            vec![
                arg(vec![literal("notify-send")]),
                arg(vec![placeholder(Placeholder::Watch), literal(" settled")]),
            ],
            Path::new("/proj"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        assert_eq!(
            argv(&resolve(&effect)),
            vec!["notify-send".to_string(), "build settled".to_string()]
        );
    }

    #[test]
    fn resolve_with_concatenated_literal_and_placeholder() {
        let effect = make_effect(
            "x",
            EffectScope::PerStableFile,
            vec![arg(vec![literal("--input="), placeholder(Placeholder::Path)])],
            Path::new("/proj"),
            "a.c",
            false,
            CorrelationId::from(1),
            None,
        );
        assert_eq!(argv(&resolve(&effect)), vec!["--input=/proj/a.c".to_string()]);
    }

    #[test]
    fn resolve_with_created_expands_to_n_argv() {
        let diff = Diff {
            created: smallvec![entry_ref("a.rs", 1), entry_ref("b.rs", 2), entry_ref("c.rs", 3)],
            ..Default::default()
        };
        let effect = make_effect(
            "fmt",
            EffectScope::PerStableFile,
            vec![arg(vec![literal("fmt")]), arg(vec![placeholder(Placeholder::Created)])],
            Path::new("/proj"),
            "",
            false,
            CorrelationId::from(1),
            Some(Arc::new(diff)),
        );
        assert_eq!(
            argv(&resolve(&effect)),
            vec!["fmt".to_string(), "a.rs".to_string(), "b.rs".to_string(), "c.rs".to_string()]
        );
    }

    #[test]
    fn resolve_with_deleted_expands_to_n_argv() {
        let diff = Diff {
            deleted: smallvec![entry_ref("x", 9), entry_ref("y", 10)],
            ..Default::default()
        };
        let effect = make_effect(
            "rmlog",
            EffectScope::PerStableFile,
            vec![arg(vec![placeholder(Placeholder::Deleted)])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            Some(Arc::new(diff)),
        );
        assert_eq!(argv(&resolve(&effect)), vec!["x".to_string(), "y".to_string()]);
    }

    #[test]
    fn resolve_with_modified_expands_to_n_argv() {
        let diff = Diff { modified: smallvec![entry_ref("m.rs", 1)], ..Default::default() };
        let effect = make_effect(
            "lint",
            EffectScope::PerStableFile,
            vec![arg(vec![placeholder(Placeholder::Modified)])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            Some(Arc::new(diff)),
        );
        assert_eq!(argv(&resolve(&effect)), vec!["m.rs".to_string()]);
    }

    #[test]
    fn resolve_with_renamed_from_and_to_expands_independently() {
        let diff = Diff {
            renamed: smallvec![
                Rename { from: entry_ref("a", 1), to: entry_ref("A", 1) },
                Rename { from: entry_ref("b", 2), to: entry_ref("B", 2) },
            ],
            ..Default::default()
        };
        let effect = make_effect(
            "mv",
            EffectScope::PerStableFile,
            vec![
                arg(vec![literal("mv")]),
                arg(vec![placeholder(Placeholder::RenamedFrom)]),
                arg(vec![placeholder(Placeholder::RenamedTo)]),
            ],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            Some(Arc::new(diff)),
        );
        assert_eq!(
            argv(&resolve(&effect)),
            vec![
                "mv".to_string(),
                "a".to_string(),
                "b".to_string(),
                "A".to_string(),
                "B".to_string()
            ]
        );
    }

    #[test]
    fn resolve_with_diff_placeholder_and_no_diff_yields_zero_args() {
        let effect = make_effect(
            "fmt",
            EffectScope::PerStableFile,
            vec![arg(vec![literal("fmt")]), arg(vec![placeholder(Placeholder::Created)])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        assert_eq!(argv(&resolve(&effect)), vec!["fmt".to_string()]);
    }

    #[test]
    fn resolve_with_empty_diff_placeholder_yields_zero_args() {
        let effect = make_effect(
            "fmt",
            EffectScope::PerStableFile,
            vec![arg(vec![literal("fmt")]), arg(vec![placeholder(Placeholder::Created)])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            Some(Arc::new(Diff::default())),
        );
        assert_eq!(argv(&resolve(&effect)), vec!["fmt".to_string()]);
    }

    #[test]
    fn resolve_with_multivalue_in_separate_args_emits_literals_as_standalone_slots() {
        let diff =
            Diff { created: smallvec![entry_ref("a", 1), entry_ref("b", 2)], ..Default::default() };
        let effect = make_effect(
            "x",
            EffectScope::PerStableFile,
            vec![
                arg(vec![literal("pre")]),
                arg(vec![placeholder(Placeholder::Created)]),
                arg(vec![literal("post")]),
            ],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            Some(Arc::new(diff)),
        );
        assert_eq!(
            argv(&resolve(&effect)),
            vec!["pre".to_string(), "a".to_string(), "b".to_string(), "post".to_string()]
        );
    }

    #[test]
    fn resolve_with_multivalue_having_prefix_literal_tiles_per_value() {
        let diff =
            Diff { created: smallvec![entry_ref("a", 1), entry_ref("b", 2)], ..Default::default() };
        let effect = make_effect(
            "x",
            EffectScope::PerStableFile,
            vec![arg(vec![literal("--out="), placeholder(Placeholder::Created)])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            Some(Arc::new(diff)),
        );
        assert_eq!(argv(&resolve(&effect)), vec!["--out=a".to_string(), "--out=b".to_string()]);
    }

    #[test]
    fn resolve_with_multivalue_having_prefix_and_empty_diff_yields_zero_slots() {
        let effect = make_effect(
            "x",
            EffectScope::PerStableFile,
            vec![
                arg(vec![literal("fmt")]),
                arg(vec![literal("--out="), placeholder(Placeholder::Created)]),
            ],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            Some(Arc::new(Diff::default())),
        );
        assert_eq!(argv(&resolve(&effect)), ["fmt"]);
    }

    /// An argv whose every slot renders to nothing names no program, so the stage is refused before
    /// any process of its step is spawned.
    #[test]
    fn resolve_refuses_an_argv_that_renders_no_slot() {
        let effect = make_effect(
            "x",
            EffectScope::PerStableFile,
            vec![arg(vec![literal("--out="), placeholder(Placeholder::Created)])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            Some(Arc::new(Diff::default())),
        );
        let refused = super::resolve_stage(
            &effect,
            exec_of(&effect),
            SystemTime::UNIX_EPOCH,
            None,
            &empty_env(),
        );
        assert_eq!(refused.expect_err("no slot, so no program"), super::ResolveError::EmptyArgv);
    }

    // ---------- diff-derived env vars ----------

    #[test]
    fn env_specter_created_newline_separated() {
        // Diff-derived multi-value env var mirrors the argv form: each entry's path, joined by `\n`,
        // no trailing newline. Empty list ⇒ empty string (asserted in env_diff_lists_*); populated
        // list ⇒ the paths.
        let diff = Diff {
            created: smallvec![entry_ref("a.rs", 1), entry_ref("src/b.rs", 2), entry_ref("c", 3),],
            ..Default::default()
        };
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("noop")])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            Some(Arc::new(diff)),
        );
        let env = resolve(&effect).env;
        assert_eq!(
            env.iter().find(|e| e.key == "SPECTER_CREATED").unwrap().value,
            "a.rs\nsrc/b.rs\nc",
            "no trailing newline; entries joined by single \\n",
        );
    }

    #[test]
    fn env_specter_deleted_and_modified_render_their_categories() {
        // One Diff carrying entries for two categories; each env var pulls from its own list. Asserts
        // the dispatch in `for_each_multivalue` doesn't cross-contaminate.
        let diff = Diff {
            deleted: smallvec![entry_ref("d1", 1), entry_ref("d2", 2)],
            modified: smallvec![entry_ref("m1", 3)],
            ..Default::default()
        };
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("noop")])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            Some(Arc::new(diff)),
        );
        let env = resolve(&effect).env;
        assert_eq!(env.iter().find(|e| e.key == "SPECTER_DELETED").unwrap().value, "d1\nd2");
        assert_eq!(env.iter().find(|e| e.key == "SPECTER_MODIFIED").unwrap().value, "m1");
        // Categories not populated stay empty even though the diff is present.
        assert_eq!(env.iter().find(|e| e.key == "SPECTER_CREATED").unwrap().value, "");
    }

    #[test]
    fn env_specter_renamed_from_and_to_use_correct_sides() {
        // Two renames, each with distinct from/to paths. The two env vars must each pull their
        // respective side; cross-contamination would mean the from/to projection in
        // `for_each_multivalue` is broken.
        let diff = Diff {
            renamed: smallvec![
                Rename { from: entry_ref("old1", 1), to: entry_ref("new1", 1) },
                Rename { from: entry_ref("old2", 2), to: entry_ref("new2", 2) },
            ],
            ..Default::default()
        };
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("noop")])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            Some(Arc::new(diff)),
        );
        let env = resolve(&effect).env;
        assert_eq!(
            env.iter().find(|e| e.key == "SPECTER_RENAMED_FROM").unwrap().value,
            "old1\nold2",
        );
        assert_eq!(env.iter().find(|e| e.key == "SPECTER_RENAMED_TO").unwrap().value, "new1\nnew2");
    }

    #[test]
    fn env_diff_lists_empty_when_no_diff() {
        // `Effect.diff = None` (the program doesn't reference any diff-derived placeholder and isn't
        // `per-stable-file`). All five list env vars emit as empty strings — always-emit policy
        // mirrors SPECTER_EXCLUDED and avoids `set -u` surprises in the spawned shell. The
        // `Some(Diff::default())` variant exits the same way through `env_multivalue`'s empty-list
        // branch (already pinned by `env_exclude_empty_is_empty_string`).
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("noop")])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let env = resolve(&effect).env;
        for key in [
            "SPECTER_CREATED",
            "SPECTER_DELETED",
            "SPECTER_MODIFIED",
            "SPECTER_RENAMED_FROM",
            "SPECTER_RENAMED_TO",
        ] {
            assert_eq!(
                env.iter().find(|e| e.key == key).unwrap().value,
                "",
                "{key} must be empty when Effect.diff is None",
            );
        }
    }

    /// A subtree Effect on a file anchor, whose diff holds the anchor's own entry written: its
    /// command runs in the directory that holds the file, so `${specter.modified}` and
    /// `SPECTER_MODIFIED` say the entry by the file's name. Its kind is a file's, what `SPECTER_PATH`
    /// names.
    #[test]
    fn resolve_a_subtree_effect_on_a_file_anchor() {
        let diff = Diff { modified: smallvec![entry_ref("", 1)], ..Default::default() };
        let effect = Effect {
            anchor_kind: ResourceKind::File,
            ..make_effect(
                "lint",
                EffectScope::SubtreeRoot,
                vec![arg(vec![literal("lint")]), arg(vec![placeholder(Placeholder::Modified)])],
                Path::new("/p/f"),
                "",
                false,
                CorrelationId::from(1),
                Some(Arc::new(diff)),
            )
        };
        let spec = resolve(&effect);
        assert_eq!(argv(&spec), ["lint", "f"]);
        assert_eq!(spec.env.iter().find(|e| e.key == "SPECTER_MODIFIED").unwrap().value, "f");
        assert_eq!(spec.env.iter().find(|e| e.key == "SPECTER_EVENT_KIND").unwrap().value, "file");
    }

    /// An entry is said by its path from the directory its command runs in. A directory anchor's
    /// command runs in the anchor: an entry is said as stored, and the anchor's own `.`. A watched
    /// file's runs in the directory that holds it: the file's own entry is said by its name, and an
    /// entry below it under that name.
    #[test]
    fn an_entry_is_said_from_the_directory_its_command_runs_in() {
        let anchored = |anchor_kind, anchor_path: &str| Effect {
            anchor_kind,
            anchor_path: Arc::from(Path::new(anchor_path)),
            ..effect()
        };
        let (dir, file) =
            (anchored(ResourceKind::Dir, "/p/k"), anchored(ResourceKind::File, "/p/f"));
        assert_eq!(super::resolve_cwd(&dir), (Path::new("/p/k"), None));
        assert_eq!(super::resolve_cwd(&file), (Path::new("/p"), Some(Path::new("f"))));
        let said = |effect: &Effect, relative: &str| {
            super::render_relative(&entry_path(relative), super::resolve_cwd(effect).1).into_owned()
        };
        assert_eq!(
            [said(&dir, "a/b"), said(&dir, ""), said(&file, ""), said(&file, "x")],
            ["a/b", ".", "f", "f/x"]
        );
    }

    // ---------- env vars ----------

    #[test]
    fn env_contains_specter_path_for_subtree_root() {
        let effect = make_effect(
            "build",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("make")])],
            Path::new("/proj"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let env = resolve(&effect).env;
        let path = env.iter().find(|e| e.key == "SPECTER_PATH").unwrap();
        assert_eq!(path.value, "/proj");
    }

    #[test]
    fn env_contains_specter_path_for_per_stable_file() {
        let effect = make_effect(
            "fmt",
            EffectScope::PerStableFile,
            vec![arg(vec![literal("fmt")])],
            Path::new("/proj"),
            "a.c",
            false,
            CorrelationId::from(1),
            None,
        );
        let env = resolve(&effect).env;
        let path = env.iter().find(|e| e.key == "SPECTER_PATH").unwrap();
        assert_eq!(path.value, "/proj/a.c");
    }

    #[test]
    fn env_specter_relative_path_empty_for_subtree_root() {
        let effect = make_effect(
            "b",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("x")])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let env = resolve(&effect).env;
        assert_eq!(env.iter().find(|e| e.key == "SPECTER_RELATIVE_PATH").unwrap().value, "");
    }

    #[test]
    fn env_specter_relative_path_for_per_stable_file() {
        let effect = make_effect(
            "f",
            EffectScope::PerStableFile,
            vec![arg(vec![literal("x")])],
            Path::new("/p"),
            "src/a.c",
            false,
            CorrelationId::from(1),
            None,
        );
        let env = resolve(&effect).env;
        assert_eq!(env.iter().find(|e| e.key == "SPECTER_RELATIVE_PATH").unwrap().value, "src/a.c");
    }

    #[test]
    fn env_specter_anchor_for_both_scopes() {
        for scope in [EffectScope::SubtreeRoot, EffectScope::PerStableFile] {
            let effect = make_effect(
                "x",
                scope,
                vec![arg(vec![literal("y")])],
                Path::new("/anchor/dir"),
                "",
                false,
                CorrelationId::from(1),
                None,
            );
            let env = resolve(&effect).env;
            let anchor = env.iter().find(|e| e.key == "SPECTER_ANCHOR").unwrap();
            assert_eq!(anchor.value, "/anchor/dir", "scope = {scope:?}");
        }
    }

    #[test]
    fn env_specter_watch_uses_watch_name() {
        let effect = make_effect(
            "build",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("y")])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let env = resolve(&effect).env;
        assert_eq!(env.iter().find(|e| e.key == "SPECTER_WATCH").unwrap().value, "build");
    }

    #[test]
    fn env_specter_forced_zero_when_unforced() {
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("y")])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let env = resolve(&effect).env;
        assert_eq!(env.iter().find(|e| e.key == "SPECTER_FORCED").unwrap().value, "0");
    }

    #[test]
    fn env_specter_forced_one_when_forced() {
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("y")])],
            Path::new("/p"),
            "",
            true,
            CorrelationId::from(1),
            None,
        );
        let env = resolve(&effect).env;
        assert_eq!(env.iter().find(|e| e.key == "SPECTER_FORCED").unwrap().value, "1");
    }

    #[test]
    fn env_specter_event_kind_dir_subtree_for_subtree_root() {
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("y")])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let env = resolve(&effect).env;
        assert_eq!(
            env.iter().find(|e| e.key == "SPECTER_EVENT_KIND").unwrap().value,
            "dir-subtree"
        );
    }

    #[test]
    fn env_specter_event_kind_file_for_per_stable_file() {
        let effect = make_effect(
            "x",
            EffectScope::PerStableFile,
            vec![arg(vec![literal("y")])],
            Path::new("/p"),
            "a",
            false,
            CorrelationId::from(1),
            None,
        );
        let env = resolve(&effect).env;
        assert_eq!(env.iter().find(|e| e.key == "SPECTER_EVENT_KIND").unwrap().value, "file");
    }

    #[test]
    fn env_specter_correlation_decimal_for_v1() {
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("y")])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(42),
            None,
        );
        let env = resolve(&effect).env;
        assert_eq!(env.iter().find(|e| e.key == "SPECTER_CORRELATION").unwrap().value, "42");
    }

    #[test]
    fn env_does_not_contain_specter_diff_path() {
        let diff = Diff { created: smallvec![entry_ref("a", 1)], ..Default::default() };
        let effect = make_effect(
            "x",
            EffectScope::PerStableFile,
            vec![arg(vec![literal("y")])],
            Path::new("/p"),
            "a",
            false,
            CorrelationId::from(1),
            Some(Arc::new(diff)),
        );
        let env = resolve(&effect).env;
        assert!(env.iter().all(|e| e.key != "SPECTER_DIFF_PATH"));
    }

    #[test]
    fn env_order_is_alphabetical() {
        let effect = make_effect(
            "watch",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("y")])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let env = resolve(&effect).env;
        let keys: Vec<&str> = env.iter().map(|e| e.key).collect();
        assert_eq!(
            keys,
            vec![
                "SPECTER_ANCHOR",
                "SPECTER_CORRELATION",
                "SPECTER_CREATED",
                "SPECTER_DELETED",
                "SPECTER_EVENT_KIND",
                "SPECTER_EXCLUDED",
                "SPECTER_FORCED",
                "SPECTER_MODIFIED",
                "SPECTER_PARENT",
                "SPECTER_PATH",
                "SPECTER_RELATIVE_PATH",
                "SPECTER_RENAMED_FROM",
                "SPECTER_RENAMED_TO",
                "SPECTER_TIME",
                "SPECTER_WATCH",
            ]
        );
    }

    #[test]
    fn env_order_with_diff_path_is_alphabetical() {
        // With `diff_path: Some(_)`, SPECTER_DIFF_PATH joins the env in alphabetical position
        // (between SPECTER_DELETED and SPECTER_EVENT_KIND), keeping a total order across the
        // spawn-time set the child observes.
        let effect = make_effect(
            "watch",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("y")])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let diff_path = Path::new("/tmp/specter-1234-deadbeef.diff");
        let env = super::resolve_stage(
            &effect,
            exec_of(&effect),
            SystemTime::UNIX_EPOCH,
            Some(diff_path),
            &empty_env(),
        )
        .expect("test fixtures don\'t exercise the strict-env failure path")
        .env;
        let keys: Vec<&str> = env.iter().map(|e| e.key).collect();
        assert_eq!(
            keys,
            vec![
                "SPECTER_ANCHOR",
                "SPECTER_CORRELATION",
                "SPECTER_CREATED",
                "SPECTER_DELETED",
                "SPECTER_DIFF_PATH",
                "SPECTER_EVENT_KIND",
                "SPECTER_EXCLUDED",
                "SPECTER_FORCED",
                "SPECTER_MODIFIED",
                "SPECTER_PARENT",
                "SPECTER_PATH",
                "SPECTER_RELATIVE_PATH",
                "SPECTER_RENAMED_FROM",
                "SPECTER_RENAMED_TO",
                "SPECTER_TIME",
                "SPECTER_WATCH",
            ]
        );
        assert_eq!(
            env.iter().find(|e| e.key == "SPECTER_DIFF_PATH").unwrap().value,
            "/tmp/specter-1234-deadbeef.diff"
        );
    }

    // ---------- Cow borrow discipline ----------
    //
    // When `Effect::target_path` is `Cow::Borrowed` (Subtree fire), `SPECTER_PATH` / `SPECTER_PARENT`
    // propagate the borrow into `Cow::Borrowed` on the UTF-8 fast path; when it is `Cow::Owned`
    // (PerFile fire), both fields own. The two assertions below pin one Subtree case (path + parent
    // in one resolve) and one PerFile case so a future regression that forces an unconditional
    // `into_owned()` on either field surfaces in the test suite. The empty-multivalue short-circuit
    // gets its own small assertion since the borrow-vs-owned property there is independent of
    // `target_path`.

    #[test]
    fn env_specter_path_and_parent_borrow_for_subtree() {
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("noop")])],
            Path::new("/proj/sub"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let env = resolve(&effect).env;
        let path = env.iter().find(|e| e.key == "SPECTER_PATH").unwrap();
        let parent = env.iter().find(|e| e.key == "SPECTER_PARENT").unwrap();
        assert!(
            matches!(path.value, Cow::Borrowed(_)),
            "Subtree SPECTER_PATH should borrow from effect.anchor_path on the UTF-8 fast path",
        );
        assert!(
            matches!(parent.value, Cow::Borrowed(_)),
            "Subtree SPECTER_PARENT should borrow from effect.anchor_path on the UTF-8 fast path",
        );
        assert_eq!(path.value, "/proj/sub");
        assert_eq!(parent.value, "/proj");
    }

    #[test]
    fn env_specter_path_and_parent_own_for_per_file() {
        // A per-file Effect's `target_path`, its file joined under the anchor, is a freshly-joined
        // `PathBuf` living only on the resolve stack; both fields must own their bytes for the env
        // vec to outlive the resolve call.
        let effect = make_effect(
            "x",
            EffectScope::PerStableFile,
            vec![arg(vec![literal("noop")])],
            Path::new("/proj"),
            "a.c",
            false,
            CorrelationId::from(1),
            None,
        );
        let env = resolve(&effect).env;
        let path = env.iter().find(|e| e.key == "SPECTER_PATH").unwrap();
        let parent = env.iter().find(|e| e.key == "SPECTER_PARENT").unwrap();
        assert!(matches!(path.value, Cow::Owned(_)));
        assert!(matches!(parent.value, Cow::Owned(_)));
        assert_eq!(path.value, "/proj/a.c");
        assert_eq!(parent.value, "/proj");
    }

    #[test]
    fn env_multivalue_borrows_empty_string_when_no_entries() {
        // `env_multivalue` short-circuits the empty case to `Cow::Borrowed("")` instead of allocating
        // an empty `String`. The no-diff resolve emits six empty multi-value env vars; this saves
        // six `String::new()` allocations per resolve on the common path for programs that don't
        // reference diff placeholders. One probe per category is enough — they all route through
        // the same helper.
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![literal("noop")])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let env = resolve(&effect).env;
        for key in [
            "SPECTER_CREATED",
            "SPECTER_DELETED",
            "SPECTER_MODIFIED",
            "SPECTER_RENAMED_FROM",
            "SPECTER_RENAMED_TO",
            "SPECTER_EXCLUDED",
        ] {
            let var = env.iter().find(|e| e.key == key).unwrap();
            assert!(
                matches!(var.value, Cow::Borrowed(_)),
                "{key} must be Cow::Borrowed when its source list is empty",
            );
        }
    }

    // ---------- ${env.<NAME>} ----------

    /// `${env.NAME}` resolves to the snapshot's value when present. Default-bearing form is exercised
    /// below; together they cover both lexer branches in the resolver pass.
    #[test]
    fn resolve_env_var_substitutes_from_snapshot() {
        let env = EnvSnapshot::from_vars_os([("HOME".into(), "/home/op".into())]);
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![ArgPart::EnvVar { name: "HOME".into(), default: None }])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let spec =
            super::resolve_stage(&effect, exec_of(&effect), SystemTime::UNIX_EPOCH, None, &env)
                .expect("HOME present in snapshot");
        assert_eq!(argv(&spec), vec!["/home/op".to_string()]);
    }

    /// Strict default: unset env var with no `:-` default fails the resolve — the caller maps
    /// `ResolveError::UnsetEnvVar` to `EffectOutcome::Failed`.
    #[test]
    fn resolve_env_var_unset_without_default_returns_unset_env_var_error() {
        let env = empty_env();
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![arg(vec![ArgPart::EnvVar { name: "MISSING".into(), default: None }])],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let error =
            super::resolve_stage(&effect, exec_of(&effect), SystemTime::UNIX_EPOCH, None, &env)
                .expect_err("unset env var must fail strict resolve");
        assert_eq!(error, crate::resolve::ResolveError::UnsetEnvVar { name: "MISSING".into() });
    }

    /// Unset env var with a `:-default` renders the default literal — explicit lenient opt-in. Empty
    /// default (`${env.X:-}`) renders empty.
    #[test]
    fn resolve_env_var_unset_with_default_renders_default() {
        let env = empty_env();
        let effect = make_effect(
            "x",
            EffectScope::SubtreeRoot,
            vec![
                arg(vec![ArgPart::EnvVar { name: "MISSING".into(), default: Some("/tmp".into()) }]),
                arg(vec![ArgPart::EnvVar {
                    name: "ALSO_MISSING".into(),
                    default: Some(CompactString::new("")),
                }]),
            ],
            Path::new("/p"),
            "",
            false,
            CorrelationId::from(1),
            None,
        );
        let spec =
            super::resolve_stage(&effect, exec_of(&effect), SystemTime::UNIX_EPOCH, None, &env)
                .expect("default rendered when env unset");
        assert_eq!(argv(&spec), vec!["/tmp".to_string(), String::new()]);
    }
}
