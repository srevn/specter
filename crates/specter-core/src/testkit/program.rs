//! Test-only [`ActionProgram`] constructors.
//!
//! The production lowering path lives in `specter-config`; consumers of the engine and actuator don't
//! depend on `specter-config`, so they need a backdoor for fixture construction. These helpers are
//! the canonical shape — a fixture built via `single_exec_program(argv, timeout)` is operationally
//! identical to one produced by config lowering of a single `[[watch.actions]] exec = [...]` entry
//! whose deadline is `timeout`.

use crate::program::{
    ActionProgram, ArgPart, ArgTemplate, BranchTarget, ExecAction, ProgramBuilder, SpawnBody,
};
use std::sync::Arc;
use std::time::Duration;

/// Single-exec program, its process stopped `timeout` after it starts: a fixture whose command no
/// deadline should stop passes `Duration::MAX`.
///
/// Covers the common fixture shape used across engine and actuator tests. The returned `Arc` is the
/// same shape `lower_to_program` mints, so it can flow directly into a [`crate::SpawnSpec`] or an
/// [`crate::Effect`].
///
/// Edges:
/// - `on_ok = Escape` (natural completion at top level).
/// - `on_failed = Terminate` (stop-on-failure, outcome propagates).
#[must_use]
pub fn single_exec_program(
    argv: impl IntoIterator<Item = ArgTemplate>, timeout: Duration,
) -> Arc<ActionProgram> {
    let mut builder = ProgramBuilder::new();
    let handle = builder.emit(SpawnBody::Exec(ExecAction::new(argv, timeout)));
    builder
        .patch_on_ok(handle, BranchTarget::Escape)
        .expect("Escape target is unconditionally accepted");
    builder
        .patch_on_failed(handle, BranchTarget::Terminate)
        .expect("Terminate target is unconditionally accepted");
    Arc::new(builder.build().expect("one-op program with both edges patched"))
}

/// A single exec of `/bin/true` that no deadline stops: the program every engine and actuator test
/// that reads no argv runs.
#[must_use]
pub fn true_program() -> Arc<ActionProgram> {
    single_exec_program([ArgTemplate::new([ArgPart::literal("/bin/true")])], Duration::MAX)
}

/// Two-op `[pred (on_ok=Continue(1), on_failed=Escape), then-exec (on_ok=Escape,
/// on_failed=Terminate)]` program.
///
/// Mirrors the lowering of `{ when = ..., then = [{ exec = ... }] }` with no `else` branch — the
/// predicate's `on_failed` is `Escape` (the "branch, not guard" outcome elision: a Failed predicate
/// terminates the plan Ok rather than propagating Failed). On predicate Ok, the then-exec runs; its
/// own Failed propagates (stop-on-failure).
///
/// Convenience fixture for actuator tests that exercise predicate dispatch without routing through
/// the config layer.
#[must_use]
pub fn predicate_then_program(
    predicate_exec: ExecAction, then_exec: ExecAction,
) -> Arc<ActionProgram> {
    let mut builder = ProgramBuilder::new();
    let predicate_handle = builder.emit(SpawnBody::Exec(predicate_exec));
    // Use the deferred-slot promise: target == pending.len() (= 1), filled by the upcoming `then`
    // emit.
    let then_first = builder.continue_to_next();
    builder
        .patch_on_ok(predicate_handle, then_first)
        .expect("deferred slot target == pending.len() is accepted");
    builder
        .patch_on_failed(predicate_handle, BranchTarget::Escape)
        .expect("Escape target is unconditionally accepted");

    let then_handle = builder.emit(SpawnBody::Exec(then_exec));
    builder
        .patch_on_ok(then_handle, BranchTarget::Escape)
        .expect("Escape target is unconditionally accepted");
    builder
        .patch_on_failed(then_handle, BranchTarget::Terminate)
        .expect("Terminate target is unconditionally accepted");

    Arc::new(builder.build().expect("two-op program with all edges patched and in bounds"))
}
