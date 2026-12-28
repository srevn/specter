//! Render an [`ActionProgram`] to operator-readable lines for the
//! [`crate::ipc::protocol::WireReaction`] payloads (`Spawn`'s `program`, `Mint`'s `minted_program`).
//!
//! One line per [`ProgramOp`], each argument as the file writes it.

use std::fmt::Write as _;

use specter_config::DisplayDuration;
use specter_core::program::{BranchTarget, ProgramOp, SpawnBody};
use specter_core::{ActionProgram, ExecAction};

/// Render every op in the program as one line. Caller threads the returned lines into its
/// [`crate::ipc::protocol::WireReaction`] payload.
pub(crate) fn render(program: &ActionProgram) -> Vec<String> {
    program.ops().iter().enumerate().map(|(i, op)| render_op(i, op)).collect()
}

/// `"[i] <body>  ok→<edge> fail→<edge>"` — the canonical per-op shape every renderer reuses.
fn render_op(index: usize, op: &ProgramOp) -> String {
    let mut out = String::with_capacity(64);
    let _ = write!(out, "[{index}] ");
    write_body(&mut out, op.body());
    out.push_str("  ok→");
    write_target(&mut out, op.on_ok());
    out.push_str(" fail→");
    write_target(&mut out, op.on_failed());
    out
}

/// `exec <argv>` or `pipe(N) <stage0> | <stage1> …`.
fn write_body(out: &mut String, body: &SpawnBody) {
    match body {
        SpawnBody::Exec(exec) => {
            out.push_str("exec ");
            write_exec(out, exec);
        }
        SpawnBody::Pipe(pipe) => {
            let stages = pipe.stages();
            let _ = write!(out, "pipe({}) ", stages.len());
            let mut joiner = "";
            for stage in stages {
                out.push_str(joiner);
                write_exec(out, stage);
                joiner = " | ";
            }
        }
    }
}

/// Argv joined by a single space, then the stage's ` (timeout …)`, a default deadline as one the
/// operator wrote. The timeout renders in the config's duration grammar, so it pastes straight back
/// into the TOML.
fn write_exec(out: &mut String, exec: &ExecAction) {
    let mut joiner = "";
    for arg in exec.argv() {
        out.push_str(joiner);
        out.push_str(arg.source());
        joiner = " ";
    }
    let _ = write!(out, " (timeout {})", DisplayDuration(exec.timeout()));
}

/// In-program target prints as `#<index>`; the two no-op terminals print their operator-facing
/// keyword.
fn write_target(out: &mut String, target: BranchTarget) {
    match target {
        BranchTarget::Continue(index) => {
            let _ = write!(out, "#{}", index.get());
        }
        BranchTarget::Terminate => out.push_str("terminate"),
        BranchTarget::Escape => out.push_str("escape"),
    }
}

#[cfg(test)]
mod tests {
    use super::render;
    use specter_core::program::{BranchTarget, MultiStage, ProgramBuilder, SpawnBody};
    use specter_core::testkit::arg;
    use specter_core::{ActionProgram, ExecAction};
    use std::sync::Arc;
    use std::time::Duration;

    fn exec<const N: usize>(argv: [&str; N]) -> ExecAction {
        ExecAction::new(argv.map(arg), Duration::from_hours(4))
    }

    fn single_op_program(
        body: SpawnBody, on_ok: BranchTarget, on_failed: BranchTarget,
    ) -> ActionProgram {
        let mut builder = ProgramBuilder::new();
        let handle = builder.emit(body);
        builder.patch_on_ok(handle, on_ok).unwrap();
        builder.patch_on_failed(handle, on_failed).unwrap();
        builder.build().unwrap()
    }

    /// An argument renders as it is written, a placeholder of it unfilled.
    #[test]
    fn render_exec_with_literal_and_placeholder() {
        let body = SpawnBody::Exec(exec(["/bin/build${specter.path}"]));
        let prog = single_op_program(body, BranchTarget::Escape, BranchTarget::Terminate);
        let lines = render(&prog);
        assert_eq!(lines.len(), 1);
        assert_eq!(
            lines[0],
            "[0] exec /bin/build${specter.path} (timeout 4h)  ok→escape fail→terminate",
        );
    }

    /// `pipe(N)` prefix carries the stage count and stages join on ` | `. Pins both the
    /// operator-visible separator and the stage counting.
    #[test]
    fn render_pipe_joins_stages_with_pipe_separator() {
        let stages: Arc<[ExecAction]> =
            Arc::from(vec![exec(["/bin/cat"]), exec(["/bin/grepfoo"]), exec(["/bin/wc"])]);
        let body = SpawnBody::Pipe(MultiStage::new(stages).unwrap());
        let prog = single_op_program(body, BranchTarget::Escape, BranchTarget::Terminate);
        let lines = render(&prog);
        assert_eq!(lines.len(), 1);
        assert_eq!(
            lines[0],
            "[0] pipe(3) /bin/cat (timeout 4h) | /bin/grepfoo (timeout 4h) | /bin/wc (timeout 4h)  \
             ok→escape fail→terminate",
        );
    }

    /// Arguments join on a single space.
    #[test]
    fn render_exec_splits_args_on_template_boundaries() {
        let body = SpawnBody::Exec(exec(["--input=${specter.path}", "/log"]));
        let prog = single_op_program(body, BranchTarget::Escape, BranchTarget::Terminate);
        let lines = render(&prog);
        assert_eq!(
            lines[0],
            "[0] exec --input=${specter.path} /log (timeout 4h)  ok→escape fail→terminate",
        );
    }

    /// Both forms of a variable render as they are written, its default with it.
    #[test]
    fn render_env_var_with_and_without_default() {
        let body = SpawnBody::Exec(exec(["${env.HOME}", "${env.EDITOR:-vi}"]));
        let prog = single_op_program(body, BranchTarget::Escape, BranchTarget::Terminate);
        let lines = render(&prog);
        assert_eq!(
            lines[0],
            "[0] exec ${env.HOME} ${env.EDITOR:-vi} (timeout 4h)  ok→escape fail→terminate",
        );
    }

    /// Branch targets render to `#N` / `terminate` / `escape`. `Continue` is built via the builder's
    /// `continue_to_next` helper (the only public path — `BranchIndex` is sealed); `Terminate` and
    /// `Escape` are the two no-op terminals.
    #[test]
    fn render_branch_targets_continue_terminate_escape() {
        // Two-op program so `Continue` points at the next emit.
        let mut builder = ProgramBuilder::new();
        let handle0 = builder.emit(SpawnBody::Exec(exec(["/bin/a"])));
        let next = builder.continue_to_next();
        let handle1 = builder.emit(SpawnBody::Exec(exec(["/bin/b"])));
        builder.patch_on_ok(handle0, next).unwrap();
        builder.patch_on_failed(handle0, BranchTarget::Terminate).unwrap();
        builder.patch_on_ok(handle1, BranchTarget::Escape).unwrap();
        builder.patch_on_failed(handle1, BranchTarget::Terminate).unwrap();
        let prog = builder.build().unwrap();
        let lines = render(&prog);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "[0] exec /bin/a (timeout 4h)  ok→#1 fail→terminate");
        assert_eq!(lines[1], "[1] exec /bin/b (timeout 4h)  ok→escape fail→terminate");
    }
}
