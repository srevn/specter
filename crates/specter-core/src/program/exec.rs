//! One process of a program: its argv, and the deadline it is stopped at. What runs after it is its
//! op's ([`super::ProgramOp`]).

use crate::template::{ArgPart, ArgTemplate};
use std::sync::Arc;
use std::time::Duration;

/// One leaf-process specification: a frozen argv, and the deadline its process is stopped at. A clone
/// shares the argv: each process that runs holds its own.
///
/// `timeout` counts from the process's start: SIGTERM then, SIGKILL after the actuator's stop grace.
/// A process it stops ends `Failed(Stopped)` ([`crate::Termination::Stopped`]), however it then
/// ended. It is never absent: an `exec` that sets none takes its watch's default where the config
/// lowers it. No cross-field invariant — an empty argv or a zero timeout is rejected at config
/// validation, not here — so [`Self::new`] is `pub` for `specter-config` lowering; fields are private
/// only to force the constructor (no struct-literal or half-built bypass) and keep the representation
/// free behind the accessors.
///
/// The struct literal is rejected — [`Self::new`] is the only path:
///
/// ```compile_fail
/// // must not compile: `ExecAction` fields are private
/// let _ = specter_core::program::ExecAction {
///     argv: std::sync::Arc::new([]),
///     timeout: std::time::Duration::ZERO,
/// };
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecAction {
    argv: Arc<[ArgTemplate]>,
    timeout: Duration,
}

impl ExecAction {
    /// Build a leaf spec, whole: there is no setter.
    #[must_use]
    pub fn new(argv: impl IntoIterator<Item = ArgTemplate>, timeout: Duration) -> Self {
        Self { argv: argv.into_iter().collect(), timeout }
    }

    #[must_use]
    pub fn argv(&self) -> &[ArgTemplate] {
        &self.argv
    }

    /// Its program as the file writes it, the first of its argv: what a line names it by. Empty where
    /// the argv is, which the config refuses.
    #[must_use]
    pub fn program(&self) -> &str {
        self.argv.first().map_or("", ArgTemplate::source)
    }

    /// The deadline its process is stopped at, counted from its start.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// `true` iff any argv part references a diff-derived placeholder.
    #[must_use]
    pub fn references_diff_derived(&self) -> bool {
        self.argv.iter().any(|arg| arg.parts().iter().any(ArgPart::is_diff_derived))
    }
}

#[cfg(test)]
mod tests {
    use crate::testkit::exec;

    /// `ExecAction::references_diff_derived` is `true` iff any argv part is a diff-derived
    /// placeholder. Anchor-only argv ⇒ `false`.
    #[test]
    fn exec_action_references_diff_derived_matches_argv() {
        assert!(!exec(["/bin/build${specter.path}"]).references_diff_derived());

        for placeholder in [
            "${specter.created}",
            "${specter.deleted}",
            "${specter.modified}",
            "${specter.renamed_from}",
            "${specter.renamed_to}",
        ] {
            assert!(
                exec([placeholder]).references_diff_derived(),
                "references_diff_derived must be true for argv containing {placeholder}"
            );
        }
    }
}
