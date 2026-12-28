//! What a watch runs: its `actions`, as the config file has them.

use crate::account::millis;
use crate::template::{ArgPart, ArgTemplate};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::slice;
use std::sync::Arc;
use std::time::Duration;

/// One entry of a `[[watch]]`'s `actions`, which a run goes through in turn.
///
/// It crosses in the file's keys, a `timeout` as its milliseconds, and under no tag: each kind has
/// a key the others lack.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Action {
    /// One process, whose failure ends the run.
    Exec(ExecAction),
    /// Several at once, each one's output the next one's input: they fail as `set -o pipefail` has
    /// it, and their failure ends the run.
    Pipe(MultiStage),
    /// A predicate, which picks a branch and guards nothing: `then` runs where `when` exits 0, and
    /// `otherwise`, the file's `else`, where it fails, and the run goes on past either. One that
    /// cannot start has said neither, and ends the run.
    Conditional {
        when: ExecAction,
        then: Arc<[Self]>,
        /// Empty where the file has no `else`.
        #[serde(rename = "else")]
        otherwise: Arc<[Self]>,
    },
}

impl Action {
    /// The processes it starts, in the pipe's order; of a conditional, its `when`.
    #[must_use]
    pub fn stages(&self) -> &[ExecAction] {
        match self {
            Self::Exec(exec) | Self::Conditional { when: exec, .. } => slice::from_ref(exec),
            Self::Pipe(pipe) => pipe.stages(),
        }
    }

    /// Whether an argument of it, in any stage, `when` or branch, names a list that a run's diff
    /// fills ([`Placeholder::is_diff_derived`](crate::Placeholder::is_diff_derived)).
    #[must_use]
    pub fn names_diff(&self) -> bool {
        match self {
            Self::Exec(exec) => exec.names_diff(),
            Self::Pipe(pipe) => pipe.stages().iter().any(ExecAction::names_diff),
            Self::Conditional { when, then, otherwise } => {
                when.names_diff() || then.iter().chain(&**otherwise).any(Self::names_diff)
            }
        }
    }
}

/// A pipe's stages, in the pipe's order: two at least.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MultiStage {
    #[serde(rename = "pipe", deserialize_with = "read_stages")]
    stages: Arc<[ExecAction]>,
}

impl MultiStage {
    /// `None` of fewer than two: one alone is an [`Action::Exec`].
    #[must_use]
    pub fn new(stages: Vec<ExecAction>) -> Option<Self> {
        (stages.len() > 1).then(|| Self { stages: stages.into() })
    }

    #[must_use]
    pub fn stages(&self) -> &[ExecAction] {
        &self.stages
    }
}

/// A pipe's stages read back, by the rule that makes one ([`MultiStage::new`]).
fn read_stages<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Arc<[ExecAction]>, D::Error> {
    MultiStage::new(Vec::deserialize(deserializer)?)
        .map(|pipe| pipe.stages)
        .ok_or_else(|| D::Error::custom("a pipe of fewer than two stages"))
}

/// One process, run by its argv and read by no shell: an action by itself, a pipe's stage, or a
/// conditional's `when`.
///
/// The config's reader refuses an argv that opens with no program and a timeout of zero, and no type
/// here does.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExecAction {
    /// Shared: each process that runs holds its exec.
    #[serde(rename = "exec")]
    pub argv: Arc<[ArgTemplate]>,
    /// The deadline its process is stopped at, counted from the process's start: SIGTERM then, and
    /// SIGKILL after the actuator's stop grace. It then ends [`Termination::Stopped`], however its
    /// process did. An `exec` that sets none takes its watch's default.
    ///
    /// [`Termination::Stopped`]: crate::Termination::Stopped
    #[serde(
        rename = "timeout_ms",
        serialize_with = "write_millis",
        deserialize_with = "read_millis"
    )]
    pub timeout: Duration,
}

impl ExecAction {
    /// Its program as the file writes it, the first of its argv: what a line names it by. Empty where
    /// the argv is.
    #[must_use]
    pub fn program(&self) -> &str {
        self.argv.first().map_or("", ArgTemplate::source)
    }

    fn names_diff(&self) -> bool {
        self.argv.iter().flat_map(ArgTemplate::parts).any(ArgPart::is_diff_derived)
    }
}

fn write_millis<S: Serializer>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_u64(millis(*duration))
}

fn read_millis<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    u64::deserialize(deserializer).map(Duration::from_millis)
}

#[cfg(test)]
mod tests {
    use super::{Action, MultiStage};
    use crate::testkit::exec;

    #[test]
    fn a_pipe_is_of_two_stages_at_least() {
        assert_eq!(MultiStage::new(vec![]), None);
        assert_eq!(MultiStage::new(vec![exec(["a"])]), None);
        let stages = vec![exec(["a"]), exec(["b"])];
        let pipe = MultiStage::new(stages.clone()).expect("two stages");
        assert_eq!(pipe.stages(), stages);
    }

    /// An action names the diff where any argument of it does, in whichever stage, `when` or branch.
    #[test]
    fn an_action_names_the_diff_where_any_argument_of_it_does() {
        let (plain, naming) = ("${specter.path}", "--in=${specter.created}");
        let exec = |argument: &str| exec(["cmd", argument]);
        let run = |argument| Action::Exec(exec(argument));
        let pipe = |stages: [&str; 2]| {
            Action::Pipe(MultiStage::new(stages.map(exec).into()).expect("two stages"))
        };
        let conditional = |when, then, otherwise| Action::Conditional {
            when: exec(when),
            then: [run(then)].into(),
            otherwise: [run(otherwise)].into(),
        };
        for action in [run(plain), pipe([plain, plain]), conditional(plain, plain, plain)] {
            assert!(!action.names_diff(), "{action:?}");
        }
        for action in [
            run(naming),
            pipe([naming, plain]),
            pipe([plain, naming]),
            conditional(naming, plain, plain),
            conditional(plain, naming, plain),
            conditional(plain, plain, naming),
        ] {
            assert!(action.names_diff(), "{action:?}");
        }
    }
}
