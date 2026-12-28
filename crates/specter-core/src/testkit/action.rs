//! Actions written as a config writes them, for a test that reads no config.

use crate::action::{Action, ExecAction};
use crate::template::ArgTemplate;
use std::sync::Arc;
use std::time::Duration;

/// An exec of `argv`, each argument as the file writes it, which no deadline stops.
#[must_use]
pub fn exec<A: AsRef<str>>(argv: impl IntoIterator<Item = A>) -> ExecAction {
    let argument = |source: A| ArgTemplate::parse(source.as_ref()).expect("a test argument");
    ExecAction { argv: argv.into_iter().map(argument).collect(), timeout: Duration::MAX }
}

/// An [`exec`] each of `argvs`, run in turn.
#[must_use]
pub fn exec_actions<S, A>(argvs: S) -> Arc<[Action]>
where
    S: IntoIterator<Item = A>,
    A: IntoIterator,
    A::Item: AsRef<str>,
{
    argvs.into_iter().map(exec).map(Action::Exec).collect()
}

/// `/bin/true`, which no deadline stops: the actions of a test that reads none of them.
#[must_use]
pub fn true_actions() -> Arc<[Action]> {
    exec_actions([["/bin/true"]])
}
