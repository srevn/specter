//! A run's way through its actions: what its step starts, and, as that ends, what runs next or how
//! the run ends.

use specter_core::{Action, EffectOutcome, ExecAction};
use std::ops::ControlFlow;

/// Where a run stands in its actions: at one, with what is left after it.
#[derive(Debug)]
pub(crate) struct ActionCursor {
    action: Action,
    /// The next one last.
    rest: Vec<Action>,
}

impl ActionCursor {
    /// At the first of `actions`; `None` where there is none.
    pub(crate) fn new(actions: &[Action]) -> Option<Self> {
        Self::enter(actions, Vec::new())
    }

    /// At the first of `actions`, which stand before `rest`; `None` where nothing is left of either.
    fn enter(actions: &[Action], mut rest: Vec<Action>) -> Option<Self> {
        rest.extend(actions.iter().rev().cloned());
        let action = rest.pop()?;
        Some(Self { action, rest })
    }

    /// The processes its action starts.
    pub(crate) fn stages(&self) -> &[ExecAction] {
        self.action.stages()
    }

    /// Past its action, whose step ended `outcome`: at the next, or how the run ends.
    pub(crate) fn advance(self, outcome: EffectOutcome) -> ControlFlow<EffectOutcome, Self> {
        let branch: &[Action] = match (&self.action, outcome) {
            // A branch and no guard: a predicate's failure is none of the run's.
            (Action::Conditional { then, .. }, EffectOutcome::Ok) => then,
            (Action::Conditional { otherwise, .. }, EffectOutcome::Failed(_)) => otherwise,
            (Action::Exec(_) | Action::Pipe(_), EffectOutcome::Ok) => &[],
            (Action::Exec(_) | Action::Pipe(_), EffectOutcome::Failed(_)) => {
                return ControlFlow::Break(outcome);
            }
        };
        Self::enter(branch, self.rest)
            .map_or(ControlFlow::Break(EffectOutcome::Ok), ControlFlow::Continue)
    }
}

#[cfg(test)]
mod tests {
    use super::ActionCursor;
    use specter_core::testkit::exec;
    use specter_core::{Action, EffectOutcome, ExecAction, MultiStage, Termination};
    use std::ops::ControlFlow;

    fn run(program: &str) -> Action {
        Action::Exec(exec([program]))
    }

    fn pipe(programs: [&str; 2]) -> Action {
        let stages = programs.map(|program| exec([program])).into();
        Action::Pipe(MultiStage::new(stages).expect("two stages"))
    }

    fn when<const T: usize, const E: usize>(
        program: &str, then: [Action; T], otherwise: [Action; E],
    ) -> Action {
        Action::Conditional {
            when: exec([program]),
            then: then.into(),
            otherwise: otherwise.into(),
        }
    }

    /// What a run of `actions` starts, a step a word, where the step `failing` fails and every other
    /// ends well, and how the run ends. The nth step fails by the exit code n, from 1.
    fn follow(actions: &[Action], failing: &str) -> (String, EffectOutcome) {
        let mut cursor = ActionCursor::new(actions).expect("an action to stand at");
        let mut steps = Vec::new();
        for code in 1.. {
            let programs: Vec<&str> = cursor.stages().iter().map(ExecAction::program).collect();
            let step = programs.join("|");
            let outcome = if step == failing { failed(code) } else { EffectOutcome::Ok };
            steps.push(step);
            match cursor.advance(outcome) {
                ControlFlow::Continue(next) => cursor = next,
                ControlFlow::Break(ended) => return (steps.join(" "), ended),
            }
        }
        unreachable!("a run ends")
    }

    fn failed(code: i32) -> EffectOutcome {
        EffectOutcome::Failed(Termination::Exit { code })
    }

    /// Actions run in turn, to the first that fails, by whose failure the run ends; a pipe is one of
    /// them. A predicate's failure is none of the run's: it picks the `else`, or nothing where there
    /// is none. A branch runs in its own turn, and past it, whichever ran, what stands after the
    /// conditional, but for a failure inside the branch.
    #[test]
    fn a_run_goes_by_how_each_step_ends() {
        const OK: EffectOutcome = EffectOutcome::Ok;
        let in_turn = [run("a"), pipe(["b", "c"]), run("d")];
        let both = [when("p", [run("t"), run("u")], [run("e"), run("f")]), run("a")];
        let no_else = [when("p", [run("t")], []), run("a")];
        let no_then = [when("p", [], [run("e")]), run("a")];
        let last = [run("a"), when("p", [run("t")], [])];
        let inner = when("q", [run("t")], [run("e")]);
        let nested = [when("p", [inner, run("u")], [run("f")]), run("a")];
        for (actions, failing, steps, ended) in [
            (&in_turn[..], "", "a b|c d", OK),
            (&in_turn, "a", "a", failed(1)),
            (&in_turn, "b|c", "a b|c", failed(2)),
            (&in_turn, "d", "a b|c d", failed(3)),
            (&both, "", "p t u a", OK),
            (&both, "p", "p e f a", OK),
            (&both, "t", "p t", failed(2)),
            (&no_else, "", "p t a", OK),
            (&no_else, "p", "p a", OK),
            (&no_then, "", "p a", OK),
            (&no_then, "p", "p e a", OK),
            (&last, "p", "a p", OK),
            (&nested, "", "p q t u a", OK),
            (&nested, "q", "p q e u a", OK),
            (&nested, "p", "p f a", OK),
        ] {
            let walked = follow(actions, failing);
            assert_eq!(walked, (steps.to_owned(), ended), "where `{failing}` fails");
        }
        assert!(ActionCursor::new(&[]).is_none(), "no action to stand at");
    }
}
