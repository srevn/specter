//! What a step asks the sensor, read as its round puts it, for the crate's unit tests alone.

use crate::StepOutput;
use crate::model::{Resource, Tree};
use specter_core::{ClassSet, ResourceId};

/// What `out` asks the sensor, in slot order, as the round puts it against `tree`: each slot it owes
/// a word on, beside the union the slot's watch is asked for, or `None` where no claim holds the
/// slot and it is let go ([`crate::Engine::answer_watches`]).
pub(crate) fn asks(tree: &Tree, out: &StepOutput) -> Vec<(ResourceId, Option<ClassSet>)> {
    out.asks
        .keys()
        .map(|&resource| {
            (resource, tree.get(resource).filter(|r| r.is_claimed()).map(Resource::events_union))
        })
        .collect()
}
