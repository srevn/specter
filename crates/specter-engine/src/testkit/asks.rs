//! What a step asks the sensor, read as its round puts it, for the crate's unit tests alone.

use crate::step::Step;
use crate::tree::{Resource, Tree};
use specter_core::{ClassSet, ResourceId};

/// What `step` asks the sensor: each slot it owes a word on, in slot order, beside what the round
/// puts to it against `tree` ([`crate::Engine::answer_watches`]): the union the slot's watch is asked
/// for, or `None` where no claim holds the slot and it is let go.
pub(crate) fn asks(tree: &Tree, step: &Step) -> Vec<(ResourceId, Option<ClassSet>)> {
    step.asks
        .keys()
        .map(|&resource| {
            (resource, tree.get(resource).filter(|r| r.is_claimed()).map(Resource::events_union))
        })
        .collect()
}
