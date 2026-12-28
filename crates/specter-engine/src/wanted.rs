//! The watches an operator wants, handed whole: the watches requests made are brought to them, every
//! watch that leaves before any that arrives.

use crate::Engine;
use crate::step::Step;
use smallvec::SmallVec;
use specter_core::{DetachReason, Diagnostic, Line, WatchId, WatchSet};

impl Engine {
    /// Bring the watches requests made to `set`: what is held and is not wanted as it sits leaves,
    /// then each watch wanted is held as asked or attaches. A match follows its dynamic watch and
    /// is no part of either pass.
    ///
    /// Each leaver's `watch_detached`, with what follows from it, is said in the names' order; then
    /// each `watch_rebound` or `watch_attached`, in the names' order. A replaced watch's two lines
    /// are in one step, apart.
    pub(crate) fn on_watches(&mut self, set: &WatchSet, step: &mut Step) {
        // Every leaver before any arrival, since a replaced watch's successor takes its name.
        // Collected first: a detach writes the registry this reads.
        let leavers: SmallVec<[(WatchId, DetachReason); 4]> = self
            .watches
            .requested()
            .filter_map(|(id, watch)| match set.get(&watch.seat.name) {
                None => Some((id, DetachReason::Removed)),
                Some(wanted) if watch.sits_as(wanted) => None,
                Some(_) => Some((id, DetachReason::Replaced)),
            })
            .collect();
        for (id, reason) in leavers {
            self.detach(id, reason, step);
        }
        for wanted in set.iter() {
            let request = &wanted.request;
            // The first pass took every watch that sat otherwise, and a detach's cascade takes only
            // a dynamic watch's matches: what still holds the name sits as asked, and runs what the
            // request says.
            match self.watches.rebind(request) {
                // By value: actions read again are equal by what they hold, and shared ones by their
                // pointer.
                Some(prior) if prior.parameters != request.parameters => step.say(Line {
                    watch: Some(request.name.clone()),
                    diagnostic: Diagnostic::WatchRebound,
                }),
                Some(_) => {}
                None => self.attach(wanted, step),
            }
        }
    }
}
