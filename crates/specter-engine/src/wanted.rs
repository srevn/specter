//! The watches an operator wants, handed whole: the watches requests made are brought to them, every
//! watch that leaves before any that arrives.

use crate::Engine;
use crate::model::Watch;
use crate::output::StepOutput;
use smallvec::SmallVec;
use specter_core::{DetachReason, Diagnostic, WatchId, WatchRequest, WatchSet};

impl Engine {
    /// Bring the watches requests made to `wanted`: what is held and is not wanted as it sits leaves,
    /// then each request is held as asked or attaches. A match follows its dynamic watch and is no
    /// part of either pass. Once the set stands, what a leaver held back or stood between is rested
    /// ([`Self::sweep_draining`]).
    ///
    /// Each leaver's `watch_detached`, with what follows from it, is said in the names' order; then
    /// each `watch_rebound` or `watch_attached`, in the names' order. A replaced watch's two lines
    /// are in one step, apart.
    pub(crate) fn on_watches(&mut self, wanted: &WatchSet, out: &mut StepOutput) {
        // Every leaver before any arrival, since a replaced watch's successor takes its name.
        // Collected first: a detach writes the registry this reads.
        let leavers: SmallVec<[(WatchId, DetachReason); 4]> = self
            .watches
            .requested()
            .filter_map(|(id, watch)| match wanted.get(watch.name()) {
                None => Some((id, DetachReason::Removed)),
                Some(request) if self.sits_as(watch, request) => None,
                Some(_) => Some((id, DetachReason::Replaced)),
            })
            .collect();
        for (id, reason) in leavers {
            self.detach(id, reason, out);
        }
        for request in wanted.iter() {
            match self.watches.find_requested(&request.name) {
                // The first pass took every watch that sat otherwise, and a detach's cascade takes
                // only a dynamic watch's matches: what still holds the name sits as asked, and runs
                // what the request says.
                Some(id) => {
                    if let Some(watch) = self.watches.get_mut(id)
                        && watch.rebind(&request.parameters)
                    {
                        out.diagnostics
                            .push(Diagnostic::WatchRebound { watch: watch.reference(id) });
                    }
                }
                None => self.attach(request, out),
            }
        }
        // After the arrivals, which drop no hold: one standing where a leaver stood keeps what
        // drained through it held.
        self.sweep_draining(out);
    }

    /// Whether `watch`, one a request made, sits where `request` asks: at its path, and on the seat
    /// an attach of `request` founds ([`Watch::sits_as`]).
    fn sits_as(&self, watch: &Watch, request: &WatchRequest) -> bool {
        // A held watch's anchor is live by the attach and detach edges. One in breach sits nowhere:
        // loud in a debug build, and replaced in a release one, its request attaching on a tree of
        // its own.
        let Some(anchor) = self.tree.get(watch.anchor()) else {
            debug_assert!(false, "a held watch's anchor is live (watch = {})", watch.name());
            return false;
        };
        // A slot's path is spelled as the request's is, so the bytes compare; a pattern's prefix is
        // its dynamic watch's anchor.
        anchor.path().as_os_str() == request.target.path().as_str() && watch.sits_as(request)
    }
}
