//! The watches an operator wants, handed whole: the Subs requests made are brought to them, every
//! watch that leaves before any that arrives.

use crate::Engine;
use crate::model::Sub;
use crate::output::StepOutput;
use smallvec::SmallVec;
use specter_core::{
    DetachReason, Diagnostic, SubAttachRequest, SubAttachTarget, SubId, SubRef, WatchSet,
};
use std::time::Instant;

impl Engine {
    /// Bring the Subs requests made to `wanted`: what is held and is not wanted as it sits leaves,
    /// then each request is held as asked or attaches. A match follows its dynamic watch and is no
    /// part of either pass.
    ///
    /// Each leaver's `sub_detached`, with what follows from it, is said in the names' order; then
    /// each `sub_rebound` or `sub_attached`, in the names' order. A replaced watch's two lines are
    /// in one step, apart.
    pub(crate) fn on_watches(&mut self, wanted: &WatchSet, now: Instant, out: &mut StepOutput) {
        // Every leaver before any arrival, so no request attaches onto a tree a leaver still holds
        // at rest. Collected first: a detach writes the registry this reads.
        let leavers: SmallVec<[(SubId, DetachReason); 4]> = self
            .subs
            .requested()
            .filter_map(|(id, sub)| match wanted.get(&sub.name) {
                None => Some((id, DetachReason::Removed)),
                Some(request) if self.sits_as(sub, request) => None,
                Some(_) => Some((id, DetachReason::Replaced)),
            })
            .collect();
        for (sub, reason) in leavers {
            self.detach_sub(sub, reason, out);
        }
        for request in wanted.iter() {
            match self.subs.find_requested(&request.name) {
                // The first pass took every Sub that sat otherwise, and a detach's cascade takes
                // only what a template minted: what still holds the name sits as asked, and runs
                // what the request says.
                Some(sub) => {
                    if let Some(rebound) = self.subs.rebind(sub, &request.parameters) {
                        out.diagnostics.push(Diagnostic::SubRebound {
                            sub: SubRef {
                                id: sub,
                                name: rebound.name.clone(),
                                minted_by: rebound.minted_by(),
                            },
                        });
                    }
                }
                None => self.attach_sub(request, now, out),
            }
        }
    }

    /// Whether `sub`, a Sub a request made, sits where `request` asks: at its path, as its kind of
    /// watch, on the identity its knobs seal to. What an attach of `request` builds, read back: the
    /// kind of watch is its Profile's scan to state, a subtree's where a path founded it and a
    /// chain's where a pattern did.
    ///
    /// Where two knob sets share one key, the attach joins the other's Profile, which seals them
    /// not: the watch is replaced at each set stepped, a limit at a 64-bit collision's reach.
    fn sits_as(&self, sub: &Sub, request: &SubAttachRequest) -> bool {
        // Whole, so a field a request gains is sorted before it compiles: a seat's here, or a
        // parameter's, which `SubRegistry::rebind` brings about.
        let SubAttachRequest { name: _, target, scan, max_settle, events, parameters: _ } = request;
        // A held Sub's Profile and the slot it anchors at are live by the attach and detach edges.
        // One in breach sits nowhere: loud in a debug build, and replaced in a release one, its
        // request attaching on a tree of its own.
        let Some((profile, anchor)) = self
            .profiles
            .get(sub.profile())
            .and_then(|profile| Some((profile, self.tree.get(profile.resource())?)))
        else {
            debug_assert!(false, "a held Sub's Profile and anchor are live (sub = {})", sub.name);
            return false;
        };
        // A slot's path is spelled as the request's is, so the bytes compare; a pattern's prefix is
        // its template's anchor.
        anchor.path().as_os_str() == target.path().as_str()
            && match target {
                // A Sub that runs is found under the identity its knobs seal to, which no chain's
                // Profile holds: a template under the name sits on none.
                SubAttachTarget::Path(_) => profile.identity().seals(scan, *max_settle, *events),
                // A template is found under its chain, and stamps the identity the knobs seal to; a
                // Sub that runs under the name sits on no chain.
                SubAttachTarget::Pattern(pattern) => {
                    profile.config().match_chain() == Some(&pattern.chain)
                        && sub
                            .mint_spec()
                            .is_some_and(|spec| spec.identity().seals(scan, *max_settle, *events))
                }
            }
    }
}
