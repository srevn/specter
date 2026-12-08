//! The Sub an attach minted, read off a [`StepOutput`]: an [`crate::Input::AttachSub`] answers
//! through the [`crate::Diagnostic::SubAttached`] it narrates.

use crate::diagnostic::Diagnostic;
use crate::ids::SubId;
use crate::output::StepOutput;

/// First [`SubId`] minted by a [`crate::Diagnostic::SubAttached`].
///
/// Returns `None` if no such diagnostic is present — i.e., the attach was rejected at the path gate
/// ([`crate::Diagnostic::AttachPathInvalid`]) or the output is from a non-attach step.
#[must_use]
pub fn first_attached_sub(out: &StepOutput) -> Option<SubId> {
    out.diagnostics.iter().find_map(|d| match d {
        Diagnostic::SubAttached { sub, .. } => Some(sub.id),
        _ => None,
    })
}
