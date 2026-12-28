//! The engine end to end, through its public surface: each module drives an `Engine` over the flow
//! it is named for, over a stated disk through the testkit's `Harness`, and reads what each step
//! hands back.

mod absorb;
mod account;
mod alone;
mod anchor;
mod debt;
mod discovery;
mod due;
mod events;
mod filtering;
mod fire;
mod forced;
mod lifecycle;
mod look;
mod nested;
mod overflow;
mod pacing;
mod parent;
mod park;
mod pending;
mod refusal;
mod seed;
mod wanted;

use specter_core::{
    ClassSet, DetachReason, Diagnostic, LossyPath, PathWitness, ProbeRead, ProofObligation,
    StateAccount, StateLabel, SubtreeWalk, WatchRequest,
};
use specter_engine::StepOutput;
use specter_engine::testkit::{Harness, anchor_request};
use std::num::NonZeroU32;
use std::path::Path;

fn path(path: &str) -> LossyPath {
    LossyPath::from(Path::new(path))
}

/// The fixtures' watch `name` on `anchor`, hearing `events`.
fn request(name: &str, anchor: &str, events: ClassSet) -> WatchRequest {
    WatchRequest { events, ..anchor_request(name, anchor) }
}

/// The chains `name`'s read in flight reads afresh. Panics where it reads the whole subtree, or none
/// is in flight.
fn chains<'h>(harness: &'h Harness, name: &str) -> Vec<&'h Path> {
    match &harness.request(name).read {
        ProbeRead::Subtree(SubtreeWalk { obligation: ProofObligation::Chains(chains), .. }) => {
            chains.iter().map(AsRef::as_ref).collect()
        }
        other => panic!("{name}'s read reads no chains: {other:?}"),
    }
}

/// Whether `name`'s read in flight reads its whole subtree. Panics where none is in flight.
fn reads_whole(harness: &Harness, name: &str) -> bool {
    matches!(
        harness.request(name).read,
        ProbeRead::Subtree(SubtreeWalk { obligation: ProofObligation::Whole, .. })
    )
}

/// How long until `name`'s resting burst sends its next read. Panics where it rests for none.
fn reads_in_ms(harness: &Harness, name: &str) -> u64 {
    match harness.watch(name).state(harness.now()) {
        StateAccount::Batching { reads_in_ms, .. } => reads_in_ms,
        other => panic!("expected {name} batching, got {other:?}"),
    }
}

/// How long `name`'s read before its run has been in flight. Panics where none is.
fn read_ms(harness: &Harness, name: &str) -> u64 {
    match harness.watch(name).state(harness.now()) {
        StateAccount::Verifying { read_ms, .. } => read_ms,
        other => panic!("expected {name} reading, got {other:?}"),
    }
}

/// The lines `out` says of a watch without its anchor and of a watch the kernel refused, by tag, in
/// the order it says them.
fn said(out: &StepOutput) -> Vec<&'static str> {
    out.lines
        .iter()
        .filter(|line| {
            matches!(
                line.diagnostic,
                Diagnostic::PendingPathAwaitingSegment { .. }
                    | Diagnostic::PendingPathUnwatchable { .. }
                    | Diagnostic::PendingPathLookFailed { .. }
                    | Diagnostic::PendingPathMaterialized { .. }
                    | Diagnostic::WatchParked { .. }
                    | Diagnostic::WatchClaimPurged { .. }
                    | Diagnostic::KernelWatchRefused { .. }
            )
        })
        .map(|line| line.diagnostic.tag().as_str())
        .collect()
}

/// The word and the witness `out` says a wait lifted with; `None` where it says no such line.
fn lifted(out: &StepOutput) -> Option<(StateLabel, PathWitness)> {
    out.lines.iter().find_map(|line| match &line.diagnostic {
        Diagnostic::PendingPathMaterialized { prior, witness } => Some((*prior, *witness)),
        _ => None,
    })
}

/// Each watch `out` says it detached, by its name, with why and how many of its commands its removal
/// left running, in the order it says them.
fn detached(out: &StepOutput) -> Vec<(&str, DetachReason, Option<NonZeroU32>)> {
    out.lines
        .iter()
        .filter_map(|line| match line.diagnostic {
            Diagnostic::WatchDetached { reason, running } => {
                Some((line.watch.as_deref()?, reason, running))
            }
            _ => None,
        })
        .collect()
}

/// Each directory `out` says a read could not read, in the order it says them.
fn unreadable(out: &StepOutput) -> Vec<LossyPath> {
    out.lines
        .iter()
        .filter_map(|line| match &line.diagnostic {
            Diagnostic::QuiescenceUnreadable { unread } => Some(unread.clone()),
            _ => None,
        })
        .collect()
}
