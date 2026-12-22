//! The engine end to end, through its public surface: each module drives an `Engine` over the flow
//! it is named for, over a stated disk through the testkit's `Harness`, and reads what each step
//! hands back.

mod absorb;
mod account;
mod anchor;
mod discovery;
mod due;
mod filtering;
mod fire;
mod forced;
mod lifecycle;
mod nested;
mod obligation;
mod overflow;
mod pacing;
mod parent;
mod park;
mod pending;
mod refusal;
mod seed;
mod wanted;

use specter_core::testkit::root_path;
use specter_core::{
    ChildEntry, ClassSet, DescentWitness, DetachReason, Diagnostic, DirChild, DirSnapshot,
    LossyPath, ProbeOutcome, ProbeRead, ProbeRequest, ProofAuthority, ProofObligation,
    StateAccount, StateLabel, SubtreeWalk, WatchRef, WatchRequest,
};
use specter_engine::StepOutput;
use specter_engine::testkit::{Harness, anchor_request};
use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;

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
        ProbeRead::Subtree(SubtreeWalk { obligation: ProofObligation::WholeSubtree, .. })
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
    out.diagnostics
        .iter()
        .filter(|line| {
            matches!(
                line,
                Diagnostic::PendingPathAwaitingSegment { .. }
                    | Diagnostic::PendingPathUnwatchable { .. }
                    | Diagnostic::PendingPathLookFailed { .. }
                    | Diagnostic::PendingPathMaterialized { .. }
                    | Diagnostic::WatchParked { .. }
                    | Diagnostic::WatchClaimPurged { .. }
                    | Diagnostic::KernelWatchRefused { .. }
            )
        })
        .map(|line| line.tag().as_str())
        .collect()
}

/// The word and the witness `out` says a wait lifted with; `None` where it says no such line.
fn lifted(out: &StepOutput) -> Option<(StateLabel, DescentWitness)> {
    out.diagnostics.iter().find_map(|line| match line {
        Diagnostic::PendingPathMaterialized { prior, witness, .. } => Some((*prior, *witness)),
        _ => None,
    })
}

/// Each watch `out` says it detached, with why and how many of its commands its removal left running,
/// in the order it says them.
fn detached(out: &StepOutput) -> Vec<(WatchRef, DetachReason, Option<NonZeroU32>)> {
    out.diagnostics
        .iter()
        .filter_map(|line| match line {
            Diagnostic::WatchDetached { watch, reason, running } => {
                Some((watch.clone(), *reason, *running))
            }
            _ => None,
        })
        .collect()
}

/// Each directory `out` says a read could not read, in the order it says them.
fn unreadable(out: &StepOutput) -> Vec<LossyPath> {
    out.diagnostics
        .iter()
        .filter_map(|line| match line {
            Diagnostic::QuiescenceUnreadable { unread, .. } => Some(unread.clone()),
            _ => None,
        })
        .collect()
}

/// What a walk of `harness`'s disk answers `request` where it cannot read `dirs`, directories of
/// the listing the request reads that its prior does not hold: the disk's own answer (`Disk::probe`),
/// each of `dirs` held by its identity alone, denied, and the proof certified short of them. A
/// directory the prior holds is the walker's to stand its earlier listing in for.
fn undischarged<const N: usize>(
    harness: &Harness, request: &ProbeRequest, dirs: [&str; N],
) -> ProbeOutcome {
    let ProbeOutcome::SubtreeProven { snapshot, .. } = harness.disk().probe(request) else {
        panic!("{request:?} reads no listing")
    };
    let mut entries = snapshot.entries().clone();
    let mut denied = BTreeSet::new();
    for dir in dirs.map(Path::new) {
        assert_eq!(
            dir.parent(),
            Some(&*root_path(request)),
            "{} is no entry of the read",
            dir.display()
        );
        let name = dir.file_name().and_then(|name| name.to_str()).expect("a UTF-8 name");
        let fs_id = match entries.get(name) {
            Some(ChildEntry::Dir(read)) => read.fs_id(),
            other => panic!("{} is no directory of the listing: {other:?}", dir.display()),
        };
        entries.insert(name.into(), ChildEntry::Dir(DirChild::Denied(fs_id)));
        denied.insert(Arc::from(dir));
    }
    ProbeOutcome::SubtreeProven {
        snapshot: Arc::new(DirSnapshot::new(snapshot.root_metadata(), entries)),
        authority: ProofAuthority::certify(denied),
    }
}
