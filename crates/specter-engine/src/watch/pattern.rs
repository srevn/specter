//! What a dynamic watch makes of an answer taken into its view: which of the matches it lists are
//! due, and when the directories it could not read are asked for no more; and what it says as a pass
//! over its matches closes.

use crate::discovery::{MatchSet, UnsupportedMatch};
use crate::watch::state::{Baseline, HeldAnchor, MintNarration, PathSet, Reaction};
use crate::watch::turn::Turn;
use crate::watch::{AnswerVerdict, WatchState};
use specter_core::{Diagnostic, LossyPath, MintEntry, PriorDir, WindowOrigin};
use std::sync::Arc;

/// A dynamic watch that holds more matches than this makes [`Diagnostic::DiscoveryFanoutThreshold`],
/// once in its lifetime: the pattern is matching more targets than typical — likely a too-broad
/// pattern.
const FANOUT_WARNING_THRESHOLD: usize = 1000;

impl HeldAnchor {
    /// An answer is in the view of a dynamic watch: `origin` is what of it opens the window again,
    /// and `unread` the directories its walk names. What stood there as the watch attached is owed
    /// a watch by the answer that first lists it, for nothing else hears what changes in it. What
    /// appeared, and what is gone, waits for the burst to conclude: a match runs on all it holds,
    /// and many a name a read lists in motion is gone by the next.
    ///
    /// A directory it may not read is no motion, and holds up neither: it is taken into the view
    /// denied, or stands there as it was last read, and is asked for again, a `settle` on where the
    /// burst concluded. The burst is over once it concludes with none unread, or at its bound, where
    /// it names each and goes on without it ([`Diagnostic::DiscoveryDenied`]).
    pub(super) fn match_view(
        &mut self, origin: Option<WindowOrigin>, unread: &PathSet, baseline: &mut Baseline,
        turn: &mut Turn<'_>,
    ) -> AnswerVerdict {
        let matches = self.resolve_matches(baseline, turn);
        let came = matches.unlisted(MintEntry::Appeared).map(Arc::clone).collect();
        baseline.note_view(self, came, &turn.seat().path);
        // The walker names no directory its earlier listing holds denied: one the burst found so is
        // closed still where the view holds it so.
        let closed_still = self.debt().unread().iter().filter(|dir| matches.is_unlisted(dir));
        let unread = unread.iter().chain(closed_still).map(Arc::clone).collect();
        let Some(reason) = self.note_walk_read(unread, origin, turn.now(), turn.spec()) else {
            self.read_on(turn);
            return AnswerVerdict::OwesMints(matches.enumerated());
        };
        if self.debt().unread().is_empty() || self.reads_last() {
            for dir in self.debt().unread().iter() {
                turn.say(Diagnostic::DiscoveryDenied {
                    watch: turn.reference(),
                    path: Arc::clone(dir).into(),
                });
            }
            self.discharge_burst(&reason, turn.now(), turn.spec());
        } else {
            // Nothing is let go of meanwhile: below a directory read before and closed since, only
            // what is owed says what to read once it opens.
            self.note_walk_unread(turn.now(), turn.spec());
            self.read_on(turn);
        }
        AnswerVerdict::OwesPass(matches)
    }

    /// What the view of a dynamic watch says of its pattern: each match entering by what `baseline`,
    /// the watch's, holds of the way to it ([`MatchSet::resolve`]). So it is asked before the
    /// baseline is moved to that view ([`Baseline::note_view`]).
    fn resolve_matches(&self, baseline: &Baseline, turn: &Turn<'_>) -> MatchSet {
        let seat = turn.seat();
        let (chain, entry) = (seat.scan_config.match_chain(), baseline.mint_entry());
        debug_assert!(chain.is_some(), "a dynamic watch walks a chain (watch = {:?})", turn.id());
        match self.view_dir().zip(chain) {
            Some((listing, chain)) => MatchSet::resolve(
                seat.anchor,
                &seat.path,
                listing,
                PriorDir::root(baseline.dir(), listing.root_metadata().fs_id()),
                entry,
                chain.terminus_depth(),
            ),
            None => MatchSet::from_file(seat.anchor, Arc::clone(&seat.path), entry),
        }
    }
}

impl WatchState {
    /// A dynamic watch's pass is over, and leaves it `minted_count` matches, one kept beneath a
    /// denied directory among them. It says, each once in its lifetime, that the pass went on without
    /// a match no watch can anchor, `unsupported` ([`Diagnostic::DiscoveryUnsupportedAnchorKind`]),
    /// and that its matches grew past [`FANOUT_WARNING_THRESHOLD`].
    pub(crate) fn close_pass(
        &mut self, minted_count: usize, unsupported: Option<UnsupportedMatch>, turn: &mut Turn<'_>,
    ) {
        let Reaction::Mint { state, .. } = &mut self.reaction else {
            debug_assert!(false, "close_pass: a watch with no pass (watch = {:?})", turn.id());
            return;
        };
        if let Some(UnsupportedMatch { relative, kind }) = unsupported
            && state.narrate_once(MintNarration::UnsupportedAnchorKind)
        {
            turn.say(Diagnostic::DiscoveryUnsupportedAnchorKind {
                watch: turn.reference(),
                path: LossyPath::from(&*relative.under(&turn.seat().path)),
                kind,
            });
        }
        // The count first: a pass below the threshold leaves its line unmade.
        if minted_count > FANOUT_WARNING_THRESHOLD
            && state.narrate_once(MintNarration::FanoutThreshold)
        {
            turn.say(Diagnostic::DiscoveryFanoutThreshold {
                watch: turn.reference(),
                count: minted_count,
            });
        }
    }
}
