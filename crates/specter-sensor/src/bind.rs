//! What both backends' binds share.

use specter_core::EntryStat;

/// What a watch is on. A bind puts one on a regular file or a directory and on nothing else, so no
/// other kind reaches a translator or a normalizer.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Kind {
    File,
    Dir,
}

impl Kind {
    /// The kind of the entry `stat` describes.
    pub(crate) const fn of(stat: EntryStat) -> Self {
        match stat {
            EntryStat::File { .. } => Self::File,
            EntryStat::Dir(_) => Self::Dir,
        }
    }
}
