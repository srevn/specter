//! A scan's globs as a test spells them.

use crate::Glob;
use std::collections::BTreeSet;
use std::sync::Arc;

/// The globs `sources` spell, as an `include` or an `exclude` holds them.
#[must_use]
pub fn globs<const N: usize>(sources: [&str; N]) -> Arc<BTreeSet<Glob>> {
    Arc::new(sources.map(|source| Glob::compile(source).expect("a test glob")).into())
}
