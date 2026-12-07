//! An Effect at a default a test writes the fields it reads over.

use crate::testkit::empty_program;
use crate::{CorrelationId, Effect, EffectTarget, ProfileId, ResourceId, ResourceKind, SubId};
use compact_str::CompactString;
use std::path::Path;
use std::sync::Arc;

/// An Effect as no watch in particular fires it: `/bin/true` in `/` over its whole subtree, with no
/// diff, unforced and unnamed, correlated 0, excluding nothing, its ids the null keys.
#[must_use]
pub fn effect() -> Effect {
    Effect {
        sub: SubId::default(),
        profile: ProfileId::default(),
        anchor: ResourceId::default(),
        correlation: CorrelationId::default(),
        forced: false,
        sub_name: CompactString::default(),
        program: empty_program(),
        anchor_path: Arc::from(Path::new("/")),
        anchor_kind: ResourceKind::Dir,
        exclude: Arc::default(),
        target: EffectTarget::Subtree { diff: None },
    }
}
