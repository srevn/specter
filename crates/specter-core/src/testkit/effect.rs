//! The fields an Effect carries but its shape, at a default a test writes the ones it reads over.

use crate::testkit::empty_program;
use crate::{CorrelationId, EffectCommon, ProfileId, ResourceId, ResourceKind, SubId};
use compact_str::CompactString;
use std::path::Path;
use std::sync::Arc;

/// What an Effect carries but its shape, as no watch in particular fires it: `/bin/true` in `/`,
/// unforced and unnamed, correlated 0, excluding nothing, its ids the null keys.
#[must_use]
pub fn effect_common() -> EffectCommon {
    EffectCommon {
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
    }
}
