//! An Effect at a default a test writes the fields it reads over.

use crate::testkit::{true_actions, watch_name};
use crate::{CorrelationId, Effect, EffectTarget, ResourceKind, WatchId};
use std::path::Path;
use std::sync::Arc;

/// An Effect as no watch in particular fires it: `/bin/true` in `/` over its whole subtree, with no
/// diff, unforced, correlated 0, excluding nothing, its watch `w` under the null key.
#[must_use]
pub fn effect() -> Effect {
    Effect {
        watch: WatchId::default(),
        correlation: CorrelationId::default(),
        forced: false,
        watch_name: watch_name("w"),
        actions: true_actions(),
        anchor_path: Arc::from(Path::new("/")),
        anchor_kind: ResourceKind::Dir,
        exclude: Arc::default(),
        target: EffectTarget::Subtree { diff: None },
    }
}
