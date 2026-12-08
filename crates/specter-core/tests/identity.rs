//! The identity tiers together: shared Profile via `config_hash`, distinct Profile across
//! `max_settle`/`pattern`, detach clears the slot's record, slot semantics under Profile anchoring.
//!
//! These tests intentionally exercise the Sub addition flow (find then attach if absent) so any
//! future shape change here is visible at this seam.

use specter_core::program::{BranchTarget, ProgramBuilder, SpawnBody};
use specter_core::{
    ActionProgram, ArgPart, ArgTemplate, ClassSet, EffectScope, ExecAction, GlobPattern,
    Placeholder, Profile, ProfileIdentity, ProfileMap, ResourceRole, SpawnSpec, Sub, SubParameters,
    SubRegistry, SubtreeScan, Tree,
};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

const SETTLE: Duration = Duration::from_millis(100);
const MAX_SETTLE: Duration = Duration::from_secs(6);
const NO_EVENTS: ClassSet = ClassSet::EMPTY;

fn bare_scan() -> SubtreeScan {
    SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build()
}

fn build_program() -> Arc<ActionProgram> {
    let mut builder = ProgramBuilder::new();
    let handle = builder.emit(SpawnBody::Exec(ExecAction::new(
        [ArgTemplate::new([
            ArgPart::literal("/bin/build"),
            ArgPart::Placeholder(Placeholder::Path),
        ])],
        Duration::MAX,
    )));
    builder.patch_on_ok(handle, BranchTarget::Escape).unwrap();
    builder.patch_on_failed(handle, BranchTarget::Terminate).unwrap();
    Arc::new(builder.build().unwrap())
}

#[test]
fn shared_profile_via_config_hash() {
    let mut tree = Tree::new();
    let mut profiles = ProfileMap::new();
    let mut subs = SubRegistry::new();

    let resource = tree.ensure_root("/anchor", ResourceRole::User);
    let scan = bare_scan();
    let hash = ProfileIdentity::new(scan.clone(), MAX_SETTLE, NO_EVENTS).config_hash();

    // Sub A: creates the Profile (find = None).
    let profile_a = tree.find_profile(resource, hash).unwrap_or_else(|| {
        profiles.attach(
            &mut tree,
            Profile::new(resource, ProfileIdentity::new(scan.clone(), MAX_SETTLE, NO_EVENTS), None),
        )
    });
    let _sub_a = subs.insert(Sub::declared(
        profile_a,
        "build-a".into(),
        SubParameters {
            settle: SETTLE,
            spawn: SpawnSpec::new(build_program(), EffectScope::SubtreeRoot),
        },
    ));

    // Sub B: same (resource, hash); reuses the Profile.
    let profile_b = tree.find_profile(resource, hash).expect("Profile exists from Sub A's attach");
    assert_eq!(profile_a, profile_b, "shared Profile across matching configs");

    assert_eq!(profiles.len(), 1);
    assert_eq!(tree.profiles(resource).count(), 1);
}

#[test]
fn distinct_profile_for_distinct_max_settle() {
    let mut tree = Tree::new();
    let mut profiles = ProfileMap::new();

    let resource = tree.ensure_root("/anchor", ResourceRole::User);

    let short_profile = profiles.attach(
        &mut tree,
        Profile::new(
            resource,
            ProfileIdentity::new(bare_scan(), Duration::from_secs(6), NO_EVENTS),
            None,
        ),
    );
    let long_profile = profiles.attach(
        &mut tree,
        Profile::new(
            resource,
            ProfileIdentity::new(bare_scan(), Duration::from_secs(12), NO_EVENTS),
            None,
        ),
    );

    assert_ne!(short_profile, long_profile);
    assert_eq!(profiles.len(), 2);
    assert_eq!(tree.profiles(resource).count(), 2);
}

#[test]
fn distinct_profile_for_distinct_pattern() {
    let mut tree = Tree::new();
    let mut profiles = ProfileMap::new();

    let resource = tree.ensure_root("/anchor", ResourceRole::User);

    let rs_scan = SubtreeScan::builder()
        .pattern(GlobPattern::compile("*.rs").unwrap())
        .max_depth(NonZeroU32::new(1))
        .build();
    let txt_scan = SubtreeScan::builder()
        .pattern(GlobPattern::compile("*.txt").unwrap())
        .max_depth(NonZeroU32::new(1))
        .build();

    let rs_profile = profiles.attach(
        &mut tree,
        Profile::new(resource, ProfileIdentity::new(rs_scan, MAX_SETTLE, NO_EVENTS), None),
    );
    let txt_profile = profiles.attach(
        &mut tree,
        Profile::new(resource, ProfileIdentity::new(txt_scan, MAX_SETTLE, NO_EVENTS), None),
    );

    assert_ne!(rs_profile, txt_profile);
}

#[test]
fn detach_removes_the_profile_and_its_slots_record() {
    let mut tree = Tree::new();
    let mut profiles = ProfileMap::new();

    let resource = tree.ensure_root("/anchor", ResourceRole::User);
    let profile = profiles.attach(
        &mut tree,
        Profile::new(resource, ProfileIdentity::new(bare_scan(), MAX_SETTLE, NO_EVENTS), None),
    );

    profiles.detach(&mut tree, profile);

    assert!(profiles.get(profile).is_none());
    assert!(
        tree.find_profile(
            resource,
            ProfileIdentity::new(bare_scan(), MAX_SETTLE, NO_EVENTS).config_hash()
        )
        .is_none()
    );
    assert_eq!(tree.profiles(resource).next(), None);
}

#[test]
fn rename_after_detach_yields_fresh_id() {
    // Mimics the engine's rename handling: detach Profile → try_reap → ensure with a new segment.
    // The cascade in `try_reap` also frees the now-orphaned `/dir` parent (no other claims), so the
    // post-reap re-attach re-creates the full path — the engine's own `attach_sub` does exactly this
    // via `materialize_path`.
    let mut tree = Tree::new();
    let mut profiles = ProfileMap::new();
    let parent = tree.ensure_root("/dir", ResourceRole::User);

    let old_resource =
        tree.ensure_child(parent, "foo.c", ResourceRole::User).expect("test live parent");
    let profile = profiles.attach(
        &mut tree,
        Profile::new(old_resource, ProfileIdentity::new(bare_scan(), MAX_SETTLE, NO_EVENTS), None),
    );

    // Rename: engine detaches the Profile, then try_reaps the slot.
    profiles.detach(&mut tree, profile);
    assert!(tree.try_reap(old_resource), "post-detach reap must succeed");
    assert!(tree.get(parent).is_none(), "cascade reaped the now-orphaned parent");

    // Re-ensure the path (the engine's own re-attach flow). The fresh `/dir` slot gets a new id;
    // the renamed `bar.c` under it likewise.
    let parent_fresh = tree.ensure_root("/dir", ResourceRole::User);
    let new_resource =
        tree.ensure_child(parent_fresh, "bar.c", ResourceRole::User).expect("test live parent");
    assert_ne!(parent, parent_fresh, "parent slot was reaped and re-minted");
    assert_ne!(old_resource, new_resource, "renamed slot yields fresh id");
}

#[test]
fn recreate_at_anchored_slot_keeps_id() {
    // Mimics `touch foo.c` recreating after a delete that didn't detach the Profile.
    let mut tree = Tree::new();
    let mut profiles = ProfileMap::new();
    let parent = tree.ensure_root("/dir", ResourceRole::User);
    let id = tree.ensure_child(parent, "foo.c", ResourceRole::User).expect("test live parent");
    let _profile = profiles.attach(
        &mut tree,
        Profile::new(id, ProfileIdentity::new(bare_scan(), MAX_SETTLE, NO_EVENTS), None),
    );

    // try_reap without detach: slot is anchored by Profile, refused.
    assert!(!tree.try_reap(id), "Profile-anchored slot must not reap");

    // Same (parent, segment) returns the same id.
    let reused = tree.ensure_child(parent, "foo.c", ResourceRole::User).expect("test live parent");
    assert_eq!(id, reused, "anchored slot reused on re-ensure");
}
