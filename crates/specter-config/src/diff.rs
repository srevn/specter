use crate::config::{Config, SubSpec};
use compact_str::CompactString;
use specter_core::{SubAttachRequest, SubRegistryDiff};
use std::collections::BTreeMap;

/// Compute the hot-reload diff between two validated [`Config`]s.
///
/// A pure function of `(old, new)` — no id maps. The returned [`SubRegistryDiff`] is **name-keyed**:
/// `removed` carries operator names; `added` / `modified_*` carry pre-id requests whose name lives
/// inside the request. The engine resolves name → id at apply time through its own authoritative
/// `by_name` index — identity resolution is a registry-owner operation, not the loader's. Dynamic
/// `[[watch]]` blocks ride the same buckets.
///
/// Filters both sides through [`Config::active_watches`] before the name-keyed comparison: a disabled
/// entry on either side is structurally equivalent to "absent." Flipping `enabled = true → false`
/// therefore surfaces as `removed`; the reverse as `added`. Edits to fields on a disabled entry are
/// invisible to the diff (the entry isn't in either filtered set) — they apply on the next `false →
/// true` transition via the fresh attach.
///
/// Modified entries are partitioned by `SubSpec::requires_new_profile`:
///
/// - **`modified_identity`** — the target / scan / `max_settle` / events differ, for either kind of
///   watch; a path edit across the `is_dynamic` boundary changes the target's kind. The engine asks
///   the attach's gate, then runs `detach_old → attach_new`.
/// - **`modified_parameters`** — only what the request's
///   [`SubParameters`](specter_core::SubParameters) carries differs, for either kind. The engine
///   rebinds the live Sub in place, a template with the set it minted; no Profile churn, no
///   kernel-watch flap, no baseline loss.
///
/// The partition is exhaustive and disjoint: every modified entry lands in exactly one bucket.
///
/// Determinism: `removed` is name-ordered structurally — it is built from a `BTreeMap`'s `keys()`
/// iterator (ascending by API contract), so the order is established at construction and a debug-mode
/// `is_sorted` check pins the invariant without paying for a runtime sort. `modified_*` is
/// name-sorted load-bearing — built from source-order `active_watches`, sorted at the end via
/// `sort_unstable_by` (names are unique by validation, so stability is unobservable). `added`
/// preserves new-source order.
#[must_use]
pub fn diff(old: &Config, new: &Config) -> SubRegistryDiff {
    let old_by_name: BTreeMap<&CompactString, &SubSpec> =
        old.active_watches().map(|s| (&s.name, s)).collect();
    let new_by_name: BTreeMap<&CompactString, &SubSpec> =
        new.active_watches().map(|s| (&s.name, s)).collect();

    let mut added: Vec<SubAttachRequest> = Vec::new();
    let mut modified_identity: Vec<SubAttachRequest> = Vec::new();
    let mut modified_parameters: Vec<SubAttachRequest> = Vec::new();
    let mut removed: Vec<CompactString> = Vec::new();

    for new_spec in new.active_watches() {
        match old_by_name.get(&new_spec.name) {
            None => added.push(new_spec.to_attach_request()),
            Some(old_spec) if **old_spec == *new_spec => {} // unchanged
            Some(old_spec) if old_spec.requires_new_profile(new_spec) => {
                modified_identity.push(new_spec.to_attach_request());
            }
            Some(_) => modified_parameters.push(new_spec.to_attach_request()),
        }
    }

    for name in old_by_name.keys() {
        if !new_by_name.contains_key(name) {
            removed.push((*name).clone());
        }
    }

    // `removed` is collected from a `BTreeMap`'s keys, so it is already name-ordered by construction
    // — the debug assertion pins the invariant without paying for a runtime sort. Both `modified_*`
    // buckets are built from source-order `active_watches()` and are the load-bearing sort: replay
    // stability keys on config content, never slotmap mint order. Names are unique by validation,
    // so `sort_unstable_by` is observably indistinguishable from a stable sort and strictly cheaper.
    debug_assert!(removed.is_sorted(), "removed must inherit BTreeMap key order");
    modified_identity.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    modified_parameters.sort_unstable_by(|a, b| a.name.cmp(&b.name));

    SubRegistryDiff { added, removed, modified_identity, modified_parameters }
}

#[cfg(test)]
mod tests {
    use super::diff;
    use crate::config::Config;
    use compact_str::CompactString;
    use specter_core::SubAttachTarget;
    use std::str::FromStr;

    const ROOT: &str = "/";

    fn config(blocks: &[&str]) -> Config {
        let mut toml = String::new();
        for block in blocks {
            toml.push_str(block);
            toml.push('\n');
        }
        Config::from_str(&toml).expect("config valid")
    }

    fn block(name: &str, exec: &str) -> String {
        format!(
            "[[watch]]\nname = \"{name}\"\npath = \"{ROOT}\"\nactions = [{{ exec = [\"{exec}\"] }}]"
        )
    }

    /// Build a watch block with an explicit `settle`. `max_settle` is left to the default (1h), which
    /// is comfortably above the floor for any reasonable `settle`.
    fn block_full(name: &str, exec: &str, settle: &str) -> String {
        format!(
            "[[watch]]\nname = \"{name}\"\npath = \"{ROOT}\"\n\
             actions = [{{ exec = [\"{exec}\"] }}]\nsettle = \"{settle}\"\n",
        )
    }

    fn dynamic_block(name: &str, pattern: &str, exec: &str) -> String {
        format!(
            "[[watch]]\nname = \"{name}\"\npath = \"{pattern}\"\nactions = [{{ exec = [\"{exec}\"] }}]"
        )
    }

    fn dynamic_block_full(name: &str, pattern: &str, exec: &str, settle: &str) -> String {
        format!(
            "[[watch]]\nname = \"{name}\"\npath = \"{pattern}\"\n\
             actions = [{{ exec = [\"{exec}\"] }}]\nsettle = \"{settle}\"\n",
        )
    }

    // ---- Static (Sub) side ----

    #[test]
    fn empty_vs_empty_is_no_diff() {
        let old = config(&[]);
        let new = config(&[]);
        let diff = diff(&old, &new);
        assert!(diff.added.is_empty());
        assert_eq!(diff.removed, [] as [CompactString; 0]);
        assert!(diff.modified_identity.is_empty());
        assert!(diff.modified_parameters.is_empty());
    }

    #[test]
    fn add_only_populates_added_in_source_order() {
        let old = config(&[]);
        let new_blocks = [block("a", "echo"), block("b", "echo")];
        let refs: Vec<&str> = new_blocks.iter().map(String::as_str).collect();
        let new = config(&refs);

        let diff = diff(&old, &new);
        assert_eq!(diff.added.len(), 2);
        assert_eq!(diff.added[0].name, "a");
        assert_eq!(diff.added[1].name, "b");
        assert_eq!(diff.removed, [] as [CompactString; 0]);
        assert!(diff.modified_identity.is_empty());
        assert!(diff.modified_parameters.is_empty());
    }

    #[test]
    fn remove_only_populates_removed_with_watch_name() {
        let old_blocks = [block("a", "echo")];
        let refs: Vec<&str> = old_blocks.iter().map(String::as_str).collect();
        let old = config(&refs);
        let new = config(&[]);

        let diff = diff(&old, &new);
        assert!(diff.added.is_empty());
        assert_eq!(diff.removed, vec![CompactString::from("a")]);
        assert!(diff.modified_identity.is_empty());
        assert!(diff.modified_parameters.is_empty());
    }

    #[test]
    fn identical_configs_yield_empty_diff() {
        let blocks = [block("a", "echo")];
        let refs: Vec<&str> = blocks.iter().map(String::as_str).collect();
        let old = config(&refs);
        let new = config(&refs);
        let diff = diff(&old, &new);
        assert!(diff.added.is_empty());
        assert_eq!(diff.removed, [] as [CompactString; 0]);
        assert!(diff.modified_identity.is_empty());
        assert!(diff.modified_parameters.is_empty());
    }

    /// Command change ⇒ per-Sub field only ⇒ `modified_parameters`. The identity bucket stays empty:
    /// the partition is exhaustive and disjoint per watch name.
    #[test]
    fn different_command_lands_in_modified_parameters() {
        let old_blocks = [block("a", "echo")];
        let new_blocks = [block("a", "fmt")];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&new_blocks.iter().map(String::as_str).collect::<Vec<_>>());

        let diff = diff(&old, &new);
        assert!(diff.added.is_empty());
        assert_eq!(diff.removed, [] as [CompactString; 0]);
        assert!(diff.modified_identity.is_empty());
        assert_eq!(diff.modified_parameters.len(), 1);
        assert_eq!(diff.modified_parameters[0].name, "a");
    }

    #[test]
    fn add_remove_modify_mix() {
        let old_blocks = [block("a", "echo"), block("b", "echo"), block("c", "echo")];
        let new_blocks = [block("a", "fmt"), block("c", "echo"), block("d", "echo")];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&new_blocks.iter().map(String::as_str).collect::<Vec<_>>());

        let diff = diff(&old, &new);

        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].name, "d");

        assert_eq!(diff.removed, vec![CompactString::from("b")]);

        // `block("a", "echo") → block("a", "fmt")` is a program-only change ⇒ `modified_parameters`.
        assert!(diff.modified_identity.is_empty());
        assert_eq!(diff.modified_parameters.len(), 1);
        assert_eq!(diff.modified_parameters[0].name, "a");
    }

    #[test]
    fn reorder_only_yields_empty_diff() {
        let order_a = [block("a", "echo"), block("b", "echo")];
        let order_b = [block("b", "echo"), block("a", "echo")];
        let old = config(&order_a.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&order_b.iter().map(String::as_str).collect::<Vec<_>>());

        let diff = diff(&old, &new);
        assert!(diff.added.is_empty());
        assert_eq!(diff.removed, [] as [CompactString; 0]);
        assert!(diff.modified_identity.is_empty());
        assert!(diff.modified_parameters.is_empty());
    }

    #[test]
    fn rename_yields_added_plus_removed() {
        let old_blocks = [block("a", "echo")];
        let new_blocks = [block("z", "echo")];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&new_blocks.iter().map(String::as_str).collect::<Vec<_>>());

        let diff = diff(&old, &new);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].name, "z");
        assert_eq!(diff.removed, vec![CompactString::from("a")]);
        assert!(diff.modified_identity.is_empty());
        assert!(diff.modified_parameters.is_empty());
    }

    /// `settle` is a per-Sub field, not a Profile-identity field ⇒ `modified_parameters`. Pinning
    /// the bucket guards against a future `settle`-into-identity drift that would silently re-route
    /// this case through `modified_identity` (detach+attach with baseline loss) instead of in-place
    /// rebind.
    #[test]
    fn settle_change_lands_in_modified_parameters() {
        let old_blocks = [block_full("a", "echo", "200ms")];
        let new_blocks = [block_full("a", "echo", "500ms")];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&new_blocks.iter().map(String::as_str).collect::<Vec<_>>());

        let diff = diff(&old, &new);
        assert!(diff.added.is_empty());
        assert_eq!(diff.removed, [] as [CompactString; 0]);
        assert!(diff.modified_identity.is_empty());
        assert_eq!(diff.modified_parameters.len(), 1);
    }

    #[test]
    fn removed_sorted_by_name() {
        let old_blocks = [block("c", "echo"), block("a", "echo"), block("b", "echo")];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&[]);
        let diff = diff(&old, &new);
        assert_eq!(
            diff.removed,
            vec![CompactString::from("a"), CompactString::from("b"), CompactString::from("c"),]
        );
    }

    #[test]
    fn modified_parameters_sorted_by_name() {
        let old_blocks = [block("b", "echo"), block("a", "echo")];
        let new_blocks = [block("b", "fmt"), block("a", "fmt")];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&new_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let diff = diff(&old, &new);
        let order: Vec<&str> = diff.modified_parameters.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(order, vec!["a", "b"]);
    }

    /// `events` folds into `ProfileIdentity::config_hash` ⇒ `modified_identity`. Same role guard as
    /// [`settle_change_lands_in_modified_parameters`]: pinning the bucket makes a future
    /// identity-into-params drift visible at the diff layer.
    #[test]
    fn events_change_lands_in_modified_identity() {
        let old_blocks = [block("a", "echo")];
        let new_blocks = [format!(
            "[[watch]]\nname = \"a\"\npath = \"{ROOT}\"\n\
             actions = [{{ exec = [\"echo\"] }}]\nevents = [\"content\"]"
        )];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&new_blocks.iter().map(String::as_str).collect::<Vec<_>>());

        let diff = diff(&old, &new);
        assert!(diff.added.is_empty());
        assert_eq!(diff.removed, [] as [CompactString; 0]);
        assert!(diff.modified_parameters.is_empty());
        assert_eq!(diff.modified_identity.len(), 1);
        assert_eq!(diff.modified_identity[0].name, "a");
        assert_eq!(diff.modified_identity[0].events, specter_core::ClassSet::CONTENT);
    }

    #[test]
    fn explicit_events_equal_to_default_yields_no_diff() {
        // A user adding `events = ["structure", "content"]` cosmetically (matching the implicit
        // subtree-root default) must not churn the Profile.
        let old_blocks = [block("a", "echo")];
        let new_blocks = [format!(
            "[[watch]]\nname = \"a\"\npath = \"{ROOT}\"\n\
             actions = [{{ exec = [\"echo\"] }}]\nevents = [\"structure\", \"content\"]"
        )];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&new_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let diff = diff(&old, &new);
        assert!(diff.modified_identity.is_empty(), "identity bucket: {:?}", diff.modified_identity);
        assert!(
            diff.modified_parameters.is_empty(),
            "parameters bucket: {:?}",
            diff.modified_parameters
        );
    }

    #[test]
    fn events_class_order_does_not_affect_diff() {
        // Class set is bitmask-equality, not list-order — the parser collapses both orderings to
        // the same ClassSet.
        let old_blocks = [format!(
            "[[watch]]\nname = \"a\"\npath = \"{ROOT}\"\n\
             actions = [{{ exec = [\"echo\"] }}]\nevents = [\"structure\", \"content\"]"
        )];
        let new_blocks = [format!(
            "[[watch]]\nname = \"a\"\npath = \"{ROOT}\"\n\
             actions = [{{ exec = [\"echo\"] }}]\nevents = [\"content\", \"structure\"]"
        )];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&new_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let diff = diff(&old, &new);
        assert!(diff.modified_identity.is_empty(), "identity bucket: {:?}", diff.modified_identity);
        assert!(
            diff.modified_parameters.is_empty(),
            "parameters bucket: {:?}",
            diff.modified_parameters
        );
    }

    /// `scan` (recursive flag) folds into `ProfileIdentity::config_hash` ⇒ `modified_identity`. Same
    /// name, same path, different scan ⇒ the Sub must move to a different Profile. Distinct from
    /// `events_change_lands_in_modified_identity` because `scan` is a nested struct (`ScanConfig`)
    /// where `events` is a `ClassSet` bitmask — exercising a struct-equality path the bitmask test
    /// doesn't.
    #[test]
    fn scan_change_lands_in_modified_identity() {
        let old_blocks = [block("a", "echo")];
        let new_blocks = [format!(
            "[[watch]]\nname = \"a\"\npath = \"{ROOT}\"\n\
             actions = [{{ exec = [\"echo\"] }}]\nrecursive = false\n",
        )];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&new_blocks.iter().map(String::as_str).collect::<Vec<_>>());

        let diff = diff(&old, &new);
        assert!(diff.modified_parameters.is_empty());
        assert_eq!(diff.modified_identity.len(), 1);
        assert_eq!(diff.modified_identity[0].name, "a");
    }

    // ---- Discovery (dynamic) side ----

    /// Adding a fresh dynamic [[watch]] populates `added` in source order with requests addressed
    /// to their patterns. Nothing on the old side, so no removed / modified entries.
    #[test]
    fn discovery_added_populates_added_in_source_order() {
        let old = config(&[]);
        let new_blocks = [
            dynamic_block("logs", "/srv/log/*", "echo"),
            dynamic_block("sites", "/srv/*/site", "fmt"),
        ];
        let refs: Vec<&str> = new_blocks.iter().map(String::as_str).collect();
        let new = config(&refs);

        let diff = diff(&old, &new);
        assert_eq!(diff.added.len(), 2);
        assert_eq!(diff.added[0].name, "logs");
        assert_eq!(diff.added[1].name, "sites");
        assert!(diff.added.iter().all(|r| matches!(r.target, SubAttachTarget::Pattern(_))));
        assert_eq!(diff.removed, [] as [CompactString; 0]);
        assert!(diff.modified_identity.is_empty());
        assert!(diff.modified_parameters.is_empty());
    }

    /// Removing a dynamic [[watch]] populates `removed` with the operator name — the engine's detach
    /// cascade reaps the minted set from the template Sub.
    #[test]
    fn discovery_removed_populates_removed_with_name() {
        let old_blocks = [dynamic_block("logs", "/srv/log/*", "echo")];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&[]);

        let diff = diff(&old, &new);
        assert_eq!(diff.removed, vec![CompactString::from("logs")]);
        assert!(diff.added.is_empty());
        assert!(diff.modified_identity.is_empty());
        assert!(diff.modified_parameters.is_empty());
    }

    /// A **program-only** change on a dynamic pair lands in `modified_parameters`, as the same edit
    /// on a static spec does (see [`different_command_lands_in_modified_parameters`]): the engine
    /// rebinds the template and the set it minted in place.
    #[test]
    fn discovery_command_change_lands_in_modified_parameters() {
        let old_blocks = [dynamic_block("logs", "/srv/log/*", "echo")];
        let new_blocks = [dynamic_block("logs", "/srv/log/*", "fmt")];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&new_blocks.iter().map(String::as_str).collect::<Vec<_>>());

        let diff = diff(&old, &new);
        assert!(diff.added.is_empty());
        assert_eq!(diff.removed, [] as [CompactString; 0]);
        assert!(diff.modified_identity.is_empty());
        assert_eq!(diff.modified_parameters.len(), 1);
        assert_eq!(diff.modified_parameters[0].name, "logs");
    }

    /// Pattern source change re-anchors the discovery Profile; diff surfaces it as
    /// `modified_identity` carrying the fresh pattern. The engine wholesale-replaces, which reaps
    /// the old minted set and re-mints against the new pattern.
    #[test]
    fn discovery_pattern_change_lands_in_modified_identity() {
        let old_blocks = [dynamic_block("logs", "/srv/log/*.log", "echo")];
        let new_blocks = [dynamic_block("logs", "/srv/log/*.json", "echo")];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&new_blocks.iter().map(String::as_str).collect::<Vec<_>>());

        let diff = diff(&old, &new);
        assert_eq!(diff.modified_identity.len(), 1);
        let SubAttachTarget::Pattern(spec) = &diff.modified_identity[0].target else {
            panic!("a dynamic watch's request is addressed to its pattern");
        };
        assert_eq!(spec.source(), "/srv/log/*.json");
    }

    /// A `settle`-only change on a dynamic watch lands in `modified_parameters`: it debounces the
    /// reaction of each Sub the template mints, a param as it is for a static watch, never the
    /// discovery walk's own debounce.
    #[test]
    fn discovery_settle_change_lands_in_modified_parameters() {
        let old_blocks = [dynamic_block_full("logs", "/srv/log/*", "echo", "200ms")];
        let new_blocks = [dynamic_block_full("logs", "/srv/log/*", "echo", "500ms")];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&new_blocks.iter().map(String::as_str).collect::<Vec<_>>());

        let diff = diff(&old, &new);
        assert!(diff.modified_identity.is_empty());
        assert_eq!(diff.modified_parameters.len(), 1);
    }

    /// A scan-knob change on a dynamic watch, its pattern unchanged, lands in `modified_identity`:
    /// the knobs are the identity of each Profile its template mints Subs on, so a dynamic watch's
    /// identity is more than its pattern.
    #[test]
    fn discovery_scan_change_lands_in_modified_identity() {
        let old_blocks = [dynamic_block("logs", "/srv/log/*", "echo")];
        let new_blocks =
            [format!("{}\nrecursive = false\n", dynamic_block("logs", "/srv/log/*", "echo"))];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&new_blocks.iter().map(String::as_str).collect::<Vec<_>>());

        let diff = diff(&old, &new);
        assert!(diff.modified_parameters.is_empty());
        assert_eq!(diff.modified_identity.len(), 1);
        assert_eq!(diff.modified_identity[0].name, "logs");
    }

    /// Identical dynamic blocks yield no diff — `PatternSpec` equality routes through `source`, so
    /// re-parsing the same TOML is diff-invisible.
    #[test]
    fn discovery_identical_configs_yield_empty_diff() {
        let blocks = [dynamic_block("logs", "/srv/log/*", "echo")];
        let refs: Vec<&str> = blocks.iter().map(String::as_str).collect();
        let old = config(&refs);
        let new = config(&refs);
        let diff = diff(&old, &new);
        assert!(diff.added.is_empty());
        assert_eq!(diff.removed, [] as [CompactString; 0]);
        assert!(diff.modified_identity.is_empty());
        assert!(diff.modified_parameters.is_empty());
    }

    // ---- Cross-kind: static ↔ dynamic migration via path edit ----

    /// Static → dynamic via path edit: same name, but the path crossed the `is_dynamic` boundary,
    /// so the target differs across the pair and the diff classifies `modified_identity` — a
    /// wholesale teardown then attach. The path semantics meaningfully changed; an in-place rebind
    /// would hide that.
    #[test]
    fn static_to_dynamic_migration_lands_in_modified_identity() {
        let old_blocks = [block("foo", "echo")]; // path = "/" (static)
        let new_blocks = [dynamic_block("foo", "/foo/*", "echo")];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&new_blocks.iter().map(String::as_str).collect::<Vec<_>>());

        let diff = diff(&old, &new);

        assert!(diff.added.is_empty());
        assert_eq!(diff.removed, [] as [CompactString; 0]);
        assert!(diff.modified_parameters.is_empty());
        assert_eq!(diff.modified_identity.len(), 1);
        assert_eq!(diff.modified_identity[0].name, "foo");
        assert!(matches!(diff.modified_identity[0].target, SubAttachTarget::Pattern(_)));
    }

    /// Reverse direction: dynamic → static via path edit — the same `modified_identity` bucket, the
    /// request now addressed to a path.
    #[test]
    fn dynamic_to_static_migration_lands_in_modified_identity() {
        let old_blocks = [dynamic_block("foo", "/foo/*", "echo")];
        let new_blocks = [block("foo", "echo")];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&new_blocks.iter().map(String::as_str).collect::<Vec<_>>());

        let diff = diff(&old, &new);

        assert!(diff.added.is_empty());
        assert_eq!(diff.removed, [] as [CompactString; 0]);
        assert!(diff.modified_parameters.is_empty());
        assert_eq!(diff.modified_identity.len(), 1);
        assert_eq!(diff.modified_identity[0].name, "foo");
        assert!(matches!(diff.modified_identity[0].target, SubAttachTarget::Path(_)));
    }

    /// Mixed reload: one static modify, one discovery add, one of each removed. Static and discovery
    /// entries ride the same buckets without interaction.
    #[test]
    fn mixed_static_and_discovery_changes_compose_independently() {
        let old_blocks = [
            block("static_keep", "echo"),
            block("static_drop", "echo"),
            dynamic_block("dyn_keep", "/keep/*", "echo"),
            dynamic_block("dyn_drop", "/drop/*", "echo"),
        ];
        let new_blocks = [
            block("static_keep", "fmt"),                  // modified
            dynamic_block("dyn_keep", "/keep/*", "echo"), // unchanged
            dynamic_block("dyn_new", "/new/*", "echo"),   // added
        ];
        let old = config(&old_blocks.iter().map(String::as_str).collect::<Vec<_>>());
        let new = config(&new_blocks.iter().map(String::as_str).collect::<Vec<_>>());

        let diff = diff(&old, &new);

        let removed: Vec<&str> = diff.removed.iter().map(CompactString::as_str).collect();
        assert_eq!(removed, vec!["dyn_drop", "static_drop"]);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].name, "dyn_new");
        // `static_keep`: echo → fmt is a program-only change on a static spec ⇒ params bucket.
        assert!(diff.modified_identity.is_empty());
        assert_eq!(diff.modified_parameters.len(), 1);
        assert_eq!(diff.modified_parameters[0].name, "static_keep");
    }

    // ---- Enabled-toggle transitions ----

    fn block_with_enabled(name: &str, exec: &str, enabled: bool) -> String {
        format!(
            "[[watch]]\nname = \"{name}\"\npath = \"{ROOT}\"\n\
             actions = [{{ exec = [\"{exec}\"] }}]\nenabled = {enabled}\n",
        )
    }

    fn dynamic_block_with_enabled(name: &str, pattern: &str, exec: &str, enabled: bool) -> String {
        format!(
            "[[watch]]\nname = \"{name}\"\npath = \"{pattern}\"\n\
             actions = [{{ exec = [\"{exec}\"] }}]\nenabled = {enabled}\n",
        )
    }

    /// Flipping `enabled = true → false` filters the entry out of the new effective set, surfacing
    /// as `subs.removed` — the same shape the engine sees for an outright deletion. This is the
    /// load-bearing case of the feature.
    #[test]
    fn enabled_true_to_false_yields_subs_removed() {
        let old = config(&[block_with_enabled("a", "echo", true).as_str()]);
        let new = config(&[block_with_enabled("a", "echo", false).as_str()]);
        let diff = diff(&old, &new);
        assert_eq!(diff.removed, vec![CompactString::from("a")]);
        assert!(diff.added.is_empty());
        assert!(diff.modified_identity.is_empty());
        assert!(diff.modified_parameters.is_empty());
    }

    /// Reverse: `false → true` re-introduces the entry, surfacing as `subs.added`.
    #[test]
    fn enabled_false_to_true_yields_subs_added() {
        let old = config(&[block_with_enabled("a", "echo", false).as_str()]);
        let new = config(&[block_with_enabled("a", "echo", true).as_str()]);
        let diff = diff(&old, &new);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].name, "a");
        assert_eq!(diff.removed, [] as [CompactString; 0]);
        assert!(diff.modified_identity.is_empty());
        assert!(diff.modified_parameters.is_empty());
    }

    /// Edits to other fields while the entry is disabled produce no diff: both sides are filtered
    /// out before the comparison, so the engine sees nothing. The new field values apply on the next
    /// `false → true` transition via the fresh attach.
    #[test]
    fn disabled_to_disabled_with_field_change_yields_empty_diff() {
        let old = config(&[block_with_enabled("a", "echo", false).as_str()]);
        let new = config(&[block_with_enabled("a", "fmt", false).as_str()]);
        let diff = diff(&old, &new);
        assert!(diff.added.is_empty());
        assert_eq!(diff.removed, [] as [CompactString; 0]);
        assert!(diff.modified_identity.is_empty());
        assert!(diff.modified_parameters.is_empty());
    }

    /// Dynamic-block enabled flip mirrors the static side — discovery specs ride the same
    /// `active_watches` filter, so the flip surfaces as removed/added, never modified. The removed
    /// name reaches the engine as a plain detach whose cascade reaps the minted set.
    #[test]
    fn discovery_enabled_flip_yields_removed_then_added() {
        let on = dynamic_block_with_enabled("logs", "/srv/log/*", "echo", true);
        let off = dynamic_block_with_enabled("logs", "/srv/log/*", "echo", false);
        let disabling = diff(&config(&[on.as_str()]), &config(&[off.as_str()]));
        assert_eq!(disabling.removed, vec![CompactString::from("logs")]);
        assert!(disabling.added.is_empty());
        assert!(disabling.modified_identity.is_empty());
        assert!(disabling.modified_parameters.is_empty());

        let enabling = diff(&config(&[off.as_str()]), &config(&[on.as_str()]));
        assert_eq!(enabling.added.len(), 1);
        assert_eq!(enabling.added[0].name, "logs");
        assert!(matches!(enabling.added[0].target, SubAttachTarget::Pattern(_)));
        assert_eq!(enabling.removed, [] as [CompactString; 0]);
    }
}
