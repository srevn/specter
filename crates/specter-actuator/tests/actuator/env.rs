//! Integration: env vars + argv substitution + tmp diff file.

use super::{Harness, next_correlation};
use compact_str::CompactString;
use smallvec::smallvec;
use specter_actuator::testkit::{per_file_effect, steps_program, subtree_effect};
use specter_core::testkit::non_zero;
use specter_core::{
    CorrelationId, Diff, Effect, EffectOutcome, EffectTarget, EntryKind, EntryRef, FsIdentity,
    Input,
};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// Build a `setup` closure that rewrites a `PerFile` [`Effect`]'s segment so the resolver-derived
/// `relative()` / `target_path()` reflect `relative`. `relative()` is the [`EffectTarget::PerFile`]
/// segment, so the closure rebuilds the target in place, preserving the fixture's resource and
/// (empty) diff.
fn set_relative(relative: &'static str) -> impl FnOnce(&mut Effect) {
    move |effect: &mut Effect| {
        let resource = effect.sort_key().1;
        let diff = Arc::clone(effect.diff().expect("per_file_effect carries a diff"));
        effect.target =
            EffectTarget::PerFile { resource, relative: CompactString::from(relative), diff };
    }
}

/// Spawn a script that writes the given env-var to a captured file, then asserts on its content.
///
/// The actuator-side resolver derives every `SPECTER_*` env value from the substitution-domain
/// projection on [`Effect`] — there is no `Effect.env` field to push pairs onto. To assert "the child
/// sees `name=expected`" the helper takes a `setup` closure that mutates the resolver's *inputs*
/// (e.g., the per-file segment, to assert on `SPECTER_PATH`, which [`Effect::target_path`] joins to
/// the anchor); the resolver's render-time output is what the spawned process observes via `getenv`.
///
/// `expected_for` derives the expected value from the spawn cwd so that `SPECTER_ANCHOR` (which
/// doubles as cwd) can assert against the tempdir's actual path; cases whose expected value is
/// independent of the cwd ignore the argument.
fn assert_env_var_received(
    name: &str, expected_for: impl FnOnce(&Path) -> String, setup: impl FnOnce(&mut Effect),
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let out_path = dir.path().join("out");
    let script =
        format!("printf '%s' \"${{{name}}}\" > {out}", name = name, out = out_path.display());
    let mut harness = Harness::new(non_zero(2));
    let mut effect = per_file_effect(
        1,
        1,
        1,
        1,
        steps_program([["/bin/sh", "-c", script.as_str()]]),
        dir.path(),
    );
    setup(&mut effect);
    let expected = expected_for(dir.path());
    harness.submit(effect);
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(5));
    match &completions[0] {
        Input::EffectComplete(c) => assert_eq!(c.outcome, EffectOutcome::Ok),
        other => panic!("expected Ok; got {other:?}"),
    }
    harness.shutdown();
    let captured = std::fs::read_to_string(&out_path).expect("read captured");
    assert_eq!(captured, expected);
}

#[test]
fn child_receives_specter_path() {
    // `SPECTER_PATH` is the Effect's target path: its anchor, the test's directory, joined to the
    // per-file segment `set_relative` gives it.
    assert_env_var_received(
        "SPECTER_PATH",
        |dir| dir.join("src/a.c").to_string_lossy().into_owned(),
        set_relative("src/a.c"),
    );
}

#[test]
fn child_receives_specter_anchor() {
    // `SPECTER_ANCHOR` mirrors `Effect.anchor_path`, which doubles as the spawn cwd. Asserting
    // against an arbitrary string (the prior helper's "/abs/proj" placeholder) would set `cwd =
    // /abs/proj` and the spawn would fail with ENOENT. The integration here verifies the cwd-anchor
    // coupling end-to-end.
    assert_env_var_received(
        "SPECTER_ANCHOR",
        |dir| dir.to_string_lossy().into_owned(),
        |_effect| {},
    );
}

#[test]
fn child_receives_specter_relative_path() {
    assert_env_var_received(
        "SPECTER_RELATIVE_PATH",
        |_dir| "src/a.c".to_owned(),
        set_relative("src/a.c"),
    );
}

#[test]
fn child_receives_specter_correlation_decimal() {
    assert_env_var_received(
        "SPECTER_CORRELATION",
        |_dir| "12345".to_owned(),
        |e| e.correlation = CorrelationId::from(12345),
    );
}

#[test]
fn child_receives_specter_forced_zero() {
    assert_env_var_received("SPECTER_FORCED", |_dir| "0".to_owned(), |e| e.forced = false);
}

#[test]
fn child_receives_specter_created_newline_separated() {
    // End-to-end witness for the diff-derived list env vars: a populated `Effect.diff.created` lands
    // in the spawned child's `SPECTER_CREATED` newline-joined, no trailing newline. Resolver-level
    // rendering is pinned by the unit tests; this test pins that the `cmd.envs(env.iter()...)`
    // plumbing in `OsSpawner` propagates the value byte-for-byte through `execve`. The four sibling
    // vars (`DELETED`/`MODIFIED`/`RENAMED_FROM`/`RENAMED_TO`) ride the same plumbing — no separate
    // integration test is justified.
    let dir = tempfile::tempdir().expect("tempdir");
    let out_path = dir.path().join("out");
    let script = format!("printf '%s' \"$SPECTER_CREATED\" > {out}", out = out_path.display());
    let mut harness = Harness::new(non_zero(2));
    let diff = Arc::new(Diff {
        created: smallvec![
            EntryRef {
                relative: CompactString::from("a.rs"),
                kind: EntryKind::File,
                fs_id: FsIdentity::synthetic(1, 0),
            },
            EntryRef {
                relative: CompactString::from("src/b.rs"),
                kind: EntryKind::File,
                fs_id: FsIdentity::synthetic(2, 0),
            },
        ],
        ..Default::default()
    });
    let mut effect = per_file_effect(
        1,
        1,
        1,
        next_correlation(),
        steps_program([["/bin/sh", "-c", script.as_str()]]),
        dir.path(),
    );
    effect.target = EffectTarget::PerFile {
        resource: effect.sort_key().1,
        relative: CompactString::from(effect.relative()),
        diff,
    };
    harness.submit(effect);
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(5));
    match &completions[0] {
        Input::EffectComplete(c) => assert_eq!(c.outcome, EffectOutcome::Ok),
        other => panic!("expected Ok; got {other:?}"),
    }
    harness.shutdown();
    let captured = std::fs::read_to_string(&out_path).expect("read captured");
    assert_eq!(captured, "a.rs\nsrc/b.rs");
}

#[test]
fn child_receives_specter_diff_path_when_diff_present() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out_path = dir.path().join("out");
    let debug_path = dir.path().join("out.dbg");
    // Script: record the path the child saw, then copy file contents.
    let script = format!(
        "printf 'path=%s\\nexists=' \"$SPECTER_DIFF_PATH\" > {dbg}; \
         [ -f \"$SPECTER_DIFF_PATH\" ] && printf 'yes' >> {dbg} || printf 'no' >> {dbg}; \
         cat \"$SPECTER_DIFF_PATH\" > {out}",
        dbg = debug_path.display(),
        out = out_path.display(),
    );
    let mut harness = Harness::new(non_zero(2));
    let diff = Arc::new(Diff {
        created: smallvec![EntryRef {
            relative: CompactString::from("a.rs"),
            kind: EntryKind::File,
            fs_id: FsIdentity::synthetic(7, 0),
        }],
        ..Default::default()
    });
    // Use a per-test unique correlation to avoid colliding on the tmp file path with parallel-running
    // tests in the same binary (path = `specter-{pid}-{corr}.diff`; pid is shared per-binary).
    let mut effect = per_file_effect(
        1,
        1,
        1,
        next_correlation(),
        steps_program([["/bin/sh", "-c", script.as_str()]]),
        dir.path(),
    );
    effect.target = EffectTarget::PerFile {
        resource: effect.sort_key().1,
        relative: CompactString::from(effect.relative()),
        diff,
    };
    harness.submit(effect);
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(5));
    let debug_content =
        std::fs::read_to_string(&debug_path).unwrap_or_else(|e| format!("read dbg: {e}"));
    match &completions[0] {
        Input::EffectComplete(completion) => {
            assert_eq!(completion.outcome, EffectOutcome::Ok, "dbg: {debug_content}");
        }
        other => panic!("expected Ok; got {other:?}; dbg: {debug_content}"),
    }
    harness.shutdown();
    let captured = std::fs::read_to_string(&out_path).expect("read captured");
    assert_eq!(captured, "created\ta.rs\t7\n");
}

#[test]
fn child_does_not_receive_specter_diff_path_without_diff() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out_path = dir.path().join("out");
    // Script writes the variable's value (or an empty string if unset).
    let script =
        format!("printf '%s' \"${{SPECTER_DIFF_PATH-}}\" > {out}", out = out_path.display());
    let mut harness = Harness::new(non_zero(2));
    // Subtree is the only shape that can carry no diff: a PerFile effect's diff is mandatory, so
    // "no diff" is exercised here via a diff-less Subtree fire.
    let effect =
        subtree_effect(1, 1, 1, steps_program([["/bin/sh", "-c", script.as_str()]]), dir.path());
    harness.submit(effect);
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(5));
    match &completions[0] {
        Input::EffectComplete(c) => assert_eq!(c.outcome, EffectOutcome::Ok),
        other => panic!("expected Ok; got {other:?}"),
    }
    harness.shutdown();
    let captured = std::fs::read_to_string(&out_path).expect("read captured");
    assert_eq!(captured, "", "SPECTER_DIFF_PATH unset when the effect carries no diff");
}

#[test]
fn temp_diff_file_cleaned_up_after_completion() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path_record = dir.path().join("path");
    // Echo the path so we can read it post-completion.
    let script = format!("printf '%s' \"$SPECTER_DIFF_PATH\" > {p}", p = path_record.display());
    let mut harness = Harness::new(non_zero(2));
    let diff = Arc::new(Diff {
        created: smallvec![EntryRef {
            relative: CompactString::from("a"),
            kind: EntryKind::File,
            fs_id: FsIdentity::synthetic(1, 0),
        }],
        ..Default::default()
    });
    let mut effect = per_file_effect(
        1,
        1,
        1,
        next_correlation(),
        steps_program([["/bin/sh", "-c", script.as_str()]]),
        dir.path(),
    );
    effect.target = EffectTarget::PerFile {
        resource: effect.sort_key().1,
        relative: CompactString::from(effect.relative()),
        diff,
    };
    harness.submit(effect);
    harness.wait_for_effect_completes(1, Duration::from_secs(5));
    harness.shutdown();
    let recorded_path = std::fs::read_to_string(&path_record).expect("read path");
    assert!(!recorded_path.is_empty(), "child captured a path");
    // Wait briefly for the wait thread's cleanup. The shutdown above joins the controller, but the
    // wait thread runs cleanup before sending Reaped, so by the time EffectComplete arrives the file
    // is gone.
    let path = Path::new(&recorded_path);
    assert!(!path.exists(), "tmp file removed after wait");
}
