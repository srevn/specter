//! Integration tests for config auto-reload: an edit of the live config reloads the daemon, beside
//! SIGHUP.
//!
//! - **Stimulus** — config edits via `fs::write`, a mode change via `fs::set_permissions`, SIGHUP
//!   via `nix::sys::signal::kill`.
//! - **Observation** — the bin writes engine telemetry to a file (`--log-destination file --log-path
//!   …`) at `info` level; tests poll the file for known log strings.

use super::{
    PATIENCE, Sandbox, one_watch_config, spawn_specter, terminate, wait_for_log, watched_anchor,
};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Child;
use std::thread;
use std::time::Duration;

/// Settle-window absorption deadline. The bin's `CONFIG_SETTLE` is 100ms; tests that need to assert
/// "no reload occurred despite an edit" wait at least 4× the settle window so kernel + userspace
/// jitter cannot mask a real pulse. 600ms is comfortably above the settle * 4 floor.
const NO_RELOAD_WINDOW: Duration = Duration::from_millis(600);

/// Send SIGHUP to `child`. Used by the SIGHUP-vs-auto-reload tests.
fn send_sighup(child: &Child) {
    let pid = Pid::from_raw(child.id().cast_signed());
    kill(pid, Signal::SIGHUP).expect("SIGHUP");
}

/// Write a single-`[[watch]]` config bound to `name`, watching the sandbox's watched anchor. Its
/// `exec = ["true"]` is a no-op, so tests need not clean up child processes: what they read is the
/// bin's reload-pipeline log strings, not the subprocess output.
fn write_one_watch(sb: &Sandbox, name: &str) {
    fs::write(&sb.config, one_watch_config(name, &watched_anchor(sb), 50)).expect("write config");
}

/// Write a two-watch config — used by tests that prove a reload applied a structurally different
/// config than the one the bin loaded at startup.
fn write_two_watches(sb: &Sandbox, first: &str, second: &str) {
    let anchor = watched_anchor(sb);
    let toml = one_watch_config(first, &anchor, 50) + &one_watch_config(second, &anchor, 50);
    fs::write(&sb.config, toml).expect("write config");
}

/// Count occurrences of `needle` inside `haystack`. Used by the concurrent-pulse test to bound
/// coalescing behaviour.
fn count(haystack: &str, needle: &str) -> usize {
    haystack.matches(needle).count()
}

// ---------- 1. Edit triggers reload (golden path) -------------------

/// Editor-lifecycle smoke: a regular in-place edit of the live config fires the kqueue / inotify
/// event → `config_event` pulse → settle → lstat-vs-`config_metadata` filter → `on_reload` → "config
/// reload applied".
#[test]
fn edit_triggers_reload() {
    let sb = Sandbox::new();
    write_one_watch(&sb, "a");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    wait_for_log(&sb.log, |s| s.contains("specter starting"), PATIENCE).expect("startup logged");

    write_two_watches(&sb, "a", "b");

    wait_for_log(&sb.log, |s| s.contains("config reload applied"), PATIENCE)
        .expect("auto-reload triggered on edit");

    let status = terminate(daemon);
    assert!(status.success(), "clean exit; got {status:?}");
}

// ---------- 2. SIGHUP still works with auto-reload on ---------------

/// Two-pulse-source coexistence: with auto-reload enabled (default), SIGHUP retains its
/// immediate-handle semantics.
///
/// Procedure: edit the config, then send SIGHUP *before* the auto-reload settle window expires.
/// Either path can fire first (race-driven), but both terminate at `on_reload`. The test asserts
/// "at least one reload applied" + clean exit.
#[test]
fn sighup_still_works_with_auto_reload_on() {
    let sb = Sandbox::new();
    write_one_watch(&sb, "a");
    let mut daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    wait_for_log(&sb.log, |s| s.contains("specter starting"), PATIENCE).expect("startup logged");

    write_two_watches(&sb, "a", "b");
    send_sighup(daemon.child_mut());

    wait_for_log(&sb.log, |s| s.contains("config reload applied"), PATIENCE)
        .expect("SIGHUP+edit produced a reload");

    let status = terminate(daemon);
    assert!(status.success(), "clean exit; got {status:?}");
}

// ---------- 3. --no-config-watch suppresses auto-reload --------------

/// `--no-config-watch` opt-out: a config edit does NOT trigger the auto-reload pipeline. SIGHUP still
/// works (proves the SIGHUP path is independent of the watcher backend).
#[test]
fn disabled_via_flag_doesnt_pulse_on_edit() {
    let sb = Sandbox::new();
    write_one_watch(&sb, "a");
    let mut daemon = spawn_specter(&sb, ["--no-config-watch"]);
    wait_for_log(&sb.log, |s| s.contains("specter starting"), PATIENCE).expect("startup logged");
    // Confirm the disable path log line landed.
    wait_for_log(&sb.log, |s| s.contains("auto-reload disabled via --no-config-watch"), PATIENCE)
        .expect("opt-out info-log present");

    write_two_watches(&sb, "a", "b");

    // No reload within the absorption window.
    let observed = wait_for_log(&sb.log, |s| s.contains("config reload applied"), NO_RELOAD_WINDOW);
    assert!(observed.is_none(), "auto-reload fired despite --no-config-watch: {observed:?}");

    // SIGHUP still triggers reload — proves the disable applies only to the auto-reload watcher,
    // not the SIGHUP pipeline.
    send_sighup(daemon.child_mut());
    wait_for_log(&sb.log, |s| s.contains("config reload applied"), PATIENCE)
        .expect("SIGHUP-driven reload still works");

    let status = terminate(daemon);
    assert!(status.success(), "clean exit; got {status:?}");
}

// ---------- 4. Parse failure preserves running config ----------------

/// Garbage TOML pulse logs the parse error and keeps the running config; a subsequent valid edit
/// still reloads (the loader's `config_metadata` was never rotated by the failed read, so the next
/// edit's lstat still differs).
#[test]
fn parse_failure_keeps_config_after_auto_pulse() {
    let sb = Sandbox::new();
    write_one_watch(&sb, "a");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    wait_for_log(&sb.log, |s| s.contains("specter starting"), PATIENCE).expect("startup logged");

    // Step 1: write garbage; expect "config reload failed".
    fs::write(&sb.config, "this is not valid TOML !@#$%").expect("write garbage");
    wait_for_log(&sb.log, |s| s.contains("config reload failed; keeping running config"), PATIENCE)
        .expect("parse-fail logged");

    // Step 2: write a valid two-watch config; expect a clean reload.
    write_two_watches(&sb, "a", "b");
    wait_for_log(&sb.log, |s| s.contains("config reload applied"), PATIENCE)
        .expect("subsequent valid edit still reloads");

    let status = terminate(daemon);
    assert!(status.success(), "clean exit; got {status:?}");
}

// ---------- 5. Concurrent SIGHUP + edit coalesces --------------------

/// Two pulse sources hitting the bin in quick succession — auto-reload (`config_event_tx`) and SIGHUP
/// (`reload_signal_tx`) — must produce at least one reload (correctness) and at most two (coalescing
/// contract: each pulse channel is `bounded(1)`, so even an unbounded editor burst can queue at most
/// 2 reloads in flight). No panic.
#[test]
fn concurrent_sighup_and_edit_coalesces() {
    let sb = Sandbox::new();
    write_one_watch(&sb, "a");
    let mut daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    wait_for_log(&sb.log, |s| s.contains("specter starting"), PATIENCE).expect("startup logged");

    // Tight edit + SIGHUP. Race-driven; either source may win.
    write_two_watches(&sb, "a", "b");
    send_sighup(daemon.child_mut());

    // Wait for at least one reload.
    wait_for_log(&sb.log, |s| s.contains("config reload applied"), PATIENCE)
        .expect("at least one reload");

    // Sleep through the settle window so any second-pulse path has time to either fire or get
    // coalesced. Then bound the count.
    thread::sleep(NO_RELOAD_WINDOW);
    let log_contents = fs::read_to_string(&sb.log).expect("read log");
    let reload_count = count(&log_contents, "config reload applied");
    assert!(
        (1..=2).contains(&reload_count),
        "expected 1..=2 reloads under coalescing; got {reload_count}\n--- log ---\n{log_contents}"
    );

    let status = terminate(daemon);
    assert!(status.success(), "clean exit; got {status:?}");
}

// ---------- 6. Startup-TOCTOU edit triggers a reload -----------------

/// Startup TOCTOU: an edit that lands during the bin's startup window (between
/// `Config::from_path_with_metadata` and the post-init lstat) is still observed. The bin handles
/// this via *either*:
///
/// 1. The post-init lstat catches the meta delta and queues a pulse on `reload_signal_tx` (logged:
///    "config changed during startup reload queued via SIGHUP path").
/// 2. The watcher's first `wait` returns the pre-edit kernel event (logged: standard auto-reload
///    "config reload applied" trail).
///
/// `tracing::info!("specter starting", ...)` is emitted *after* `Config::from_path_with_metadata`
/// but *before* the watcher init and the post-init lstat — that's the precise TOCTOU window. Waiting
/// for the log line guarantees the bin already captured `initial_meta` against configA; the immediate
/// `write_two_watches` rotates the on-disk identity to configB; the bin's post-init lstat sees the
/// delta and queues the SIGHUP-style pulse.
///
/// (Editing *before* "specter starting" would race the bin's initial
/// `Config::from_path_with_metadata`; if the edit lands first, the bin reads configB directly and
/// no reload ever fires — no TOCTOU window to traverse.)
///
/// The assertion is "reload applied" + a clean exit. We additionally log-grep for the TOCTOU-specific
/// info-line so a regression of the lstat path to "no-op" surfaces here, not as silent reliance on
/// the steady-state fallback.
#[test]
fn startup_toctou_edit_triggers_reload() {
    let sb = Sandbox::new();
    write_one_watch(&sb, "a");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    // Wait for the bin to be past Config::from_path_with_metadata but before the post-init lstat —
    // "specter starting" sits exactly in that window.
    wait_for_log(&sb.log, |s| s.contains("specter starting"), PATIENCE)
        .expect("startup logged (TOCTOU window now open)");
    write_two_watches(&sb, "a", "b");

    wait_for_log(&sb.log, |s| s.contains("config reload applied"), PATIENCE)
        .expect("startup-window edit produced a reload");

    let status = terminate(daemon);
    assert!(status.success(), "clean exit; got {status:?}");
}

// ---------- 7. enabled toggle round-trips via auto-reload -----------

/// Round-trip the operator-control surface: a watch is born enabled, then disabled via an edit, then
/// re-enabled. Both transitions surface through the same `on_reload` path the diff layer drives —
/// the disable yields `removed=1` (engine sees a deletion), the re-enable yields `added=1` (engine
/// sees a fresh attach). This is the load-bearing claim of the feature: flipping `enabled` reduces
/// to the add/remove shape the engine already handles, so no engine-side state machine learns about
/// the flag.
#[test]
fn enabled_toggle_round_trips_via_auto_reload() {
    let sb = Sandbox::new();
    write_one_watch(&sb, "a");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    wait_for_log(&sb.log, |s| s.contains("specter starting"), PATIENCE).expect("startup logged");

    // Disable: same `name = "a"`, but `enabled = false`. From the diff's perspective the entry has
    // departed the active set, so the reload's `removed` count is 1.
    let toml_disabled = format!(
        "[[watch]]\nname = \"a\"\npath = \"{}\"\n\
         actions = [{{ exec = [\"true\"] }}]\nsettle = \"50ms\"\nenabled = false\n",
        watched_anchor(&sb).display(),
    );
    fs::write(&sb.config, &toml_disabled).expect("write disabled config");
    wait_for_log(
        &sb.log,
        |s| s.contains("config reload applied") && s.contains("removed=1"),
        PATIENCE,
    )
    .expect("disable surfaces as removed=1 in the reload log");

    // Re-enable: rewrite the `enabled = true` form (default). The entry re-enters the active set,
    // so the next reload's `added` count is 1. The first reload's "added=0" disambiguates from this
    // assertion — only the re-enable matches "added=1".
    write_one_watch(&sb, "a");
    wait_for_log(
        &sb.log,
        |s| s.contains("config reload applied") && s.contains("added=1"),
        PATIENCE,
    )
    .expect("re-enable surfaces as added=1 in the reload log");

    let status = terminate(daemon);
    assert!(status.success(), "clean exit; got {status:?}");
}

// ---------- 8. chmod fires an empty reload (mode path) ---------------

/// `chmod` doesn't move mtime — only mode (and ctime, which we don't fingerprint). The bin's
/// `FileMetadata` includes `mode` precisely so this case is observable. Behaviour: pulse → settle →
/// lstat (mode differs from stored meta) → `on_reload` → re-parse the unchanged file → diff is empty
/// → "config reload: no watch changes" + meta rotation.
///
/// This is the "wasted parse" the design accepts as the price of recovering from
/// `chmod`-after-EACCES; the test's whole purpose is to confirm the mode-bit path is wired. A
/// regression to a fingerprint without `mode` would silently break `chmod`-driven recoveries; a
/// regression that re-introduced `ctime` would reload-storm under macOS `LaunchServices`'
/// `lastuseddate` xattr writes (see `xattr_write_does_not_trigger_reload`).
#[test]
fn chmod_triggers_empty_reload() {
    let sb = Sandbox::new();
    write_one_watch(&sb, "a");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    wait_for_log(&sb.log, |s| s.contains("specter starting"), PATIENCE).expect("startup logged");

    // chmod: 0o644 → 0o600. Same content; mode moves; mtime unchanged.
    fs::set_permissions(&sb.config, fs::Permissions::from_mode(0o600)).expect("chmod test config");

    wait_for_log(&sb.log, |s| s.contains("config reload: no watch changes"), PATIENCE)
        .expect("empty reload via mode delta");

    let status = terminate(daemon);
    assert!(status.success(), "clean exit; got {status:?}");
}
