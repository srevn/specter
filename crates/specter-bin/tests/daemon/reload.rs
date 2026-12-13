//! Integration tests for config auto-reload: an edit of the live config reloads the daemon, beside
//! SIGHUP.
//!
//! - **Stimulus** — config edits via `fs::write`, a mode change via `fs::set_permissions`, SIGHUP
//!   via `nix::sys::signal::kill`.
//! - **Observation** — what a reload took, read through IPC: `status` counts the reloads the daemon
//!   took and says what asked for the last, and `sub_total` and `list` what it holds. A file the
//!   daemon refuses is said by its log alone, and so is the config the start and a reload each took,
//!   read once the daemon has exited.

use super::{
    ListRowSnapshot, PATIENCE, POLL, ReloadTriggerSnapshot, ResponseSnapshot, Sandbox,
    StatusResponseSnapshot, one_shot, one_watch_config, spawn_specter, status, terminate,
    wait_for_log, wait_for_socket, watched_anchor,
};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Child;
use std::thread;
use std::time::{Duration, Instant};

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
/// `exec = ["true"]` is a no-op, so tests need not clean up child processes.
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

/// The daemon's first `status`, read once its socket is bound: it answers once its start is done,
/// so a change made after it is no part of the start, and is the auto-reload's or a SIGHUP's to take.
fn wait_for_start(socket: &Path) -> StatusResponseSnapshot {
    assert!(wait_for_socket(socket, PATIENCE), "the daemon binds its socket");
    status(socket)
}

/// Poll `status` until its answer holds `predicate`, or `deadline` elapses. Returns the answer that
/// held, `None` on timeout.
fn poll_status_until<F: Fn(&StatusResponseSnapshot) -> bool>(
    socket: &Path, predicate: F, deadline: Duration,
) -> Option<StatusResponseSnapshot> {
    let stop = Instant::now() + deadline;
    while Instant::now() < stop {
        let answer = status(socket);
        if predicate(&answer) {
            return Some(answer);
        }
        thread::sleep(POLL);
    }
    None
}

/// The daemon's `list`.
fn list(socket: &Path) -> Vec<ListRowSnapshot> {
    let line = one_shot(socket, r#"{"op":"list"}"#).expect("list request");
    match serde_json::from_str(line.trim_end()).expect("parse list") {
        ResponseSnapshot::List(list) => list.rows,
        other => panic!("expected List, got {other:?}"),
    }
}

// ---------- 1. Edit triggers reload (golden path) -------------------

/// Editor-lifecycle smoke: a regular in-place edit of the live config is taken by the auto-reload:
/// the config's watch pulses, the pulses settle, and the file's lstat differs from the one the daemon
/// holds.
#[test]
fn edit_triggers_reload() {
    let sb = Sandbox::new();
    write_one_watch(&sb, "a");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    assert_eq!(wait_for_start(&sb.socket).reload_count, 0, "the start reloads nothing");

    write_two_watches(&sb, "a", "b");

    let taken = poll_status_until(&sb.socket, |s| s.reload_count == 1, PATIENCE)
        .expect("auto-reload triggered on edit");
    assert_eq!(taken.last_reload_via, Some(ReloadTriggerSnapshot::Auto));
    assert_eq!(taken.sub_total, 2, "the reload attached b");

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- 2. SIGHUP still works with auto-reload on ---------------

/// Two-pulse-source coexistence: with auto-reload enabled (default), SIGHUP retains its
/// immediate-handle semantics.
///
/// Procedure: edit the config, then send SIGHUP *before* the auto-reload settle window expires.
/// Either may reload first (race-driven), but a SIGHUP always reloads, and the auto-reload only where
/// the file's lstat moved since the last reload: the last reload is the SIGHUP's.
#[test]
fn sighup_still_works_with_auto_reload_on() {
    let sb = Sandbox::new();
    write_one_watch(&sb, "a");
    let mut daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    assert_eq!(wait_for_start(&sb.socket).reload_count, 0, "the start reloads nothing");

    write_two_watches(&sb, "a", "b");
    send_sighup(daemon.child_mut());

    let taken = poll_status_until(
        &sb.socket,
        |s| s.last_reload_via == Some(ReloadTriggerSnapshot::Sighup),
        PATIENCE,
    )
    .expect("SIGHUP+edit produced a reload");
    assert_eq!(taken.sub_total, 2, "the reload attached b");

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- 3. --no-config-watch suppresses auto-reload --------------

/// `--no-config-watch` opt-out: a config edit does NOT trigger the auto-reload pipeline. SIGHUP still
/// works (proves the SIGHUP path is independent of the watcher backend).
#[test]
fn disabled_via_flag_doesnt_pulse_on_edit() {
    let sb = Sandbox::new();
    write_one_watch(&sb, "a");
    let mut daemon = spawn_specter(&sb, ["--no-config-watch"]);
    assert_eq!(wait_for_start(&sb.socket).reload_count, 0, "the start reloads nothing");
    // Confirm the disable path log line landed.
    wait_for_log(&sb.log, |s| s.contains("auto-reload disabled via --no-config-watch"), PATIENCE)
        .expect("opt-out info-log present");

    write_two_watches(&sb, "a", "b");

    // No reload within the absorption window.
    thread::sleep(NO_RELOAD_WINDOW);
    assert_eq!(status(&sb.socket).reload_count, 0, "auto-reload fired despite --no-config-watch");

    // SIGHUP still triggers reload — proves the disable applies only to the auto-reload watcher,
    // not the SIGHUP pipeline.
    send_sighup(daemon.child_mut());
    let taken = poll_status_until(&sb.socket, |s| s.reload_count == 1, PATIENCE)
        .expect("SIGHUP-driven reload still works");
    assert_eq!(taken.last_reload_via, Some(ReloadTriggerSnapshot::Sighup));
    assert_eq!(taken.sub_total, 2, "the reload attached b");

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- 4. Parse failure preserves running config ----------------

/// Garbage TOML pulse logs the parse error and keeps the running config; a subsequent valid edit
/// still reloads: the refusal holds the garbage file's lstat as the daemon's, and the next edit's
/// lstat differs from it.
#[test]
fn parse_failure_keeps_config_after_auto_pulse() {
    let sb = Sandbox::new();
    write_one_watch(&sb, "a");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    assert_eq!(wait_for_start(&sb.socket).reload_count, 0, "the start reloads nothing");

    // Step 1: write garbage; expect "config reload failed", which nothing but the log says.
    fs::write(&sb.config, "this is not valid TOML !@#$%").expect("write garbage");
    wait_for_log(&sb.log, |s| s.contains("config reload failed; keeping running config"), PATIENCE)
        .expect("parse-fail logged");
    let refused = status(&sb.socket);
    assert_eq!(refused.reload_count, 0, "the refusal is not counted");
    assert_eq!(refused.sub_total, 1, "the running config stands");

    // Step 2: write a valid two-watch config; expect a clean reload.
    write_two_watches(&sb, "a", "b");
    let taken = poll_status_until(&sb.socket, |s| s.reload_count == 1, PATIENCE)
        .expect("subsequent valid edit still reloads");
    assert_eq!(taken.sub_total, 2, "the reload attached b");

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- 5. Concurrent SIGHUP + edit coalesces --------------------

/// Two pulse sources hitting the bin in quick succession — the auto-reload's edit and a SIGHUP —
/// must produce at least one reload (correctness) and at most two: a SIGHUP always reloads, and the
/// auto-reload only where the file's lstat moved since the last reload, which it has only where it
/// reloads before the SIGHUP does. No panic.
#[test]
fn concurrent_sighup_and_edit_coalesces() {
    let sb = Sandbox::new();
    write_one_watch(&sb, "a");
    let mut daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    assert_eq!(wait_for_start(&sb.socket).reload_count, 0, "the start reloads nothing");

    // Tight edit + SIGHUP. Race-driven; either source may win.
    write_two_watches(&sb, "a", "b");
    send_sighup(daemon.child_mut());

    // Wait for the SIGHUP's reload, which comes whoever wins, and comes last.
    poll_status_until(
        &sb.socket,
        |s| s.last_reload_via == Some(ReloadTriggerSnapshot::Sighup),
        PATIENCE,
    )
    .expect("at least one reload");

    // Sleep through the settle window so any second-pulse path has time to either fire or get
    // coalesced. Then bound the count.
    thread::sleep(NO_RELOAD_WINDOW);
    let reloads = status(&sb.socket).reload_count;
    assert!(
        (1..=2).contains(&reloads),
        "expected 1..=2 reloads under coalescing; got {reloads}\n--- log ---\n{}",
        sb.log_contents()
    );

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- 6. Startup-TOCTOU edit triggers a reload -----------------

/// Startup TOCTOU: an edit that lands during the bin's startup window (between
/// `Config::from_path_with_metadata` and the post-init lstat) is still observed. The bin handles
/// this via *either*:
///
/// 1. The post-init lstat sees the file moved and reloads at once (trigger `startup`).
/// 2. The config's watch, armed by then, takes the edit (trigger `auto`).
///
/// `tracing::info!("specter starting", ...)` is emitted *after* `Config::from_path_with_metadata`
/// but *before* the watcher init and the post-init lstat — that's the precise TOCTOU window. Waiting
/// for the log line guarantees the bin already captured `initial_metadata` against configA; the
/// immediate `write_two_watches` rotates the on-disk identity to configB, which one of the two takes.
///
/// (Editing *before* "specter starting" would race the bin's initial
/// `Config::from_path_with_metadata`; if the edit lands first, the bin reads configB directly and
/// no reload ever fires — no TOCTOU window to traverse.)
///
/// The assertion is configB's watches held, by either trigger: an lstat taken while the write is
/// under way can reload what the file held part-way, and the reload of the whole file follows.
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

    assert!(wait_for_socket(&sb.socket, PATIENCE), "the daemon binds its socket");
    let taken = poll_status_until(&sb.socket, |s| s.sub_total == 2, PATIENCE)
        .expect("startup-window edit produced a reload");
    assert!(taken.reload_count >= 1, "configB came by a reload");

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- 7. enabled toggle round-trips via auto-reload -----------

/// Round-trip the operator-control surface: a watch is born enabled, then disabled via an edit, then
/// re-enabled. Both transitions surface through the same reload: the disable leaves the daemon
/// holding no watch and the file holding one off, the re-enable holding it again. This is the
/// load-bearing claim of the feature: flipping `enabled` reduces to the add/remove shape the engine
/// already handles, so no engine-side state machine learns about the flag.
#[test]
fn enabled_toggle_round_trips_via_auto_reload() {
    let sb = Sandbox::new();
    write_one_watch(&sb, "a");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    assert_eq!(wait_for_start(&sb.socket).reload_count, 0, "the start reloads nothing");

    // Disable: same `name = "a"`, but `enabled = false`: the entry departs the active set.
    let toml_disabled = format!(
        "[[watch]]\nname = \"a\"\npath = \"{}\"\n\
         actions = [{{ exec = [\"true\"] }}]\nsettle = \"50ms\"\nenabled = false\n",
        watched_anchor(&sb).display(),
    );
    fs::write(&sb.config, &toml_disabled).expect("write disabled config");
    let disabled = poll_status_until(&sb.socket, |s| s.reload_count == 1, PATIENCE)
        .expect("the disable is taken");
    assert_eq!(
        (disabled.sub_total, disabled.sub_disabled_toml),
        (0, 1),
        "the disable detaches the watch, and the file holds it off"
    );

    // Re-enable: rewrite the `enabled = true` form (default). The entry re-enters the active set.
    write_one_watch(&sb, "a");
    let enabled = poll_status_until(&sb.socket, |s| s.reload_count == 2, PATIENCE)
        .expect("the re-enable is taken");
    assert_eq!(
        (enabled.sub_total, enabled.sub_disabled_toml),
        (1, 0),
        "the re-enable attaches the watch again"
    );

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- 8. chmod fires an empty reload (mode path) ---------------

/// `chmod` doesn't move mtime — only mode (and ctime, which we don't fingerprint). The bin's
/// `FileMetadata` includes `mode` precisely so this case is observable. Behaviour: pulse → settle →
/// lstat (mode differs from stored meta) → a reload of the unchanged file, which leaves each watch
/// with its number, and rotates the stored meta.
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
    assert_eq!(wait_for_start(&sb.socket).reload_count, 0, "the start reloads nothing");
    let number =
        || list(&sb.socket).into_iter().find(|row| row.name == "a").and_then(|row| row.sub);
    let held = number();
    assert!(held.is_some(), "a is held, by its number");

    // chmod: 0o644 → 0o600. Same content; mode moves; mtime unchanged.
    fs::set_permissions(&sb.config, fs::Permissions::from_mode(0o600)).expect("chmod test config");

    let taken = poll_status_until(&sb.socket, |s| s.reload_count == 1, PATIENCE)
        .expect("empty reload via mode delta");
    assert_eq!(taken.last_reload_via, Some(ReloadTriggerSnapshot::Auto));
    assert_eq!(number(), held, "the reload changed no watch");

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- 9. The log says each config taken ------------------------

/// The start and a reload each say the config they took: every block, the dynamic watches the file
/// enables, and the names it holds off.
#[test]
fn the_start_and_a_reload_each_count_the_config_they_take() {
    let sb = Sandbox::new();
    let anchor = watched_anchor(&sb);
    let block = |name: &str, path: &str, enabled: bool| {
        format!(
            "[[watch]]\nname = \"{name}\"\npath = \"{}/{path}\"\n\
             actions = [{{ exec = [\"true\"] }}]\nenabled = {enabled}\n",
            anchor.display(),
        )
    };
    let started =
        [block("site", "site", true), block("logs", "*/log", false), block("docs", "docs", false)];
    fs::write(&sb.config, started.concat()).expect("write config");
    let daemon = spawn_specter(&sb, ["--no-config-watch"]);
    wait_for_start(&sb.socket);

    let reloaded = [
        block("site", "site", true),
        block("logs", "*/log", true),
        block("build", "build", true),
        block("docs", "docs", false),
    ];
    fs::write(&sb.config, reloaded.concat()).expect("write config");
    let reply = one_shot(&sb.socket, r#"{"op":"reload"}"#).expect("reload request");
    let response: ResponseSnapshot = serde_json::from_str(reply.trim_end()).expect("parse reload");
    assert!(matches!(response, ResponseSnapshot::Ok), "the reload is taken: {response:?}");

    // A clean exit writes every line the daemon logged.
    assert!(terminate(daemon).success(), "clean exit");
    let log = sb.log_contents();
    let line = |message: &str| {
        log.lines()
            .find(|line| line.contains(message))
            .unwrap_or_else(|| panic!("no `{message}` line in:\n{log}"))
    };
    let start = line("specter starting");
    assert!(
        start.contains(r#" watches=3 discovery=0 disabled_watches={"docs", "logs"} config="#),
        "{start}",
    );
    let reload = line("config reload applied");
    assert!(
        reload
            .ends_with(r#"config reload applied watches=4 discovery=1 disabled_watches={"docs"}"#),
        "{reload}",
    );
}
