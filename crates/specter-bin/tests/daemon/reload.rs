//! Integration tests for config auto-reload: an edit of the live config reloads the daemon, beside
//! SIGHUP.
//!
//! - **Stimulus** — what is done to the config and beside it: an edit in place via `fs::write`, a
//!   save by rename, a rename away, its directory removed and made again, entries made and removed
//!   beside it, a link retargeted, a mode changed via `fs::set_permissions`, one that locks the file
//!   out among them, a FIFO made at its name; SIGHUP via `nix::sys::signal::kill`.
//! - **Observation** — what a reload took, read through IPC: `status` counts the reloads the daemon
//!   took and says what asked for the last, and `sub_total` and `list` what it holds. A reload the
//!   daemon refuses is said by its log alone, where a test waits for it or counts it, and so is the
//!   config the start and a reload each took, read once the daemon has exited. A daemon that ends
//!   unasked is read off its exit status.

use super::{
    ListRowSnapshot, PATIENCE, POLL, ReloadTriggerSnapshot, ResponseSnapshot, Sandbox,
    StatusResponseSnapshot, one_shot, one_watch_config, spawn_specter, status, terminate,
    wait_for_socket, watched_anchor,
};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use specter_bin::testkit::per_watcher;
use specter_sensor::testkit::kernel::make_fifo;
use std::env;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::thread;
use std::time::{Duration, Instant};

/// Settle-window absorption deadline. The bin's `CONFIG_SETTLE` is 100ms; tests that need to assert
/// "no reload occurred despite an edit" wait at least 4× the settle window so kernel + userspace
/// jitter cannot mask a real pulse. 600ms is comfortably above the settle * 4 floor.
const NO_RELOAD_WINDOW: Duration = Duration::from_millis(600);

/// What the daemon logs at each reload it refuses.
const REFUSAL: &str = "config reload failed; keeping running config";

/// Send SIGHUP to `child`.
fn send_sighup(child: &Child) {
    let pid = Pid::from_raw(child.id().cast_signed());
    kill(pid, Signal::SIGHUP).expect("SIGHUP");
}

/// A config of `count` watches, `a` first, each on the sandbox's watched anchor. Its `exec =
/// ["true"]` is a no-op, so tests need not clean up child processes.
fn watches_config(sb: &Sandbox, count: usize) -> String {
    let anchor = watched_anchor(sb);
    ('a'..).take(count).map(|name| one_watch_config(&name.to_string(), &anchor, 50)).collect()
}

/// The daemon's first `status`, read once its socket is bound: it answers once its start is done,
/// so a change made after it is no part of the start, and is the auto-reload's or a SIGHUP's to take.
fn wait_for_start(socket: &Path) -> StatusResponseSnapshot {
    assert!(wait_for_socket(socket, PATIENCE), "the daemon binds its socket");
    status(socket)
}

/// Read the log with no pause until the daemon says it has read its config (`specter starting`). A
/// change made on the return follows the read and lands while the daemon comes up: its socket answers
/// only once the start is done, and [`wait_for_log`]'s pause lands a change after it.
fn wait_for_read(log: &Path) {
    let stop = Instant::now() + PATIENCE;
    while !fs::read_to_string(log).is_ok_and(|text| text.contains("specter starting")) {
        assert!(Instant::now() < stop, "the daemon reads its config");
    }
}

/// Poll `log` until `predicate` matches the file's current contents, or `deadline` elapses. Returns
/// the matching contents on success, `None` on timeout.
fn wait_for_log<F: Fn(&str) -> bool>(
    log: &Path, predicate: F, deadline: Duration,
) -> Option<String> {
    let stop = Instant::now() + deadline;
    while Instant::now() < stop {
        if let Ok(contents) = fs::read_to_string(log)
            && predicate(&contents)
        {
            return Some(contents);
        }
        thread::sleep(POLL);
    }
    None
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

/// What the daemon holds of its config: the reloads it took, what asked for the last and the watches
/// it holds — `status`'s `reload_count`, `last_reload_via` and `sub_total` — then the reloads it
/// refused, which its log alone says.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Tally(u64, Option<ReloadTriggerSnapshot>, usize, usize);

/// The daemon's [`Tally`] now.
fn tally(sb: &Sandbox) -> Tally {
    let StatusResponseSnapshot { reload_count, last_reload_via, sub_total, .. } =
        status(&sb.socket);
    let refusal_count = sb.log_contents().matches(REFUSAL).count();
    Tally(reload_count, last_reload_via, sub_total, refusal_count)
}

/// Wait for the daemon to hold `owed`, then for it to go on holding it past [`NO_RELOAD_WINDOW`]: a
/// reload or a refusal an act owes is waited for, and one it does not owe is given the window to
/// come. The failure carries the daemon's log, and names the act's line: a pin can owe one tally at
/// several acts.
#[track_caller]
fn assert_settles(sb: &Sandbox, owed: Tally) {
    let stop = Instant::now() + PATIENCE;
    while tally(sb) != owed && Instant::now() < stop {
        thread::sleep(POLL);
    }
    thread::sleep(NO_RELOAD_WINDOW);
    assert_eq!(tally(sb), owed, "--- log ---\n{}", sb.log_contents());
}

/// Editor-lifecycle smoke: a regular in-place edit of the live config is taken by the auto-reload:
/// the config's watch pulses, the pulses settle, and the file's lstat differs from the one the daemon
/// holds.
#[test]
fn edit_triggers_reload() {
    let sb = Sandbox::new();
    fs::write(&sb.config, watches_config(&sb, 1)).expect("write config");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    assert_eq!(wait_for_start(&sb.socket).reload_count, 0, "the start reloads nothing");

    fs::write(&sb.config, watches_config(&sb, 2)).expect("write config");

    let taken = poll_status_until(&sb.socket, |s| s.reload_count == 1, PATIENCE)
        .expect("auto-reload triggered on edit");
    assert_eq!(taken.last_reload_via, Some(ReloadTriggerSnapshot::Auto));
    assert_eq!(taken.sub_total, 2, "the reload attached b");

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

/// Two-pulse-source coexistence: with auto-reload enabled (default), SIGHUP retains its
/// immediate-handle semantics.
///
/// Procedure: edit the config, then send SIGHUP *before* the auto-reload settle window expires.
/// Either may reload first (race-driven), but a SIGHUP always reloads, and the auto-reload only where
/// the file's lstat moved since the last reload: the last reload is the SIGHUP's.
#[test]
fn sighup_still_works_with_auto_reload_on() {
    let sb = Sandbox::new();
    fs::write(&sb.config, watches_config(&sb, 1)).expect("write config");
    let mut daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    assert_eq!(wait_for_start(&sb.socket).reload_count, 0, "the start reloads nothing");

    fs::write(&sb.config, watches_config(&sb, 2)).expect("write config");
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

/// `--no-config-watch` opt-out: a config edit does NOT trigger the auto-reload pipeline, one made
/// while the daemon comes up among them: the daemon holds the config it read until a SIGHUP, which
/// still reloads (proves the SIGHUP path is independent of the watcher backend).
#[test]
fn disabled_via_flag_doesnt_pulse_on_edit() {
    let sb = Sandbox::new();
    fs::write(&sb.config, watches_config(&sb, 1)).expect("write config");
    let mut daemon = spawn_specter(&sb, ["--no-config-watch"]);
    wait_for_read(&sb.log);
    fs::write(&sb.config, watches_config(&sb, 2)).expect("write config");
    wait_for_start(&sb.socket);
    // Confirm the disable path log line landed.
    wait_for_log(&sb.log, |s| s.contains("auto-reload disabled via --no-config-watch"), PATIENCE)
        .expect("opt-out info-log present");

    // No reload within the absorption window.
    thread::sleep(NO_RELOAD_WINDOW);
    let held = status(&sb.socket);
    assert_eq!(
        (held.reload_count, held.sub_total),
        (0, 1),
        "auto-reload fired despite --no-config-watch"
    );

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

/// Garbage TOML pulse logs the parse error and keeps the running config; a subsequent valid edit
/// still reloads: the refusal holds the garbage file's lstat as the daemon's, and the next edit's
/// lstat differs from it.
#[test]
fn parse_failure_keeps_config_after_auto_pulse() {
    let sb = Sandbox::new();
    fs::write(&sb.config, watches_config(&sb, 1)).expect("write config");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    assert_eq!(wait_for_start(&sb.socket).reload_count, 0, "the start reloads nothing");

    // Step 1: write garbage; expect "config reload failed", which nothing but the log says.
    fs::write(&sb.config, "this is not valid TOML !@#$%").expect("write garbage");
    wait_for_log(&sb.log, |s| s.contains(REFUSAL), PATIENCE).expect("parse-fail logged");
    let refused = status(&sb.socket);
    assert_eq!(refused.reload_count, 0, "the refusal is not counted");
    assert_eq!(refused.sub_total, 1, "the running config stands");

    // Step 2: write a valid two-watch config; expect a clean reload.
    fs::write(&sb.config, watches_config(&sb, 2)).expect("write config");
    let taken = poll_status_until(&sb.socket, |s| s.reload_count == 1, PATIENCE)
        .expect("subsequent valid edit still reloads");
    assert_eq!(taken.sub_total, 2, "the reload attached b");

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

/// Two pulse sources hitting the bin in quick succession — the auto-reload's edit and a SIGHUP —
/// must produce at least one reload (correctness) and at most two: a SIGHUP always reloads, and the
/// auto-reload only where the file's lstat moved since the last reload, which it has only where it
/// reloads before the SIGHUP does. No panic.
#[test]
fn concurrent_sighup_and_edit_coalesces() {
    let sb = Sandbox::new();
    fs::write(&sb.config, watches_config(&sb, 1)).expect("write config");
    let mut daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    assert_eq!(wait_for_start(&sb.socket).reload_count, 0, "the start reloads nothing");

    // Tight edit + SIGHUP. Race-driven; either source may win.
    fs::write(&sb.config, watches_config(&sb, 2)).expect("write config");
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

/// An edit made while the daemon comes up, once it has read its config, is a note its config's watch
/// holds: the auto-reload takes it once the daemon is up, as it takes any edit. The edit is waited
/// on whole: a reload taken while the write is under way holds what the file held part-way, and the
/// reload of the whole file follows it.
#[test]
fn an_edit_during_the_start_is_taken_by_the_auto_reload() {
    let sb = Sandbox::new();
    fs::write(&sb.config, watches_config(&sb, 1)).expect("write config");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    wait_for_read(&sb.log);
    fs::write(&sb.config, watches_config(&sb, 2)).expect("write config");

    assert!(wait_for_socket(&sb.socket, PATIENCE), "the daemon binds its socket");
    let taken =
        poll_status_until(&sb.socket, |s| s.sub_total == 2, PATIENCE).expect("the edit is taken");
    assert_eq!(taken.last_reload_via, Some(ReloadTriggerSnapshot::Auto));

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

/// Round-trip the operator-control surface: a watch is born enabled, then disabled via an edit, then
/// re-enabled. Both transitions surface through the same reload: the disable leaves the daemon
/// holding no watch and the file holding one off, the re-enable holding it again. This is the
/// load-bearing claim of the feature: flipping `enabled` reduces to the add/remove shape the engine
/// already handles, so no engine-side state machine learns about the flag.
#[test]
fn enabled_toggle_round_trips_via_auto_reload() {
    let sb = Sandbox::new();
    fs::write(&sb.config, watches_config(&sb, 1)).expect("write config");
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
    fs::write(&sb.config, watches_config(&sb, 1)).expect("write config");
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
    fs::write(&sb.config, watches_config(&sb, 1)).expect("write config");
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

/// From a config of no watch, a save by rename, then an edit in place: the file's watch stands where
/// the daemon holds no watch.
#[test]
fn a_config_of_no_watch_saved_by_rename_then_edited_in_place() {
    let sb = Sandbox::new();
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    wait_for_start(&sb.socket);
    assert_settles(&sb, Tally(0, None, 0, 0));

    let staged = sb.config.with_extension("tmp");
    fs::write(&staged, watches_config(&sb, 1)).expect("write the config's next text beside it");
    fs::rename(&staged, &sb.config).expect("save the config by rename");
    assert_settles(&sb, Tally(1, Some(ReloadTriggerSnapshot::Auto), 1, 0));

    fs::write(&sb.config, watches_config(&sb, 2)).expect("edit the config in place");
    assert_settles(&sb, Tally(2, Some(ReloadTriggerSnapshot::Auto), 2, 0));

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

/// A config renamed away, a config made at its name, and each edited in place. On inotify the
/// config's watch follows the file renamed away.
#[test]
fn a_config_renamed_away_and_made_again_then_each_edited() {
    let sb = Sandbox::new();
    fs::write(&sb.config, watches_config(&sb, 1)).expect("write config");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    wait_for_start(&sb.socket);
    assert_settles(&sb, Tally(0, None, 1, 0));

    let renamed = sb.config.with_extension("bak");
    fs::rename(&sb.config, &renamed).expect("rename the config away");
    assert_settles(&sb, Tally(0, None, 1, 1));

    fs::write(&sb.config, watches_config(&sb, 2)).expect("make a config at its name");
    assert_settles(&sb, Tally(1, Some(ReloadTriggerSnapshot::Auto), 2, 1));

    fs::write(&sb.config, watches_config(&sb, 3)).expect("edit the config made in place");
    assert_settles(
        &sb,
        per_watcher(
            Tally(2, Some(ReloadTriggerSnapshot::Auto), 3, 1),
            Tally(1, Some(ReloadTriggerSnapshot::Auto), 2, 1),
        ),
    );

    fs::write(&renamed, watches_config(&sb, 4)).expect("edit the renamed config in place");
    assert_settles(&sb, Tally(2, Some(ReloadTriggerSnapshot::Auto), 3, 1));

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

/// The config's directory removed, made again with a config, and that config edited in place, then
/// a SIGHUP. On kqueue the config's watch stays on the directory removed.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
#[test]
fn the_configs_directory_removed_and_made_again() {
    let sb = Sandbox::new();
    fs::write(&sb.config, watches_config(&sb, 1)).expect("write config");
    let mut daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    wait_for_start(&sb.socket);
    assert_settles(&sb, Tally(0, None, 1, 0));

    let dir = sb.config.parent().expect("the config's directory");
    fs::remove_dir_all(dir).expect("remove the config's directory");
    assert_settles(&sb, Tally(0, None, 1, 1));

    fs::create_dir(dir).expect("make the config's directory again");
    fs::write(&sb.config, watches_config(&sb, 2)).expect("make a config in it");
    assert_settles(&sb, Tally(0, None, 1, 1));

    fs::write(&sb.config, watches_config(&sb, 3)).expect("edit the config in place");
    assert_settles(&sb, Tally(0, None, 1, 1));

    send_sighup(daemon.child_mut());
    assert_settles(&sb, Tally(1, Some(ReloadTriggerSnapshot::Sighup), 3, 1));

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

/// The config's directory removed. On inotify the config's watch ends with the directory, and the
/// daemon with it, unasked: its status says it failed, and its log says why and no closing line.
#[cfg(target_os = "linux")]
#[test]
fn removing_the_configs_directory_ends_the_daemon() {
    let sb = Sandbox::new();
    fs::write(&sb.config, watches_config(&sb, 1)).expect("write config");
    let mut daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    wait_for_start(&sb.socket);
    assert_settles(&sb, Tally(0, None, 1, 0));

    let dir = sb.config.parent().expect("the config's directory");
    fs::remove_dir_all(dir).expect("remove the config's directory");
    let exit = super::await_exit(daemon.child_mut()).expect("the daemon ends");
    assert_eq!(exit.code(), Some(1), "its exit status says it failed; got {exit:?}");
    let log = sb.log_contents();
    assert!(
        log.contains("the reactor failed") && !log.contains("specter exited cleanly"),
        "the log says why it stopped, and no closing line:\n{log}"
    );
}

/// An entry made and removed beside the config every 10 ms for 3 s, the config edited in place half
/// a second in. On kqueue the config's quiet window, 100 ms, starts again at each entry; inotify
/// hears the config's own name alone.
#[test]
fn entries_made_beside_the_config_while_it_is_edited() {
    let sb = Sandbox::new();
    fs::write(&sb.config, watches_config(&sb, 1)).expect("write config");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    wait_for_start(&sb.socket);
    assert_settles(&sb, Tally(0, None, 1, 0));

    // A thread of its own, so no read of the test's holds the entries back. It answers the widest
    // gap between two entries: on kqueue a gap wider than the window lets the edit through.
    let entry = sb.config.with_file_name("entry");
    let churn = thread::spawn(move || {
        let start = Instant::now();
        let mut last = start;
        let mut widest = Duration::ZERO;
        while start.elapsed() < Duration::from_secs(3) {
            fs::write(&entry, "").expect("make an entry beside the config");
            fs::remove_file(&entry).expect("remove the entry");
            widest = widest.max(last.elapsed());
            last = Instant::now();
            thread::sleep(Duration::from_millis(10));
        }
        widest
    });
    thread::sleep(Duration::from_millis(500));
    fs::write(&sb.config, watches_config(&sb, 2)).expect("edit the config in place");
    // Read amid the entries: a read once they stop races the window's last 100 ms.
    thread::sleep(Duration::from_secs(1));
    let reload_count = status(&sb.socket).reload_count;
    let widest = churn.join().expect("the entries' thread ends");
    assert_eq!(
        reload_count,
        per_watcher(0, 1),
        "the reloads amid the entries, whose widest gap was {widest:?}\n--- log ---\n{}",
        sb.log_contents()
    );
    assert_settles(&sb, Tally(1, Some(ReloadTriggerSnapshot::Auto), 2, 0));

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

/// A config that is a link: its target edited, the link retargeted, a SIGHUP, then each target
/// edited. The config's watch stays on the target the start found, wherever a reload reads.
#[test]
fn a_config_that_is_a_link_retargeted_then_each_target_edited() {
    let sb = Sandbox::new();
    let targets = sb.dir.join("targets");
    fs::create_dir(&targets).expect("mkdir the targets' directory");
    let (one, two) = (targets.join("one.toml"), targets.join("two.toml"));
    fs::write(&one, watches_config(&sb, 1)).expect("write the first target");
    fs::write(&two, watches_config(&sb, 3)).expect("write the second target");
    fs::remove_file(&sb.config).expect("remove the sandbox's config");
    symlink(&one, &sb.config).expect("link the config to the first target");
    let mut daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    wait_for_start(&sb.socket);
    assert_settles(&sb, Tally(0, None, 1, 0));

    fs::write(&one, watches_config(&sb, 2)).expect("edit the first target");
    assert_settles(&sb, Tally(1, Some(ReloadTriggerSnapshot::Auto), 2, 0));

    // As `ln -sf` does.
    fs::remove_file(&sb.config).expect("remove the link");
    symlink(&two, &sb.config).expect("link the config to the second target");
    assert_settles(&sb, Tally(1, Some(ReloadTriggerSnapshot::Auto), 2, 0));

    send_sighup(daemon.child_mut());
    assert_settles(&sb, Tally(2, Some(ReloadTriggerSnapshot::Sighup), 3, 0));

    fs::write(&two, watches_config(&sb, 4)).expect("edit the second target");
    assert_settles(&sb, Tally(2, Some(ReloadTriggerSnapshot::Sighup), 3, 0));

    fs::write(&one, watches_config(&sb, 5)).expect("edit the first target");
    assert_settles(&sb, Tally(3, Some(ReloadTriggerSnapshot::Auto), 4, 0));

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

/// A config locked out where it stands, mode 200, which its owner may write and no one may read;
/// edited in place, then let back in.
#[test]
fn a_config_locked_out_edited_and_let_back_in() {
    let sb = Sandbox::new();
    fs::write(&sb.config, watches_config(&sb, 1)).expect("write config");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    wait_for_start(&sb.socket);
    assert_settles(&sb, Tally(0, None, 1, 0));

    fs::set_permissions(&sb.config, fs::Permissions::from_mode(0o200))
        .expect("lock the config out");
    assert_settles(&sb, Tally(0, None, 1, 1));

    fs::write(&sb.config, watches_config(&sb, 2)).expect("edit the config in place");
    assert_settles(&sb, Tally(0, None, 1, 2));

    fs::set_permissions(&sb.config, fs::Permissions::from_mode(0o644))
        .expect("let the config back in");
    assert_settles(&sb, Tally(1, Some(ReloadTriggerSnapshot::Auto), 2, 2));

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

/// A config handed by a path relative to the directory the daemon runs in, through a `..`, then
/// edited in place.
#[test]
fn a_config_handed_by_a_relative_path_through_a_dot_dot_is_watched() {
    let sb = Sandbox::new();
    // Makes the watches' anchor, `watched`, which the path below passes through.
    fs::write(&sb.config, watches_config(&sb, 1)).expect("write config");
    // The test and the daemon it spawns resolve the path alike, from the directory the test runs
    // in: nextest runs each test in a process of its own.
    env::set_current_dir(&sb.dir).expect("enter the sandbox");
    let sb = Sandbox { config: PathBuf::from("watched/../etc/specter.toml"), ..sb };
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    wait_for_start(&sb.socket);
    assert_settles(&sb, Tally(0, None, 1, 0));

    fs::write(&sb.config, watches_config(&sb, 2)).expect("edit the config in place");
    assert_settles(&sb, Tally(1, Some(ReloadTriggerSnapshot::Auto), 2, 0));

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

/// A FIFO made at the config's name, then a SIGHUP: the read refuses it, and the daemon answers.
/// The FIFO removed and a config of two written at the name, then a SIGHUP: the reload is taken.
#[test]
fn a_fifo_at_the_configs_name_is_refused_and_the_daemon_answers() {
    let sb = Sandbox::new();
    fs::write(&sb.config, watches_config(&sb, 1)).expect("write config");
    let mut daemon = spawn_specter(&sb, ["--no-config-watch"]);
    wait_for_start(&sb.socket);
    assert_settles(&sb, Tally(0, None, 1, 0));

    fs::remove_file(&sb.config).expect("remove the config");
    make_fifo(&sb.config).expect("make a FIFO at the config's name");
    send_sighup(daemon.child_mut());
    assert_settles(&sb, Tally(0, None, 1, 1));

    fs::remove_file(&sb.config).expect("remove the FIFO");
    fs::write(&sb.config, watches_config(&sb, 2)).expect("write a config of two at its name");
    send_sighup(daemon.child_mut());
    assert_settles(&sb, Tally(1, Some(ReloadTriggerSnapshot::Sighup), 2, 1));

    let exit = terminate(daemon);
    assert!(exit.success(), "clean exit; got {exit:?}");
}
