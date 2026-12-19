//! `specter status -o human` renderer — key/value layout of the daemon's [`StatusResponse`].
//!
//! Layout:
//!
//! ```text
//! specter status
//! ─────────────────────────────────────────────────────────────
//! uptime              0:02:13
//! started             2026-05-23T11:41:02Z
//! reloads             3 (last 2026-05-23T11:43:00Z via sighup)
//! watches             12 attached · 1 disabled (toml) · 2 disabled (runtime)
//! active              4
//! discovery           1 template
//! kernel              205 watches of a share of 16349
//! config              /etc/specter.toml (watched)
//! socket              /run/user/1000/specter.sock
//! ```
//!
//! The title and labels paint [`style::LABEL`], the rule and the `·` separators [`style::DELIMITER`];
//! values stay unstyled.

use crate::ipc::protocol::{StatusResponse, WireConfigWatch, WireLastReload};
use crate::ipc::render::style::{self, Rule, Styler};
use crate::ipc::render::{counted, label_cell, unwatchable_kind};
use std::fmt::Write as _;

/// Render the status response as one operator-readable block.
pub(crate) fn render(out: &mut String, response: &StatusResponse, styler: Styler) {
    out.reserve(512);
    let _ = writeln!(out, "{}", styler.paint(style::LABEL, "specter status"));
    let _ = writeln!(out, "{}", styler.paint(style::DELIMITER, Rule(61)));
    let _ =
        writeln!(out, "{}{}", label_cell(styler, "uptime"), format_uptime(response.uptime_secs));
    let _ = writeln!(out, "{}{}", label_cell(styler, "started"), response.start_wall);
    let _ = writeln!(
        out,
        "{}{}",
        label_cell(styler, "reloads"),
        format_reloads(response.reload_count, response.last_reload.as_ref()),
    );
    // The `·` separators paint as siblings — counts and trailing text stay unstyled, so the line
    // reads identically when plain.
    let _ = writeln!(
        out,
        "{}{} attached {} {} disabled (toml) {} {} disabled (runtime)",
        label_cell(styler, "watches"),
        response.attached_count,
        styler.paint(style::DELIMITER, "·"),
        response.watch_disabled_toml,
        styler.paint(style::DELIMITER, "·"),
        response.watch_disabled_runtime,
    );
    let _ = writeln!(out, "{}{}", label_cell(styler, "active"), response.watch_active);
    let _ = writeln!(
        out,
        "{}{}",
        label_cell(styler, "discovery"),
        counted(response.discovery_attached, "template", "templates"),
    );
    // The kernel's watches go under `kernel`, as templates under `discovery`: a `watches` label would
    // count the operator's.
    let _ = write!(
        out,
        "{}{}",
        label_cell(styler, "kernel"),
        counted(response.kernel_watch_held, "watch", "watches"),
    );
    if let Some(share) = response.kernel_watch_share {
        let _ = write!(out, " of a share of {share}");
    }
    out.push('\n');
    // A watch that waits or is parked is said in `show`'s words, on one line.
    let _ = write!(out, "{}{} (", label_cell(styler, "config"), response.config_path);
    match &response.config_watch {
        WireConfigWatch::Watched => out.push_str("watched"),
        WireConfigWatch::Pending { awaits, under, unwatchable } => {
            let _ = write!(out, "waiting for {awaits} under {under}");
            if let Some(kind) = unwatchable {
                let _ = write!(out, ": {} holds the name", unwatchable_kind(*kind));
            }
        }
        WireConfigWatch::Parked { resumes_at } => {
            out.push_str("parked");
            if let Some(parent) = resumes_at {
                let _ = write!(out, ": resumes at a change in {parent}");
            }
        }
        WireConfigWatch::Off => out.push_str("not watched: --no-config-watch"),
        WireConfigWatch::Unresolved { why } => {
            let _ = write!(out, "not watched: {why}");
        }
    }
    out.push_str(")\n");
    let _ = writeln!(out, "{}{}", label_cell(styler, "socket"), response.socket_path);
}

/// Format `uptime_secs` as `D:HH:MM:SS` (days drop if 0). At operator latency the resolution of
/// "seconds since boot" is already enough; sub-second precision would be noise.
fn format_uptime(uptime_secs: u64) -> String {
    let secs = uptime_secs % 60;
    let mins = (uptime_secs / 60) % 60;
    let hours = (uptime_secs / 3600) % 24;
    let days = uptime_secs / 86400;
    if days > 0 {
        format!("{days}d {hours:02}:{mins:02}:{secs:02}")
    } else {
        format!("{hours}:{mins:02}:{secs:02}")
    }
}

/// Render the `reloads` line: count + (optionally) the most-recent reload pair. A daemon that has
/// never reloaded shows just the count. The single [`WireLastReload`] makes the impossible
/// `(Some(at), None)` product unrepresentable, so the match has two arms.
fn format_reloads(count: u64, last: Option<&WireLastReload>) -> String {
    match last {
        Some(r) => format!("{count} (last {} via {})", r.at, r.via),
        None => count.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{format_reloads, format_uptime, render};
    use crate::ipc::protocol::{ReloadTrigger, StatusResponse, WireConfigWatch, WireLastReload};
    use crate::ipc::render::style::Styler;
    use crate::ipc::wire::WireTime;
    use specter_core::{LossyPath, UnwatchableKind};
    use std::path::Path;
    use std::time::{Duration, UNIX_EPOCH};

    fn fresh_status() -> StatusResponse {
        StatusResponse {
            uptime_secs: 0,
            start_wall: WireTime::from(UNIX_EPOCH),
            reload_count: 0,
            last_reload: None,
            attached_count: 0,
            watch_disabled_toml: 0,
            watch_disabled_runtime: 0,
            watch_active: 0,
            discovery_attached: 0,
            kernel_watch_held: 0,
            kernel_watch_share: None,
            config_path: LossyPath::from(Path::new("/etc/specter.toml")),
            config_watch: WireConfigWatch::Watched,
            socket_path: LossyPath::from(Path::new("/tmp/specter-test.sock")),
        }
    }

    /// Smoke test: every field renders on its own line, no panic. The output starts with the header
    /// banner and includes the canonical socket-path + config-path footer.
    #[test]
    fn render_minimal_status_includes_every_label() {
        let mut out = String::new();
        render(&mut out, &fresh_status(), Styler::Plain);
        assert!(out.starts_with("specter status\n"), "header present");
        for label in
            ["uptime", "started", "reloads", "watches", "active", "discovery", "config", "socket"]
        {
            assert!(out.contains(label), "missing label {label:?} in:\n{out}");
        }
        assert!(out.contains("/tmp/specter-test.sock"), "socket path appears");
        assert!(out.contains("/etc/specter.toml"), "config path appears");

        let one = StatusResponse { discovery_attached: 1, ..fresh_status() };
        let mut out = String::new();
        render(&mut out, &one, Styler::Plain);
        assert!(
            out.lines().any(|l| l == "discovery           1 template"),
            "one template is counted as one:\n{out}",
        );
    }

    /// The `kernel` line says how many watches the watcher holds, and of what share where it keeps
    /// one.
    #[test]
    fn render_says_the_kernel_watches_held_of_their_share() {
        let line = |held, share| {
            let response = StatusResponse {
                kernel_watch_held: held,
                kernel_watch_share: share,
                ..fresh_status()
            };
            let mut out = String::new();
            render(&mut out, &response, Styler::Plain);
            out.lines().find(|l| l.starts_with("kernel")).map(str::to_owned)
        };
        assert_eq!(
            line(205, Some(16_349)).as_deref(),
            Some("kernel              205 watches of a share of 16349"),
        );
        assert_eq!(line(1, None).as_deref(), Some("kernel              1 watch"));
    }

    /// The `config` line says the file and whether a change of it reloads: its own watch's state,
    /// in `show`'s words where it waits or is parked, or why there is none.
    #[test]
    fn render_says_whether_a_change_of_the_config_file_reloads() {
        let line = |config_watch| {
            let response = StatusResponse { config_watch, ..fresh_status() };
            let mut out = String::new();
            render(&mut out, &response, Styler::Plain);
            out.lines().find(|l| l.starts_with("config")).map(str::to_owned)
        };
        let etc = || LossyPath::from(Path::new("/etc"));
        let pending = |unwatchable| WireConfigWatch::Pending {
            awaits: "specter.toml".into(),
            under: etc(),
            unwatchable,
        };
        for (config_watch, said) in [
            (WireConfigWatch::Watched, "watched"),
            (pending(None), "waiting for specter.toml under /etc"),
            (
                pending(Some(UnwatchableKind::Symlink)),
                "waiting for specter.toml under /etc: a symlink holds the name",
            ),
            (WireConfigWatch::Parked { resumes_at: None }, "parked"),
            (
                WireConfigWatch::Parked { resumes_at: Some(etc()) },
                "parked: resumes at a change in /etc",
            ),
            (WireConfigWatch::Off, "not watched: --no-config-watch"),
            (
                WireConfigWatch::Unresolved {
                    why: "resolves to /srv/\u{fffd}, which is not UTF-8".to_owned(),
                },
                "not watched: resolves to /srv/\u{fffd}, which is not UTF-8",
            ),
        ] {
            assert_eq!(
                line(config_watch),
                Some(format!("config              /etc/specter.toml ({said})"))
            );
        }
    }

    /// Uptime under 24h drops the days segment; ≥1 day shows it. The format is operator-friendly
    /// H:MM:SS / D HH:MM:SS, not `Duration`'s `Debug`.
    #[test]
    fn format_uptime_renders_days_only_when_needed() {
        assert_eq!(format_uptime(0), "0:00:00");
        assert_eq!(format_uptime(61), "0:01:01");
        assert_eq!(format_uptime(3661), "1:01:01");
        assert_eq!(format_uptime(86_400), "1d 00:00:00");
        assert_eq!(format_uptime(86_400 + 3661), "1d 01:01:01");
    }

    /// Zero reloads renders the bare count; non-zero with attribution renders the full `(last ...
    /// via X)` parenthetical. The impossible-by-construction `(Some(at), None)` arm collapses out
    /// of the renderer since [`WireLastReload`] holds the pair together.
    #[test]
    fn format_reloads_minimal_and_full_lines() {
        assert_eq!(format_reloads(0, None), "0");

        let last_reload = WireLastReload {
            at: WireTime::from(UNIX_EPOCH + Duration::from_mins(2)),
            via: ReloadTrigger::Sighup,
        };
        let line = format_reloads(3, Some(&last_reload));
        assert!(line.starts_with("3 (last ") && line.ends_with(" via sighup)"), "got: {line}");
    }

    /// Color is purely additive: an `Active` render stripped of every SGR escape reproduces the
    /// `Plain` render byte-for-byte, and the `Active` render does carry escapes (title / labels /
    /// rule are painted).
    #[test]
    fn status_active_strips_to_plain() {
        use crate::testkit::strip_ansi;

        let response = fresh_status();
        let mut active = String::new();
        render(&mut active, &response, Styler::Active);
        let mut plain = String::new();
        render(&mut plain, &response, Styler::Plain);
        assert!(active.contains('\x1b'), "Active emits SGR escapes: {active:?}");
        assert_eq!(strip_ansi(&active), plain, "stripping Active yields Plain");
    }
}
