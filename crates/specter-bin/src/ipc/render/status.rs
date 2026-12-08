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
//! subs                12 attached · 1 disabled (toml) · 2 disabled (runtime)
//! profiles            4 active
//! discovery           1 template
//! kernel              205 watches of a share of 16349
//! config              /etc/specter.toml
//! socket              /run/user/1000/specter.sock
//! ```
//!
//! `--wide` is accepted but currently ignored — `status` carries no extra fields today. The renderer
//! keeps the flag in its signature so the client need not branch on per-verb argument shapes.
//!
//! Pure writer: `(&mut String, &StatusResponse, bool, Styler)`. No I/O. The title and labels paint
//! [`style::LABEL`], the rule and the `·` separators [`style::DELIMITER`]; values stay unstyled.
//! Under `Styler::Plain` the output is byte-identical to the pre-color view.

use crate::ipc::protocol::{StatusResponse, WireLastReload};
use crate::ipc::render::style::{self, Rule, Styler};
use crate::ipc::render::{counted, label_cell};
use std::fmt::Write as _;

/// Render the status response as one operator-readable block.
///
/// `_wide` is reserved for future extensions (currently unused; the `status` view fits on one screen
/// of the default columns) — keeps the signature aligned with the other renderers. `styler` gates
/// ANSI styling on the resolved stdout stream.
pub(crate) fn render(out: &mut String, response: &StatusResponse, _wide: bool, styler: Styler) {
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
        label_cell(styler, "subs"),
        response.sub_total,
        styler.paint(style::DELIMITER, "·"),
        response.sub_disabled_toml,
        styler.paint(style::DELIMITER, "·"),
        response.sub_disabled_runtime,
    );
    let _ = writeln!(out, "{}{} active", label_cell(styler, "profiles"), response.profile_active);
    let _ = writeln!(
        out,
        "{}{}",
        label_cell(styler, "discovery"),
        counted(response.discovery_active, "template", "templates"),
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
    // `WirePath: Display` writes its inner UTF-8 / lossy-projected string verbatim — zero-alloc into
    // `out`, no intermediate.
    let _ = writeln!(out, "{}{}", label_cell(styler, "config"), response.config_path);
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
    use crate::ipc::protocol::{StatusResponse, WireLastReload};
    use crate::ipc::render::style::Styler;
    use crate::ipc::wire::{WirePath, WireReloadTrigger, WireTime};
    use std::path::Path;
    use std::time::{Duration, UNIX_EPOCH};

    fn fresh_status() -> StatusResponse {
        StatusResponse {
            uptime_secs: 0,
            start_wall: WireTime::from(UNIX_EPOCH),
            reload_count: 0,
            last_reload: None,
            sub_total: 0,
            sub_disabled_toml: 0,
            sub_disabled_runtime: 0,
            profile_active: 0,
            discovery_active: 0,
            kernel_watch_held: 0,
            kernel_watch_share: None,
            config_path: WirePath::from(Path::new("/etc/specter.toml")),
            socket_path: WirePath::from(Path::new("/tmp/specter-test.sock")),
        }
    }

    /// Smoke test: every field renders on its own line, no panic. The output starts with the header
    /// banner and includes the canonical socket-path + config-path footer.
    #[test]
    fn render_minimal_status_includes_every_label() {
        let mut out = String::new();
        render(&mut out, &fresh_status(), false, Styler::Plain);
        assert!(out.starts_with("specter status\n"), "header present");
        for label in
            ["uptime", "started", "reloads", "subs", "profiles", "discovery", "config", "socket"]
        {
            assert!(out.contains(label), "missing label {label:?} in:\n{out}");
        }
        assert!(out.contains("/tmp/specter-test.sock"), "socket path appears");
        assert!(out.contains("/etc/specter.toml"), "config path appears");

        let one = StatusResponse { discovery_active: 1, ..fresh_status() };
        let mut out = String::new();
        render(&mut out, &one, false, Styler::Plain);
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
            render(&mut out, &response, false, Styler::Plain);
            out.lines().find(|l| l.starts_with("kernel")).map(str::to_owned)
        };
        assert_eq!(
            line(205, Some(16_349)).as_deref(),
            Some("kernel              205 watches of a share of 16349"),
        );
        assert_eq!(line(1, None).as_deref(), Some("kernel              1 watch"));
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
            via: WireReloadTrigger::Sighup,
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
        render(&mut active, &response, false, Styler::Active);
        let mut plain = String::new();
        render(&mut plain, &response, false, Styler::Plain);
        assert!(active.contains('\x1b'), "Active emits SGR escapes: {active:?}");
        assert_eq!(strip_ansi(&active), plain, "stripping Active yields Plain");
    }
}
