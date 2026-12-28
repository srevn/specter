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
//! refused             2026-05-23T11:44:35Z (the running config stays)
//!                     line 3: path `x` must be absolute
//! socket              /run/user/1000/specter.sock
//! ```
//!
//! The title and labels paint [`style::LABEL`], the rule and the `·` separators [`style::DELIMITER`];
//! values stay unstyled. `refused` is there where the last reload refused the config file.

use crate::ipc::protocol::{StatusResponse, WireConfigWatch, WireLastRefusal, WireLastReload};
use crate::ipc::render::style::{self, Rule, Styler};
use crate::ipc::render::{counted, escaped, label_cell, sample_lines, unwatchable_kind};
use specter_core::ConfigRefusal;
use std::fmt::{self, Display, Write as _};

/// Render the status response as one operator-readable block.
pub(crate) fn render(out: &mut String, response: &StatusResponse, styler: Styler) {
    out.reserve(512);
    let _ = writeln!(out, "{}", styler.paint(style::LABEL, "specter status"));
    let _ = writeln!(out, "{}", styler.paint(style::DELIMITER, Rule(61)));
    let _ = writeln!(out, "{}{}", label_cell(styler, "uptime"), uptime(response.uptime_secs));
    let _ = writeln!(out, "{}{}", label_cell(styler, "started"), response.start_wall);
    let _ = writeln!(
        out,
        "{}{}",
        label_cell(styler, "reloads"),
        reloads(response.reload_count, response.last_reload.as_ref()),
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
    // The kernel's watches go under `kernel`, as templates under `discovery`: `watches` counts the
    // operator's.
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
    if let Some(WireLastRefusal { at, refusals }) = &response.config_refused {
        let _ = writeln!(out, "{}{at} (the running config stays)", label_cell(styler, "refused"));
        sample_lines(out, refusals.first.iter().map(refusal), refusals.unnamed());
    }
    let _ = writeln!(out, "{}{}", label_cell(styler, "socket"), response.socket_path);
}

/// `secs` as `H:MM:SS`, behind their days where they make one: `1d 02:03:04`.
fn uptime(secs: u64) -> impl Display {
    fmt::from_fn(move |f| {
        let (mins, hours, days) = (secs / 60, secs / 3_600, secs / 86_400);
        match days {
            0 => write!(f, "{hours}:{:02}:{:02}", mins % 60, secs % 60),
            _ => write!(f, "{days}d {:02}:{:02}:{:02}", hours % 24, mins % 60, secs % 60),
        }
    })
}

/// How many reloads took the config file, and the last that did.
fn reloads(count: u64, last: Option<&WireLastReload>) -> impl Display {
    fmt::from_fn(move |f| match last {
        Some(WireLastReload { at, via }) => write!(f, "{count} (last {at} via {via})"),
        None => write!(f, "{count}"),
    })
}

/// A mistake of the config file, behind the line it is written on where the file was read.
fn refusal(ConfigRefusal { line, why }: &ConfigRefusal) -> impl Display {
    fmt::from_fn(move |f| {
        if let Some(line) = line {
            write!(f, "line {line}: ")?;
        }
        escaped(why).fmt(f)
    })
}

#[cfg(test)]
mod tests {
    use super::{reloads, render, uptime};
    use crate::ipc::protocol::{StatusResponse, WireConfigWatch, WireLastRefusal, WireLastReload};
    use crate::ipc::render::style::Styler;
    use crate::ipc::wire::WireTime;
    use specter_core::{ConfigRefusal, LossyPath, ReloadTrigger, Sample, UnwatchableKind};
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
            config_refused: None,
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

    /// Between `config` and `socket` stands what the last reload refused the file for, and nothing
    /// where it refused none: its time, then each mistake named, at its line where the file was read,
    /// its control characters escaped; then how many more there are.
    #[test]
    fn render_says_what_the_last_reload_refused_the_file_for() {
        let lines = |config_refused| {
            let mut out = String::new();
            render(&mut out, &StatusResponse { config_refused, ..fresh_status() }, Styler::Plain);
            let block: Vec<&str> = out
                .lines()
                .skip_while(|line| !line.starts_with("config"))
                .skip(1)
                .take_while(|line| !line.starts_with("socket"))
                .collect();
            block.join("\n")
        };
        let refused = |count, first: &[(Option<usize>, &str)]| {
            let refusal = |&(line, why): &(_, &str)| ConfigRefusal { line, why: why.to_owned() };
            let refusals = Sample { count, first: first.iter().map(refusal).collect() };
            Some(WireLastRefusal { at: WireTime::from(UNIX_EPOCH), refusals })
        };
        assert_eq!(lines(None), "");
        assert_eq!(
            lines(refused(
                5,
                &[
                    (Some(3), "path `x` must be absolute"),
                    (Some(4), "unknown key `a\nb\u{1b}[31mc`: a `[[watch]]` takes `name`"),
                    (Some(16), "name `a` is taken at line 2"),
                ],
            )),
            "refused             1970-01-01T00:00:00Z (the running config stays)\n\
             \x20                   line 3: path `x` must be absolute\n\
             \x20                   line 4: unknown key `a\\x0ab\\x1b[31mc`: a `[[watch]]` takes \
             `name`\n\
             \x20                   line 16: name `a` is taken at line 2\n\
             \x20                   and 2 more",
        );
        assert_eq!(
            lines(refused(1, &[(None, "No such file or directory (os error 2)")])),
            "refused             1970-01-01T00:00:00Z (the running config stays)\n\
             \x20                   No such file or directory (os error 2)",
        );
    }

    #[test]
    fn an_uptime_says_its_days_from_the_first_on() {
        for (secs, said) in [
            (0, "0:00:00"),
            (61, "0:01:01"),
            (3_661, "1:01:01"),
            (86_400, "1d 00:00:00"),
            (86_400 + 3_661, "1d 01:01:01"),
        ] {
            assert_eq!(uptime(secs).to_string(), said);
        }
    }

    #[test]
    fn the_reloads_are_counted_and_the_last_of_them_said() {
        assert_eq!(reloads(0, None).to_string(), "0");
        let last = WireLastReload {
            at: WireTime::from(UNIX_EPOCH + Duration::from_mins(2)),
            via: ReloadTrigger::Sighup,
        };
        assert_eq!(reloads(3, Some(&last)).to_string(), "3 (last 1970-01-01T00:02:00Z via sighup)");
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
