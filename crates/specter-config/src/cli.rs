//! The command line: `specter run`'s flags and each client verb's arguments, as clap parses them
//! and prints their help.

use crate::config::{LogConfig, LogLevel, refuse_relative};
use crate::duration;
use clap::builder::{
    PathBufValueParser, PossibleValuesParser, Styles, TypedValueParser,
    styling::{AnsiColor, Style},
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use specter_core::DiagnosticTag;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

const HEADING: Style = AnsiColor::Yellow.on_default().bold();
const LITERAL: Style = AnsiColor::Cyan.on_default().bold();
const PLACEHOLDER: Style = AnsiColor::Green.on_default();

const STYLES: Styles =
    Styles::styled().header(HEADING).usage(HEADING).literal(LITERAL).placeholder(PLACEHOLDER);

fn banner() -> String {
    format!("{}specter{} — prove the absence of change", LITERAL.render(), LITERAL.render_reset())
}

/// `specter run` is the daemon; every other verb is a client of a running daemon, over its UNIX
/// socket.
#[derive(Debug, Parser)]
#[command(
    name = "specter",
    version,
    about = banner(),
    styles = STYLES,
    subcommand_required = true,
    arg_required_else_help = true,
)]
#[must_use]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// One-of-N top-level subcommand.
///
/// `Run` carries the daemon arguments; every other variant carries a client-side argument struct
/// (always including [`ClientArgs`] via `#[command(flatten)]` for `--socket`).
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the specter daemon.
    Run(DaemonArgs),
    /// Print process / lifecycle status from the running daemon.
    Status(StatusArgs),
    /// List every watch and its state.
    List(ListArgs),
    /// Show one watch in detail by name.
    Show(ShowArgs),
    /// Disable one watch by name (runtime override).
    Disable(NameTargetArgs),
    /// Enable a watch previously disabled via `specter disable`.
    Enable(NameTargetArgs),
    /// Absorb the next change on a watch instead of firing.
    Absorb(AbsorbArgs),
    /// Reload the config file, as SIGHUP does.
    Reload(ClientArgs),
    /// Stream diagnostics from the daemon.
    Tail(TailArgs),
    /// Block until a watch fires or detaches.
    Wait(WaitArgs),
}

/// `specter run` arguments.
#[derive(Debug, Args)]
#[must_use]
pub struct DaemonArgs {
    /// Path to TOML config (required).
    #[arg(long, short = 'c')]
    pub config: PathBuf,

    /// IPC socket path to bind.
    ///
    /// Omitted ⇒ the per-platform convention; `$SPECTER_SOCK` overrides that and `--socket` overrides
    /// both. Must be absolute.
    #[arg(long)]
    pub socket: Option<PathBuf>,

    #[command(flatten)]
    pub log: LogArgs,

    /// How many watches may run their actions at once.
    ///
    /// Omit for twice the number of CPUs.
    #[arg(long, value_parser = clap::value_parser!(NonZeroUsize))]
    pub concurrency: Option<NonZeroUsize>,

    /// How many directory reads may run at once.
    ///
    /// Omit for 4.
    #[arg(long, value_parser = clap::value_parser!(NonZeroUsize))]
    pub probe_concurrency: Option<NonZeroUsize>,

    /// Disable the config file's auto-reload.
    ///
    /// SIGHUP and `specter reload` still reload.
    ///
    /// Auto-reload applies an edit once the file is saved. Disable it where the file's changes are
    /// not seen, as on a network file system (NFS, SMB, CIFS, FUSE), where another host's writes go
    /// unseen. Where the config path is a symlink, retargeting it is no edit of the file: reload
    /// after it.
    #[arg(long, env = "SPECTER_NO_CONFIG_WATCH")]
    pub no_config_watch: bool,
}

/// What `specter run`'s flags say of the log, each over the config's key ([`Self::unwrap_or`]).
#[derive(Debug, Default, Args)]
#[must_use]
pub struct LogArgs {
    /// Override log level from config.
    #[arg(long = "log-level", value_name = "LOG_LEVEL", value_enum, ignore_case = true)]
    pub level: Option<LogLevel>,

    /// Override log file path from config (must be absolute).
    ///
    /// `/dev/stderr` brings the log to the terminal.
    #[arg(
        long = "log-path",
        value_name = "LOG_PATH",
        value_parser = PathBufValueParser::new().try_map(refuse_relative)
    )]
    pub path: Option<PathBuf>,
}

impl LogArgs {
    /// The level and the path of the log, each the command line's, or else `config`'s.
    #[must_use]
    pub fn unwrap_or<'a>(&'a self, config: &'a LogConfig) -> (LogLevel, Option<&'a Path>) {
        (self.level.unwrap_or(config.level), self.path.as_deref().or(config.path.as_deref()))
    }
}

/// Arguments common to every client subcommand. Flattened via `#[command(flatten)]` so `--socket`
/// reads naturally on each verb.
#[derive(Debug, Args)]
#[must_use]
pub struct ClientArgs {
    /// Daemon IPC socket path to connect to.
    ///
    /// Omitted ⇒ probe the per-platform convention; `$SPECTER_SOCK` overrides that and `--socket`
    /// overrides both. Must be absolute.
    #[arg(long)]
    pub socket: Option<PathBuf>,

    /// ANSI color policy for client output.
    ///
    /// `auto` styles only when the target stream is a terminal and the environment allows it
    /// (`NO_COLOR` / `CLICOLOR` / `CLICOLOR_FORCE`); `always` / `never` override that gate. Stdout
    /// and stderr resolve independently; `-o json` is never styled.
    #[arg(long, value_enum, default_value_t = ColorWhen::Auto)]
    pub color: ColorWhen,
}

/// `specter status` arguments.
#[derive(Debug, Args)]
#[must_use]
pub struct StatusArgs {
    #[command(flatten)]
    pub client: ClientArgs,

    /// Output format.
    #[arg(long, short = 'o', value_enum, default_value_t = OutputFormat::Human)]
    pub output: OutputFormat,

    /// Accepted beside `list --wide`; `status` has no wider view, so it changes nothing.
    #[arg(long)]
    pub wide: bool,
}

/// `specter list` arguments.
#[derive(Debug, Args)]
#[must_use]
pub struct ListArgs {
    #[command(flatten)]
    pub client: ClientArgs,

    /// Output format.
    #[arg(long, short = 'o', value_enum, default_value_t = OutputFormat::Human)]
    pub output: OutputFormat,

    /// Include rarely-needed columns (the watch's number, dedup count, settle ms). Only affects `-o
    /// human`; `-o json` is always lossless.
    #[arg(long)]
    pub wide: bool,
}

/// `specter show <name>` arguments.
#[derive(Debug, Args)]
#[must_use]
pub struct ShowArgs {
    /// Name of the watch to show.
    pub name: String,

    #[command(flatten)]
    pub client: ClientArgs,

    /// Output format.
    #[arg(long, short = 'o', value_enum, default_value_t = OutputFormat::Human)]
    pub output: OutputFormat,
}

/// `specter disable <name>` / `specter enable <name>` arguments — identical shape; the verb itself
/// selects the operation.
#[derive(Debug, Args)]
#[must_use]
pub struct NameTargetArgs {
    /// Name of the watch to act on.
    pub name: String,

    #[command(flatten)]
    pub client: ClientArgs,
}

/// `specter absorb <name> [--for <dur>]` arguments — arm a fold-without-fire window on the named
/// watch.
#[derive(Debug, Args)]
#[must_use]
pub struct AbsorbArgs {
    /// Name of the watch to absorb on.
    pub name: String,

    #[command(flatten)]
    pub client: ClientArgs,

    /// Window length. Omitted ⇒ a one-shot window covering the next change; `--for <dur>` holds it
    /// open to absorb a run of changes. Units up to hours (`500ms`, `30s`, `1m30s`, `2h`).
    #[arg(long = "for", value_parser = duration::parse)]
    pub for_: Option<Duration>,
}

/// `specter tail` arguments.
#[derive(Debug, Args)]
#[must_use]
pub struct TailArgs {
    #[command(flatten)]
    pub client: ClientArgs,

    /// Restrict the stream to one or more diagnostic tags (e.g. `watch_fired`, `watch_detached`).
    /// Repeatable; case-sensitive. Empty (the default) streams every tag.
    #[arg(long, value_parser = tag(), hide_possible_values = true)]
    pub filter: Vec<DiagnosticTag>,

    /// Output format. `human` pretty-prints one event per line; `json` emits the lossless wire shape
    /// (one JSON object per line, symmetric with the daemon's emission).
    #[arg(long, short = 'o', value_enum, default_value_t = OutputFormat::Human)]
    pub output: OutputFormat,
}

/// A `--filter`'s parse: a word that is no line's tag is refused with every tag, as a `--kind` of
/// no kind is. `--help` lists none: the tags are every line the daemon says.
fn tag() -> impl TypedValueParser<Value = DiagnosticTag> {
    PossibleValuesParser::new(DiagnosticTag::ALL.map(DiagnosticTag::as_str))
        .map(|word| DiagnosticTag::named(&word).expect("a possible value is a tag's word"))
}

/// `specter wait <name>` arguments.
#[derive(Debug, Args)]
#[must_use]
pub struct WaitArgs {
    /// Name of the watch to wait on.
    pub name: String,

    #[command(flatten)]
    pub client: ClientArgs,

    /// What to wait for: the watch's first fire (default) — on a dynamic watch, any match's — or
    /// the watch's own detach.
    #[arg(long, value_enum, default_value_t = WaitKind::Fire)]
    pub kind: WaitKind,

    /// Time budget. Omitted ⇒ wait indefinitely. Units up to hours (`500ms`, `30s`, `1m30s`, `2h`).
    #[arg(long, value_parser = duration::parse)]
    pub timeout: Option<Duration>,
}

/// Output format shared by `status` / `list` / `show`.
#[derive(Debug, Copy, Clone, Eq, PartialEq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable rendering (default).
    Human,
    /// Lossless JSON, one object per response.
    Json,
}

/// When to colorize client output — shared by every verb via [`ClientArgs`].
///
/// The renderer-side resolution (env precedence, TTY detection, the `Styler` it produces) lives in
/// `specter-bin`'s `ipc::render::style`; this enum is only the operator's stated preference.
#[derive(Debug, Copy, Clone, Eq, PartialEq, ValueEnum)]
pub enum ColorWhen {
    /// Style only when the target stream is a terminal and the environment permits it.
    Auto,
    /// Always style, regardless of stream or environment.
    Always,
    /// Never style.
    Never,
}

/// Event class for `specter wait`.
#[derive(Debug, Copy, Clone, Eq, PartialEq, ValueEnum)]
pub enum WaitKind {
    /// The watch fires (`watch_fired`); on a dynamic watch, any of its matches does.
    Fire,
    /// The watch itself leaves the daemon (`watch_detached`): `disable`, its removal from the config,
    /// or an edit that replaces it — never a match's reap.
    Detach,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use clap::{CommandFactory, Parser};
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    use std::str::FromStr as _;

    fn parse(argv: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(argv.iter().copied())
    }

    fn run_args(cli: Cli) -> DaemonArgs {
        match cli.command {
            Command::Run(args) => args,
            other => panic!("expected Run subcommand, got {other:?}"),
        }
    }

    /// What `specter run` under `flags` says of the log.
    fn log_args(flags: &[&str]) -> Result<LogArgs, clap::Error> {
        let argv = [&["specter", "run", "--config", "/foo"][..], flags].concat();
        parse(&argv).map(|cli| run_args(cli).log)
    }

    #[test]
    fn run_parses_full_daemon_flag_set() {
        let cli = parse(&[
            "specter",
            "run",
            "--config",
            "/etc/specter.toml",
            "--socket",
            "/run/specter/specter.sock",
            "--log-level",
            "debug",
            "--log-path",
            "/var/log/specter.log",
            "--concurrency",
            "8",
            "--probe-concurrency",
            "16",
            "--no-config-watch",
        ])
        .unwrap();
        let args = run_args(cli);
        assert_eq!(args.config, std::path::Path::new("/etc/specter.toml"));
        assert_eq!(args.socket.as_deref(), Some(std::path::Path::new("/run/specter/specter.sock")));
        assert_eq!(args.log.level, Some(LogLevel::Debug));
        assert_eq!(args.log.path.as_deref(), Some(Path::new("/var/log/specter.log")));
        assert_eq!(args.concurrency, NonZeroUsize::new(8));
        assert_eq!(args.probe_concurrency, NonZeroUsize::new(16));
        assert!(args.no_config_watch);
    }

    #[test]
    fn run_defaults_no_config_watch_to_false() {
        let cli = parse(&["specter", "run", "--config", "/foo"]).unwrap();
        let args = run_args(cli);
        assert!(!args.no_config_watch);
        assert!(args.log.level.is_none());
    }

    /// Each word of the command line stands over the file's key of its name, and over no other.
    #[test]
    fn each_log_flag_stands_over_its_own_key() {
        let config = LogConfig { level: LogLevel::Debug, path: Some("/file.log".into()) };
        for (flags, level, path) in [
            (&[][..], LogLevel::Debug, "/file.log"),
            (&["--log-level", "error"], LogLevel::Error, "/file.log"),
            (&["--log-path", "/flag.log"], LogLevel::Debug, "/flag.log"),
            (&["--log-level", "error", "--log-path", "/flag.log"], LogLevel::Error, "/flag.log"),
        ] {
            let args = log_args(flags).unwrap();
            assert_eq!(args.unwrap_or(&config), (level, Some(Path::new(path))), "{flags:?}");
        }
    }

    /// The flag's level is read as the file's is: each by its name, in any case, and `warning` for
    /// `warn`.
    #[test]
    fn a_log_level_is_one_word_in_the_file_and_on_the_command_line() {
        for (word, level) in [
            ("trace", LogLevel::Trace),
            ("debug", LogLevel::Debug),
            ("info", LogLevel::Info),
            ("warn", LogLevel::Warn),
            ("warning", LogLevel::Warn),
            ("error", LogLevel::Error),
            ("ERROR", LogLevel::Error),
        ] {
            let config = Config::from_str(&format!("[log]\nlevel = \"{word}\"")).unwrap();
            let args = log_args(&["--log-level", word]).unwrap();
            assert_eq!((config.log.level, args.level), (level, Some(level)), "{word}");
        }
    }

    /// A log's path is absolute, and need not be UTF-8.
    #[test]
    fn a_log_path_is_taken_in_any_bytes_and_refused_where_it_is_relative() {
        let path = OsStr::from_bytes(b"/var/log/\xff.log");
        let argv = ["specter", "run", "--config", "/foo", "--log-path"].map(OsStr::new);
        let cli = Cli::try_parse_from(argv.into_iter().chain([path])).unwrap();
        assert_eq!(run_args(cli).log.path.as_deref(), Some(Path::new(path)));

        let error = log_args(&["--log-path", "specter.log"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn run_short_config_flag_works() {
        let cli = parse(&["specter", "run", "-c", "/bar"]).unwrap();
        assert_eq!(run_args(cli).config, std::path::Path::new("/bar"));
    }

    #[test]
    fn run_missing_config_fails() {
        let error = parse(&["specter", "run"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn run_concurrency_zero_rejected() {
        let error =
            parse(&["specter", "run", "--config", "/foo", "--concurrency", "0"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn no_subcommand_shows_help() {
        let error = parse(&["specter"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand);
    }

    #[test]
    fn status_parses_with_wide_and_output() {
        let cli = parse(&["specter", "status", "--socket", "/tmp/s.sock", "-o", "json", "--wide"])
            .unwrap();
        match cli.command {
            Command::Status(args) => {
                assert_eq!(
                    args.client.socket.as_deref(),
                    Some(std::path::Path::new("/tmp/s.sock"))
                );
                assert_eq!(args.output, OutputFormat::Json);
                assert!(args.wide);
            }
            other => panic!("expected Status, got {other:?}"),
        }
    }

    #[test]
    fn list_parses_with_wide_and_output() {
        let cli =
            parse(&["specter", "list", "--socket", "/tmp/s.sock", "-o", "json", "--wide"]).unwrap();
        match cli.command {
            Command::List(args) => {
                assert_eq!(
                    args.client.socket.as_deref(),
                    Some(std::path::Path::new("/tmp/s.sock"))
                );
                assert_eq!(args.output, OutputFormat::Json);
                assert!(args.wide);
            }
            other => panic!("expected List, got {other:?}"),
        }
    }

    #[test]
    fn show_requires_name() {
        let error = parse(&["specter", "show"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn wait_parses_kind_and_timeout() {
        let cli =
            parse(&["specter", "wait", "my-watch", "--kind", "detach", "--timeout", "1500ms"])
                .unwrap();
        match cli.command {
            Command::Wait(args) => {
                assert_eq!(args.name, "my-watch");
                assert_eq!(args.kind, WaitKind::Detach);
                assert_eq!(args.timeout, Some(Duration::from_millis(1500)));
            }
            other => panic!("expected Wait, got {other:?}"),
        }
    }

    #[test]
    fn wait_rejects_invalid_timeout() {
        let error =
            parse(&["specter", "wait", "my-watch", "--timeout", "not-a-duration"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn absorb_without_for_defaults_to_none() {
        let cli = parse(&["specter", "absorb", "my-watch"]).unwrap();
        match cli.command {
            Command::Absorb(args) => {
                assert_eq!(args.name, "my-watch");
                assert_eq!(args.for_, None, "omitted --for ⇒ None (engine default)");
            }
            other => panic!("expected Absorb, got {other:?}"),
        }
    }

    #[test]
    fn absorb_parses_for_duration() {
        let cli = parse(&["specter", "absorb", "my-watch", "--for", "5s"]).unwrap();
        match cli.command {
            Command::Absorb(args) => {
                assert_eq!(args.name, "my-watch");
                assert_eq!(args.for_, Some(Duration::from_secs(5)));
            }
            other => panic!("expected Absorb, got {other:?}"),
        }
    }

    #[test]
    fn absorb_rejects_invalid_for_duration() {
        let error =
            parse(&["specter", "absorb", "my-watch", "--for", "not-a-duration"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn tail_collects_repeated_filter() {
        let cli =
            parse(&["specter", "tail", "--filter", "watch_fired", "--filter", "watch_detached"])
                .unwrap();
        match cli.command {
            Command::Tail(args) => {
                assert_eq!(args.filter, [DiagnosticTag::WatchFired, DiagnosticTag::WatchDetached]);
            }
            other => panic!("expected Tail, got {other:?}"),
        }
    }

    #[test]
    fn tail_output_defaults_to_human() {
        let cli = parse(&["specter", "tail"]).unwrap();
        match cli.command {
            Command::Tail(args) => {
                assert_eq!(args.output, OutputFormat::Human);
                assert!(args.filter.is_empty(), "default filter is empty");
            }
            other => panic!("expected Tail, got {other:?}"),
        }
    }

    #[test]
    fn tail_parses_output_format() {
        let cli = parse(&["specter", "tail", "-o", "json"]).unwrap();
        match cli.command {
            Command::Tail(args) => assert_eq!(args.output, OutputFormat::Json),
            other => panic!("expected Tail, got {other:?}"),
        }
    }

    #[test]
    fn top_level_help_lists_every_subcommand() {
        let mut command = Cli::command();
        let mut buf: Vec<u8> = Vec::new();
        command.write_long_help(&mut buf).unwrap();
        let help = String::from_utf8(buf).unwrap();
        for verb in [
            "run", "status", "list", "show", "disable", "enable", "absorb", "reload", "tail",
            "wait",
        ] {
            assert!(help.contains(verb), "top-level help missing `{verb}`");
        }
    }

    #[test]
    fn version_flag_recognised_at_top_level() {
        let error = parse(&["specter", "--version"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::DisplayVersion);
    }

    /// `--color` rides on every client verb via the flattened [`ClientArgs`], defaults to
    /// [`ColorWhen::Auto`], and parses the `always` / `never` overrides. Pins the flatten + field
    /// wiring the renderer-side `style::resolve` reads.
    #[test]
    fn color_flag_defaults_auto_and_parses_overrides() {
        let cli = parse(&["specter", "status"]).unwrap();
        match cli.command {
            Command::Status(args) => assert_eq!(args.client.color, ColorWhen::Auto),
            other => panic!("expected Status, got {other:?}"),
        }

        let cli = parse(&["specter", "list", "--color", "always"]).unwrap();
        match cli.command {
            Command::List(args) => assert_eq!(args.client.color, ColorWhen::Always),
            other => panic!("expected List, got {other:?}"),
        }

        let cli = parse(&["specter", "tail", "--color", "never"]).unwrap();
        match cli.command {
            Command::Tail(args) => assert_eq!(args.client.color, ColorWhen::Never),
            other => panic!("expected Tail, got {other:?}"),
        }
    }
}
