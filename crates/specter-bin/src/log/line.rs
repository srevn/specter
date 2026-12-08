//! A log line's bytes: the time an event is said, its level, its thread and its target, then its
//! message and its fields.
//!
//! ```text
//! <time> <level> <thread> <target>: <message> <key>=<value> <key>=<value> ...
//! ```
//!
//! A pure writer, as [`crate::ipc::render::diagnostic::render`] is: its caller reads the clock and
//! the thread, and owns the buffer.

use crate::ipc::render::style::{self, Styler};
use anstyle::{AnsiColor, Style};
use jiff::Timestamp;
use std::fmt::{self, Debug, Write as _};
use std::thread::Thread;
use std::time::SystemTime;
use tracing::field::{Field, Visit};
use tracing::{Event, Level};

/// A field's key.
const KEY: Style = Style::new().italic();

/// Hue for a line's level word, one a level.
const fn hue(level: Level) -> Style {
    match level {
        Level::ERROR => AnsiColor::Red.on_default(),
        Level::WARN => AnsiColor::Yellow.on_default(),
        Level::INFO => AnsiColor::Green.on_default(),
        Level::DEBUG => AnsiColor::Blue.on_default(),
        Level::TRACE => AnsiColor::Magenta.on_default(),
    }
}

/// Render `event`'s line, said at `at` on `thread`, into `out`, newline-terminated: its time, RFC
/// 3339 to the microsecond, its level word, right-aligned five wide, and its thread's name, each
/// followed by a space; then its target and a `:`, which its fields follow, each after a space of
/// its own. Painted, the time, the target and the `:` are dim, and the level word wears its [`hue`],
/// its pad inside the paint.
pub(super) fn render(
    out: &mut String, at: SystemTime, thread: &Thread, event: &Event<'_>, styler: Styler,
) {
    let metadata = event.metadata();
    let level = *metadata.level();
    // A clock jiff cannot hold, past the year 9999, reads as its last instant: a line is never a
    // panic.
    let timestamp = Timestamp::try_from(at).unwrap_or(Timestamp::MAX);
    let _ = write!(
        out,
        "{} {} ",
        styler.paint(style::SECONDARY, format_args!("{timestamp:.6}")),
        styler.paint(hue(level), format_args!("{:>5}", level.as_str())),
    );
    let _ = match thread.name() {
        Some(name) => write!(out, "{name} "),
        // No thread the daemon starts is unnamed; one a dependency starts reads as its id.
        None => write!(out, "{:0>2?} ", thread.id()),
    };
    let _ = write!(
        out,
        "{}{}",
        styler.paint(style::SECONDARY, metadata.target()),
        styler.paint(style::DELIMITER, ":")
    );
    event.record(&mut Fields { out, styler });
    out.push('\n');
}

/// An event's fields in the order its callsite names them, each after a space: its message as it
/// reads, through an [`EscapeWriter`], and any other as `key=value`, the key painted [`KEY`] and
/// the `=` dim.
struct Fields<'a> {
    out: &'a mut String,
    styler: Styler,
}

impl Visit for Fields<'_> {
    // Every value arrives here, through tracing's defaults for the other `record_` methods: a message
    // recorded as a `&str` reads quoted, and a `dyn Error` as its `Display` alone, without its
    // sources. No event of the daemon records either.
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        let _ = match field.name() {
            "message" => write!(EscapeWriter(self.out), " {value:?}"),
            key => write!(
                self.out,
                " {}{}{value:?}",
                self.styler.paint(KEY, key),
                self.styler.paint(style::DELIMITER, "=")
            ),
        };
    }
}

/// A message's writer into its line, each character a terminal acts on written as its escape: ESC,
/// BEL, BS, FF and DEL as `\x1b`, a C1 control as `\u{9b}`. Every other character passes, a newline
/// and a tab among them.
struct EscapeWriter<'a>(&'a mut String);

impl fmt::Write for EscapeWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        s.chars().try_for_each(|character| match character {
            '\x1b' | '\x07' | '\x08' | '\x0c' | '\x7f' => {
                write!(self.0, "\\x{:02x}", u32::from(character))
            }
            '\u{80}'..='\u{9f}' => write!(self.0, "\\u{{{:x}}}", u32::from(character)),
            _ => self.0.write_char(character),
        })
    }
}
