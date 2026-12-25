//! Operator duration grammar — the one vocabulary for every duration Specter reads (TOML `settle` /
//! `max_settle` / `timeout`, CLI `--for` / `--timeout`) and every duration it renders back
//! (validation messages, the IPC program projection).
//!
//! The grammar is jiff's "friendly" format over absolute units: `500ms`, `30s`, `1m30s`, `1m 30s`,
//! `1.5s`, `2h`, `2 hours 30 minutes`. Calendar units (`d`, `w`, `mo`, `y`) are rejected: every
//! Specter duration is a fixed elapsed-time window, and a calendar day has no fixed length, so `24h`
//! says what is meant. The printer never emits a unit above `h`, so what it renders of a duration
//! read parses back to the same value.

use jiff::fmt::StdFmtWrite;
use jiff::fmt::friendly::{SpanParser, SpanPrinter};
use std::fmt;
use std::time::Duration;

static PARSER: SpanParser = SpanParser::new();
static PRINTER: SpanPrinter = SpanPrinter::new();

/// The longest duration the grammar takes: the most the wire says, whole milliseconds in a `u64`
/// ([`specter_core::millis`]). It is some 584 million years, so a longer one could mean no more,
/// and an instant still holds it added, as it does the four of it a `max_settle` left out can come
/// to.
const MAX_DURATION: Duration = Duration::from_millis(u64::MAX);

/// Parse one duration token. The error's `Display` is operator-facing — clap and the TOML layer both
/// surface it verbatim, beside the token.
pub(crate) fn parse(token: &str) -> Result<Duration, jiff::Error> {
    match PARSER.parse_unsigned_duration(token)? {
        duration if duration <= MAX_DURATION => Ok(duration),
        _ => Err(jiff::Error::from_args(format_args!(
            "a duration is at most {}",
            DisplayDuration(MAX_DURATION)
        ))),
    }
}

/// Renders a [`Duration`] in the grammar `parse` accepts (`5s`, `1m 30s`, `1s 500ms`), writing
/// straight into the caller's formatter rather than through an intermediate `String`.
#[derive(Clone, Copy, Debug)]
pub struct DisplayDuration(pub Duration);

impl fmt::Display for DisplayDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        PRINTER.print_unsigned_duration(&self.0, StdFmtWrite(f)).map_err(|_| fmt::Error)
    }
}

#[cfg(test)]
mod tests {
    use super::{DisplayDuration, MAX_DURATION, parse};
    use crate::Config;
    use std::str::FromStr;
    use std::time::{Duration, Instant};

    /// The longest duration is read as it is rendered, and one a millisecond past it is refused,
    /// the longest named.
    #[test]
    fn a_duration_is_read_up_to_the_longest() {
        let longest = DisplayDuration(MAX_DURATION).to_string();
        assert_eq!(parse(&longest).expect("the longest is read"), MAX_DURATION);
        let past = DisplayDuration(MAX_DURATION + Duration::from_millis(1)).to_string();
        let refused = parse(&past).expect_err("one past it is not");
        assert_eq!(refused.to_string(), format!("a duration is at most {longest}"));
    }

    /// A burst adds its `max_settle` to the instant of its birth: the longest a config comes to,
    /// four of the longest `settle` where it is left out, still fits.
    #[test]
    fn an_instant_holds_the_longest_max_settle_a_config_comes_to() {
        let toml = format!(
            "[[watch]]\nname = \"w\"\npath = \"/w\"\nsettle = \"{}\"\n\
             actions = [{{ exec = [\"true\"] }}]\n",
            DisplayDuration(MAX_DURATION),
        );
        let config = Config::from_str(&toml).expect("the config is taken");
        let settle = config.watches().get("w").expect("its one watch").parameters.settle;
        assert_eq!(settle.max_settle, MAX_DURATION * 4);
        assert!(Instant::now().checked_add(settle.max_settle).is_some());
    }
}
