//! A text read off a disk, written so that no terminal acts on it and no line is split by it.

use std::fmt::{self, Display, Write as _};

/// `value`, each control character in it written as its escape: a C0 control and DEL as `\x1b`, a
/// C1 control as `\u{9b}`, as the log writes the ones it escapes in a message, so an escaped ESC
/// reads alike in both. So what a file or a watched tree holds acts on no terminal and starts no
/// line. A backslash is written as it is: the escape is no encoding a reader inverts, and `-o json`
/// is the form read back.
///
/// Paint goes around it and never inside: an SGR sequence is control characters too.
pub(crate) fn escaped(value: impl Display) -> impl Display {
    fmt::from_fn(move |f| write!(EscapeWriter(f), "{value}"))
}

/// [`escaped`]'s writer.
struct EscapeWriter<'a, 'f>(&'a mut fmt::Formatter<'f>);

impl fmt::Write for EscapeWriter<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        s.chars().try_for_each(|character| match character {
            '\0'..='\x1f' | '\x7f' => write!(self.0, "\\x{:02x}", u32::from(character)),
            '\u{80}'..='\u{9f}' => write!(self.0, "\\u{{{:x}}}", u32::from(character)),
            _ => self.0.write_char(character),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::escaped;

    /// Every control character is written as its escape, a C1 control's in a spelling of its own,
    /// and no other character is, a backslash among them.
    #[test]
    fn a_control_character_is_written_as_its_escape() {
        for (text, written) in [
            ("\0\t\n\x1b[31m\x1f", r"\x00\x09\x0a\x1b[31m\x1f"),
            ("\x7f\u{80}\u{9b}\u{9f}", r"\x7f\u{80}\u{9b}\u{9f}"),
            (" ~\u{a0}é\\x1b", " ~\u{a0}é\\x1b"),
        ] {
            assert_eq!(escaped(text).to_string(), written);
        }
    }
}
