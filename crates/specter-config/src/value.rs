//! A config's text, read as its validators ask for it: each value where it is written, each table
//! by the keys it is asked for, and what was refused of them, each at its line. toml is named here
//! alone.

use specter_core::ConfigRefusal;
use std::cell::RefCell;
use std::fmt;
use toml::Spanned;
use toml::de::{DeTable, DeValue};

/// A value of the file, where it is written: its validator reads it, and refuses it there.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Value<'t> {
    /// What a refusal calls it: the key it stands under, or, for an item, what its list holds, as
    /// `an action`.
    name: &'static str,
    placed: &'t Spanned<DeValue<'t>>,
    source: &'t Source<'t>,
}

/// A table of the file, read a key at a time: it takes the keys it is asked for, and no other.
#[derive(Debug)]
pub(crate) struct Table<'t> {
    value: Value<'t>,
    keys: &'t DeTable<'t>,
    /// Each key it was asked for, in the order asked.
    asked: Vec<&'static str>,
}

/// The file's text, and what was refused of it so far: one list, which each of its values lends.
#[derive(Debug)]
struct Source<'t> {
    text: &'t str,
    /// Each by the byte it stands at.
    refused: RefCell<Vec<(usize, String)>>,
}

/// That something was refused, and why was said: what a validator answers in a value's place.
/// [`Source::refuse`] alone makes one, so none withholds a value in silence.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Refusal(());

/// What `validate` makes of the config `text`; or each thing the text is refused for, one at least,
/// in the text's order.
pub(crate) fn read_text<T>(
    text: &str, validate: impl FnOnce(&mut Table<'_>) -> Result<T, Refusal>,
) -> Result<T, Vec<ConfigRefusal>> {
    let source = Source { text, refused: RefCell::default() };
    let read = match DeTable::parse(text) {
        Ok(table) => {
            let root = Spanned::new(table.span(), DeValue::Table(table.into_inner()));
            Value { name: "a config", placed: &root, source: &source }.read_table(validate)
        }
        // The first thing toml refuses, alone: its later ones follow from it, a bracket left open
        // being refused at each line after.
        Err(error) => Err(source.refuse(error.span().unwrap_or_default().start, error.message())),
    };
    let mut refused = source.refused.take();
    match read {
        // The list decides: a key no validator asked for withholds nothing.
        Ok(read) if refused.is_empty() => Ok(read),
        _ => {
            refused.sort_by_key(|&(at, _)| at);
            let refusal = |(at, why)| ConfigRefusal { line: Some(source.line(at)), why };
            Err(refused.into_iter().map(refusal).collect())
        }
    }
}

impl<'t> Value<'t> {
    /// Its text; an empty one where it is of another type, which is no word a validator takes, and
    /// no duration.
    pub(crate) fn text(self) -> &'t str {
        self.placed.get_ref().as_str().unwrap_or_default()
    }

    /// Its text, refused where it is of another type, or empty.
    pub(crate) fn require_text(self) -> Result<&'t str, Refusal> {
        match self.text() {
            "" => self.refuse("must be a string, and not empty"),
            text => Ok(text),
        }
    }

    pub(crate) fn as_bool(self) -> Option<bool> {
        self.placed.get_ref().as_bool()
    }

    /// The whole number it is; none below zero, or past a `u32`.
    pub(crate) fn as_u32(self) -> Option<u32> {
        let number = self.placed.get_ref().as_integer()?;
        u32::from_str_radix(number.as_str(), number.radix()).ok()
    }

    /// Each item it lists, called `name`, by `validate`; none where it is no list. Every item is
    /// read, whatever another is refused for.
    pub(crate) fn read_items<T>(
        self, name: &'static str, mut validate: impl FnMut(Self) -> Result<T, Refusal>,
    ) -> Result<Option<Vec<T>>, Refusal> {
        let Some(items) = self.placed.get_ref().as_array() else {
            return Ok(None);
        };
        // Read whole, then folded: a `Result`'s own collect ends at the first refusal.
        let read: Vec<_> =
            items.iter().map(|placed| validate(Self { name, placed, ..self })).collect();
        read.into_iter().collect::<Result<_, _>>().map(Some)
    }

    /// The table it is, by `validate`; and each key `validate` did not ask it for is refused, by
    /// those it did.
    ///
    /// `validate` asks for every key before it answers, whatever another is refused for: one it had
    /// yet to ask for would be called unknown.
    pub(crate) fn read_table<T>(
        self, validate: impl FnOnce(&mut Table<'t>) -> Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        let Some(keys) = self.placed.get_ref().as_table() else {
            return self.refuse("must be a table");
        };
        let mut table = Table { value: self, keys, asked: Vec::new() };
        let read = validate(&mut table);
        let Table { asked, .. } = table;
        for key in keys.keys().filter(|key| asked.iter().all(|known| known != key.get_ref())) {
            let takes = asked.join("`, `");
            let why = format_args!("unknown key `{key}`: {} takes `{takes}`", self.name);
            self.source.refuse(key.span().start, why);
        }
        read
    }

    /// Refuse it for `why`, a predicate: the sentence opens with its name, and with its text where
    /// that is one line. Always the `Err`, a validator's answer as it stands.
    pub(crate) fn refuse<T>(self, why: impl fmt::Display) -> Result<T, Refusal> {
        let (at, name) = (self.at(), self.name);
        Err(match self.text() {
            text if text.is_empty() || text.contains('\n') => {
                self.source.refuse(at, format_args!("{name} {why}"))
            }
            text => self.source.refuse(at, format_args!("{name} `{text}` {why}")),
        })
    }

    /// The line it is written on, its first.
    pub(crate) fn line(self) -> usize {
        self.source.line(self.at())
    }

    /// The byte it begins at: a table under a header, at the header.
    fn at(self) -> usize {
        self.placed.span().start
    }
}

impl<'t> Table<'t> {
    /// What `key` holds; none where the table leaves it out.
    pub(crate) fn get(&mut self, key: &'static str) -> Option<Value<'t>> {
        self.asked.push(key);
        self.keys.get(key).map(|placed| Value { name: key, placed, ..self.value })
    }

    /// What `key` holds, by `validate`; none where the table leaves it out.
    pub(crate) fn read<T>(
        &mut self, key: &'static str, validate: impl FnOnce(Value<'t>) -> Result<T, Refusal>,
    ) -> Result<Option<T>, Refusal> {
        self.get(key).map(validate).transpose()
    }

    /// What `key` holds, by `validate`; refused, where the table begins, if it is left out.
    pub(crate) fn require<T>(
        &mut self, key: &'static str, validate: impl FnOnce(Value<'t>) -> Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        match self.get(key) {
            Some(value) => validate(value),
            None => self.refuse(format_args!("must set `{key}`")),
        }
    }

    /// Refuse the table itself, where it begins, as [`Value::refuse`] does.
    pub(crate) fn refuse<T>(&self, why: impl fmt::Display) -> Result<T, Refusal> {
        self.value.refuse(why)
    }
}

impl Source<'_> {
    /// Refuse what stands at byte `at` of the text, for `why`.
    fn refuse(&self, at: usize, why: impl fmt::Display) -> Refusal {
        // Put in words before the list is borrowed, so no `why` meets the borrow.
        let why = why.to_string();
        self.refused.borrow_mut().push((at, why));
        Refusal(())
    }

    /// The line byte `at` of the text stands on. toml refuses a `"""` left open at the text's end,
    /// one past its last byte: that is no line of its own, and stands on the last there is.
    fn line(&self, at: usize) -> usize {
        let last = self.text.len().saturating_sub(1);
        // Bytes, and no slice of the text: a refusal inside a character is no panic.
        1 + self.text.bytes().take(at.min(last)).filter(|&byte| byte == b'\n').count()
    }
}
