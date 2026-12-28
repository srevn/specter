//! The path a watch attaches by, and where an entry lies under a base: each its segments alone,
//! spelled once.

use compact_str::CompactString;
use std::borrow::Cow;
use std::cmp::Ordering;
use std::fmt;
use std::path::Path;

/// The path a watch attaches by: a request's, as it writes it ([`crate::WatchTarget::written_path`]),
/// or where one leads ([`crate::WantedWatch::anchor`]). Absolute, its segments alone, spelled `/a/b`.
///
/// [`Self::parse`] is its one door, so a reader takes each segment as a slot's name without checking
/// it again: not empty, holding no `/`, never `.` or `..`. `/` itself holds none.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AttachPath(Box<str>);

/// Why [`AttachPath::parse`] refuses a path, told as a predicate of its text: whoever holds the text
/// opens the sentence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachPathError {
    /// It does not begin at `/`, the empty path among them.
    NonAbsolute,
    /// It holds a `..`, which no spelling resolves: the segment before it may name a link.
    NonCanonical,
}

impl fmt::Display for AttachPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NonAbsolute => "must be absolute",
            Self::NonCanonical => "must not contain `..`",
        })
    }
}

impl std::error::Error for AttachPathError {}

impl AttachPath {
    /// `path` spelled once: each empty segment and each `.` dropped, as the kernel reads them.
    pub fn parse(path: &str) -> Result<Self, AttachPathError> {
        let below = path.strip_prefix('/').ok_or(AttachPathError::NonAbsolute)?;
        let mut spelled = String::with_capacity(path.len());
        for segment in below.split('/') {
            match segment {
                "" | "." => {}
                ".." => return Err(AttachPathError::NonCanonical),
                _ => {
                    spelled.push('/');
                    spelled.push_str(segment);
                }
            }
        }
        // `/` alone holds no segment.
        if spelled.is_empty() {
            spelled.push('/');
        }
        Ok(Self(spelled.into_boxed_str()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        Path::new(&*self.0)
    }

    /// The segments below `/`, root down.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        // The piece before the leading `/` is empty, and `/` alone has no other: its `/` ends the
        // piece rather than opening one.
        self.0.split_terminator('/').skip(1)
    }
}

/// The path of an entry under a base, a watch's anchor or a walk's root below it: its segments alone,
/// spelled `a/b`, and none at the base's own entry.
///
/// Below the base its doors are [`Self::child`] and its [`FromIterator`], each handed names as a
/// listing holds them, so a reader takes each segment as a listing's name: not empty, holding no
/// `/`. Nothing here checks one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EntryPath(CompactString);

impl EntryPath {
    /// The base's own entry, which no segment names.
    pub const BASE: Self = Self(CompactString::const_new(""));

    #[must_use]
    pub fn is_base(&self) -> bool {
        self.0.is_empty()
    }

    /// The entry `name` of the directory this path names.
    #[must_use]
    pub fn child(&self, name: &str) -> Self {
        match self.as_str() {
            "" => Self(CompactString::new(name)),
            parent => {
                // Sized once: appended to a path that is itself past the inline bytes, the separator
                // reallocates the string and the name may again (`compact_str` `repr/mod.rs
                // Repr::reserve`).
                let mut path = CompactString::with_capacity(parent.len() + 1 + name.len());
                path.push_str(parent);
                path.push('/');
                path.push_str(name);
                Self(path)
            }
        }
    }

    /// Its segments, the base down: none at the base's own entry.
    pub fn segments(&self) -> impl DoubleEndedIterator<Item = &str> {
        // The base's own entry is one empty piece to `split`, a trailing one, which
        // `split_terminator` drops.
        self.0.split_terminator('/')
    }

    /// The path of the directory it lies in, spelled as its own is, and its name there: both empty
    /// at the base's own entry.
    #[must_use]
    pub fn split_name(&self) -> (&str, &str) {
        let path = self.as_str();
        path.rsplit_once('/').unwrap_or(("", path))
    }

    /// The path of the directory it lies in, spelled as its own is ([`Self::split_name`]): empty
    /// where that is the base. The base's own entry is its own parent.
    #[must_use]
    pub fn parent(&self) -> &str {
        self.split_name().0
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Its path under `base`: `base` itself at the base's own entry.
    #[must_use]
    pub fn under<'a>(&self, base: &'a Path) -> Cow<'a, Path> {
        match self.as_str() {
            // std's join of the empty path ends in a separator, and names no file.
            "" => Cow::Borrowed(base),
            relative => Cow::Owned(base.join(relative)),
        }
    }

    /// The path of the directory it lies in, under `base` ([`Self::parent`]): `base` itself where
    /// that is the base, and at the base's own entry.
    #[must_use]
    pub fn parent_under<'a>(&self, base: &'a Path) -> Cow<'a, Path> {
        match self.parent() {
            "" => Cow::Borrowed(base),
            parent => Cow::Owned(base.join(parent)),
        }
    }
}

/// The entry the names lead to from the base: the base's own entry where there are none.
impl<'a> FromIterator<&'a str> for EntryPath {
    fn from_iter<I: IntoIterator<Item = &'a str>>(names: I) -> Self {
        // One buffer, where a `child` a name would copy the path at each.
        let mut path = CompactString::default();
        for name in names {
            // No name is empty, so only the first finds the path so.
            if !path.is_empty() {
                path.push('/');
            }
            path.push_str(name);
        }
        Self(path)
    }
}

/// The order a listing iterates in: a directory before its entries, and those before the sibling
/// whose name extends the directory's, `d/b` before `d.txt`. The base's own entry is the least.
impl Ord for EntryPath {
    fn cmp(&self, other: &Self) -> Ordering {
        // By bytes, the separator before any other: the segments' order, no name holding one. Where
        // one path is the other's start, the shorter is first.
        let key = |byte: u8| (byte != b'/', byte);
        match self.0.bytes().zip(other.0.bytes()).find(|(a, b)| a != b) {
            Some((a, b)) => key(a).cmp(&key(b)),
            None => self.0.len().cmp(&other.0.len()),
        }
    }
}

impl PartialOrd for EntryPath {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for EntryPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{AttachPath, AttachPathError, EntryPath};
    use proptest::prelude::*;
    use std::cmp::Ordering;
    use std::path::Path;

    /// Each empty segment and each `.` is dropped, so a path written two ways is held one way; `/`
    /// holds no segment.
    #[test]
    fn a_path_is_spelled_once() {
        assert_eq!(AttachPath::parse("/a/./b//c/").expect("absolute").as_str(), "/a/b/c");
        assert_eq!(AttachPath::parse("//./").expect("absolute").as_str(), "/");
    }

    #[test]
    fn segments_lead_down_from_the_root() {
        let path = AttachPath::parse("/var/log/app").expect("absolute");
        assert_eq!(path.segments().collect::<Vec<_>>(), ["var", "log", "app"]);
        let root = AttachPath::parse("/").expect("absolute");
        assert_eq!(root.segments().count(), 0, "`/` holds none");
    }

    /// A path that does not begin at `/` is not absolute, the empty one among them.
    #[test]
    fn a_relative_path_is_non_absolute() {
        for path in ["", "a/b"] {
            assert_eq!(AttachPath::parse(path), Err(AttachPathError::NonAbsolute), "{path:?}");
        }
    }

    #[test]
    fn a_parent_dir_is_non_canonical() {
        assert_eq!(AttachPath::parse("/a/../b"), Err(AttachPathError::NonCanonical));
    }

    /// An entry's path is its names joined, read back as segments from either end and as its
    /// directory's path and its name; the base's own entry has none of either, and its child is the
    /// name alone. Names collected are the path their `child`s make, and none the base's own entry.
    #[test]
    fn an_entrys_path_is_its_names_joined() {
        let path = EntryPath::BASE.child("d").child("e").child("f");
        assert_eq!(path.as_str(), "d/e/f");
        assert_eq!(["d", "e", "f"].into_iter().collect::<EntryPath>(), path);
        assert_eq!(std::iter::empty().collect::<EntryPath>(), EntryPath::BASE);
        assert_eq!(path.segments().collect::<Vec<_>>(), ["d", "e", "f"]);
        assert_eq!(path.segments().rev().collect::<Vec<_>>(), ["f", "e", "d"]);
        assert_eq!((path.split_name(), path.parent()), (("d/e", "f"), "d/e"));

        let base = EntryPath::BASE;
        assert_eq!((base.segments().next(), base.segments().next_back()), (None, None));
        assert_eq!((base.split_name(), base.parent()), (("", ""), ""));
        assert_eq!(base.child("f").as_str(), "f");
    }

    /// A path under a base, and its directory's, is never std's join of nothing, which ends in a
    /// separator: compared by bytes, since `Path` compares by components and holds `/w/f/` equal to
    /// `/w/f`.
    #[test]
    fn an_entrys_path_under_a_base_ends_in_no_separator() {
        let base = Path::new("/w/f");
        let name = EntryPath::BASE.child("n");
        let deep = name.child("g");
        assert_eq!(EntryPath::BASE.under(base).as_os_str(), "/w/f");
        assert_eq!(EntryPath::BASE.parent_under(base).as_os_str(), "/w/f");
        assert_eq!(name.under(base).as_os_str(), "/w/f/n");
        assert_eq!(name.parent_under(base).as_os_str(), "/w/f");
        assert_eq!(deep.under(base).as_os_str(), "/w/f/n/g");
        assert_eq!(deep.parent_under(base).as_os_str(), "/w/f/n");
    }

    /// Paths order as a listing iterates: the base's own entry first, a directory before its entries,
    /// and those before each sibling whose name extends the directory's, whatever byte follows it
    /// there.
    #[test]
    fn an_entrys_path_orders_as_a_listing_iterates() {
        let listed: Vec<EntryPath> = ["", "d", "d/b", "d-x", "d.txt"]
            .iter()
            .map(|path| path.split_terminator('/').collect())
            .collect();
        assert!(listed.is_sorted_by(|a, b| a < b), "{listed:?}");
    }

    proptest! {
        /// Paths order by their segments, and compare equal where they are equal alone, whatever
        /// byte below the separator a name holds.
        #[test]
        fn an_entrys_path_orders_by_its_segments(
            a in proptest::collection::vec("[-.ab]{1,2}", 0..4),
            b in proptest::collection::vec("[-.ab]{1,2}", 0..4),
        ) {
            let a: EntryPath = a.iter().map(String::as_str).collect();
            let b: EntryPath = b.iter().map(String::as_str).collect();
            prop_assert_eq!(a.cmp(&b), a.segments().cmp(b.segments()));
            prop_assert_eq!(a.cmp(&b) == Ordering::Equal, a == b);
        }
    }
}
