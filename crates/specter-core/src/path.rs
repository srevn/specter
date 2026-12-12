//! The path a request attaches at: absolute, its segments alone, spelled once.

use std::path::Path;

/// Where a request attaches, an anchor's own path or a pattern's prefix: absolute, its segments
/// alone, spelled `/a/b`.
///
/// [`Self::parse`] is its one door, so a reader takes each segment as a slot's name without checking
/// it again: not empty, holding no `/`, never `.` or `..`. `/` itself holds none.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttachPath(Box<str>);

/// Why [`AttachPath::parse`] refuses a path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachPathError {
    /// It does not begin at `/`, the empty path among them.
    NonAbsolute,
    /// It holds a `..`, which no spelling resolves: the segment before it may name a link.
    NonCanonical,
}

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

#[cfg(test)]
mod tests {
    use super::{AttachPath, AttachPathError};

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
}
