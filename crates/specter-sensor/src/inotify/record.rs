//! `inotify_event` record parser.
//!
//! Per `inotify(7)`, the kernel emits a stream of variable-length records on `read(inotify_fd)`:
//!
//! ```text
//!     struct inotify_event {
//!         __s32 wd;       /* watch descriptor (or 0 / -1 sentinel) */
//!         __u32 mask;     /* event mask */
//!         __u32 cookie;   /* IN_MOVED_FROM ↔ IN_MOVED_TO pairing */
//!         __u32 len;      /* bytes after the header, including NUL padding */
//!         char  name[];   /* optional NUL-terminated, NUL-padded basename */
//!     };
//! ```
//!
//! Each field is in native byte order (the kernel's ABI is host-native; see `linux/inotify.h`). The
//! parser reads through `from_ne_bytes`, which works on any Linux architecture without endianness
//! ceremony.
//!
//! ## What a record keeps
//!
//! The watch, the mask and the name. The cookie that pairs a move's two records is read past: nothing
//! pairs them.
//!
//! ## Truncation discipline
//!
//! The kernel returns `EINVAL` if the user buffer is below the per-event minimum (`sizeof(struct
//! inotify_event) + NAME_MAX + 1` ≈ 273 bytes, per `inotify(7)`). The watcher sizes its drain buffer
//! well above that — see [`super::watcher`] — so `read` never returns a truncated record. The
//! defensive guards below silently end iteration on a malformed buffer rather than panic, but those
//! branches are observationally dead under healthy invariants.

use libc::c_int;

/// Size of the fixed-width header preceding the variable-length name. Bound to
/// [`libc::inotify_event`] so a future libc binding change (the kernel ABI itself is stable) becomes
/// a compile-time concern rather than a silent drift between our parser and the kernel layout.
const HEADER_SIZE: usize = std::mem::size_of::<libc::inotify_event>();

/// One inotify record borrowed from the watcher's drain buffer.
///
/// `name` is the basename portion with trailing NUL padding stripped: non-name records
/// (`IN_DELETE_SELF`, `IN_UNMOUNT`, etc.) report `len = 0`, surfaced here as an empty slice.
#[derive(Debug, Clone, Copy)]
pub(super) struct Record<'a> {
    /// Watch descriptor identifying which install fired this event.
    pub wd: c_int,
    /// Bit set of `IN_*` flags.
    pub mask: u32,
    /// Basename portion (NUL padding stripped). Empty for non-name events. Borrows from the watcher's
    /// drain buffer; lifetime matches the parser's input slice.
    pub name: &'a [u8],
}

/// Iterate every record packed into `buf`. Iteration ends at the first truncated record; under
/// healthy invariants `buf` always ends on a record boundary, so the iterator drains exactly the
/// populated prefix.
#[must_use]
pub(super) const fn parse(buf: &[u8]) -> RecordIter<'_> {
    RecordIter { remaining: buf }
}

#[derive(Debug)]
pub(super) struct RecordIter<'a> {
    remaining: &'a [u8],
}

impl<'a> Iterator for RecordIter<'a> {
    type Item = Record<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        // Defensive: a truncated record is impossible from a real `read(inotify_fd)` (the kernel
        // never half-fills a record), but ending iteration silently is safer than panicking on a
        // fuzzed input — a header short of its size, or a `len` the buffer cannot honour (the
        // discipline note in the module header).
        let (header, rest) = self.remaining.split_first_chunk::<HEADER_SIZE>()?;
        let wd = i32::from_ne_bytes([header[0], header[1], header[2], header[3]]);
        let mask = u32::from_ne_bytes([header[4], header[5], header[6], header[7]]);
        // Bytes 8 to 11 are the cookie. `len` is `__u32` per `linux/inotify.h`; widening to `usize`
        // is exact on 64-bit (specter-sensor's only Linux target — see the 32-bit compile_error in
        // `super::super::inotify`).
        let len = u32::from_ne_bytes([header[12], header[13], header[14], header[15]]) as usize;
        let (name_with_padding, rest) = rest.split_at_checked(len)?;

        // Strip trailing NUL padding to get the basename. The kernel pads to align the next record;
        // `position` returns `None` only when `len = 0` (no name), in which case `name` is an empty
        // slice.
        let name_end =
            name_with_padding.iter().position(|&b| b == 0).unwrap_or(name_with_padding.len());
        let name = &name_with_padding[..name_end];

        self.remaining = rest;

        Some(Record { wd, mask, name })
    }
}

#[cfg(test)]
mod tests {
    use super::{HEADER_SIZE, parse};

    /// Convenience: encode one record into a `Vec<u8>` ready for [`parse`]. Mirrors what the kernel
    /// writes onto the `inotify_fd`'s read buffer (native byte order, padded name), its cookie 0.
    fn encode(wd: i32, mask: u32, name: &[u8], padding: usize) -> Vec<u8> {
        let len = name.len() + padding;
        let mut out = Vec::with_capacity(HEADER_SIZE + len);
        out.extend_from_slice(&wd.to_ne_bytes());
        out.extend_from_slice(&mask.to_ne_bytes());
        out.extend_from_slice(&0_u32.to_ne_bytes());
        out.extend_from_slice(&u32::try_from(len).unwrap().to_ne_bytes());
        out.extend_from_slice(name);
        out.extend(std::iter::repeat_n(0u8, padding));
        out
    }

    #[test]
    fn parses_single_record_with_no_name() {
        // IN_MOVE_SELF — slot-final, no name, len = 0.
        let buf = encode(5, 0x40, b"", 0);
        let records: Vec<_> = parse(&buf).collect();
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record.wd, 5);
        assert_eq!(record.mask, 0x40);
        assert_eq!(record.name, []);
    }

    #[test]
    fn parses_multiple_records_with_names() {
        let mut buf = encode(3, libc::IN_CREATE, b"hello", 3);
        buf.extend(encode(4, libc::IN_DELETE, b"x", 3));

        let records: Vec<_> = parse(&buf).collect();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].wd, 3);
        assert_eq!(records[0].name, b"hello");
        assert_eq!(records[1].wd, 4);
        assert_eq!(records[1].name, b"x");
    }

    #[test]
    fn name_with_no_padding_round_trips() {
        // len = name.len() exactly; no NUL padding; name has no NULs.
        let buf = encode(1, libc::IN_CREATE, b"abcd", 0);
        let records: Vec<_> = parse(&buf).collect();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, b"abcd");
    }

    #[test]
    fn truncated_header_yields_zero_records() {
        // First 8 bytes only — header is 16 bytes; iter must stop.
        let buf = vec![0u8; 8];
        assert_eq!(parse(&buf).count(), 0);
    }

    #[test]
    fn truncated_after_header_yields_zero_records() {
        // Header claims len = 20 but only 4 payload bytes follow.
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&1_i32.to_ne_bytes());
        buf.extend_from_slice(&0x1_u32.to_ne_bytes());
        buf.extend_from_slice(&0_u32.to_ne_bytes());
        buf.extend_from_slice(&20_u32.to_ne_bytes());
        buf.extend_from_slice(&[0u8; 4]);
        assert_eq!(parse(&buf).count(), 0);
    }

    #[test]
    fn empty_buffer_yields_zero_records() {
        assert_eq!(parse(&[]).count(), 0);
    }

    #[test]
    fn iter_advances_through_padded_records_in_order() {
        // Three back-to-back records with varying name lengths and padding; verify the iterator hands
        // them back in order.
        let mut buf = encode(10, libc::IN_CREATE, b"a", 3);
        buf.extend(encode(11, libc::IN_DELETE, b"bb", 2));
        buf.extend(encode(12, libc::IN_ATTRIB, b"ccc", 1));

        let wds: Vec<_> = parse(&buf).map(|r| r.wd).collect();
        assert_eq!(wds, vec![10, 11, 12]);
    }
}
