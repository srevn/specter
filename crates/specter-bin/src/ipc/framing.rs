//! A request, an answer and a line of the stream, as the socket carries each: one JSON object, ended
//! by the `\n` that a client's last request alone may lack. [`encode_line`] writes each, and
//! [`parse_strict`] reads a request or an answer. A line of the stream is read by its tag
//! ([`super::wire::WireLine`]), and passes a key it does not know.

/// The longest a request may be, its newline counted. An operator's verb is a name and a few words,
/// so a line past this is no request, and ends its connection.
///
/// It is as far as a client may ask ahead of the answers it has read, too: thousands of requests,
/// and a bound on what the daemon holds for one that never reads.
pub(crate) const MAX_REQUEST_BYTES: usize = 256 * 1024;

/// A type whose `Serialize` cannot fail: each field under it is plain data, or writes what cannot
/// fail to be written, as its impl says. The promise is its implementer's, made over the type's whole
/// tree, and no compiler checks it: one that is wrong panics in [`encode_line`].
pub(crate) trait InfallibleSerialize: serde::Serialize {}

/// `value` as a line of the socket, its newline with it.
pub(crate) fn encode_line<T: InfallibleSerialize>(value: &T) -> Vec<u8> {
    let mut line = serde_json::to_vec(value).expect("an `InfallibleSerialize` serializes");
    line.push(b'\n');
    line
}

/// `bytes` read as a `T`, and refused for a key that `T` does not know: a request that misspells
/// one (`{"op":"subscribe","names":"build"}`) would else do another thing than it asks, and an answer
/// of another build's daemon lose a value unsaid.
///
/// serde's `deny_unknown_fields` cannot say it, of an enum tagged by a key of its own or of a struct
/// flattened into another, and these types are both. So what is read is written again, and each key
/// of the text looked for in that ([`reject_unknown_keys`]). A key the text leaves out, for a field
/// that may hold none, is no fault.
///
/// Fails where the text is no JSON, where it is no `T`, and at the first unknown key, which it names
/// with where it stands (`` unknown field `extra` at `.rows[0]` ``).
pub(crate) fn parse_strict<T>(bytes: &[u8]) -> Result<T, serde_json::Error>
where
    T: serde::de::DeserializeOwned + serde::Serialize,
{
    use serde::de::Error as _;

    let original: serde_json::Value = serde_json::from_slice(bytes)?;
    let parsed: T = serde_json::from_value(original.clone())?;
    let round_trip: serde_json::Value =
        serde_json::to_value(&parsed).map_err(serde_json::Error::custom)?;
    let mut path = String::new();
    reject_unknown_keys(&original, &round_trip, &mut path).map_err(serde_json::Error::custom)?;
    Ok(parsed)
}

/// [`parse_strict`]'s walk: refuses the first key of an object in `original`, at any depth, that
/// `round_trip` lacks, told with its object's `path` within the value, empty at the root. The two
/// are one value, read and written again, so they differ by keys alone, and any other pair is passed
/// by.
fn reject_unknown_keys(
    original: &serde_json::Value, round_trip: &serde_json::Value, path: &mut String,
) -> Result<(), String> {
    use serde_json::Value;
    use std::fmt::Write as _;

    match (original, round_trip) {
        (Value::Object(original_object), Value::Object(round_trip_object)) => {
            for (key, original_value) in original_object {
                let Some(round_trip_value) = round_trip_object.get(key) else {
                    return Err(format!("unknown field `{key}` at `{path}`"));
                };
                let saved = path.len();
                let _ = write!(path, ".{key}");
                reject_unknown_keys(original_value, round_trip_value, path)?;
                path.truncate(saved);
            }
        }
        (Value::Array(original_array), Value::Array(round_trip_array)) => {
            for (index, (original_value, round_trip_value)) in
                original_array.iter().zip(round_trip_array.iter()).enumerate()
            {
                let saved = path.len();
                let _ = write!(path, "[{index}]");
                reject_unknown_keys(original_value, round_trip_value, path)?;
                path.truncate(saved);
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{InfallibleSerialize, encode_line, parse_strict};
    use serde::{Deserialize, Serialize};

    /// A line ends in its newline, which is no part of its JSON: without it a reader waits for more.
    #[test]
    fn a_line_ends_in_its_newline() {
        #[derive(Serialize)]
        struct Carrier {
            x: u32,
            name: &'static str,
        }
        impl InfallibleSerialize for Carrier {}
        assert_eq!(encode_line(&Carrier { x: 7, name: "go" }), b"{\"x\":7,\"name\":\"go\"}\n");
    }

    /// An object whose every key the type knows is read as it.
    #[test]
    fn parse_strict_accepts_well_formed_object() {
        #[derive(Deserialize, Serialize)]
        struct Carrier {
            x: u32,
            name: String,
        }
        let parsed: Carrier = parse_strict(br#"{"x":7,"name":"go"}"#).expect("well-formed");
        assert_eq!(parsed.x, 7);
        assert_eq!(parsed.name, "go");
    }

    /// A key the type does not know is refused, and named.
    #[test]
    fn parse_strict_rejects_extra_top_level_key() {
        #[derive(Debug, Deserialize, Serialize)]
        struct Carrier {
            x: u32,
        }
        let error = parse_strict::<Carrier>(br#"{"x":7,"y":8}"#).expect_err("extra key");
        assert!(
            error.to_string().contains("unknown field `y`"),
            "error names the unknown key; got {error}",
        );
    }

    /// So is one of an item of a list, told with where that stands.
    #[test]
    fn parse_strict_rejects_extra_key_inside_array_element() {
        #[derive(Debug, Deserialize, Serialize)]
        struct Row {
            name: String,
        }
        #[derive(Debug, Deserialize, Serialize)]
        struct Wrap {
            rows: Vec<Row>,
        }
        let error = parse_strict::<Wrap>(br#"{"rows":[{"name":"a","extra":1}]}"#)
            .expect_err("extra key in row");
        assert!(
            error.to_string().contains("unknown field `extra`"),
            "error names the unknown key; got {error}",
        );
        assert!(
            error.to_string().contains(".rows[0]"),
            "error path locates the nested element; got {error}",
        );
    }

    /// A field that may hold none may be left out.
    #[test]
    fn parse_strict_admits_omitted_option_field() {
        #[derive(Deserialize, Serialize)]
        struct Carrier {
            x: u32,
            #[serde(default)]
            opt: Option<u32>,
        }
        let parsed: Carrier = parse_strict(br#"{"x":7}"#).expect("omitted optional");
        assert_eq!(parsed.x, 7);
        assert_eq!(parsed.opt, None);
    }
}
