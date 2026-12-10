//! The words an enum the operator reads is told in: one table beside the enum, a row a variant.

/// Gives the field-less enum `$name` its words, a row a variant.
///
/// Writes `ALL`, every variant in the table's order; `as_str`, a variant's word; `named`, the variant
/// a word names; and by those, its `Display`, its `Serialize` and its `Deserialize`, which refuses
/// a word of no row with the table's words. A variant with no row does not compile, and a word two
/// rows spell is an arm of `named` no value reaches, which the checks deny.
///
/// Its paths are `::serde` and `::std`, so a crate that invokes it names `serde`.
#[macro_export]
macro_rules! words {
    ($name:ident { $($variant:ident: $word:literal),+ $(,)? }) => {
        impl $name {
            /// Every variant, in its table's order.
            pub const ALL: [Self; [$($word),+].len()] = [$(Self::$variant),+];

            /// The word it is told in.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $word,)+
                }
            }

            /// The variant `word` names.
            #[must_use]
            pub fn named(word: &str) -> ::std::option::Option<Self> {
                match word {
                    $($word => ::std::option::Option::Some(Self::$variant),)+
                    _ => ::std::option::Option::None,
                }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(
                &self, serializer: S,
            ) -> ::std::result::Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(
                deserializer: D,
            ) -> ::std::result::Result<Self, D::Error> {
                struct WordVisitor;

                impl ::serde::de::Visitor<'_> for WordVisitor {
                    type Value = $name;

                    fn expecting(
                        &self, formatter: &mut ::std::fmt::Formatter<'_>,
                    ) -> ::std::fmt::Result {
                        formatter.write_str("a word")
                    }

                    fn visit_str<E: ::serde::de::Error>(
                        self, word: &str,
                    ) -> ::std::result::Result<$name, E> {
                        $name::named(word).ok_or_else(|| E::unknown_variant(word, &[$($word),+]))
                    }
                }

                deserializer.deserialize_str(WordVisitor)
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use crate::Departure;
    use serde::Deserialize;
    use serde::de::IntoDeserializer;
    use serde::de::value::Error;

    /// A table's words read back as the variants their rows name, and a word of no row is refused
    /// with every word the table holds.
    #[test]
    fn a_word_of_no_row_is_refused() {
        let read = |word: &str| -> Result<Departure, Error> {
            Departure::deserialize(word.into_deserializer())
        };
        for departure in Departure::ALL {
            assert_eq!(read(departure.as_str()), Ok(departure));
        }
        let refusal = read("gone").expect_err("a word of no row").to_string();
        let listed = Departure::ALL.iter().all(|departure| refusal.contains(departure.as_str()));
        assert!(listed, "{refusal}");
    }
}
