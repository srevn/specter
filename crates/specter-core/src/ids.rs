//! Identity tiers and engine correlation tokens.
//!
//! Two families share this module, each with its own discipline:
//!
//! - **Slotmap keys.** [`ResourceId`] and [`WatchId`] are generational handles minted by
//!   [`slotmap::SlotMap`]; a stale id looks up to `None`. Reused slot indices carry distinct
//!   generations, so equality is exact identity over the slot's lifetime, not over the underlying
//!   index.
//! - **Monotonic correlation tokens.** [`CorrelationId`] and [`ProbeCorrelation`] are plain `u64`
//!   wrappers minted by the engine's `MonotonicCounter`; they pair an engine emission with the
//!   external actor's echo (effect completion, probe response) over the engine's lifetime. They are
//!   not slotmap keys — the per-mint state lives elsewhere (the walk a burst waits for, or its run),
//!   and a cancelled or completed token is not reusable, only distinguishable.
//!
//! Every id, of either family, is known outside the engine by one number, its `as_u64` — a key's
//! `(version << 32) | index`, a token's count — which the wire carries and its `Display` prints, so
//! a log line and a `tail` line spell one id alike.

slotmap::new_key_type! {
    pub struct ResourceId;
    pub struct WatchId;
}

/// Give each slotmap key the number it is known by outside the engine, a `Display` that prints it,
/// and the serialization that carries it.
macro_rules! key_number {
    ($($name:ident),+) => {$(
        impl $name {
            /// The number this key is known by outside the engine: slotmap's
            /// [`KeyData::as_ffi`](slotmap::KeyData::as_ffi), `(version << 32) | index`, stable
            /// across its releases.
            #[must_use]
            pub fn as_u64(self) -> u64 {
                slotmap::Key::data(&self).as_ffi()
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                std::fmt::Display::fmt(&self.as_u64(), f)
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_u64(self.as_u64())
            }
        }

        /// The key a number makes where that key says the number back, and a refusal elsewhere:
        /// slotmap's [`KeyData::from_ffi`](slotmap::KeyData::from_ffi) makes some key of any number
        /// (`lib.rs` `from_ffi`: "otherwise the behavior is safe but unspecified").
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let number = <u64 as serde::Deserialize>::deserialize(deserializer)?;
                let key = Self::from(slotmap::KeyData::from_ffi(number));
                if key.as_u64() == number {
                    Ok(key)
                } else {
                    Err(<D::Error as serde::de::Error>::invalid_value(
                        serde::de::Unexpected::Unsigned(number),
                        &"a key's number",
                    ))
                }
            }
        }
    )+};
}

key_number!(ResourceId, WatchId);

/// Declare a correlation token: a number the engine sends out with a request, and knows the answer
/// that echoes it by.
///
/// Any `u64` makes one ([`From<u64>`]). That each is minted once, past the last, is for the counter
/// that mints them to hold (`specter-engine`'s `MonotonicCounter`), and none it mints is `0`, a
/// token's [`Default`]. A token has no `Ord` and no `Hash`: an echo is matched to what awaits it,
/// and nothing is ordered or keyed by one.
macro_rules! monotonic_id {
    ($(#[$attribute:meta])* $name:ident) => {
        $(#[$attribute])*
        #[derive(
            Copy, Clone, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(u64);

        impl From<u64> for $name {
            #[inline]
            fn from(value: u64) -> Self {
                Self(value)
            }
        }

        impl $name {
            /// Inner `u64` representation. Not a construction surface — use [`From<u64>`] for that.
            #[must_use]
            #[inline]
            pub const fn as_u64(self) -> u64 {
                self.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                std::fmt::Display::fmt(&self.0, f)
            }
        }
    };
}

monotonic_id! {
    /// Per-[`Effect`](crate::effect::Effect) correlation token.
    ///
    /// Engine-monotonic. Pairs each Effect dispatch with the actuator's
    /// [`EffectCompletion`](crate::effect::EffectCompletion) echo, and is what the Effect's command
    /// reads as `$SPECTER_CORRELATION`.
    CorrelationId
}

monotonic_id! {
    /// Engine-monotonic probe correlation token.
    ///
    /// Pairs each [`ProbeRequest`](crate::prober::ProbeRequest) with the
    /// [`ProbeResponse`](crate::prober::ProbeResponse) that answers it; the matching token is its
    /// owner's walk in flight's, so a response that echoes no walk in flight surfaces as
    /// [`Diagnostic::StaleProbeResponse`](crate::diagnostic::Diagnostic::StaleProbeResponse) without
    /// touching live burst state.
    ProbeCorrelation
}

#[cfg(test)]
mod tests {
    use super::{CorrelationId, ProbeCorrelation, ResourceId, WatchId};
    use serde::Deserialize;
    use serde::de::IntoDeserializer;
    use serde::de::value::Error;
    use slotmap::KeyData;

    /// Every id prints as the number the wire carries: a key its `(version << 32) | index`, a token
    /// its count.
    #[test]
    fn an_id_prints_as_the_number_the_wire_carries() {
        // `from_ffi` makes a version odd, so slot 5's first key is version 1.
        let key = KeyData::from_ffi(5);
        let keys = [ResourceId::from(key).to_string(), WatchId::from(key).to_string()];
        assert_eq!(keys, ["4294967301"; 2]);
        let tokens = [CorrelationId::from(41).to_string(), ProbeCorrelation::from(41).to_string()];
        assert_eq!(tokens, ["41"; 2]);
    }

    /// A key reads back from the number it is known by, and a number no key says back is refused:
    /// `5`, of version 0, makes slot 5's first key, which says `4294967301`.
    #[test]
    fn a_number_no_key_says_back_is_refused() {
        let read = |number: u64| -> Result<WatchId, Error> {
            WatchId::deserialize(number.into_deserializer())
        };
        assert_eq!(read(4_294_967_301), Ok(WatchId::from(KeyData::from_ffi(5))));
        assert!(read(5).is_err());
    }
}
