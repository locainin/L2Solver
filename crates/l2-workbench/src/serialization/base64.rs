//! Canonical padded Base64 for admitted evidence and checkpoint byte strings

use ::base64::{Engine as _, display::Base64Display, engine::general_purpose::STANDARD};
use serde::{Deserializer, Serializer, de::Visitor};
use std::fmt;

/// Encode bytes as a canonical padded Base64 string
///
/// # Errors
/// Returns an error if the serializer cannot write the encoded string
pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.collect_str(&Base64Display::new(bytes, &STANDARD))
}

/// Decode a canonical padded Base64 string after caller-side memory admission
///
/// # Errors
/// Returns an error for invalid encoding, noncanonical padding, or allocation failure
pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    struct Base64Visitor;

    impl Visitor<'_> for Base64Visitor {
        type Value = Vec<u8>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("canonical padded base64 within the aggregate byte budget")
        }

        fn visit_str<E>(self, encoded: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            let decoded_length =
                decoded_length(encoded).ok_or_else(|| E::custom("invalid base64 padding"))?;
            let mut bytes = Vec::new();
            // The decoder first resizes to its estimate, including any padding
            bytes
                .try_reserve_exact(::base64::decoded_len_estimate(encoded.len()))
                .map_err(E::custom)?;
            STANDARD
                .decode_vec(encoded, &mut bytes)
                .map_err(E::custom)?;
            if bytes.len() != decoded_length {
                return Err(E::custom("base64 bytes are not canonical"));
            }
            Ok(bytes)
        }
    }

    deserializer.deserialize_str(Base64Visitor)
}

/// Return the decoded length after checking padding placement
pub fn decoded_length(encoded: &str) -> Option<usize> {
    let bytes = encoded.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let padding = bytes.iter().rev().take_while(|&&byte| byte == b'=').count();
    if padding > 2
        || bytes
            .get(..bytes.len().checked_sub(padding)?)?
            .contains(&b'=')
    {
        return None;
    }
    bytes
        .len()
        .checked_div(4)?
        .checked_mul(3)?
        .checked_sub(padding)
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
    struct Wrapped(#[serde(with = "super")] Vec<u8>);

    #[test]
    fn canonical_roundtrip_and_noncanonical_rejection() -> Result<(), serde_json::Error> {
        for payload in [b"".as_slice(), b"a", b"ab", b"abc", b"abcd"] {
            let encoded = serde_json::to_string(&Wrapped(payload.to_vec()))?;
            let decoded: Wrapped = serde_json::from_str(&encoded)?;
            assert_eq!(decoded.0, payload);
        }
        // Non-zero trailing bits and bad padding are rejected without re-encoding
        for bad in ["\"AB==\"", "\"AAA\"", "\"A===\"", "\"A=AA\"", "\"AA== \""] {
            assert!(
                serde_json::from_str::<Wrapped>(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
        Ok(())
    }
}
