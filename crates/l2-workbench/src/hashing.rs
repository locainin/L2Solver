//! Content digests and the canonical spelling used by stored evidence receipts

use crate::{hex::encode_nibble, serialization::Sha256Writer};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Hash exact byte contents without assigning meaning or source authenticity
#[must_use]
pub fn sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = [0_u8; 64];
    for (pair, byte) in hex.as_chunks_mut::<2>().0.iter_mut().zip(digest) {
        *pair = [encode_nibble(byte >> 4), encode_nibble(byte & 0x0f)];
    }
    String::from_utf8(hex.to_vec()).unwrap_or_default()
}

/// Stream canonical serde JSON directly into a lowercase SHA-256 hex digest
pub fn sha256_json<T: Serialize + ?Sized>(value: &T) -> serde_json::Result<String> {
    let mut writer = Sha256Writer::new();
    serde_json::to_writer(&mut writer, value)?;
    Ok(writer.finalize_hex())
}

pub fn sha256_matches(bytes: &[u8], digest: &str) -> bool {
    if !is_sha256_digest(digest) {
        return false;
    }
    let expected = digest.as_bytes();
    Sha256::digest(bytes)
        .iter()
        .zip(expected.as_chunks::<2>().0.iter())
        .all(|(byte, &[high, low])| {
            high == encode_nibble(byte >> 4) && low == encode_nibble(byte & 0x0f)
        })
}

/// Stored identities use the lowercase spelling produced by the digest writer
pub fn is_sha256_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Parse the canonical lowercase hexadecimal form of a SHA-256 digest
#[must_use]
pub fn parse_sha256_digest(value: &str) -> Option<[u8; 32]> {
    if !is_sha256_digest(value) {
        return None;
    }
    let mut digest = [0; 32];
    for (slot, &[high, low]) in digest
        .iter_mut()
        .zip(value.as_bytes().as_chunks::<2>().0.iter())
    {
        *slot = (crate::hex::decode_nibble(high)? << 4) | crate::hex::decode_nibble(low)?;
    }
    Some(digest)
}
