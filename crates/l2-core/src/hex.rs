//! Bounded, zero-dependency ASCII hexadecimal encoding, decoding, and validation

use core::fmt;

/// Error returned when decoding an ASCII hexadecimal string into raw bytes
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HexDecodeError {
    /// Input byte length was odd and could not form complete octets
    OddLength,
    /// Input contained a non-hexadecimal byte at `offset`
    InvalidDigit {
        /// Zero-based byte offset of the invalid ASCII digit
        offset: usize,
    },
}

impl fmt::Display for HexDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OddLength => {
                formatter.write_str("hex input must contain an even number of ASCII digits")
            }
            Self::InvalidDigit { offset } => {
                write!(
                    formatter,
                    "hex input contains an invalid ASCII digit at byte offset {offset}"
                )
            }
        }
    }
}

impl std::error::Error for HexDecodeError {}

/// Error returned when fallible hexadecimal encoding cannot reserve output storage
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HexEncodeError {
    /// Doubling the input byte length overflowed `usize`
    LengthOverflow,
    /// Output buffer allocation failed
    AllocationFailed,
}

impl fmt::Display for HexEncodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LengthOverflow => formatter.write_str("hex encoded length overflowed usize"),
            Self::AllocationFailed => formatter.write_str("failed to allocate hex output buffer"),
        }
    }
}

impl std::error::Error for HexEncodeError {}

/// Convert the low four bits of `nibble` to its lowercase ASCII hexadecimal byte
#[must_use]
pub const fn hex_digit(nibble: u8) -> u8 {
    let masked = nibble & 0x0f;
    if masked < 10 {
        b'0' + masked
    } else {
        b'a' + (masked - 10)
    }
}

/// Convert the low four bits of `nibble` to its uppercase ASCII hexadecimal byte
#[must_use]
pub const fn hex_digit_upper(nibble: u8) -> u8 {
    let masked = nibble & 0x0f;
    if masked < 10 {
        b'0' + masked
    } else {
        b'A' + (masked - 10)
    }
}

/// Decode one ASCII hexadecimal digit to its four-bit value (`0..=15`)
#[must_use]
pub const fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

/// Return `true` when every byte of `value` is a lowercase ASCII hexadecimal digit (`0-9`, `a-f`)
#[must_use]
pub fn is_lowercase_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

/// Return `true` when every byte of `value` is an ASCII hexadecimal digit (`0-9`, `a-f`, `A-F`)
#[must_use]
pub fn is_ascii_hex(value: &str) -> bool {
    value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Encode `bytes` as a lowercase ASCII hexadecimal string without `fmt` overhead
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    let capacity = bytes.len().saturating_mul(2);
    let mut output = vec![0_u8; capacity];
    for (pair, &byte) in output.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
        *pair = [hex_digit(byte >> 4), hex_digit(byte)];
    }
    String::from_utf8(output).unwrap_or_default()
}

/// Encode `bytes` as lowercase ASCII hexadecimal using fallible allocation
///
/// # Errors
///
/// Returns [`HexEncodeError`] when the output length overflows `usize` or
/// reserving the exact output capacity fails
pub fn try_encode_hex(bytes: &[u8]) -> Result<String, HexEncodeError> {
    let capacity = bytes
        .len()
        .checked_mul(2)
        .ok_or(HexEncodeError::LengthOverflow)?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(capacity)
        .map_err(|_| HexEncodeError::AllocationFailed)?;
    output.resize(capacity, 0);
    for (pair, &byte) in output.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
        *pair = [hex_digit(byte >> 4), hex_digit(byte)];
    }
    String::from_utf8(output).map_err(|_| HexEncodeError::AllocationFailed)
}

/// Decode an even-length ASCII hexadecimal string into raw bytes
///
/// # Errors
///
/// Returns [`HexDecodeError::OddLength`] for odd-length strings or
/// [`HexDecodeError::InvalidDigit`] when any byte is not an ASCII hex digit
pub fn decode_hex(value: &str) -> Result<Vec<u8>, HexDecodeError> {
    let bytes = value.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(HexDecodeError::OddLength);
    }
    let mut output = Vec::with_capacity(bytes.len() / 2);
    decode_hex_into(value, &mut output)?;
    Ok(output)
}

/// Append bytes decoded from an even-length ASCII hexadecimal string into `output`
///
/// Callers needing fallible OOM handling can `try_reserve_exact(value.len() / 2)`
/// on `output` before calling this function
///
/// # Errors
///
/// Returns [`HexDecodeError::OddLength`] for odd-length strings or
/// [`HexDecodeError::InvalidDigit`] when any byte is not an ASCII hex digit
pub fn decode_hex_into(value: &str, output: &mut Vec<u8>) -> Result<(), HexDecodeError> {
    let bytes = value.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(HexDecodeError::OddLength);
    }
    for (pair_index, &[high, low]) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let high = hex_nibble(high).ok_or(HexDecodeError::InvalidDigit {
            offset: pair_index * 2,
        })?;
        let low = hex_nibble(low).ok_or(HexDecodeError::InvalidDigit {
            offset: pair_index * 2 + 1,
        })?;
        output.push((high << 4) | low);
    }
    Ok(())
}
