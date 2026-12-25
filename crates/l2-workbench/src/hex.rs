/// Decode one ASCII hexadecimal digit to its four-bit value
pub const fn decode_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Encode a four-bit nibble as a lowercase ASCII hexadecimal digit
pub const fn encode_nibble(nibble: u8) -> u8 {
    if nibble < 10 {
        b'0' + nibble
    } else {
        b'a' + nibble - 10
    }
}

/// Encode bytes as a lowercase hexadecimal string
pub fn encode_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        output.push(char::from(encode_nibble(byte >> 4)));
        output.push(char::from(encode_nibble(byte & 0x0f)));
    }
    output
}
