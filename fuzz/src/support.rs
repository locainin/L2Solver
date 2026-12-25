//! Shared fuzz harness helpers for bounded indexing, invariant checks, and beacon seeding

const MAX_ELEMENT_VALUE_BYTES: usize = u8::MAX as usize;

/// Read a single byte from fuzz input, defaulting to zero when past the end
#[must_use]
pub fn byte_at(input: &[u8], offset: usize) -> u8 {
    input.get(offset).copied().unwrap_or_default()
}

/// Abort immediately when a fuzz invariant does not hold
pub fn require(condition: bool) {
    if !condition {
        fail();
    }
}

/// Terminate the fuzz process when harness assumptions are violated
pub fn fail() -> ! {
    std::process::abort()
}

/// Build a three-address beacon frame with common header and trailing RSN elements
#[must_use]
pub fn seeded_beacon(input: &[u8], append_elements: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut frame = Vec::with_capacity(320);

    // Three-address management header with a stable BSSID
    frame.extend_from_slice(&(8_u16 << 4).to_le_bytes());
    frame.extend_from_slice(&[0_u8; 2]);
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 3]);
    frame.extend_from_slice(&[0_u8; 2]);

    // Beacon fixed fields: timestamp, interval, and capability
    frame.extend_from_slice(&[0_u8; 8]);
    frame.extend_from_slice(&100_u16.to_le_bytes());
    frame.extend_from_slice(&0x0010_u16.to_le_bytes());

    append_elements(&mut frame);

    // Follow arbitrary fuzzed RSN bytes with a valid RSN element so both paths stay reachable
    let value_length = input.len().min(MAX_ELEMENT_VALUE_BYTES);
    let Ok(value_length) = u8::try_from(value_length) else {
        return frame;
    };
    frame.extend_from_slice(&[48, value_length]);
    if let Some(value) = input.get(..usize::from(value_length)) {
        frame.extend_from_slice(value);
    }
    frame.extend_from_slice(&[
        48, 20, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 2, 128, 0,
    ]);
    frame
}
