//! Small tagged LLDP frames for parser boundary tests

pub fn frame(optional_tlvs: usize, tail: &[u8]) -> Vec<u8> {
    // The mandatory chassis, port, and TTL fields form a valid prefix
    let mut bytes = vec![
        0x01, 0x80, 0xc2, 0, 0, 0x0e, 0x02, 0, 0, 0, 0, 1, 0x81, 0, 0, 20, 0x88, 0xcc, 0x02, 7, 4,
        0x02, 0, 0, 0, 0, 1, 0x04, 2, 5, b'p', 0x06, 2, 0, 120,
    ];
    // Unknown empty TLVs fill the budget without adding identity claims
    for _ in 0..optional_tlvs {
        bytes.extend_from_slice(&[0x54, 0]);
    }
    bytes.extend_from_slice(tail);
    bytes
}
