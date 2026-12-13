//! Wire fixtures shared by the LLDP decoder and encoder tests

pub const CHASSIS: (u8, &[u8]) = (1, &[4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
pub const PORT: (u8, &[u8]) = (2, b"\x05Gi1/0/1");
pub const TTL: (u8, &[u8]) = (3, &120_u16.to_be_bytes());

// Build structurally complete frames even when the fields violate semantic rules
pub fn lldp(tlvs: &[(u8, &[u8])]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for &(kind, value) in tlvs {
        let length = u16::try_from(value.len()).unwrap_or(u16::MAX);
        assert!(kind <= 0x7f && length <= 0x01ff, "invalid fixture TLV");
        bytes.extend(((u16::from(kind) << 9) | length).to_be_bytes());
        bytes.extend_from_slice(value);
    }
    bytes.extend([0, 0]);
    bytes
}
