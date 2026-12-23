use std::{error::Error, str::FromStr};

use l2_capture::{EvidenceReferenceError, EvidenceSourceId, PacketReference};

#[test]
fn source_id_canonical_sha256_text() -> Result<(), Box<dyn Error>> {
    // Distinct bytes expose reordering, dropped leading zeroes and nibble swaps
    let digest = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd,
        0xfe, 0xff,
    ];
    let encoded = "sha256:000102030405060708090a0b0c0d0e0ff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
    assert_eq!(EvidenceSourceId::from_bytes(digest).to_string(), encoded);
    assert_eq!(EvidenceSourceId::from_str(encoded)?.as_bytes(), &digest);
    Ok(())
}

#[test]
fn source_id_parser_noncanonical_text() {
    let invalid = [
        "sha1:0000000000000000000000000000000000000000000000000000000000000000",
        "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "sha256:000000000000000000000000000000000000000000000000000000000000000",
        "sha256:00000000000000000000000000000000000000000000000000000000000000000",
        "sha256:000000000000000000000000000000000000000000000000000000000000000g",
    ];

    assert_eq!(
        EvidenceReferenceError::InvalidSourceId.to_string(),
        "evidence source ID must be canonical sha256 hex"
    );
    for value in invalid {
        assert_eq!(
            EvidenceSourceId::from_str(value),
            Err(EvidenceReferenceError::InvalidSourceId),
            "accepted {value}"
        );
    }
}

#[test]
fn packet_references_numbers_separate_source() -> Result<(), Box<dyn Error>> {
    let first_source = EvidenceSourceId::from_bytes([0x11; 32]);
    let second_source = EvidenceSourceId::from_bytes([0x22; 32]);
    let first = PacketReference::new(first_source, 1)?;
    let second = PacketReference::new(second_source, 1)?;

    let last = PacketReference::new(first_source, u64::MAX)?;
    assert_ne!(first, last);
    assert_eq!(last.packet_number(), u64::MAX);
    assert_ne!(first, second);
    assert_eq!(first.source(), first_source);
    assert_eq!(second.source(), second_source);
    assert_eq!(first.packet_number(), 1);
    assert_eq!(second.packet_number(), 1);
    Ok(())
}

#[test]
fn packet_reference_zero_packet_number() {
    let error = EvidenceReferenceError::ZeroPacketNumber;
    assert_eq!(
        PacketReference::new(EvidenceSourceId::from_bytes([0x33; 32]), 0),
        Err(error)
    );
    assert_eq!(error.to_string(), "evidence packet number must be nonzero");
}
