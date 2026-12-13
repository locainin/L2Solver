mod lldp_fixture;

use l2_codecs::{DecodeError, MAX_FRAME_LEN, MAX_TLVS, Tlv, Validity, decode_lldp};
use lldp_fixture::{CHASSIS, PORT, TTL, lldp};

#[test]
fn decodes_golden_lldp_with_offsets() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = lldp(&[CHASSIS, PORT, TTL]);
    let decoded = decode_lldp(&bytes)?;

    assert_eq!(decoded.validity, Validity::Valid);
    assert_eq!(decoded.padding, &[]);
    assert_eq!(
        decoded.tlvs,
        [
            Tlv {
                kind: 1,
                value: &[4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                offset: 0
            },
            Tlv {
                kind: 2,
                value: b"\x05Gi1/0/1",
                offset: 9
            },
            Tlv {
                kind: 3,
                value: &[0x00, 0x78],
                offset: 19
            },
        ]
    );
    // Values must borrow the input after the two-byte header
    let first = decoded.tlvs.first().ok_or("missing chassis TLV")?;
    let chassis = bytes.get(2..9).ok_or("missing chassis bytes")?;
    assert!(std::ptr::eq(first.value, chassis));
    Ok(())
}

#[test]
fn retains_unknown_and_duplicate_tlvs() -> Result<(), DecodeError> {
    let bytes = lldp(&[CHASSIS, PORT, TTL, (42, &[0xde, 0xad]), (42, &[0xbe])]);
    let decoded = decode_lldp(&bytes)?;

    assert_eq!(decoded.validity, Validity::Valid);
    assert_eq!(
        decoded.tlvs.get(3..),
        Some(
            [
                Tlv {
                    kind: 42,
                    value: &[0xde, 0xad],
                    offset: 23
                },
                Tlv {
                    kind: 42,
                    value: &[0xbe],
                    offset: 27
                },
            ]
            .as_slice()
        )
    );
    Ok(())
}

#[test]
fn preserves_end_padding() -> Result<(), DecodeError> {
    let mut bytes = lldp(&[CHASSIS, PORT, TTL]);
    bytes.extend([0xaa, 0xbb, 0xcc, 0x00]);
    let decoded = decode_lldp(&bytes)?;
    assert_eq!(decoded.padding, &[0xaa, 0xbb, 0xcc, 0x00]);
    assert_eq!(decoded.tlvs.len(), 3);
    Ok(())
}

#[test]
fn accepts_network_identifiers() -> Result<(), DecodeError> {
    let cases: &[(&[u8], &[u8])] = &[
        (&[5, 1, 192, 0, 2, 1], &[4, 1, 198, 51, 100, 7]),
        (
            &[5, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            &[4, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        ),
        (&[5, 99, 1], &[4, 99, 2]),
    ];
    for &(chassis, port) in cases {
        let bytes = lldp(&[(1, chassis), (2, port), TTL]);
        assert_eq!(decode_lldp(&bytes)?.validity, Validity::Valid, "{bytes:?}");
    }
    Ok(())
}

#[test]
fn rejects_broken_mandatory_prefixes() -> Result<(), DecodeError> {
    let optional = (42, [1].as_slice());
    for bytes in [
        lldp(&[]),
        lldp(&[CHASSIS]),
        lldp(&[CHASSIS, PORT]),
        lldp(&[CHASSIS, TTL]),
        lldp(&[PORT, CHASSIS, TTL]),
        lldp(&[optional, CHASSIS, PORT, TTL]),
        lldp(&[CHASSIS, optional, PORT, TTL]),
        lldp(&[CHASSIS, PORT, optional, TTL]),
    ] {
        assert_eq!(
            decode_lldp(&bytes)?.validity,
            Validity::Invalid,
            "{bytes:?}"
        );
    }
    Ok(())
}

#[test]
fn rejects_duplicate_mandatory_tlvs() -> Result<(), DecodeError> {
    for duplicate in [CHASSIS, PORT, TTL] {
        let bytes = lldp(&[CHASSIS, PORT, TTL, duplicate]);
        let frame = decode_lldp(&bytes)?;
        assert_eq!(frame.validity, Validity::Invalid, "{bytes:?}");
        assert_eq!(frame.ttl_seconds(), None, "{bytes:?}");
    }
    Ok(())
}

#[test]
fn rejects_invalid_identifiers() -> Result<(), DecodeError> {
    let cases: &[(&[u8], &[u8])] = &[
        (&[], PORT.1),
        (&[0, 0xaa], PORT.1),
        (&[8, 0, 0, 0, 0, 0], PORT.1),
        (&[4], PORT.1),
        (&[4, 0xaa], PORT.1),
        (&[4, 0xaa, 0xbb, 0xcc, 0xdd, 0xee], PORT.1),
        (CHASSIS.1, &[0]),
        (CHASSIS.1, &[3, 0, 1, 2, 3, 4]),
        (&[5, 1], PORT.1),
    ];
    for &(chassis, port) in cases {
        let bytes = lldp(&[(1, chassis), (2, port), TTL]);
        assert_eq!(
            decode_lldp(&bytes)?.validity,
            Validity::Invalid,
            "{bytes:?}"
        );
    }
    Ok(())
}

#[test]
fn identifier_length_bounds() -> Result<(), DecodeError> {
    for (length, expected) in [
        (2, Validity::Valid),
        (256, Validity::Valid),
        (257, Validity::Invalid),
    ] {
        let bytes = lldp(&[(1, &vec![1; length]), PORT, TTL]);
        assert_eq!(decode_lldp(&bytes)?.validity, expected, "length {length}");
    }
    Ok(())
}

#[test]
fn rejects_invalid_network_addresses() -> Result<(), DecodeError> {
    // Known families need their exact address width and unknown ones need at least one byte
    for address in [
        [1, 192, 0, 2].as_slice(),
        &[2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        &[99],
    ] {
        let chassis = [&[5], address].concat();
        let port = [&[4], address].concat();
        for bytes in [
            lldp(&[(1, &chassis), PORT, TTL]),
            lldp(&[CHASSIS, (2, &port), TTL]),
        ] {
            assert_eq!(
                decode_lldp(&bytes)?.validity,
                Validity::Invalid,
                "{bytes:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn ttl_field_width_validation() -> Result<(), DecodeError> {
    for ttl in [[].as_slice(), &[0], &[0, 1, 2]] {
        let bytes = lldp(&[CHASSIS, PORT, (3, ttl)]);
        assert_eq!(decode_lldp(&bytes)?.validity, Validity::Invalid, "{ttl:?}");
    }
    Ok(())
}

#[test]
fn reports_structural_tlv_errors() -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = lldp(&[CHASSIS, PORT, TTL]);
    for end in 0..bytes.len() {
        let truncated = bytes.get(..end).ok_or("missing LLDP prefix")?;
        assert!(
            decode_lldp(truncated).is_err(),
            "accepted {end}-byte prefix"
        );
    }

    bytes.truncate(bytes.len() - 2);
    let offset = bytes.len();
    assert_eq!(decode_lldp(&bytes), Err(DecodeError::MissingEnd { offset }));
    bytes.extend([0, 1]);
    assert_eq!(
        decode_lldp(&bytes),
        Err(DecodeError::NonZeroEndLength { offset, length: 1 })
    );
    Ok(())
}

#[test]
fn rejects_lldp_value_past_input() {
    let bytes = [0x02, 0x08, 0x04, 0, 1, 2, 3, 4, 5];

    assert_eq!(
        decode_lldp(&bytes),
        Err(DecodeError::TruncatedValue {
            offset: 0,
            kind: 1,
            declared: 8,
            available: 7,
        })
    );
}

#[test]
fn structural_errors_nonempty_lldp_diagnostics() {
    let errors = [
        DecodeError::FrameTooLong {
            length: MAX_FRAME_LEN + 1,
            max: MAX_FRAME_LEN,
        },
        DecodeError::TruncatedHeader {
            offset: 4,
            available: 1,
        },
        DecodeError::TruncatedValue {
            offset: 4,
            kind: 42,
            declared: 10,
            available: 2,
        },
        DecodeError::MissingEnd { offset: 12 },
        DecodeError::NonZeroEndLength {
            offset: 12,
            length: 3,
        },
        DecodeError::TooManyTlvs { max: MAX_TLVS },
    ];

    for error in errors {
        assert!(error.to_string().contains("LLDP"));
    }
}

#[test]
fn enforces_frame_tlv_count_bounds() -> Result<(), DecodeError> {
    let too_long = vec![0; MAX_FRAME_LEN + 1];
    assert_eq!(
        decode_lldp(&too_long),
        Err(DecodeError::FrameTooLong {
            length: MAX_FRAME_LEN + 1,
            max: MAX_FRAME_LEN
        })
    );

    let optional = (42, [].as_slice());
    let too_many = lldp(&[optional; MAX_TLVS + 1]);
    assert_eq!(
        decode_lldp(&too_many),
        Err(DecodeError::TooManyTlvs { max: MAX_TLVS })
    );

    let at_limit = lldp(&[optional; MAX_TLVS]);
    let decoded = decode_lldp(&at_limit)?;
    assert_eq!(decoded.tlvs.len(), MAX_TLVS);
    assert_eq!(decoded.validity, Validity::Invalid);
    Ok(())
}

#[test]
fn bounds_oversized_lldp_padding() -> Result<(), DecodeError> {
    let mut bytes = lldp(&[CHASSIS, PORT, TTL]);
    let frame_len = bytes.len();
    bytes.resize(MAX_FRAME_LEN, 0xa5);
    let decoded = decode_lldp(&bytes)?;
    assert_eq!(decoded.padding.len(), MAX_FRAME_LEN - frame_len);
    assert!(decoded.padding.iter().all(|byte| *byte == 0xa5));
    Ok(())
}
