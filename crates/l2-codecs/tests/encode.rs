mod lldp_fixture;

use l2_codecs::{
    EncodeError, LldpFrame, MAX_FRAME_LEN, MAX_TLVS, Tlv, Validity, decode_lldp, encode_lldp,
    lldp_encoded_len,
};

use lldp_fixture::{CHASSIS, PORT, TTL, lldp};

fn valid_lldp() -> Vec<u8> {
    let mut bytes = lldp(&[CHASSIS, PORT, TTL, (127, &[0xde, 0xad])]);
    bytes.extend([0xaa, 0xbb, 0xcc]);
    bytes
}

#[test]
fn encodes_decoded_golden_lldp() -> Result<(), Box<dyn std::error::Error>> {
    let input = valid_lldp();
    let frame = decode_lldp(&input)?;
    let unknown = frame.tlvs.iter().find(|tlv| tlv.kind == 127);
    assert_eq!(unknown.map(|tlv| tlv.value), Some([0xde, 0xad].as_slice()));

    // The output must include the unknown TLV and every byte after the End TLV
    let mut output = vec![0xa5; lldp_encoded_len(&frame)?];
    assert_eq!(encode_lldp(&frame, &mut output)?, input.len());
    assert_eq!(output, input);
    Ok(())
}

#[test]
fn short_output_buffer_left_unchanged() -> Result<(), Box<dyn std::error::Error>> {
    let input = valid_lldp();
    let frame = decode_lldp(&input)?;
    let needed = lldp_encoded_len(&frame)?;
    let mut output = vec![0xa5; needed - 1];

    assert_eq!(
        encode_lldp(&frame, &mut output),
        Err(EncodeError::BufferTooShort {
            needed,
            available: needed - 1,
        })
    );
    assert!(output.iter().all(|&byte| byte == 0xa5));
    Ok(())
}

#[test]
fn preserves_output_tail_at_capacity() -> Result<(), Box<dyn std::error::Error>> {
    let input = valid_lldp();
    let frame = decode_lldp(&input)?;
    let needed = lldp_encoded_len(&frame)?;
    let mut output = vec![0xa5; needed + 1];

    assert_eq!(encode_lldp(&frame, &mut output)?, needed);
    assert_eq!(output.get(..needed), Some(input.as_slice()));
    assert_eq!(output.get(needed), Some(&0xa5));
    Ok(())
}

#[test]
fn accepts_exact_value_count_limits() -> Result<(), Box<dyn std::error::Error>> {
    let input = lldp(&[CHASSIS, PORT, TTL]);
    let mut frame = decode_lldp(&input)?;

    // All nine length bits must survive encoding the largest value
    let value = [0xde; 511];
    frame.tlvs.push(Tlv {
        kind: 127,
        value: &value,
        offset: 0,
    });
    let expected = lldp(&[CHASSIS, PORT, TTL, (127, &value)]);
    let mut output = vec![0; lldp_encoded_len(&frame)?];
    encode_lldp(&frame, &mut output)?;
    assert_eq!(output, expected);

    frame.tlvs.pop();
    frame.tlvs.resize(
        MAX_TLVS,
        Tlv {
            kind: 127,
            value: &[],
            offset: 0,
        },
    );
    assert_eq!(lldp_encoded_len(&frame)?, input.len() + 2 * (MAX_TLVS - 3));
    Ok(())
}

#[test]
fn rejects_frames_larger_encoder_budget() -> Result<(), Box<dyn std::error::Error>> {
    let input = valid_lldp();
    let mut frame = decode_lldp(&input)?;
    frame.padding = &[];
    let base_len = lldp_encoded_len(&frame)?;
    let exact_padding = vec![0; MAX_FRAME_LEN - base_len];
    frame.padding = &exact_padding;
    assert_eq!(lldp_encoded_len(&frame)?, MAX_FRAME_LEN);

    let oversized_padding = vec![0; MAX_FRAME_LEN - base_len + 1];
    frame.padding = &oversized_padding;
    assert_eq!(
        lldp_encoded_len(&frame),
        Err(EncodeError::FrameTooLong {
            length: MAX_FRAME_LEN + 1,
            max: MAX_FRAME_LEN,
        })
    );
    Ok(())
}

#[test]
fn rejects_invalid_lldp_semantics() {
    let mut frame = LldpFrame {
        tlvs: Vec::new(),
        padding: &[],
        validity: Validity::Invalid,
    };
    assert_eq!(lldp_encoded_len(&frame), Err(EncodeError::InvalidSemantic));

    // Structural errors take precedence over a missing mandatory prefix
    frame.validity = Validity::Valid;
    frame.tlvs.push(Tlv {
        kind: 127,
        value: &[0; 512],
        offset: 0,
    });
    assert_eq!(
        lldp_encoded_len(&frame),
        Err(EncodeError::TlvValueTooLong {
            kind: 127,
            length: 512,
            max: 511
        })
    );

    for kind in [0, 128] {
        frame.tlvs = vec![Tlv {
            kind,
            value: &[],
            offset: 0,
        }];
        assert_eq!(
            lldp_encoded_len(&frame),
            Err(EncodeError::InvalidTlvKind { kind })
        );
    }

    frame.tlvs = vec![
        Tlv {
            kind: 127,
            value: &[0],
            offset: 0
        };
        MAX_TLVS + 1
    ];
    assert_eq!(
        lldp_encoded_len(&frame),
        Err(EncodeError::TooManyTlvs { max: MAX_TLVS })
    );
}

#[test]
fn canonical_encoding_rechecks_semantic_marker() -> Result<(), Box<dyn std::error::Error>> {
    let input = valid_lldp();
    let mut frame = decode_lldp(&input)?;
    frame.validity = Validity::Invalid;
    assert_eq!(lldp_encoded_len(&frame), Err(EncodeError::InvalidSemantic));

    frame.validity = Validity::Valid;
    frame.tlvs.swap(0, 1);
    assert_eq!(lldp_encoded_len(&frame), Err(EncodeError::InvalidSemantic));

    let mut output = [0xa5; 1];
    assert_eq!(
        encode_lldp(&frame, &mut output),
        Err(EncodeError::InvalidSemantic)
    );
    assert_eq!(output, [0xa5]);
    Ok(())
}

#[test]
fn lldp_encode_error_diagnostic_text() {
    let errors = [
        EncodeError::FrameTooLong { length: 2, max: 1 },
        EncodeError::BufferTooShort {
            needed: 2,
            available: 1,
        },
        EncodeError::InvalidSemantic,
        EncodeError::TlvValueTooLong {
            kind: 127,
            length: 512,
            max: 511,
        },
        EncodeError::TooManyTlvs { max: MAX_TLVS },
        EncodeError::InvalidTlvKind { kind: 128 },
        EncodeError::LengthOverflow,
    ];

    for error in errors {
        assert_ne!(error.to_string(), "");
    }
}
