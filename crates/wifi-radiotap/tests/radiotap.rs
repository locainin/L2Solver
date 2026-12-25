use wifi_radiotap::{
    Channel, DecodeError, EncodeError, RadiotapFields, RadiotapFlags, decode, encode,
};

#[test]
fn known_fields_preserve_metadata_payload() -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = vec![0_u8, 0, 24, 0, 0x2f, 0x08, 0, 0];
    bytes.extend_from_slice(&0x0102_0304_0506_0708_u64.to_le_bytes());
    bytes.extend_from_slice(&[0x50, 12]);
    bytes.extend_from_slice(&2_437_u16.to_le_bytes());
    bytes.extend_from_slice(&0x00a0_u16.to_le_bytes());
    bytes.extend_from_slice(&(-42_i8).to_ne_bytes());
    bytes.push(3);
    bytes.extend_from_slice(&[0x80, 0x00]);

    let frame = decode(&bytes)?;

    assert_eq!(frame.fields().tsft(), Some(0x0102_0304_0506_0708));
    assert_eq!(frame.fields().flags(), Some(RadiotapFlags::new(0x50)));
    assert_eq!(frame.fields().rate_500kbps(), Some(12));
    assert_eq!(frame.fields().channel(), Some(Channel::new(2_437, 0x00a0)));
    assert_eq!(frame.fields().signal_dbm(), Some(-42));
    assert_eq!(frame.fields().noise_dbm(), None);
    assert_eq!(frame.fields().antenna(), Some(3));
    assert!(frame.metadata_complete());
    assert_eq!(frame.wifi_bytes(), &[0x80, 0x00]);
    Ok(())
}

#[test]
fn unknown_field_keeps_payload_location() -> Result<(), DecodeError> {
    // Bit 18 is unassigned in the standard radiotap namespace
    let bytes = [0, 0, 12, 0, 0, 0, 4, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0x08, 0x00];

    let frame = decode(&bytes)?;

    assert!(!frame.metadata_complete());
    assert_eq!(frame.first_unsupported_field(), Some(18));
    assert_eq!(Some(frame.header_bytes()), bytes.get(..12));
    assert_eq!(frame.wifi_bytes(), &[0x08, 0x00]);
    Ok(())
}

#[test]
fn extended_presence_alignment() -> Result<(), DecodeError> {
    let bytes = [
        0, 0, 32, 0, 0x61, 0x40, 0, 0x80, // TSFT, signal, noise, RX flags and extension
        0x04, 0, 0, 0, // Bit 2 in the second word is field 34
        0xaa, 0xbb, 0xcc, 0xdd, // TSFT starts at the next eight-byte boundary
        8, 7, 6, 5, 4, 3, 2, 1, // TSFT
        0xd6, 0x9c, 0x34, 0x12, // Signal, noise and RX flags
        0xde, 0xad, 0xbe, 0xef, // Opaque metadata
        0x08, 0x00,
    ];
    let frame = decode(&bytes)?;

    assert_eq!(frame.fields().tsft(), Some(0x0102_0304_0506_0708));
    assert_eq!(frame.fields().signal_dbm(), Some(-42));
    assert_eq!(frame.fields().noise_dbm(), Some(-100));
    assert_eq!(frame.fields().rx_flags(), Some(0x1234));
    assert_eq!(frame.first_unsupported_field(), Some(34));
    assert!(!frame.metadata_complete());
    assert_eq!(frame.wifi_bytes(), &[0x08, 0x00]);
    Ok(())
}

#[test]
fn multi_antenna_radiotap_namespace_resets_word_bits() -> Result<(), DecodeError> {
    // Word 0: channel (3), signal (5), antenna (11), RADIOTAP_NAMESPACE (29), EXT (31)
    // Word 1: per-chain signal (5), antenna (11), RADIOTAP_NAMESPACE (29), EXT (31)
    // Word 2: second chain signal (5), antenna (11)
    let word0 = (1_u32 << 3) | (1 << 5) | (1 << 11) | (1 << 29) | (1 << 31);
    let word1 = (1_u32 << 5) | (1 << 11) | (1 << 29) | (1 << 31);
    let word2 = (1_u32 << 5) | (1 << 11);
    // Prefix (4) + 3 presence words (12) = 16; channel (4) + 3*(signal+antenna) (6) = 26
    let mut bytes = vec![0_u8, 0, 26, 0];
    bytes.extend_from_slice(&word0.to_le_bytes());
    bytes.extend_from_slice(&word1.to_le_bytes());
    bytes.extend_from_slice(&word2.to_le_bytes());
    bytes.extend_from_slice(&5_180_u16.to_le_bytes());
    bytes.extend_from_slice(&0x0140_u16.to_le_bytes());
    bytes.extend_from_slice(&(-40_i8).to_ne_bytes());
    bytes.push(0);
    bytes.extend_from_slice(&(-43_i8).to_ne_bytes());
    bytes.push(1);
    bytes.extend_from_slice(&(-47_i8).to_ne_bytes());
    bytes.push(2);
    bytes.extend_from_slice(&[0x80, 0x00]);

    let frame = decode(&bytes)?;
    assert!(frame.metadata_complete());
    assert_eq!(frame.first_unsupported_field(), None);
    assert_eq!(frame.fields().channel(), Some(Channel::new(5_180, 0x0140)));
    // Primary (word 0) signal and antenna are preserved rather than overwritten by per-chain tuples
    assert_eq!(frame.fields().signal_dbm(), Some(-40));
    assert_eq!(frame.fields().antenna(), Some(0));
    assert_eq!(frame.wifi_bytes(), &[0x80, 0x00]);
    Ok(())
}

#[test]
fn vendor_namespace_skips_payload_and_returns_to_standard() -> Result<(), DecodeError> {
    // Word 0: flags (1), VENDOR_NAMESPACE (30), EXT (31)
    // Word 1: vendor bit 0, RADIOTAP_NAMESPACE (29), EXT (31)
    // Word 2: signal (5)
    let word0 = (1_u32 << 1) | (1 << 30) | (1 << 31);
    let word1 = 1_u32 | (1 << 29) | (1 << 31);
    let word2 = 1_u32 << 5;
    // 16B prefix+words + 1B flags + 1B pad(2B align) + 6B vendor hdr + 4B vendor data + 1B signal = 29
    let mut bytes = vec![0_u8, 0, 29, 0];
    bytes.extend_from_slice(&word0.to_le_bytes());
    bytes.extend_from_slice(&word1.to_le_bytes());
    bytes.extend_from_slice(&word2.to_le_bytes());
    bytes.push(0x10); // flags (offset 16)
    bytes.push(0x00); // pad to offset 18 (2-byte aligned)
    bytes.extend_from_slice(&[0x00, 0x13, 0x74, 0x01]); // OUI + subns
    bytes.extend_from_slice(&4_u16.to_le_bytes()); // skip_length = 4
    bytes.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]); // vendor payload
    bytes.extend_from_slice(&(-55_i8).to_ne_bytes()); // standard signal after return
    bytes.extend_from_slice(&[0x80, 0x00]);

    let frame = decode(&bytes)?;
    assert!(frame.metadata_complete());
    assert_eq!(frame.fields().flags(), Some(RadiotapFlags::new(0x10)));
    assert_eq!(frame.fields().signal_dbm(), Some(-55));
    assert_eq!(frame.wifi_bytes(), &[0x80, 0x00]);

    // Truncated vendor payload returns Truncated
    let mut bad = bytes;
    if let Some(len) = bad.get_mut(2) {
        *len = 27;
    }
    assert!(matches!(decode(&bad), Err(DecodeError::Truncated { .. })));
    Ok(())
}

#[test]
fn wifi7_tlvs_parse_cleanly_and_reject_truncation() -> Result<(), DecodeError> {
    // Word 0: flags (1) + TLVS (28)
    let word0 = (1_u32 << 1) | (1 << 28);
    // 8B hdr + 1B flags + 3B pad to 4B align + TLV1 (4B hdr + 12B U-SIG) + TLV2 (4B hdr + 1B signal + 3B pad)
    // = 12 + 16 + 8 = 36
    let mut bytes = vec![0_u8, 0, 36, 0];
    bytes.extend_from_slice(&word0.to_le_bytes());
    bytes.push(0x20); // DATAPAD flag
    bytes.extend_from_slice(&[0, 0, 0]); // pad to 4-byte boundary (offset 12)
    // TLV 1: U-SIG (type 33, len 12)
    bytes.extend_from_slice(&33_u16.to_le_bytes());
    bytes.extend_from_slice(&12_u16.to_le_bytes());
    bytes.extend_from_slice(&[0xaa; 12]);
    // TLV 2: standard signal dBm (type 5, len 1) + 3 bytes padding
    bytes.extend_from_slice(&5_u16.to_le_bytes());
    bytes.extend_from_slice(&1_u16.to_le_bytes());
    bytes.extend_from_slice(&(-38_i8).to_ne_bytes());
    bytes.extend_from_slice(&[0, 0, 0]);
    bytes.extend_from_slice(&[0x88, 0x01]);

    let frame = decode(&bytes)?;
    assert!(frame.metadata_complete());
    assert_eq!(frame.first_unsupported_field(), None);
    assert!(
        frame
            .fields()
            .flags()
            .is_some_and(RadiotapFlags::has_datapad)
    );
    assert_eq!(frame.fields().signal_dbm(), Some(-38));
    assert_eq!(frame.wifi_bytes(), &[0x88, 0x01]);

    // Truncated TLV value is rejected
    let mut short = bytes;
    if let Some(len) = short.get_mut(2) {
        *len = 20;
    }
    assert!(matches!(
        decode(&short),
        Err(DecodeError::Truncated {
            context: "TLV value",
            ..
        })
    ));
    Ok(())
}

#[test]
fn presence_word_bounds_and_limits() {
    // The last byte of the second word falls outside the declared header
    let bytes = [0, 0, 11, 0, 0, 0, 0, 0x80, 0, 0, 0, 0];
    assert_eq!(
        decode(&bytes),
        Err(DecodeError::Truncated {
            context: "presence word",
            needed: 12,
            available: 11,
        })
    );

    let mut chain = vec![0_u8, 0, 40, 0];
    for _ in 0..9 {
        chain.extend_from_slice(&0x8000_0000_u32.to_le_bytes());
    }
    assert_eq!(
        decode(&chain),
        Err(DecodeError::PresenceWordLimit { maximum: 8 })
    );

    assert_eq!(
        decode(&[0, 0, 8]),
        Err(DecodeError::Truncated {
            context: "header prefix",
            needed: 4,
            available: 3,
        })
    );
    assert_eq!(
        decode(&[0, 0, 7, 0, 0, 0, 0]),
        Err(DecodeError::InvalidHeaderLength {
            declared: 7,
            minimum: 8,
        })
    );
    assert!(matches!(
        decode(&[0, 0, 12, 0, 0, 0, 0, 0]),
        Err(DecodeError::Truncated { .. })
    ));
    assert_eq!(
        decode(&[1, 0, 8, 0, 0, 0, 0, 0]),
        Err(DecodeError::UnsupportedVersion(1))
    );
}

#[test]
fn known_field_encoder_round_trips() -> Result<(), Box<dyn std::error::Error>> {
    let fields = RadiotapFields::new()
        .with_tsft(0x0102_0304_0506_0708)
        .with_flags(RadiotapFlags::new(0x10))
        .with_rate_500kbps(108)
        .with_channel(Channel::new(5_180, 0x0140))
        .with_signal_dbm(-51)
        .with_noise_dbm(-83)
        .with_antenna(1)
        .with_rx_flags(0x1234)
        .with_tx_flags(0x5678)
        .with_zero_length_psdu(1);
    let mut bytes = vec![0_u8; fields.encoded_len()? + 2];
    let header_length = encode(&fields, &mut bytes)?;
    bytes
        .get_mut(header_length..)
        .ok_or(EncodeError::OutputTooSmall {
            needed: header_length + 2,
            available: header_length,
        })?
        .copy_from_slice(&[0x80, 0x00]);

    let decoded = decode(&bytes)?;
    assert_eq!(decoded.fields(), &fields);
    assert_eq!(decoded.wifi_bytes(), &[0x80, 0x00]);

    let empty = RadiotapFields::new();
    let mut empty_bytes = [0_u8; 8];
    assert_eq!(encode(&empty, &mut empty_bytes)?, 8);
    assert_eq!(decode(&empty_bytes)?.fields(), &empty);

    let mut short = [0xa5; 8];
    assert!(matches!(
        encode(&fields, &mut short),
        Err(EncodeError::OutputTooSmall { .. })
    ));
    assert_eq!(short, [0xa5; 8]);
    Ok(())
}

#[test]
fn radiotap_bounds_and_all_standard_layouts() -> Result<(), Box<dyn std::error::Error>> {
    let exact = [0, 0, 9, 0, 0x02, 0, 0, 0, 0x55];
    assert_eq!(
        decode(&exact)?.fields().flags(),
        Some(RadiotapFlags::new(0x55))
    );
    let short = [0, 0, 8, 0, 0x02, 0, 0, 0, 0x55];
    assert_eq!(
        decode(&short),
        Err(DecodeError::Truncated {
            context: "field",
            needed: 9,
            available: 8,
        })
    );

    // Covers RTS retries (bit 16), HE-MU-other-user (bit 25), and HT/VHT/HE/timestamp/PSDU/L-SIG
    // Offset calculation:
    // 8 + bit16(1)=9 + bit19(3)=12 + bit20(align4,8)=20 + bit21(align2,12)=32
    // + bit22(align8,12)=44 + bit23(align2,12)=56 + bit24(align2,12)=68
    // + bit25(align2,6)=74 + bit26(1)=75 + bit27(align2->76,4)=80
    let presence = (1_u32 << 16)
        | (1_u32 << 19)
        | (1_u32 << 20)
        | (1_u32 << 21)
        | (1_u32 << 22)
        | (1_u32 << 23)
        | (1_u32 << 24)
        | (1_u32 << 25)
        | (1_u32 << 26)
        | (1_u32 << 27);
    let declared = 80_u16;
    let mut bytes = vec![0, 0];
    bytes.extend_from_slice(&declared.to_le_bytes());
    bytes.extend_from_slice(&presence.to_le_bytes());
    bytes.resize(usize::from(declared), 0);
    bytes.extend_from_slice(&[0x08, 0x00]);

    let frame = decode(&bytes)?;
    assert!(frame.metadata_complete());
    assert_eq!(frame.first_unsupported_field(), None);
    assert_eq!(frame.wifi_bytes(), &[0x08, 0x00]);
    Ok(())
}

#[test]
fn radiotap_flags() {
    for (raw, has_fcs, has_datapad, bad_fcs) in [
        (0, false, false, false),
        (0x10, true, false, false),
        (0x20, false, true, false),
        (0x40, false, false, true),
        (0x70, true, true, true),
    ] {
        let flags = RadiotapFlags::new(raw);
        assert_eq!(flags.raw(), raw);
        assert_eq!(flags.has_fcs(), has_fcs);
        assert_eq!(flags.has_datapad(), has_datapad);
        assert_eq!(flags.bad_fcs(), bad_fcs);
    }
}
