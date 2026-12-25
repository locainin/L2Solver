use wifi_core::{
    ControlSubtype, DataSubtype, DecodeError, FrameKind, FrameType, MacAddress, ManagementSubtype,
    decode, decode_with_datapad,
};

const RECEIVER: [u8; 6] = [0, 1, 2, 3, 4, 5];
const TRANSMITTER: [u8; 6] = [6, 7, 8, 9, 10, 11];
const BSSID: [u8; 6] = [12, 13, 14, 15, 16, 17];
const ADDRESS4: [u8; 6] = [18, 19, 20, 21, 22, 23];

fn header(frame_control: u16) -> Vec<u8> {
    let mut bytes = Vec::from(frame_control.to_le_bytes());
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(&RECEIVER);
    bytes.extend_from_slice(&TRANSMITTER);
    bytes.extend_from_slice(&BSSID);
    bytes.extend_from_slice(&0x1234_u16.to_le_bytes());
    bytes
}

fn control_frame(frame_control: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::from(frame_control.to_le_bytes());
    bytes.extend_from_slice(&[0xaa, 0xbb]);
    bytes.extend_from_slice(&RECEIVER);
    bytes.extend_from_slice(&TRANSMITTER);
    bytes.extend_from_slice(body);
    bytes
}

#[test]
fn group_unicast_and_display_addresses() {
    let unicast = MacAddress::new([0x02, 0, 0, 0, 0, 1]);
    let multicast = MacAddress::new([0x01, 0, 0, 0, 0, 1]);
    let broadcast = MacAddress::new([0xff; 6]);
    let unspecified = MacAddress::new([0; 6]);

    assert!(!unicast.is_group() && unicast.is_usable_unicast());
    assert!(multicast.is_group() && !multicast.is_usable_unicast());
    assert!(broadcast.is_group() && !broadcast.is_usable_unicast());
    assert!(!unspecified.is_group() && !unspecified.is_usable_unicast());
    assert_eq!(unicast.to_string(), "02:00:00:00:00:01");
    assert_eq!(
        MacAddress::new([0xab, 0xcd, 0xef, 0x01, 0x23, 0x45]).to_string(),
        "ab:cd:ef:01:23:45"
    );

    // Boundary values across every octet position isolate group bit vs nonzero suffix
    for position in 0..6 {
        for value in [1_u8, 2, 0x80, 0xfe, 0xff] {
            let octets = std::array::from_fn(|i| if i == position { value } else { 0 });
            let address = MacAddress::new(octets);
            let group = position == 0 && value & 1 == 1;
            assert_eq!(address.octets(), octets);
            assert_eq!(address.is_group(), group, "{octets:?}");
            assert_eq!(address.is_usable_unicast(), !group, "{octets:?}");
        }
    }
}

#[test]
fn beacon_preserves_management_addresses() -> Result<(), DecodeError> {
    let mut bytes = header(0x0080);
    bytes.extend_from_slice(&[1, 2, 3]);
    let frame = decode(&bytes)?;

    assert_eq!(
        frame.kind(),
        FrameKind::Management(ManagementSubtype::Beacon)
    );
    assert_eq!(frame.receiver(), Some(MacAddress::new(RECEIVER)));
    assert_eq!(frame.transmitter(), Some(MacAddress::new(TRANSMITTER)));
    assert_eq!(frame.address3(), Some(MacAddress::new(BSSID)));
    assert_eq!(frame.sequence_control(), Some(0x1234));
    assert_eq!(frame.body(), &[1, 2, 3]);
    assert_eq!(frame.bytes(), bytes.as_slice());
    assert_eq!(frame.control().raw(), 0x0080);
    assert_eq!(frame.control().frame_type(), FrameType::Management);
    assert!(
        !frame.control().to_ds()
            && !frame.control().from_ds()
            && !frame.control().retry()
            && !frame.control().protected()
            && !frame.control().order()
    );
    Ok(())
}

#[test]
fn qos_four_frame_and_ordered_management() -> Result<(), DecodeError> {
    // Data, QoS subtype, ToDS, FromDS, and Order select every optional header field
    let mut bytes = header(0xcb88);
    bytes.extend_from_slice(&ADDRESS4);
    bytes.extend_from_slice(&0x4567_u16.to_le_bytes());
    bytes.extend_from_slice(&0x89ab_cdef_u32.to_le_bytes());
    bytes.extend_from_slice(&[0xde, 0xad]);

    let frame = decode(&bytes)?;
    assert_eq!(
        frame.kind(),
        FrameKind::Data(DataSubtype::from_wire_nibble(8))
    );
    assert_eq!(frame.control().frame_type(), FrameType::Data);
    assert!(
        frame.control().to_ds()
            && frame.control().from_ds()
            && frame.control().retry()
            && frame.control().protected()
            && frame.control().order()
    );
    assert_eq!(frame.address4(), Some(MacAddress::new(ADDRESS4)));
    assert_eq!(frame.qos_control(), Some(0x4567));
    assert_eq!(frame.ht_control(), Some(0x89ab_cdef));
    assert_eq!(frame.body(), &[0xde, 0xad]);

    // Ordered management carries a 4-byte HT control field before body
    let mut mgmt = header(0x8080);
    mgmt.extend_from_slice(&0x0102_0304_u32.to_le_bytes());
    mgmt.extend_from_slice(&[0xaa, 0xbb]);
    let mgmt_frame = decode(&mgmt)?;
    assert_eq!(mgmt_frame.ht_control(), Some(0x0102_0304));
    assert_eq!(mgmt_frame.body(), &[0xaa, 0xbb]);
    assert!(mgmt_frame.control().order());

    // One-direction QoS omits address4 and HT control
    let mut one_ds = header(0x0188);
    one_ds.extend_from_slice(&0x4567_u16.to_le_bytes());
    one_ds.extend_from_slice(&[0xef, 0xcd, 0xab, 0x89, 0xde, 0xad]);
    let one_ds_frame = decode(&one_ds)?;
    assert!(one_ds_frame.control().to_ds() && !one_ds_frame.control().from_ds());
    assert_eq!(one_ds_frame.address4(), None);
    assert_eq!(one_ds_frame.qos_control(), Some(0x4567));
    assert_eq!(one_ds_frame.ht_control(), None);
    assert_eq!(one_ds_frame.body(), &[0xef, 0xcd, 0xab, 0x89, 0xde, 0xad]);
    Ok(())
}

#[test]
fn datapad_strips_32bit_header_padding() -> Result<(), DecodeError> {
    // 26B QoS Data header -> 2 pad bytes before payload
    let mut qos_data = header(0x0188);
    qos_data.extend_from_slice(&0x0001_u16.to_le_bytes());
    qos_data.extend_from_slice(&[0x00, 0x00, 0xaa, 0xbb, 0xcc]);
    assert_eq!(decode(&qos_data)?.body(), &[0x00, 0x00, 0xaa, 0xbb, 0xcc]);
    assert_eq!(decode_with_datapad(&qos_data)?.body(), &[0xaa, 0xbb, 0xcc]);

    // 30B WDS Data header (no QoS) -> 2 pad bytes before payload
    let mut wds_data = header(0x0308);
    wds_data.extend_from_slice(&ADDRESS4);
    wds_data.extend_from_slice(&[0xff, 0xff, 0xde, 0xad]);
    assert_eq!(decode_with_datapad(&wds_data)?.body(), &[0xde, 0xad]);

    // 30B QoS+HT Data header (1-DS) -> 2 pad bytes before payload
    let mut qos_ht = header(0x8188);
    qos_ht.extend_from_slice(&0x0001_u16.to_le_bytes());
    qos_ht.extend_from_slice(&0x1122_3344_u32.to_le_bytes());
    qos_ht.extend_from_slice(&[0x00, 0x00, 0x42]);
    assert_eq!(decode_with_datapad(&qos_ht)?.body(), &[0x42]);

    // Already 4-byte-aligned 24B Data and 32B WDS QoS Data keep full payload
    let mut plain = header(0x0108);
    plain.extend_from_slice(&[0x11, 0x22, 0x33]);
    assert_eq!(decode_with_datapad(&plain)?.body(), &[0x11, 0x22, 0x33]);

    let mut wds_qos = header(0x0388);
    wds_qos.extend_from_slice(&ADDRESS4);
    wds_qos.extend_from_slice(&0x0001_u16.to_le_bytes());
    wds_qos.extend_from_slice(&[0x11, 0x22]);
    assert_eq!(decode_with_datapad(&wds_qos)?.body(), &[0x11, 0x22]);

    // Header-only 26B QoS Null frame has no payload to pad
    let mut qos_null = header(0x01c8);
    qos_null.extend_from_slice(&0x0000_u16.to_le_bytes());
    assert_eq!(decode_with_datapad(&qos_null)?.body(), &[]);

    // Single trailing byte after a 26B QoS header is truncated padding
    qos_null.push(0x00);
    assert_eq!(
        decode_with_datapad(&qos_null),
        Err(DecodeError::Truncated {
            context: "data header",
            needed: 28,
            available: 27,
        })
    );
    Ok(())
}

#[test]
fn control_frames_keep_subtype_layouts() -> Result<(), DecodeError> {
    for (frame_control, subtype) in [
        (0x00a4_u16, ControlSubtype::PsPoll),
        (0x00b4, ControlSubtype::Rts),
        (0x00e4, ControlSubtype::CfEnd),
        (0x00f4, ControlSubtype::CfEndCfAck),
    ] {
        let bytes = control_frame(frame_control, &[0xde, 0xad]);
        let frame = decode(&bytes)?;
        assert_eq!(frame.control().frame_type(), FrameType::Control);
        assert_eq!(frame.kind(), FrameKind::Control(subtype));
        assert_eq!(frame.receiver(), Some(MacAddress::new(RECEIVER)));
        assert_eq!(frame.transmitter(), Some(MacAddress::new(TRANSMITTER)));
        assert_eq!(frame.address3(), None);
        assert_eq!(frame.body(), &[0xde, 0xad]);

        let mut short = control_frame(frame_control, &[]);
        short.truncate(10);
        assert_eq!(
            decode(&short),
            Err(DecodeError::Truncated {
                context: "control header",
                needed: 16,
                available: 10,
            })
        );
    }

    for (frame_control, subtype) in [
        (0x00c4_u16, ControlSubtype::Cts),
        (0x00d4, ControlSubtype::Ack),
        (0x0004, ControlSubtype::Other(0)),
    ] {
        let bytes = control_frame(frame_control, &[0xca, 0xfe]);
        let frame = decode(&bytes)?;
        assert_eq!(frame.kind(), FrameKind::Control(subtype));
        assert_eq!(frame.receiver(), Some(MacAddress::new(RECEIVER)));
        assert_eq!(frame.transmitter(), None);
        assert_eq!(frame.body(), &[6, 7, 8, 9, 10, 11, 0xca, 0xfe]);
    }
    Ok(())
}

#[test]
fn multista_block_ack_and_request_layouts() -> Result<(), DecodeError> {
    // 802.11ax Multi-STA Ack-only BlockAck is 22B (16B MAC + 2B BA Control + 4B Info)
    let ba_payload = [0x0b, 0x00, 0x11, 0x22, 0x33, 0x44];
    let ba_22 = control_frame(0x0094, &ba_payload);
    assert_eq!(ba_22.len(), 22);
    let block_ack = decode(&ba_22)?;
    assert_eq!(
        block_ack.kind(),
        FrameKind::Control(ControlSubtype::BlockAck)
    );
    assert_eq!(block_ack.receiver(), Some(MacAddress::new(RECEIVER)));
    assert_eq!(block_ack.transmitter(), Some(MacAddress::new(TRANSMITTER)));
    assert_eq!(block_ack.body(), &ba_payload);

    // 21B BlockAck is rejected as truncated
    let mut ba_21 = ba_22;
    ba_21.pop();
    assert_eq!(
        decode(&ba_21),
        Err(DecodeError::Truncated {
            context: "control header",
            needed: 22,
            available: 21,
        })
    );

    // 20B BlockAckRequest exposes control payload starting at byte 16
    let req_bytes = control_frame(0x0084, &[1, 2, 3, 4]);
    let request = decode(&req_bytes)?;
    assert_eq!(
        request.kind(),
        FrameKind::Control(ControlSubtype::BlockAckRequest)
    );
    assert_eq!(request.body(), &[1, 2, 3, 4]);
    Ok(())
}

#[test]
fn subtype_ignores_upper_nibble() {
    for raw in [0x00_u8, 0x07, 0x08, 0x0f, 0x10, 0x87, 0x88, 0xf0, 0xff] {
        let subtype = DataSubtype::from_wire_nibble(raw);
        let expected = raw & 0x0f;
        assert_eq!(subtype.value(), expected, "raw={raw:#04x}");
        assert_eq!(subtype.has_qos(), expected >= 8, "raw={raw:#04x}");
    }
}

#[test]
fn fragmentation_ignores_seq() -> Result<(), DecodeError> {
    // Boundary combinations cover both More-Fragments states, sequence extremes, and fragment bits
    for more in [false, true] {
        let mut bytes = header(if more { 0x0408 } else { 0x0008 });
        for sequence in [0_u16, 1, 2_047, 4_095] {
            for fragment in [0_u16, 1, 2, 15] {
                let word = (sequence << 4) | fragment;
                bytes.truncate(22);
                bytes.extend_from_slice(&word.to_le_bytes());
                let frame = decode(&bytes)?;
                assert_eq!(frame.sequence_control(), Some(word));
                assert_eq!(
                    frame.is_fragmented(),
                    more || fragment != 0,
                    "more={more}, sequence={sequence}, fragment={fragment}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn version_truncation_and_extension_frames() -> Result<(), DecodeError> {
    assert_eq!(
        decode(&[1_u8, 0, 0, 0]),
        Err(DecodeError::UnsupportedVersion(1))
    );

    let beacon = header(0x0080);
    for length in 0..beacon.len() {
        let Some(prefix) = beacon.get(..length) else {
            continue;
        };
        assert!(matches!(decode(prefix), Err(DecodeError::Truncated { .. })));
    }

    for length in 0..=36 {
        let bytes = vec![0xff; length];
        let _ = decode(&bytes);
    }

    for subtype in [0_u8, 1, 7, 15] {
        let bytes = [subtype << 4 | 0x0c, 0, 0xaa, 0xbb, 1, 2, 3];
        let frame = decode(&bytes)?;
        assert_eq!(frame.kind(), FrameKind::Extension(subtype));
        assert_eq!(frame.control().frame_type(), FrameType::Extension);
        assert_eq!(
            (
                frame.receiver(),
                frame.transmitter(),
                frame.sequence_control()
            ),
            (None, None, None)
        );
        assert_eq!(frame.body(), [1, 2, 3]);
        assert!(decode(&[subtype << 4 | 0x0c, 0, 0xaa]).is_err());
    }
    Ok(())
}
