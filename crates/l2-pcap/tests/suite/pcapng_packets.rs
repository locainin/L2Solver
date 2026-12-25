use crate::common::pcapng::{
    BE, ByteOrder, LE, TestResult, concat, enhanced_packet, enhanced_packet_without_options,
    first_frame, interface, interface_without_options, next_res, open, packet_block,
    packet_block_raw, read_one, section_header, section_header_without_options, shb_idb,
    simple_packet,
};
use l2_capture::{
    CaptureLocator, Direction, FcsStatus, FrameError, InterfaceId, LinkType, MAX_FCS_LENGTH,
    TimestampResolution, TimestampSource,
};
use l2_pcap::{CaptureLimits, Error, MAX_FRAME_LENGTH, PcapNgReader};
use std::io::Cursor;

fn le_one(snap: u32, block: Vec<u8>) -> Vec<u8> {
    concat(&[shb_idb(LE, snap, &[]), block])
}

#[test]
fn preserves_empty_packet_evidence() -> TestResult {
    let base = concat(&[
        section_header_without_options(LE, -1),
        interface_without_options(LE, 64),
    ]);
    let mut r = open(concat(&[
        base.clone(),
        enhanced_packet_without_options(LE, 0, 0, &[], 0),
    ]))?;
    let f = first_frame(&mut r)?;
    assert_eq!(
        (f.bytes(), f.metadata().original_len(), f.is_truncated()),
        (&[][..], 0, false)
    );
    assert!(r.next_packet()?.is_none());

    let payload = [0x5a; 32];
    let mut r = open(concat(&[
        base.clone(),
        enhanced_packet_without_options(LE, 0, 0, &payload, 32),
    ]))?;
    assert_eq!(first_frame(&mut r)?.bytes(), payload);
    assert!(r.next_packet()?.is_none());

    let sp = [0x6b; 16];
    let mut r = open(concat(&[
        base,
        simple_packet(LE, &[], 0),
        simple_packet(LE, &sp, 16),
    ]))?;
    let f = first_frame(&mut r)?;
    assert_eq!(
        (f.bytes(), f.metadata().original_len(), f.is_truncated()),
        (&[][..], 0, false)
    );
    assert_eq!(first_frame(&mut r)?.bytes(), sp);
    assert!(r.next_packet()?.is_none());
    Ok(())
}

#[test]
fn reads_obsolete_packet_block_metadata_and_exact_lengths() -> TestResult {
    let ts_off = (-7_i64).to_le_bytes();
    let flags = (1_u32 | (4 << 5)).to_le_bytes();
    let data = [0xaa, 0xbb, 0xcc];
    let mut buf = shb_idb(LE, 64, &[(9, &[9]), (14, &ts_off)]);
    let off = u64::try_from(buf.len())?;
    buf.extend_from_slice(&packet_block(
        LE,
        0,
        2,
        0x1_0000_0002,
        &data,
        5,
        &[(2, &flags)],
    ));

    let mut r = open(buf)?;
    let f = first_frame(&mut r)?;
    let m = f.metadata();
    assert_eq!(
        (
            f.bytes(),
            f.captured_len(),
            m.original_len(),
            f.is_truncated()
        ),
        (data.as_slice(), 3, 5, true)
    );
    assert_eq!(
        (m.interface(), m.link_type()),
        (
            InterfaceId {
                section: 0,
                index: 0
            },
            LinkType::Ethernet
        )
    );
    assert_eq!(
        m.locator(),
        Some(CaptureLocator::PcapNg {
            block_offset: off,
            data_offset: off + 28,
            block_type: 2
        })
    );
    let ts = m.timestamp().ok_or("missing ts")?;
    assert_eq!(
        (ts.ticks(), ts.offset_seconds(), ts.source()),
        (0x1_0000_0002, -7, TimestampSource::CaptureFile)
    );
    assert_eq!(ts.resolution(), TimestampResolution::decimal(9)?);
    assert_eq!(
        (m.direction(), m.fcs().length()),
        (Direction::Inbound, Some(4))
    );
    assert!(r.next_packet()?.is_none());
    assert_eq!(
        r.collection_summary().authority().as_str(),
        "source_declared"
    );
    assert_eq!(r.collection_summary().packet_block_packets_dropped, 2);
    Ok(())
}

#[test]
fn packet_block_uses_section_endianness_and_selected_interface() -> TestResult {
    let ts_off = 12_i64.to_be_bytes();
    let buf = concat(&[
        section_header(BE, -1),
        interface(BE, 64, &[]),
        interface(BE, 64, &[(9, &[0x8a]), (14, &ts_off)]),
        packet_block(BE, 1, u16::MAX, u64::MAX - 1, &[1, 2, 3, 4], 4, &[]),
    ]);
    let mut r = open(buf)?;
    let f = first_frame(&mut r)?;
    assert_eq!(f.bytes(), [1, 2, 3, 4]);
    assert_eq!(
        f.metadata().interface(),
        InterfaceId {
            section: 0,
            index: 1
        }
    );
    let ts = f.metadata().timestamp().ok_or("missing ts")?;
    assert_eq!((ts.ticks(), ts.offset_seconds()), (u64::MAX - 1, 12));
    assert_eq!(ts.resolution(), TimestampResolution::binary(10)?);
    assert!(r.next_packet()?.is_none());
    assert_eq!(
        r.collection_summary().authority().as_str(),
        "source_declared"
    );
    assert_eq!(
        r.collection_summary()
            .packet_blocks_with_unavailable_drop_count,
        1
    );
    Ok(())
}

#[test]
fn packet_block_unknown_options_and_validation() -> TestResult {
    // An empty legacy packet without options is exactly the minimum block size
    let empty = packet_block_raw(LE, 0, 0, 0, &[], (0, 0), None);
    assert_eq!(read_one(le_one(64, empty))?.bytes(), []);

    let unk = le_one(64, packet_block(LE, 0, 0, 0, &[0xaa], 1, &[(6, &[])]));
    assert_eq!(read_one(unk)?.bytes(), [0xaa]);

    let no_if = le_one(64, packet_block(LE, 1, 0, 0, &[0xaa], 1, &[]));
    assert!(matches!(
        next_res(no_if),
        Err(Error::UnknownInterface {
            section: 0,
            index: 1
        })
    ));

    let short = le_one(
        64,
        packet_block_raw(LE, 0, 0, 0, &[0xaa, 0xbb, 0xcc, 0xdd], (5, 5), None),
    );
    assert!(matches!(
        next_res(short),
        Err(Error::InvalidBlockLength { block_type: 2, .. })
    ));

    let mut padded = shb_idb(LE, 64, &[]);
    let off = padded.len();
    padded.extend_from_slice(&packet_block(LE, 0, 0, 0, &[0xaa, 0xbb, 0xcc], 3, &[]));
    *padded.get_mut(off + 31).ok_or("padding missing")? = 0x55;
    assert_eq!(read_one(padded)?.bytes(), [0xaa, 0xbb, 0xcc]);
    Ok(())
}

#[test]
fn legacy_flags_hash_repeats() -> TestResult {
    let packet =
        |options: &[(u16, &[u8])]| le_one(64, packet_block(LE, 0, 0, 0, &[42], 1, options));
    let flags = (2, &[0; 4][..]);
    assert!(matches!(
        next_res(packet(&[flags, flags])),
        Err(Error::DuplicateOption {
            block_type: 2,
            code: 2
        })
    ));
    assert!(matches!(
        next_res(packet(&[(2, &[0; 3])])),
        Err(Error::InvalidOptionLength {
            block_type: 2,
            code: 2,
            expected: Some(4),
            ..
        })
    ));
    assert!(matches!(
        next_res(packet(&[(3, &[])])),
        Err(Error::InvalidOptionLength {
            block_type: 2,
            code: 3,
            minimum: Some(1),
            ..
        })
    ));
    assert_eq!(read_one(packet(&[(3, &[0]), (3, &[1])]))?.bytes(), [42]);
    Ok(())
}

#[test]
fn packet_block_record_limit_and_drop_counters() -> TestResult {
    let limited = concat(&[
        shb_idb(LE, 64, &[]),
        packet_block(LE, 0, 0, 1, &[0xaa], 1, &[]),
        enhanced_packet(LE, 0, 2, &[0xbb], 1, &[]),
    ]);
    let limits = CaptureLimits::new(u64::try_from(limited.len())?, 1)?;
    let mut r = PcapNgReader::with_limits(Cursor::new(limited), limits)?;
    assert_eq!(first_frame(&mut r)?.bytes(), [0xaa]);
    assert!(matches!(
        r.next_packet(),
        Err(Error::RecordLimitExceeded { limit: 1 })
    ));

    let drops = concat(&[
        shb_idb(LE, 64, &[]),
        packet_block(LE, 0, 0, 0, &[0xaa], 1, &[]),
        packet_block(LE, 0, 7, 1, &[0xbb], 1, &[]),
        packet_block(LE, 0, u16::MAX, 2, &[0xcc], 1, &[]),
    ]);
    let mut r = open(drops)?;
    for b in [[0xaa], [0xbb], [0xcc]] {
        assert_eq!(first_frame(&mut r)?.bytes(), b);
    }
    let s = r.collection_summary();
    assert_eq!(
        (
            s.packet_block_packets_dropped,
            s.packet_blocks_with_unavailable_drop_count
        ),
        (7, 1)
    );

    let mut r = open(le_one(64, packet_block(LE, 0, 0, 0, &[0xaa], 1, &[])))?;
    assert_eq!(first_frame(&mut r)?.bytes(), [0xaa]);
    let s = r.collection_summary();
    assert_eq!(
        (
            s.packet_block_packets_dropped,
            s.packet_blocks_with_unavailable_drop_count
        ),
        (0, 0)
    );
    Ok(())
}

#[test]
fn reports_and_validates_packet_flags() -> TestResult {
    for (raw, dir) in [
        (0_u32, Direction::Unknown),
        (1, Direction::Inbound),
        (2, Direction::Outbound),
    ] {
        let c = le_one(
            64,
            enhanced_packet(LE, 0, 0, &[0xaa], 1, &[(2, &raw.to_le_bytes())]),
        );
        assert_eq!(read_one(c)?.metadata().direction(), dir);
    }
    // Valid reception types (0..=4) and link-layer error bits (16..=31) remain accepted
    for raw in [1_u32 << 2, 2 << 2, 3 << 2, 4 << 2, 0x0001_0000, 0xffff_0001] {
        let c = le_one(
            64,
            enhanced_packet(LE, 0, 0, &[0xaa], 1, &[(2, &raw.to_le_bytes())]),
        );
        assert_eq!(read_one(c)?.bytes(), [0xaa], "flags 0x{raw:08x}");
    }
    // Reject direction=3, undefined reception types 5..=7, and reserved bits 9..=15
    for raw in [
        3_u32,
        5 << 2,
        6 << 2,
        7 << 2,
        0x0200,
        0x0400,
        0x0800,
        0x1000,
        0x8000,
    ] {
        let c = le_one(
            64,
            enhanced_packet(LE, 0, 0, &[0xaa], 1, &[(2, &raw.to_le_bytes())]),
        );
        assert!(
            matches!(next_res(c), Err(Error::InvalidPacketFlags { flags }) if flags == raw),
            "flags 0x{raw:08x}"
        );
    }
    Ok(())
}

#[test]
fn checks_packet_interface_and_length_prerequisites() {
    let unk = le_one(64, enhanced_packet(LE, 1, 0, &[0xaa], 1, &[]));
    assert!(matches!(
        next_res(unk),
        Err(Error::UnknownInterface {
            section: 0,
            index: 1
        })
    ));

    let no_if = concat(&[section_header(LE, -1), simple_packet(LE, &[0xaa], 1)]);
    assert!(matches!(
        next_res(no_if),
        Err(Error::SimplePacketWithoutInterface)
    ));

    let over_snap = le_one(64, enhanced_packet(LE, 0, 0, &[0xaa; 65], 65, &[]));
    assert!(matches!(
        next_res(over_snap),
        Err(Error::InvalidCapturedLength {
            captured: 65,
            snaplen: 64
        })
    ));

    let short_orig = le_one(64, enhanced_packet(LE, 0, 0, &[0xaa, 0xbb], 1, &[]));
    assert!(matches!(
        next_res(short_orig),
        Err(Error::InvalidOriginalLength {
            captured: 2,
            original: 1
        })
    ));
}

#[test]
fn honors_simple_packet_snaplen_and_first_interface() -> TestResult {
    let f = read_one(le_one(0, simple_packet(LE, &[0xaa, 0xbb, 0xcc], 3)))?;
    assert_eq!(
        (f.bytes(), f.is_truncated()),
        (&[0xaa, 0xbb, 0xcc][..], false)
    );

    let f = read_one(le_one(2, simple_packet(LE, &[0xaa, 0xbb], 3)))?;
    assert_eq!(
        (f.bytes(), f.metadata().original_len(), f.is_truncated()),
        (&[0xaa, 0xbb][..], 3, true)
    );

    // SPB has no interface id and always belongs to the section's first IDB
    let multi = concat(&[
        section_header(LE, -1),
        interface(LE, 1, &[]),
        interface(LE, 64, &[]),
        simple_packet(LE, &[0xaa], 2),
    ]);
    let mut r = open(multi)?;
    let p = first_frame(&mut r)?;
    assert_eq!(
        (p.bytes(), p.metadata().original_len(), p.is_truncated()),
        (&[0xaa][..], 2, true)
    );
    assert_eq!(
        p.metadata().interface(),
        InterfaceId {
            section: 0,
            index: 0
        }
    );
    assert!(r.next_packet()?.is_none());
    Ok(())
}

#[test]
fn bounds_unlimited_packet_evidence() -> TestResult {
    let exact = usize::try_from(MAX_FRAME_LENGTH)?;
    let over = exact.saturating_add(1);
    let big = le_one(
        0,
        enhanced_packet(
            LE,
            0,
            0,
            &vec![0; over],
            u32::try_from(over)?,
            &[(2, &[0; 2])],
        ),
    );
    assert!(
        matches!(next_res(big), Err(Error::Frame(FrameError::FrameTooLong { length, .. })) if length == over)
    );

    let ok = le_one(
        0,
        enhanced_packet(LE, 0, 0, &vec![0; exact], MAX_FRAME_LENGTH, &[]),
    );
    assert_eq!(read_one(ok)?.captured_len(), exact);
    Ok(())
}

#[test]
fn packet_fcs_override_interface_state() -> TestResult {
    // An EPB flags value of zero means packet-level FCS length is unavailable even if IDB sets one
    let cases = [
        (Some(32_u8), Some(0_u32), FcsStatus::Unknown),
        (Some(0), Some(0), FcsStatus::Unknown),
        (None, Some(4 << 5), FcsStatus::present(4)?),
        (Some(32), Some(2 << 5), FcsStatus::present(2)?),
        (Some(32), None, FcsStatus::present(4)?),
        (
            Some(MAX_FCS_LENGTH.saturating_mul(8)),
            None,
            FcsStatus::present(MAX_FCS_LENGTH)?,
        ),
        (Some(0), None, FcsStatus::Absent),
        (None, None, FcsStatus::Unknown),
    ];
    for o in [ByteOrder::Little, ByteOrder::Big] {
        for (if_fcs, raw_flags, expected) in cases {
            let fv = if_fcs.map(|b| [b]);
            let if_opts: Vec<_> = fv.iter().map(|v| (13, v.as_slice())).collect();
            let fb = raw_flags.map(|f| o.u32(f));
            let pkt_opts: Vec<_> = fb.iter().map(|b| (2, b.as_slice())).collect();
            let c = concat(&[
                shb_idb(o, 64, &if_opts),
                enhanced_packet(o, 0, 0, &[0xaa], 1, &pkt_opts),
            ]);
            assert_eq!(read_one(c)?.metadata().fcs(), expected);
        }
    }
    Ok(())
}
