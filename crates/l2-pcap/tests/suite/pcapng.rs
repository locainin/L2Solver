use l2_capture::{CaptureLocator, Direction, InterfaceId, TimestampResolution};
use l2_pcap::{CaptureSource, Error, MAX_BLOCK_LENGTH, MAX_FRAME_LENGTH, PcapNgReader};
use std::io::{self, Cursor, Read};

pub use crate::common;
pub use crate::support;
use common::pcapng::{
    BE, LE, TestResult, block, concat, enhanced_packet, first_frame, interface,
    interface_without_options, next_res, open, section_header, section_header_without_options,
    shb_idb, simple_packet,
};

#[path = "../pcapng/perf.rs"]
mod perf;
#[path = "../pcapng/sections.rs"]
mod sections;
#[path = "../pcapng/stream.rs"]
mod stream;

#[test]
fn reads_enhanced_packet_metadata() -> TestResult {
    let tsoff = (-7_i64).to_le_bytes();
    let flags = (1_u32 | (4 << 5)).to_le_bytes();
    let unk = [0xde, 0xad, 0xbe];
    let mut buf = shb_idb(LE, 128, &[(9, &[9]), (14, &tsoff), (99, &unk)]);
    let off = u64::try_from(buf.len())?;
    buf.extend_from_slice(&enhanced_packet(
        LE,
        0,
        0x1_0000_0002,
        &[0xaa, 0xbb, 0xcc],
        5,
        &[(2, &flags)],
    ));

    let mut r = open(buf)?;
    let f = first_frame(&mut r)?;
    let m = f.metadata();
    assert_eq!(
        (f.bytes(), f.captured_len(), f.is_truncated()),
        (&[0xaa, 0xbb, 0xcc][..], 3, true)
    );
    assert_eq!(
        (m.interface(), m.original_len()),
        (
            InterfaceId {
                section: 0,
                index: 0
            },
            5
        )
    );
    assert_eq!(
        m.locator(),
        Some(CaptureLocator::PcapNg {
            block_offset: off,
            data_offset: off + 28,
            block_type: 6
        })
    );
    let ts = m.timestamp().ok_or("missing ts")?;
    assert_eq!(
        (ts.ticks(), ts.resolution(), ts.offset_seconds()),
        (0x1_0000_0002, TimestampResolution::NANOSECOND, -7)
    );
    assert_eq!(
        (m.direction(), m.vlan(), m.fcs().length()),
        (Direction::Inbound, None, Some(4))
    );

    let ifaces = r.interface_descriptions();
    assert_eq!(ifaces.len(), 1);
    let d = ifaces.first().ok_or("missing idb")?;
    assert_eq!(
        (
            d.link_type_raw(),
            d.timestamp_offset_seconds,
            d.unknown_options().len()
        ),
        (1, -7, 1)
    );
    let opt = d.unknown_options().first().ok_or("missing opt")?;
    assert_eq!((opt.code, opt.value.as_slice()), (99, unk.as_slice()));
    assert!(r.next_packet()?.is_none());
    Ok(())
}

#[test]
fn preserves_timestamp_and_interface_identity() -> TestResult {
    let buf = concat(&[
        shb_idb(BE, 64, &[(9, &[0x8a])]),
        enhanced_packet(BE, 0, u64::MAX - 1, &[1, 2, 3, 4], 4, &[]),
        shb_idb(LE, 64, &[]),
        simple_packet(LE, &[5, 6], 2),
    ]);
    let mut r = CaptureSource::new(Cursor::new(buf))?;
    let a = r.next_packet()?.ok_or("missing big-endian frame")?;
    assert_eq!(
        a.metadata().interface(),
        InterfaceId {
            section: 0,
            index: 0
        }
    );
    assert_eq!(
        a.metadata()
            .timestamp()
            .map(|t| (t.ticks(), t.resolution())),
        Some((u64::MAX - 1, TimestampResolution::binary(10)?))
    );
    let b = r.next_packet()?.ok_or("missing second-section frame")?;
    assert_eq!((b.bytes(), b.metadata().timestamp()), (&[5, 6][..], None));
    assert_eq!(
        b.metadata().interface(),
        InterfaceId {
            section: 1,
            index: 0
        }
    );
    assert!(r.next_packet()?.is_none());
    Ok(())
}

#[test]
fn malformed_options_trailers_and_padding() -> TestResult {
    assert!(next_res(shb_idb(LE, 64, &[(9, &[6]), (9, &[6])])).is_err());

    let mut pkt = enhanced_packet(LE, 0, 0, &[0xaa, 0xbb], 2, &[]);
    *pkt.last_mut().ok_or("empty packet block")? = 1;
    assert!(next_res(concat(&[shb_idb(LE, 64, &[]), pkt])).is_err());

    // Nonzero option and frame alignment padding must be accepted
    let mut idb = interface(LE, 64, &[(99, &[0xaa])]);
    let opt_pad = idb.len() - 9;
    *idb.get_mut(opt_pad).ok_or("opt pad")? = 0x7f;
    let mut epb = enhanced_packet(LE, 0, 0, &[0xaa], 1, &[]);
    let frame_pad = epb.len() - 9;
    *epb.get_mut(frame_pad).ok_or("frame pad")? = 0x55;
    let mut r = open(concat(&[section_header(LE, -1), idb, epb]))?;
    assert_eq!(first_frame(&mut r)?.bytes(), &[0xaa]);
    let opt = r
        .interface_descriptions()
        .first()
        .and_then(|d| d.unknown_options().first())
        .ok_or("opt")?;
    assert_eq!(opt.value, [0xaa]);
    Ok(())
}

struct AlwaysInterrupted;

impl Read for AlwaysInterrupted {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::Interrupted))
    }
}

#[test]
fn block_limits_interrupts_and_section_headers() -> TestResult {
    let mut over = section_header(LE, -1);
    over.extend(0x8000_0001_u32.to_le_bytes());
    over.extend(u32::try_from(MAX_BLOCK_LENGTH + 4)?.to_le_bytes());
    // Type and length alone prove the reader refuses the allocation
    assert!(matches!(
        next_res(over),
        Err(Error::BlockLengthExceeded { .. })
    ));

    assert!(matches!(
        PcapNgReader::new(AlwaysInterrupted),
        Err(Error::InterruptedLimitExceeded { .. })
    ));

    let mut bad_magic = section_header(LE, -1);
    bad_magic
        .get_mut(8..12)
        .ok_or("magic")?
        .copy_from_slice(&[0; 4]);
    assert!(matches!(
        open(bad_magic),
        Err(Error::InvalidByteOrderMagic { magic: 0 })
    ));

    let mut bad_ver = section_header(LE, -1);
    bad_ver
        .get_mut(12..14)
        .ok_or("ver")?
        .copy_from_slice(&2_u16.to_le_bytes());
    assert!(matches!(
        open(bad_ver),
        Err(Error::UnsupportedPcapNgVersion { major: 2, minor: 0 })
    ));
    assert!(matches!(
        open(block(LE, 1, &[])),
        Err(Error::SectionHeaderRequired)
    ));

    // Minimum legal block has an eight-byte header and four-byte trailer
    let min = concat(&[
        section_header_without_options(LE, -1),
        block(LE, 0x8000_0001, &[]),
    ]);
    assert!(next_res(min)?.is_none());
    Ok(())
}

#[test]
fn preserves_snaplen_and_unknown_options() -> TestResult {
    for snap in [MAX_FRAME_LENGTH, 0, MAX_FRAME_LENGTH + 1, u32::MAX] {
        let mut r = open(concat(&[
            section_header(LE, -1),
            interface_without_options(LE, snap),
        ]))?;
        assert!(r.next_packet()?.is_none());
        assert_eq!(
            r.interface_descriptions().first().ok_or("idb")?.snaplen,
            snap
        );
    }
    let mut r = open(shb_idb(LE, 64, &[(2, &[1]), (99, &[2])]))?;
    assert!(r.next_packet()?.is_none());
    let opts = r
        .interface_descriptions()
        .first()
        .ok_or("idb")?
        .unknown_options();
    assert_eq!((opts.len(), opts.first().ok_or("opt")?.code), (1, 99));
    Ok(())
}

#[test]
fn short_fixed_fields_rejected() -> TestResult {
    // Each block has a matching trailer but lacks the final word of its fixed body
    for (ty, body_len) in [(1, 4), (2, 16), (3, 0), (6, 16)] {
        let mut reader = open(concat(&[
            shb_idb(BE, 64, &[]),
            block(BE, ty, &vec![0; body_len]),
            simple_packet(BE, &[42], 1),
        ]))?;
        assert!(
            matches!(reader.next_packet(), Err(Error::InvalidBlockLength { block_type, length })
            if block_type == ty && usize::try_from(length)? == body_len + 12),
            "block {ty}"
        );
        assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
    }
    Ok(())
}

#[test]
fn simple_packet_padding() {
    for bytes in [&[][..], &[1, 2, 3, 4, 5, 6, 7, 8]] {
        let capture = concat(&[shb_idb(LE, 3, &[]), simple_packet(LE, bytes, 9)]);
        assert!(matches!(
            next_res(capture),
            Err(Error::InvalidBlockLength { block_type: 3, .. })
        ));
    }
}

#[test]
fn invalid_interface_options() -> TestResult {
    for code in [0, 13] {
        let mut reader = open(shb_idb(LE, 64, &[(code, &[7])]))?;
        let error = reader
            .next_packet()
            .err()
            .ok_or("accepted invalid interface option")?;
        if code == 0 {
            assert!(matches!(
                error,
                Error::InvalidOptionLength {
                    block_type: 1,
                    code: 0,
                    length: 1,
                    expected: Some(0),
                    ..
                }
            ));
        } else {
            assert!(matches!(error, Error::UnsupportedFcsLength { bits: 7 }));
        }
        assert_eq!(reader.interface_descriptions(), []);
        assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
    }
    Ok(())
}

#[test]
fn section_resets_interface_limit() -> TestResult {
    let mut capture = section_header(LE, -1);
    capture.extend(interface(LE, 64, &[]).repeat(64));
    capture.extend(enhanced_packet(LE, 63, 1, &[42], 1, &[]));
    capture.extend(section_header(BE, -1));
    capture.extend(interface(BE, 64, &[]).repeat(65));
    let mut reader = open(capture)?;
    assert_eq!(first_frame(&mut reader)?.metadata().interface().index, 63);
    assert!(matches!(
        reader.next_packet(),
        Err(Error::InterfaceLimitExceeded { limit: 64 })
    ));
    assert_eq!(reader.interface_descriptions().len(), 64);
    assert_eq!(
        reader
            .interface_descriptions()
            .last()
            .ok_or("missing interface")?
            .id
            .section,
        1
    );
    assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
    Ok(())
}

#[test]
fn invalid_block_length() -> TestResult {
    for length in [8_u32, 13] {
        let mut capture = section_header(BE, -1);
        capture.extend(6_u32.to_be_bytes());
        capture.extend(length.to_be_bytes());
        let end = u64::try_from(capture.len())?;
        capture.extend([0xaa; 16]);
        let mut input = Cursor::new(capture);
        let error = PcapNgReader::new(&mut input)?
            .next_packet()
            .err()
            .ok_or("accepted invalid length")?;
        assert!(matches!(
            (length, error),
            (
                8,
                Error::InvalidBlockLength {
                    block_type: 6,
                    length: 8
                }
            ) | (
                13,
                Error::BlockLengthNotAligned {
                    block_type: 6,
                    length: 13
                }
            )
        ));
        assert_eq!(input.position(), end);
    }
    Ok(())
}

#[test]
fn missing_section_vs_truncated() {
    assert!(matches!(
        open(Vec::new()),
        Err(Error::UnexpectedEof {
            section: "PCAPNG section header",
            expected: 28,
            received: 0
        })
    ));
    let magic = [0x0a, 0x0d, 0x0d, 0x0a];
    assert!(matches!(
        CaptureSource::new(&magic[..3]),
        Err(Error::UnexpectedEof {
            section: "capture format prefix",
            expected: 4,
            received: 3
        })
    ));
    assert!(matches!(
        CaptureSource::new(&magic[..]),
        Err(Error::UnexpectedEof {
            section: "PCAPNG block header",
            expected: 8,
            received: 4
        })
    ));
}

#[test]
fn short_section_header_reports_invalid_block_length() {
    for order in [LE, BE] {
        for length in [12_u32, 16, 20, 24] {
            let mut shb = Vec::new();
            shb.extend_from_slice(&0x0a0d_0d0a_u32.to_be_bytes());
            shb.extend_from_slice(&order.u32(length));
            shb.extend_from_slice(&order.u32(0x1a2b_3c4d));
            if length > 12 {
                shb.resize(usize::try_from(length).unwrap_or(0).saturating_sub(4), 0);
                shb.extend_from_slice(&order.u32(length));
            }
            assert!(
                matches!(
                    open(shb),
                    Err(Error::InvalidBlockLength {
                        block_type: 0x0a0d_0d0a,
                        length: actual
                    }) if actual == length
                ),
                "shb length {length}"
            );
        }
    }
}
