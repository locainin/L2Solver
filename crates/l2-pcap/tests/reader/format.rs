use super::common::{
    CaptureConfig, LE, PacketConfig, TestResult, global_header, le_packet, one_packet, prefix,
    record_header, replace_bytes,
};
use l2_pcap::{CaptureReader, Error};
use std::io::Cursor;

#[test]
fn global_header_variants_and_truncation() -> TestResult {
    let empty_pkt = one_packet(
        CaptureConfig {
            order: LE,
            nanoseconds: false,
            snaplen: 64,
            network: 1,
        },
        PacketConfig {
            seconds: 0,
            fraction: 0,
            bytes: &[],
            original_len: 0,
        },
    );
    assert!(
        CaptureReader::new(Cursor::new(empty_pkt))?
            .next_packet()?
            .is_some()
    );

    let global = global_header(LE, false, 64, 1);
    assert!(
        CaptureReader::new(Cursor::new(global.clone()))?
            .next_packet()?
            .is_none()
    );

    for length in 0..global.len() {
        assert!(
            CaptureReader::new(Cursor::new(prefix(&global, length))).is_err(),
            "length {length}"
        );
    }

    let mut pcapng_magic = global.clone();
    replace_bytes(&mut pcapng_magic, 0, 4, &[0x0a, 0x0d, 0x0d, 0x0a])?;
    assert!(matches!(
        CaptureReader::new(Cursor::new(pcapng_magic)),
        Err(Error::UnsupportedFormat { name: "PCAPNG" })
    ));

    let mut unknown_magic = global.clone();
    replace_bytes(&mut unknown_magic, 0, 4, &[0; 4])?;
    assert!(matches!(
        CaptureReader::new(Cursor::new(unknown_magic)),
        Err(Error::UnsupportedMagic {
            magic: [0, 0, 0, 0]
        })
    ));

    for (major, minor) in [(1_u16, 4_u16), (2, 3), (2, 5), (3, 0)] {
        let mut capture = global.clone();
        replace_bytes(&mut capture, 4, 6, &major.to_le_bytes())?;
        replace_bytes(&mut capture, 6, 8, &minor.to_le_bytes())?;
        assert!(CaptureReader::new(Cursor::new(capture)).is_err());
    }
    Ok(())
}

#[test]
fn record_header_and_payload_truncation() -> TestResult {
    let global = global_header(LE, false, 64, 1);
    let empty_hdr = record_header(LE, 1, 0, 0, 0);
    for length in 0..=16 {
        let mut capture = global.clone();
        capture.extend_from_slice(prefix(&empty_hdr, length));
        let mut reader = CaptureReader::new(Cursor::new(capture))?;
        match length {
            0 => assert!(reader.next_packet()?.is_none()),
            16 => assert!(reader.next_packet()?.is_some()),
            _ => assert!(reader.next_packet().is_err(), "partial header {length}"),
        }
    }

    let frame = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
    for length in 0..frame.len() {
        let mut capture = global.clone();
        capture.extend_from_slice(&record_header(LE, 1, 0, 6, 6));
        capture.extend_from_slice(prefix(&frame, length));
        let mut reader = CaptureReader::new(Cursor::new(capture))?;
        assert!(reader.next_packet().is_err(), "payload length {length}");
    }
    let mut reader = CaptureReader::new(Cursor::new(le_packet(64, 1, &frame, 6)))?;
    assert_eq!(
        reader.next_packet()?.ok_or("missing packet")?.bytes(),
        frame
    );
    Ok(())
}

#[test]
fn timestamp_fractions_and_maximum_snaplen_frame() -> TestResult {
    for (nanoseconds, fraction) in [(false, 1_000_000), (true, 1_000_000_000)] {
        let capture = one_packet(
            CaptureConfig {
                order: LE,
                nanoseconds,
                snaplen: 64,
                network: 1,
            },
            PacketConfig {
                seconds: 1,
                fraction,
                bytes: &[],
                original_len: 0,
            },
        );
        assert!(
            CaptureReader::new(Cursor::new(capture))?
                .next_packet()
                .is_err()
        );
    }

    let frame = vec![0xa5; usize::try_from(l2_pcap::MAX_FRAME_LENGTH)?];
    let capture = le_packet(u32::MAX, 1, &frame, l2_pcap::MAX_FRAME_LENGTH);
    let mut reader = CaptureReader::new(Cursor::new(capture))?;
    assert_eq!(
        reader.next_packet()?.ok_or("missing packet")?.bytes(),
        frame
    );
    Ok(())
}
