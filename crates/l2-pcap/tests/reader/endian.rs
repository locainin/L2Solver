use super::common::{BE, CaptureConfig, LE, PacketConfig, TestResult, one_packet};
use l2_pcap::{CaptureLocator, CaptureReader, TimestampResolution};
use std::io::Cursor;

#[test]
fn reads_microsecond_and_nanosecond_captures() -> TestResult {
    let frame = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x00, 0xaa, 0xbb];
    let le = one_packet(
        CaptureConfig {
            order: LE,
            nanoseconds: false,
            snaplen: 128,
            network: 1,
        },
        PacketConfig {
            seconds: 42,
            fraction: 12_345,
            bytes: &frame,
            original_len: 64,
        },
    );
    let mut reader = CaptureReader::new(Cursor::new(le))?;
    let packet = reader.next_packet()?.ok_or("missing packet")?;
    assert_eq!(
        packet.metadata().locator(),
        Some(CaptureLocator::ClassicPcap {
            record_offset: 24,
            data_offset: 40
        })
    );
    assert_eq!(
        (packet.bytes(), packet.metadata().original_len()),
        (frame.as_slice(), 64)
    );
    assert_eq!(
        packet
            .metadata()
            .timestamp()
            .map(|t| (t.ticks(), t.resolution())),
        Some((42 * 1_000_000 + 12_345, TimestampResolution::MICROSECOND))
    );
    assert!(reader.next_packet()?.is_none());

    let be = one_packet(
        CaptureConfig {
            order: BE,
            nanoseconds: true,
            snaplen: u32::MAX,
            network: 1,
        },
        PacketConfig {
            seconds: u32::MAX,
            fraction: 999_999_999,
            bytes: &[],
            original_len: u32::MAX,
        },
    );
    let packet = CaptureReader::new(Cursor::new(be))?
        .next_packet()?
        .ok_or("missing packet")?;
    assert_eq!(
        (packet.bytes(), packet.metadata().original_len()),
        (&[][..], u32::MAX)
    );
    assert_eq!(
        packet
            .metadata()
            .timestamp()
            .map(|t| (t.ticks(), t.resolution())),
        Some((
            u64::from(u32::MAX) * 1_000_000_000 + 999_999_999,
            TimestampResolution::NANOSECOND
        ))
    );
    Ok(())
}

#[test]
fn accepts_endian_variants_timestamp_units() -> TestResult {
    for (order, nanoseconds, expected) in [
        (LE, false, 7_000_u64),
        (BE, false, 7_000),
        (LE, true, 7),
        (BE, true, 7),
    ] {
        let capture = one_packet(
            CaptureConfig {
                order,
                nanoseconds,
                snaplen: 64,
                network: 1,
            },
            PacketConfig {
                seconds: 1,
                fraction: 7,
                bytes: &[0xaa],
                original_len: 1,
            },
        );
        let packet = CaptureReader::new(Cursor::new(capture))?
            .next_packet()?
            .ok_or("missing packet")?;
        let ts = packet.metadata().timestamp().ok_or("missing timestamp")?;
        let nanos = if ts.resolution() == TimestampResolution::MICROSECOND {
            (ts.ticks() % 1_000_000) * 1_000
        } else if ts.resolution() == TimestampResolution::NANOSECOND {
            ts.ticks() % 1_000_000_000
        } else {
            return Err("unexpected timestamp resolution".into());
        };
        assert_eq!(nanos, expected);
    }
    Ok(())
}
