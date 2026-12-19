use super::common::{LE, TestResult, global_header, le_packet, record_header};
#[path = "../common/pcapng_records.rs"]
mod pcapng;
use l2_pcap::{
    ABSOLUTE_MAX_INPUT_BYTES, ABSOLUTE_MAX_RECORD_COUNT, CaptureLimits, CaptureReader,
    CaptureSource, Error, MAX_FRAME_LENGTH, MAX_INPUT_BYTES, MAX_RECORD_COUNT, PcapNgReader,
};
use pcapng::{
    ByteOrder as NgOrder, block, enhanced_packet_without_options, interface_without_options,
    section_header_without_options,
};
use std::io::Cursor;

#[test]
fn classic_large_budgets_read_small_records() -> TestResult {
    let frame = [0x55; 14];
    let capture = le_packet(64, 1, &frame, 14);
    let mut source = CaptureSource::with_limits(capture.as_slice(), CaptureLimits::STREAMING)?;
    assert_eq!(source.next_packet()?.ok_or("missing frame")?.bytes(), frame);
    assert!(source.next_packet()?.is_none());

    // Even the first EOF check may have a larger budget than a 32-bit address space
    let empty = global_header(LE, false, 64, 1);
    let mut source = CaptureSource::with_limits(empty.as_slice(), CaptureLimits::new(1 << 33, 1)?)?;
    assert!(source.next_packet()?.is_none());
    Ok(())
}

#[test]
fn partial_headers_distinguish_eof_from_budget_exhaustion() -> TestResult {
    for (mut bytes, section, expected) in [
        (global_header(LE, false, 64, 1), "record header", 16),
        (
            section_header_without_options(NgOrder::Little, -1),
            "PCAPNG block header",
            8,
        ),
    ] {
        bytes.push(1);
        let limit = u64::try_from(bytes.len())?;
        let limits = CaptureLimits::new(limit, 1)?;
        let mut source = CaptureSource::with_limits(bytes.as_slice(), limits)?;
        assert!(matches!(
            source.next_packet(),
            Err(Error::UnexpectedEof { section: name, expected: length, received: 1 })
                if name == section && length == expected
        ));

        bytes.push(2);
        let mut source = CaptureSource::with_limits(bytes.as_slice(), limits)?;
        assert!(matches!(
            source.next_packet(),
            Err(Error::InputLimitExceeded { attempted, limit: actual })
                if attempted == limit + 1 && actual == limit
        ));
    }
    Ok(())
}

#[test]
fn classic_input_and_record_limits() -> TestResult {
    let capture = le_packet(64, 1, &[1, 2, 3], 3);
    let len = u64::try_from(capture.len())?;
    let mut reader =
        CaptureReader::with_limits(Cursor::new(capture.clone()), CaptureLimits::new(len, 1)?)?;
    assert!(reader.next_packet()?.is_some());
    assert!(reader.next_packet()?.is_none());

    let mut short =
        CaptureReader::with_limits(Cursor::new(capture), CaptureLimits::new(len - 1, 1)?)?;
    assert!(matches!(
        short.next_packet(),
        Err(Error::InputLimitExceeded { attempted, limit }) if attempted == len && limit == len - 1
    ));

    let mut two_hdrs = global_header(LE, false, u32::MAX, 1);
    two_hdrs.extend_from_slice(&record_header(LE, 1, 0, 0, 0));
    two_hdrs.extend_from_slice(&record_header(LE, 1, 0, MAX_FRAME_LENGTH, MAX_FRAME_LENGTH));
    let mut reader = CaptureReader::with_limits(
        Cursor::new(two_hdrs.clone()),
        CaptureLimits::new(u64::try_from(two_hdrs.len())?, 1)?,
    )?;
    assert!(reader.next_packet()?.is_some());
    assert!(matches!(
        reader.next_packet(),
        Err(Error::RecordLimitExceeded { limit: 1 })
    ));
    Ok(())
}

#[test]
fn configured_limits_pcapng_boundaries() -> TestResult {
    let mut meta = section_header_without_options(NgOrder::Little, -1);
    meta.extend_from_slice(&interface_without_options(NgOrder::Little, u32::MAX));
    meta.extend_from_slice(&block(NgOrder::Little, 0x8000_0001, &[1, 2, 3, 4]));
    let len = u64::try_from(meta.len())?;
    let mut reader =
        PcapNgReader::with_limits(Cursor::new(meta.clone()), CaptureLimits::new(len, 0)?)?;
    assert!(reader.next_packet()?.is_none());
    assert_eq!(
        reader
            .interface_descriptions()
            .first()
            .ok_or("idb missing")?
            .snaplen,
        u32::MAX
    );

    let mut short = PcapNgReader::with_limits(Cursor::new(meta), CaptureLimits::new(len - 1, 0)?)?;
    assert!(matches!(
        short.next_packet(),
        Err(Error::InputLimitExceeded { attempted, limit }) if attempted == len && limit == len - 1
    ));

    for order in [NgOrder::Little, NgOrder::Big] {
        let mut capture = section_header_without_options(order, -1);
        capture.extend_from_slice(&interface_without_options(order, 64));
        capture.extend_from_slice(&enhanced_packet_without_options(order, 0, 1, &[0xaa], 1));
        let second = enhanced_packet_without_options(order, 0, 2, &[0xbb], 1);
        capture.extend_from_slice(second.get(..8).ok_or("packet block header missing")?);
        let mut reader = PcapNgReader::with_limits(
            Cursor::new(capture.clone()),
            CaptureLimits::new(u64::try_from(capture.len())?, 1)?,
        )?;
        assert!(reader.next_packet()?.is_some());
        assert!(matches!(
            reader.next_packet(),
            Err(Error::RecordLimitExceeded { limit: 1 })
        ));
    }
    Ok(())
}

#[test]
fn source_same_small_limits_formats() -> TestResult {
    let classic = le_packet(64, 1, &[1, 2, 3], 3);
    let mut src = CaptureSource::with_limits(
        Cursor::new(classic.clone()),
        CaptureLimits::new(u64::try_from(classic.len())?, 1)?,
    )?;
    assert!(src.next_packet()?.is_some());
    assert!(src.next_packet()?.is_none());

    let mut pcapng = section_header_without_options(NgOrder::Little, -1);
    pcapng.extend_from_slice(&interface_without_options(NgOrder::Little, 64));
    for byte in [0xaa, 0xbb] {
        pcapng.extend_from_slice(&enhanced_packet_without_options(
            NgOrder::Little,
            0,
            u64::from(byte),
            &[byte],
            1,
        ));
    }
    let mut src = CaptureSource::with_limits(
        Cursor::new(pcapng.clone()),
        CaptureLimits::new(u64::try_from(pcapng.len())?, 2)?,
    )?;
    assert!(src.next_packet()?.is_some());
    assert!(src.next_packet()?.is_some());
    assert!(src.next_packet()?.is_none());
    Ok(())
}

#[test]
fn limit_profiles_and_ceilings() -> TestResult {
    assert!(CaptureLimits::new(ABSOLUTE_MAX_INPUT_BYTES + 1, 0).is_err());
    let custom = CaptureLimits::new(10 * 1024 * 1024 * 1024, 100_000_000)?;
    assert!(CaptureLimits::STREAMING.max_input_bytes() >= custom.max_input_bytes());
    assert!(CaptureLimits::STREAMING.max_records() >= custom.max_records());
    assert_eq!(MAX_FRAME_LENGTH, 65_535);
    let defaults = CaptureLimits::default();
    assert_eq!(
        (defaults.max_input_bytes(), defaults.max_records()),
        (MAX_INPUT_BYTES, MAX_RECORD_COUNT)
    );
    assert_eq!(
        (
            CaptureLimits::STREAMING.max_input_bytes(),
            CaptureLimits::STREAMING.max_records()
        ),
        (ABSOLUTE_MAX_INPUT_BYTES, ABSOLUTE_MAX_RECORD_COUNT)
    );
    Ok(())
}
