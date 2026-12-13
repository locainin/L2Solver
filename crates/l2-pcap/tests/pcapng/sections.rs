use super::common::pcapng::{
    ByteOrder, block, enhanced_packet, interface, section_header, section_header_with_options,
};
use super::support::Fragmented;
use l2_capture::InterfaceId;
use l2_pcap::{CaptureLimits, CaptureSource, Error, PcapNgReader};
use std::io::Cursor;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn mixed_sections() -> TestResult {
    let mut capture = Vec::new();
    for (order, byte) in [(ByteOrder::Little, 0xaa), (ByteOrder::Big, 0xbb)] {
        let mut body = interface(order, 64, &[]);
        body.extend_from_slice(&enhanced_packet(order, 0, 1, &[byte], 1, &[]));
        body.extend_from_slice(&block(order, 0x8000_0001, &[]));
        // Options change the header size but do not count towards the section length
        capture.extend_from_slice(&section_header_with_options(
            order,
            i64::try_from(body.len())?,
            &[(99, &[1, 2, 3])],
        ));
        capture.extend_from_slice(&body);
    }
    capture.extend_from_slice(&section_header(ByteOrder::Little, 0));
    capture.extend_from_slice(&section_header(ByteOrder::Big, -1));
    capture.extend_from_slice(&section_header(ByteOrder::Little, 0));

    for limit in [1, 3, 7, 64] {
        let source = Fragmented {
            inner: capture.as_slice(),
            limit,
        };
        let mut reader = PcapNgReader::new(source)?;
        for (section, byte) in [(0, 0xaa), (1, 0xbb)] {
            let frame = reader.next_packet()?.ok_or("missing packet")?;
            assert_eq!(frame.bytes(), &[byte]);
            assert_eq!(
                frame.metadata().interface(),
                InterfaceId { section, index: 0 }
            );
        }
        assert!(reader.next_packet()?.is_none());
        assert_eq!(reader.interface_descriptions(), []);
        assert!(reader.next_packet()?.is_none());
    }
    Ok(())
}

#[test]
fn empty_sections() -> TestResult {
    for order in [ByteOrder::Little, ByteOrder::Big] {
        let mut reader = PcapNgReader::new(Cursor::new(section_header(order, 0)))?;
        assert!(reader.next_packet()?.is_none());
    }
    Ok(())
}

#[test]
fn invalid_lengths() {
    for order in [ByteOrder::Little, ByteOrder::Big] {
        for length in [i64::MIN, -4, -2, 1, 2, 3, 5, i64::MAX] {
            let result = PcapNgReader::new(Cursor::new(section_header(order, length)));
            assert!(
                matches!(result, Err(Error::InvalidSectionLength { length: actual }) if actual == length),
                "section length {length}"
            );
        }
    }
}

#[test]
fn truncated_section() -> TestResult {
    for remaining in [4_i64, 8, 12, 32, i64::MAX - 3] {
        let capture = section_header(ByteOrder::Little, remaining);
        let mut reader = PcapNgReader::new(Cursor::new(capture))?;
        let error = reader
            .next_packet()
            .err()
            .ok_or("truncated section accepted")?;
        assert_eq!(
            error.to_string(),
            format!("PCAPNG section ended with {remaining} bytes remaining")
        );
        assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
    }
    Ok(())
}

#[test]
fn truncated_block() -> TestResult {
    for order in [ByteOrder::Little, ByteOrder::Big] {
        let block = interface(order, 64, &[]);
        for received in 1..block.len() {
            let mut capture = section_header(order, i64::try_from(block.len())?);
            capture.extend_from_slice(block.get(..received).ok_or("block prefix missing")?);
            let mut reader = PcapNgReader::new(Fragmented {
                inner: capture.as_slice(),
                limit: 3,
            })?;
            assert!(
                matches!(reader.next_packet(), Err(Error::UnexpectedEof { .. })),
                "received {received} of {} block bytes",
                block.len()
            );
            assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
        }
    }
    Ok(())
}

#[test]
fn truncated_after_packet() -> TestResult {
    let order = ByteOrder::Little;
    let mut body = interface(order, 64, &[]);
    body.extend_from_slice(&enhanced_packet(order, 0, 1, &[0xaa], 1, &[]));
    let mut capture = section_header(order, i64::try_from(body.len())? + 12);
    capture.extend_from_slice(&body);

    let mut reader = PcapNgReader::new(Cursor::new(capture))?;
    assert_eq!(
        reader.next_packet()?.ok_or("packet missing")?.bytes(),
        &[0xaa]
    );
    let error = reader
        .next_packet()
        .err()
        .ok_or("truncated section accepted")?;
    assert_eq!(
        error.to_string(),
        "PCAPNG section ended with 12 bytes remaining"
    );
    assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
    Ok(())
}

#[test]
fn block_overrun() -> TestResult {
    for order in [ByteOrder::Little, ByteOrder::Big] {
        let header = section_header(order, 12);
        let mut capture = header.clone();
        capture.extend_from_slice(&block(order, 0x8000_0001, &[1, 2, 3, 4]));
        let mut cursor = Cursor::new(capture);
        {
            let mut reader = PcapNgReader::new(&mut cursor)?;
            let error = reader.next_packet().err().ok_or("block overrun accepted")?;
            assert_eq!(
                error.to_string(),
                "PCAPNG block 0x80000001 length 16 exceeds remaining section length 12"
            );
            assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
        }
        // Only the block header is needed to reject the overrun
        assert_eq!(cursor.position(), u64::try_from(header.len())? + 8);
    }
    Ok(())
}

#[test]
fn early_header() -> TestResult {
    for (current, next) in [
        (ByteOrder::Little, ByteOrder::Big),
        (ByteOrder::Big, ByteOrder::Little),
    ] {
        let header = section_header(current, 16);
        let mut capture = header.clone();
        capture.extend_from_slice(&section_header(next, 0));
        let mut cursor = Cursor::new(capture);
        {
            let mut reader = PcapNgReader::new(&mut cursor)?;
            let error = reader.next_packet().err().ok_or("early header accepted")?;
            assert_eq!(
                error.to_string(),
                "PCAPNG section ended with 16 bytes remaining"
            );
            assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
        }
        // Recognizing the next header needs no new byte-order magic or body
        assert_eq!(cursor.position(), u64::try_from(header.len())? + 8);
    }
    Ok(())
}

#[test]
fn block_after_boundary() -> TestResult {
    for order in [ByteOrder::Little, ByteOrder::Big] {
        let header = section_header(order, 0);
        let mut capture = header.clone();
        capture.extend_from_slice(&block(order, 0x8000_0001, &[]));
        let mut cursor = Cursor::new(capture);
        {
            let mut reader = PcapNgReader::new(&mut cursor)?;
            let error = reader.next_packet().err().ok_or("extra block accepted")?;
            assert_eq!(
                error.to_string(),
                "PCAPNG section header required at section boundary"
            );
            assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
        }
        assert_eq!(cursor.position(), u64::try_from(header.len())? + 8);
    }
    Ok(())
}

#[test]
fn mixed_endian_errors() -> TestResult {
    for (current, wrong) in [
        (ByteOrder::Little, ByteOrder::Big),
        (ByteOrder::Big, ByteOrder::Little),
    ] {
        let mut capture = section_header(current, 24);
        capture.extend_from_slice(&interface(wrong, 64, &[]));
        let mut reader = PcapNgReader::new(Cursor::new(capture))?;
        assert!(reader.next_packet().is_err());
        assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));

        let mut capture = section_header(current, 0);
        let mut next = section_header(current, 0);
        let wrong_magic = match wrong {
            ByteOrder::Little => 0x1a2b_3c4d_u32.to_le_bytes(),
            ByteOrder::Big => 0x1a2b_3c4d_u32.to_be_bytes(),
        };
        next.get_mut(8..12)
            .ok_or("magic range missing")?
            .copy_from_slice(&wrong_magic);
        capture.extend_from_slice(&next);
        let mut reader = PcapNgReader::new(Cursor::new(capture))?;
        assert!(reader.next_packet().is_err());
        assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
    }
    Ok(())
}

#[test]
fn finite_input_limits() -> TestResult {
    let order = ByteOrder::Little;
    let mut body = interface(order, 64, &[]);
    body.extend_from_slice(&enhanced_packet(order, 0, 0, &[0xaa], 1, &[]));
    let mut capture = section_header(order, i64::try_from(body.len())?);
    capture.extend_from_slice(&body);
    let length = u64::try_from(capture.len())?;

    let mut exact =
        PcapNgReader::with_limits(Cursor::new(capture.clone()), CaptureLimits::new(length, 1)?)?;
    assert!(exact.next_packet()?.is_some());
    assert!(exact.next_packet()?.is_none());

    let mut autodetected =
        CaptureSource::with_limits(Cursor::new(capture.clone()), CaptureLimits::new(length, 1)?)?;
    assert!(autodetected.next_packet()?.is_some());
    assert!(autodetected.next_packet()?.is_none());

    let mut short = PcapNgReader::with_limits(
        Cursor::new(capture.clone()),
        CaptureLimits::new(length - 1, 1)?,
    )?;
    assert!(matches!(
        short.next_packet(),
        Err(Error::InputLimitExceeded { .. })
    ));

    let mut no_records =
        PcapNgReader::with_limits(Cursor::new(capture), CaptureLimits::new(length, 0)?)?;
    assert!(matches!(
        no_records.next_packet(),
        Err(Error::RecordLimitExceeded { limit: 0 })
    ));
    Ok(())
}
