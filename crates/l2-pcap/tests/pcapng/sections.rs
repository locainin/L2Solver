use super::common::pcapng::{
    BE, LE, TestResult, block, concat, enhanced_packet, interface, section_header,
    section_header_with_options,
};
use super::support::Fragmented;
use l2_capture::InterfaceId;
use l2_pcap::{CaptureLimits, CaptureSource, Error, PcapNgReader};
use std::io::Cursor;

fn assert_next_err_at_header_plus_8(header: &[u8], tail: &[u8], expected: &str) -> TestResult {
    let mut capture = header.to_owned();
    capture.extend_from_slice(tail);
    let mut cursor = Cursor::new(capture);
    {
        let mut reader = PcapNgReader::new(&mut cursor)?;
        let error = reader.next_packet().err().ok_or("expected section error")?;
        assert_eq!(error.to_string(), expected);
        assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
    }
    // Only the 8-byte block header is needed to reject the boundary violation
    assert_eq!(cursor.position(), u64::try_from(header.len())? + 8);
    Ok(())
}

#[test]
fn mixed_sections() -> TestResult {
    let mut capture = Vec::new();
    for (order, byte) in [(LE, 0xaa), (BE, 0xbb)] {
        let body = concat(&[
            interface(order, 64, &[]),
            enhanced_packet(order, 0, 1, &[byte], 1, &[]),
            block(order, 0x8000_0001, &[]),
        ]);
        // Options change the header size but do not count towards the section length
        capture.extend_from_slice(&section_header_with_options(
            order,
            i64::try_from(body.len())?,
            &[(99, &[1, 2, 3])],
        ));
        capture.extend_from_slice(&body);
    }
    capture.extend_from_slice(&concat(&[
        section_header(LE, 0),
        section_header(BE, -1),
        section_header(LE, 0),
    ]));

    for limit in [1, 3, 7, 64] {
        let mut reader = PcapNgReader::new(Fragmented {
            inner: capture.as_slice(),
            limit,
        })?;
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
fn empty_and_invalid_section_lengths() -> TestResult {
    for order in [LE, BE] {
        let mut reader = PcapNgReader::new(Cursor::new(section_header(order, 0)))?;
        assert!(reader.next_packet()?.is_none());
        for length in [i64::MIN, -4, -2, 1, 2, 3, 5, i64::MAX] {
            assert!(
                matches!(
                    PcapNgReader::new(Cursor::new(section_header(order, length))),
                    Err(Error::InvalidSectionLength { length: actual }) if actual == length
                ),
                "section length {length}"
            );
        }
    }
    Ok(())
}

#[test]
fn truncated_sections_and_blocks() -> TestResult {
    for remaining in [4_i64, 8, 12, 32, i64::MAX - 3] {
        let mut reader = PcapNgReader::new(Cursor::new(section_header(LE, remaining)))?;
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

    for order in [LE, BE] {
        let idb = interface(order, 64, &[]);
        for received in 1..idb.len() {
            let mut capture = section_header(order, i64::try_from(idb.len())?);
            capture.extend_from_slice(idb.get(..received).ok_or("block prefix missing")?);
            let mut reader = PcapNgReader::new(Fragmented {
                inner: capture.as_slice(),
                limit: 3,
            })?;
            assert!(
                matches!(reader.next_packet(), Err(Error::UnexpectedEof { .. })),
                "received {received} of {} block bytes",
                idb.len()
            );
            assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
        }
    }

    let body = concat(&[
        interface(LE, 64, &[]),
        enhanced_packet(LE, 0, 1, &[0xaa], 1, &[]),
    ]);
    let capture = concat(&[section_header(LE, i64::try_from(body.len())? + 12), body]);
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
fn section_boundary_violations_stop_at_block_header() -> TestResult {
    for (order, other) in [(LE, BE), (BE, LE)] {
        assert_next_err_at_header_plus_8(
            &section_header(order, 12),
            &block(order, 0x8000_0001, &[1, 2, 3, 4]),
            "PCAPNG block 0x80000001 length 16 exceeds remaining section length 12",
        )?;
        assert_next_err_at_header_plus_8(
            &section_header(order, 16),
            &section_header(other, 0),
            "PCAPNG section ended with 16 bytes remaining",
        )?;
        assert_next_err_at_header_plus_8(
            &section_header(order, 0),
            &block(order, 0x8000_0001, &[]),
            "PCAPNG section header required at section boundary",
        )?;
    }
    Ok(())
}

#[test]
fn mixed_endian_errors() -> TestResult {
    for (current, wrong) in [(LE, BE), (BE, LE)] {
        let wrong_body = concat(&[section_header(current, 24), interface(wrong, 64, &[])]);
        let mut reader = PcapNgReader::new(Cursor::new(wrong_body))?;
        assert!(reader.next_packet().is_err());
        assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));

        let mut next = section_header(current, 0);
        next.get_mut(8..12)
            .ok_or("magic range missing")?
            .copy_from_slice(&wrong.u32(0x1a2b_3c4d));
        let mut reader =
            PcapNgReader::new(Cursor::new(concat(&[section_header(current, 0), next])))?;
        assert!(reader.next_packet().is_err());
        assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
    }
    Ok(())
}

#[test]
fn finite_input_limits() -> TestResult {
    let body = concat(&[
        interface(LE, 64, &[]),
        enhanced_packet(LE, 0, 0, &[0xaa], 1, &[]),
    ]);
    let capture = concat(&[section_header(LE, i64::try_from(body.len())?), body]);
    let length = u64::try_from(capture.len())?;

    let mut exact =
        PcapNgReader::with_limits(Cursor::new(capture.clone()), CaptureLimits::new(length, 1)?)?;
    assert!(exact.next_packet()?.is_some());
    assert!(exact.next_packet()?.is_none());

    let mut auto =
        CaptureSource::with_limits(Cursor::new(capture.clone()), CaptureLimits::new(length, 1)?)?;
    assert!(auto.next_packet()?.is_some());
    assert!(auto.next_packet()?.is_none());

    let mut short = PcapNgReader::with_limits(
        Cursor::new(capture.clone()),
        CaptureLimits::new(length - 1, 1)?,
    )?;
    assert!(matches!(
        short.next_packet(),
        Err(Error::InputLimitExceeded { .. })
    ));

    let mut no_rec =
        PcapNgReader::with_limits(Cursor::new(capture), CaptureLimits::new(length, 0)?)?;
    assert!(matches!(
        no_rec.next_packet(),
        Err(Error::RecordLimitExceeded { limit: 0 })
    ));
    Ok(())
}
