use super::common::{BoundaryCapture, LE, TestResult, global_header, le_packet, record_header};
use l2_pcap::{CaptureReader, Error, MAX_FRAME_LENGTH, MAX_INPUT_BYTES, MAX_RECORD_COUNT};
use std::io::Cursor;

#[test]
fn snaplen_and_length_boundaries() -> TestResult {
    assert!(CaptureReader::new(Cursor::new(global_header(LE, false, 0, 1))).is_err());

    for snaplen in [262_144, u32::MAX] {
        let mut reader = CaptureReader::new(Cursor::new(le_packet(snaplen, 1, &[1, 2, 3], 3)))?;
        assert_eq!(
            reader.next_packet()?.ok_or("missing packet")?.bytes(),
            [1, 2, 3]
        );
        assert!(reader.next_packet()?.is_none());
    }

    let over_len = MAX_FRAME_LENGTH + 1;
    let mut over = global_header(LE, false, u32::MAX, 1);
    over.extend_from_slice(&record_header(LE, 1, 0, over_len, over_len));
    let mut reader = CaptureReader::new(Cursor::new(over))?;
    assert!(matches!(
        reader.next_packet(),
        Err(Error::Frame(l2_capture::FrameError::FrameTooLong { length, max }))
            if length == usize::try_from(over_len)? && max == usize::try_from(MAX_FRAME_LENGTH)?
    ));

    let mut exceeds_snap = global_header(LE, false, 1, 1);
    exceeds_snap.extend_from_slice(&record_header(LE, 1, 0, 2, 2));
    assert!(
        CaptureReader::new(Cursor::new(exceeds_snap))?
            .next_packet()
            .is_err()
    );

    assert!(
        CaptureReader::new(Cursor::new(le_packet(64, 1, &[1, 2], 1)))?
            .next_packet()
            .is_err()
    );
    Ok(())
}

#[test]
fn record_count_limit_is_enforced() -> TestResult {
    let mut capture = global_header(LE, false, 64, 1);
    let header = record_header(LE, 1, 0, 0, 0);
    for _ in 0..=MAX_RECORD_COUNT {
        capture.extend_from_slice(&header);
    }
    let mut reader = CaptureReader::new(Cursor::new(capture))?;
    for _ in 0..MAX_RECORD_COUNT {
        assert!(reader.next_packet()?.is_some());
    }
    assert!(matches!(
        reader.next_packet(),
        Err(Error::RecordLimitExceeded { .. })
    ));
    Ok(())
}

#[test]
fn input_budget_accepts_eof_and_rejects_excess() -> TestResult {
    // The budget divides into 4095 maximum packets and one final 4071-byte packet
    for extra_byte in [false, true] {
        let mut reader = CaptureReader::new(BoundaryCapture::new(extra_byte))?;
        for record in 0..4_096 {
            let packet = reader.next_packet()?.ok_or("missing generated packet")?;
            let expected = if record == 4_095 {
                4_071
            } else {
                usize::try_from(MAX_FRAME_LENGTH)?
            };
            assert_eq!(packet.bytes().len(), expected);
        }
        if extra_byte {
            assert!(matches!(
                reader.next_packet(),
                Err(Error::InputLimitExceeded { attempted, limit })
                    if attempted == MAX_INPUT_BYTES + 1 && limit == MAX_INPUT_BYTES
            ));
        } else {
            assert!(reader.next_packet()?.is_none());
        }
    }

    let mut source = BoundaryCapture::new(true);
    // The extra byte belongs to the last declared payload instead of another record header
    source.final_captured += 1;
    let mut reader = CaptureReader::new(source)?;
    for _ in 0..4_095 {
        assert!(reader.next_packet()?.is_some());
    }
    assert!(matches!(
        reader.next_packet(),
        Err(Error::InputLimitExceeded { attempted, limit })
            if attempted == MAX_INPUT_BYTES + 1 && limit == MAX_INPUT_BYTES
    ));
    assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
    Ok(())
}
