use super::common::{LE, TestResult, global_header, le_packet, record_header};
use l2_pcap::{CaptureLimits, CaptureReader, Error, MAX_FRAME_LENGTH};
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
    let limit = 64_u32;
    let mut capture = global_header(LE, false, 64, 1);
    let header = record_header(LE, 1, 0, 0, 0);
    for _ in 0..=limit {
        capture.extend_from_slice(&header);
    }
    let limits = CaptureLimits::new(u64::try_from(capture.len())?, limit)?;
    let mut reader = CaptureReader::with_limits(Cursor::new(capture), limits)?;
    for _ in 0..limit {
        assert!(reader.next_packet()?.is_some());
    }
    assert!(matches!(
        reader.next_packet(),
        Err(Error::RecordLimitExceeded { limit: actual }) if actual == limit
    ));
    Ok(())
}

#[test]
fn input_budget_accepts_eof_and_rejects_excess() -> TestResult {
    let mut base = global_header(LE, false, 65_535, 1);
    for len in [128_u32, 256, 64] {
        base.extend_from_slice(&record_header(LE, 1, 0, len, len));
        base.extend(std::iter::repeat_n(0xab, usize::try_from(len)?));
    }
    let exact = u64::try_from(base.len())?;
    let limits = CaptureLimits::new(exact, 16)?;

    // Exact boundary ends cleanly at EOF
    let mut reader = CaptureReader::with_limits(Cursor::new(base.clone()), limits)?;
    for expected in [128_usize, 256, 64] {
        assert_eq!(
            reader.next_packet()?.ok_or("missing packet")?.bytes().len(),
            expected
        );
    }
    assert!(reader.next_packet()?.is_none());

    // One trailing byte past the exact budget fails on the next record header probe
    let mut trailing = base.clone();
    trailing.push(0);
    let mut reader = CaptureReader::with_limits(Cursor::new(trailing), limits)?;
    for _ in 0..3 {
        assert!(reader.next_packet()?.is_some());
    }
    assert!(matches!(
        reader.next_packet(),
        Err(Error::InputLimitExceeded { attempted, limit })
            if attempted == exact + 1 && limit == exact
    ));

    // One extra byte declared inside the final packet payload fails before allocating it
    let mut over_payload = global_header(LE, false, 65_535, 1);
    for len in [128_u32, 256, 65] {
        over_payload.extend_from_slice(&record_header(LE, 1, 0, len, len));
        over_payload.extend(std::iter::repeat_n(0xab, usize::try_from(len)?));
    }
    let mut reader = CaptureReader::with_limits(Cursor::new(over_payload), limits)?;
    for _ in 0..2 {
        assert!(reader.next_packet()?.is_some());
    }
    assert!(matches!(
        reader.next_packet(),
        Err(Error::InputLimitExceeded { attempted, limit })
            if attempted == exact + 1 && limit == exact
    ));
    assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
    Ok(())
}
