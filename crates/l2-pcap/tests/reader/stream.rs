use super::{
    captures,
    common::{LE, TestResult, global_header, le_packet, record_header},
    support::Fragmented,
};
use l2_pcap::{CaptureReader, Error};
use std::io::{self, Cursor, Read};

#[test]
fn interrupted_and_terminal_reads() -> TestResult {
    struct InterruptOnce<R> {
        inner: R,
        interrupted: bool,
    }
    impl<R: Read> Read for InterruptOnce<R> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            self.inner.read(buffer)
        }
    }
    struct AlwaysInterrupted;
    impl Read for AlwaysInterrupted {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::Interrupted))
        }
    }

    let source = InterruptOnce {
        inner: Cursor::new(le_packet(64, 1, &[0xaa], 1)),
        interrupted: false,
    };
    let mut reader = CaptureReader::new(source)?;
    assert_eq!(
        reader.next_packet()?.ok_or("missing packet")?.bytes(),
        [0xaa]
    );

    assert!(matches!(
        CaptureReader::new(AlwaysInterrupted),
        Err(Error::InterruptedLimitExceeded { .. })
    ));

    let mut truncated = global_header(LE, false, 64, 1);
    truncated.extend_from_slice(&record_header(LE, 1, 0, 2, 2));
    truncated.push(0xaa);
    let mut reader = CaptureReader::new(Cursor::new(truncated))?;
    assert!(matches!(
        reader.next_packet(),
        Err(Error::UnexpectedEof { .. })
    ));
    assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
    Ok(())
}

#[test]
fn fragmented_payload_reports_exact_truncation() -> TestResult {
    let mut bytes = le_packet(64, 1, &[0xaa; 17], 17);
    bytes.truncate(bytes.len() - 2);
    let mut reader = CaptureReader::new(Fragmented {
        inner: bytes.as_slice(),
        limit: 3,
    })?;
    assert!(matches!(
        reader.next_packet(),
        Err(Error::UnexpectedEof {
            section: "packet payload",
            expected: 17,
            received: 15
        })
    ));
    assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
    Ok(())
}

#[test]
fn fragmented_reads_reassemble_records() -> TestResult {
    let capture = captures::LLDP;
    for limit in 1..16 {
        let mut reader = CaptureReader::new(Fragmented {
            inner: capture,
            limit,
        })?;
        let packet = reader.next_packet()?.ok_or("fragmented packet missing")?;
        assert_eq!(
            packet.bytes(),
            capture.get(40..).ok_or("fixture payload missing")?
        );
        assert_eq!(
            packet
                .metadata()
                .timestamp()
                .map(l2_pcap::CaptureTimestamp::ticks),
            Some(1_000_000)
        );
        assert_eq!(packet.metadata().original_len(), 41);
        assert!(reader.next_packet()?.is_none());
    }
    Ok(())
}

#[test]
fn interruptions_reset_after_each_successful_read() -> TestResult {
    use l2_pcap::MAX_CONSECUTIVE_INTERRUPTS;

    struct Bursts<'a> {
        bytes: &'a [u8],
        remaining: u32,
    }
    impl Read for Bursts<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.remaining > 0 {
                self.remaining -= 1;
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.remaining = MAX_CONSECUTIVE_INTERRUPTS - 1;
            self.bytes.read(buffer)
        }
    }

    let bytes = le_packet(64, 1, &[9], 1);
    let mut reader = CaptureReader::new(Bursts {
        bytes: &bytes,
        remaining: MAX_CONSECUTIVE_INTERRUPTS - 1,
    })?;
    assert_eq!(reader.next_packet()?.ok_or("missing frame")?.bytes(), &[9]);
    assert!(reader.next_packet()?.is_none());
    assert!(matches!(
        CaptureReader::new(Bursts {
            bytes: &bytes,
            remaining: MAX_CONSECUTIVE_INTERRUPTS
        }),
        Err(Error::InterruptedLimitExceeded { .. })
    ));
    Ok(())
}
