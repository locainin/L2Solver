use l2_pcap::{CaptureSource, CaptureTimestamp, TimestampResolution};
use std::io::{self, Cursor, Read};

struct InterruptAfterDetection {
    input: Cursor<Vec<u8>>,
    reads: u8,
    interrupted: bool,
}

impl Read for InterruptAfterDetection {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.reads == 1 && !self.interrupted {
            self.interrupted = true;
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        self.reads = self.reads.saturating_add(1);
        self.input.read(buffer)
    }
}

#[test]
fn replays_prefix_after_interrupted_read() -> Result<(), Box<dyn std::error::Error>> {
    // Little-endian microsecond Ethernet PCAP header followed by one 3-byte packet
    let capture = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 64, 0, 0, 0, 1, 0, 0, 0, 1, 0,
        0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 3, 0, 0, 0, 0xaa, 0xbb, 0xcc,
    ];
    let reader = InterruptAfterDetection {
        input: Cursor::new(capture),
        reads: 0,
        interrupted: false,
    };
    let mut source = CaptureSource::new(reader)?;
    let frame = source.next_packet()?.ok_or("missing replayed frame")?;
    assert_eq!(
        (frame.bytes(), frame.metadata().original_len()),
        (&[0xaa, 0xbb, 0xcc][..], 3)
    );
    assert_eq!(
        frame
            .metadata()
            .timestamp()
            .map(CaptureTimestamp::resolution),
        Some(TimestampResolution::MICROSECOND)
    );
    assert!(source.next_packet()?.is_none());
    Ok(())
}
