use crate::common::pcapng::{
    BE, LE, TestResult, block, concat, enhanced_packet, interface_without_options,
    section_header_without_options,
};
use l2_pcap::{CaptureLimits, Error, MAX_CONSECUTIVE_NON_PACKET_BLOCKS, PcapNgReader};
use std::io::{self, Cursor, Read};

struct RepeatingBlockStream {
    prefix: Vec<u8>,
    block: Vec<u8>,
    offset: usize,
    emitted_prefix: bool,
}

impl RepeatingBlockStream {
    const fn new(prefix: Vec<u8>, block: Vec<u8>) -> Self {
        Self {
            prefix,
            block,
            offset: 0,
            emitted_prefix: false,
        }
    }
}

impl Read for RepeatingBlockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut written = 0;
        while written < buf.len() {
            let source = if self.emitted_prefix {
                &self.block
            } else {
                &self.prefix
            };
            let available = source.len().saturating_sub(self.offset);
            let count = available.min(buf.len() - written);
            let from = source
                .get(self.offset..self.offset + count)
                .ok_or_else(|| io::Error::other("source slice"))?;
            let to = buf
                .get_mut(written..written + count)
                .ok_or_else(|| io::Error::other("dest slice"))?;
            to.copy_from_slice(from);
            written += count;
            self.offset += count;
            if self.offset == source.len() {
                self.offset = 0;
                self.emitted_prefix = true;
            }
        }
        Ok(written)
    }
}

#[test]
fn accepts_exact_input_boundary() -> TestResult {
    let capture = concat(&[
        section_header_without_options(LE, -1),
        block(LE, 0x8000_0001, &[0x11; 256]),
        block(LE, 0x8000_0001, &[0x22; 128]),
    ]);
    let exact = u64::try_from(capture.len())?;
    let mut reader =
        PcapNgReader::with_limits(Cursor::new(capture.clone()), CaptureLimits::new(exact, 0)?)?;
    assert!(reader.next_packet()?.is_none());
    assert!(matches!(reader.next_packet(), Ok(None)));

    let mut excess = capture;
    excess.push(0);
    let mut reader = PcapNgReader::with_limits(Cursor::new(excess), CaptureLimits::new(exact, 0)?)?;
    assert!(matches!(
        reader.next_packet(),
        Err(Error::InputLimitExceeded { attempted, limit })
            if attempted == exact + 1 && limit == exact
    ));
    Ok(())
}

#[test]
fn bounds_consecutive_non_packet_blocks_under_streaming() -> TestResult {
    // Adversarial infinite unknown blocks must not spin indefinitely under STREAMING limits
    for repeated in [
        block(LE, 0x8000_0001, &[]),
        section_header_without_options(BE, -1),
    ] {
        let stream = RepeatingBlockStream::new(section_header_without_options(LE, -1), repeated);
        let mut reader = PcapNgReader::with_limits(stream, CaptureLimits::STREAMING)?;
        assert!(matches!(
            reader.next_packet(),
            Err(Error::NonPacketBlockLimitExceeded { limit })
                if limit == MAX_CONSECUTIVE_NON_PACKET_BLOCKS
        ));
        assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
    }

    // A packet resets the consecutive non-packet block counter for subsequent reads
    let unknown = block(LE, 0x8000_0001, &[]);
    let mut capture = section_header_without_options(LE, -1);
    capture.extend_from_slice(&interface_without_options(LE, 64));
    for _ in 0..MAX_CONSECUTIVE_NON_PACKET_BLOCKS.saturating_sub(1) {
        capture.extend_from_slice(&unknown);
    }
    capture.extend_from_slice(&enhanced_packet(LE, 0, 1, &[0xaa], 1, &[]));
    for _ in 0..MAX_CONSECUTIVE_NON_PACKET_BLOCKS {
        capture.extend_from_slice(&unknown);
    }
    capture.extend_from_slice(&enhanced_packet(LE, 0, 2, &[0xbb], 1, &[]));

    let mut reader = PcapNgReader::with_limits(Cursor::new(capture), CaptureLimits::STREAMING)?;
    assert_eq!(reader.next_packet()?.ok_or("first packet")?.bytes(), [0xaa]);
    assert_eq!(
        reader.next_packet()?.ok_or("second packet")?.bytes(),
        [0xbb]
    );
    assert!(reader.next_packet()?.is_none());
    Ok(())
}
