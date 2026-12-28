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

#[test]
fn borrowed_packets_reuse_storage_without_stale_bytes() -> Result<(), Box<dyn std::error::Error>> {
    use crate::{common::pcapng as ng, reader::common as classic, support::Fragmented};
    let mut pcap = classic::le_packet(65_535, 1, &[5; 512], 512);
    for (size, original, byte) in [(3, 7, 6), (0, 0, 0), (65_535, 65_535, 9), (1, 1, 7)] {
        pcap.extend(classic::record_header(classic::LE, 1, 0, size, original));
        pcap.extend(std::iter::repeat_n(byte, usize::try_from(size)?));
    }
    let order = ng::BE;
    let pcapng = ng::concat(&[
        ng::shb_idb(order, 65_535, &[]),
        ng::enhanced_packet(order, 0, 1, &[5; 512], 512, &[]),
        ng::packet_block(order, 0, 3, 9, &[6; 3], 7, &[]),
        ng::simple_packet(order, &[], 0),
        ng::simple_packet(order, &vec![9; 65_535], 65_535),
        ng::enhanced_packet(order, 0, 5, &[7], 1, &[]),
        ng::statistics(order, 0, &[(5, &order.u64(13))]),
    ]);
    for (data, drops) in [(pcap, None), (pcapng, Some(13))] {
        let mut reader = CaptureSource::new(Fragmented {
            inner: data.as_slice(),
            limit: 7,
        })?;
        let first = reader.next_packet_ref()?.ok_or("first packet")?;
        assert_eq!(first.bytes(), &[5; 512]);
        let storage = first.bytes().as_ptr();
        let short = reader.next_packet_ref()?.ok_or("short packet")?;
        assert_eq!(short.bytes().as_ptr(), storage);
        assert_eq!(short.bytes(), &[6; 3]);
        assert!(short.is_truncated());
        assert_eq!(short.metadata().original_len(), 7);
        assert_eq!(
            reader
                .next_packet_ref()?
                .ok_or("empty packet")?
                .captured_len(),
            0
        );
        let large = reader.next_packet_ref()?.ok_or("large packet")?;
        assert_eq!(large.captured_len(), 65_535);
        assert!(large.bytes().iter().all(|&byte| byte == 9));
        assert_eq!(reader.next_packet()?.ok_or("owned packet")?.bytes(), &[7]);
        assert!(reader.next_packet_ref()?.is_none());
        assert_eq!(
            reader
                .collection_summary()
                .interface_statistics_interface_dropped,
            drops
        );
    }
    Ok(())
}

#[test]
fn partial_read_ends_borrowed_and_owned_iteration() -> Result<(), Box<dyn std::error::Error>> {
    use crate::{common::pcapng as ng, reader::common as classic};
    let mut pcap = classic::le_packet(64, 1, &[1; 16], 16);
    pcap.extend(classic::record_header(classic::LE, 1, 0, 5, 5));
    pcap.push(2);
    let mut pcapng = ng::concat(&[
        ng::shb_idb(ng::LE, 64, &[]),
        ng::simple_packet(ng::LE, &[1; 16], 16),
        ng::enhanced_packet(ng::LE, 0, 2, &[2; 5], 5, &[]),
    ]);
    pcapng.pop();
    for data in [pcap, pcapng] {
        let mut reader = CaptureSource::new(data.as_slice())?;
        assert!(reader.next_packet_ref()?.is_some());
        assert!(matches!(
            reader.next_packet_ref(),
            Err(l2_pcap::Error::UnexpectedEof { .. })
        ));
        assert!(matches!(
            reader.next_packet(),
            Err(l2_pcap::Error::ReaderTerminated)
        ));
    }
    Ok(())
}

#[test]
fn detection_counts_prefix_once_against_byte_limit() -> Result<(), Box<dyn std::error::Error>> {
    use crate::{common::pcapng as ng, reader::common as classic, support::Fragmented};
    use l2_pcap::{CaptureLimits, Error};

    let pcap = classic::le_packet(64, 1, &[7; 16], 16);
    let pcapng = ng::concat(&[
        ng::shb_idb(ng::BE, 64, &[]),
        ng::simple_packet(ng::BE, &[7; 16], 16),
    ]);
    for data in [pcap, pcapng] {
        let length = u64::try_from(data.len())?;
        let mut exact = CaptureSource::with_limits(
            Fragmented {
                inner: data.as_slice(),
                limit: 1,
            },
            CaptureLimits::new(length, 1)?,
        )?;
        assert_eq!(
            exact.next_packet_ref()?.ok_or("missing frame")?.bytes(),
            &[7; 16]
        );
        assert!(exact.next_packet_ref()?.is_none());

        let mut short =
            CaptureSource::with_limits(data.as_slice(), CaptureLimits::new(length - 1, 1)?)?;
        assert!(matches!(
            short.next_packet_ref(),
            Err(Error::InputLimitExceeded { .. })
        ));
    }
    Ok(())
}
