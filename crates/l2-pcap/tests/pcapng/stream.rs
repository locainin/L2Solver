use super::common::pcapng::{ByteOrder, enhanced_packet, interface, section_header};
use l2_capture::{CaptureLocator, InterfaceId, TimestampResolution};
use l2_pcap::{Error, PcapNgReader};
use std::io::{self, Read};

struct Fragmented<'a> {
    bytes: &'a [u8],
    limit: usize,
}

impl Read for Fragmented<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = buffer.len().min(self.limit);
        let destination = buffer
            .get_mut(..length)
            .ok_or_else(|| io::Error::other("invalid test read range"))?;
        self.bytes.read(destination)
    }
}

#[test]
fn fragmented_blocks() -> Result<(), Box<dyn std::error::Error>> {
    for order in [ByteOrder::Little, ByteOrder::Big] {
        let mut capture = section_header(order, -1);
        capture.extend_from_slice(&interface(order, 64, &[]));
        let block_offset = u64::try_from(capture.len())?;
        capture.extend_from_slice(&enhanced_packet(
            order,
            0,
            0x0000_0001_0000_0002,
            &[0xaa, 0xbb, 0xcc, 0xdd, 0xee],
            9,
            &[],
        ));

        for limit in [1, 3, 7, 15] {
            let mut reader = PcapNgReader::new(Fragmented {
                bytes: &capture,
                limit,
            })?;
            let frame = reader.next_packet()?.ok_or("fragmented packet missing")?;
            assert_eq!(frame.bytes(), &[0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
            assert_eq!(frame.metadata().original_len(), 9);
            assert_eq!(
                frame.metadata().interface(),
                InterfaceId {
                    section: 0,
                    index: 0
                }
            );
            let timestamp = frame.metadata().timestamp().ok_or("timestamp missing")?;
            assert_eq!(timestamp.ticks(), 0x0000_0001_0000_0002);
            assert_eq!(timestamp.resolution(), TimestampResolution::MICROSECOND);
            assert_eq!(
                frame.metadata().locator(),
                Some(CaptureLocator::PcapNg {
                    block_offset,
                    data_offset: block_offset + 28,
                    block_type: 6,
                })
            );
            assert!(reader.next_packet()?.is_none());
        }
    }
    Ok(())
}

#[test]
fn truncated_block_body() -> Result<(), Box<dyn std::error::Error>> {
    for order in [ByteOrder::Little, ByteOrder::Big] {
        let mut prefix = section_header(order, -1);
        prefix.extend_from_slice(&interface(order, 64, &[]));
        let packet = enhanced_packet(order, 0, 1, &[0xaa, 0xbb, 0xcc], 3, &[]);
        let body_length = packet.len() - 8;
        for received in 0..body_length {
            let mut capture = prefix.clone();
            capture.extend_from_slice(packet.get(..8 + received).ok_or("packet prefix missing")?);
            let mut reader = PcapNgReader::new(Fragmented {
                bytes: &capture,
                limit: 3,
            })?;
            assert!(
                matches!(reader.next_packet(), Err(Error::UnexpectedEof {
                    section: "PCAPNG block body",
                    expected,
                    received: actual,
                }) if expected == body_length && actual == received),
                "body received {received} of {body_length} bytes"
            );
            assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
        }
    }
    Ok(())
}
