use super::common::pcapng::{BE, LE, TestResult, enhanced_packet, shb_idb};
use super::support::Fragmented;
use l2_capture::{CaptureLocator, InterfaceId, TimestampResolution};
use l2_pcap::{Error, PcapNgReader};

#[test]
fn fragmented_blocks() -> TestResult {
    for order in [LE, BE] {
        let mut capture = shb_idb(order, 64, &[]);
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
                inner: capture.as_slice(),
                limit,
            })?;
            let frame = reader.next_packet()?.ok_or("fragmented packet missing")?;
            assert_eq!(
                (frame.bytes(), frame.metadata().original_len()),
                (&[0xaa, 0xbb, 0xcc, 0xdd, 0xee][..], 9)
            );
            assert_eq!(
                frame.metadata().interface(),
                InterfaceId {
                    section: 0,
                    index: 0
                }
            );
            let ts = frame.metadata().timestamp().ok_or("timestamp missing")?;
            assert_eq!(
                (ts.ticks(), ts.resolution()),
                (0x0000_0001_0000_0002, TimestampResolution::MICROSECOND)
            );
            assert_eq!(
                frame.metadata().locator(),
                Some(CaptureLocator::PcapNg {
                    block_offset,
                    data_offset: block_offset + 28,
                    block_type: 6
                })
            );
            assert!(reader.next_packet()?.is_none());
        }
    }
    Ok(())
}

#[test]
fn truncated_block_body() -> TestResult {
    for order in [LE, BE] {
        let prefix = shb_idb(order, 64, &[]);
        let packet = enhanced_packet(order, 0, 1, &[0xaa, 0xbb, 0xcc], 3, &[]);
        let body_len = packet.len() - 8;
        for received in 0..body_len {
            let mut capture = prefix.clone();
            capture.extend_from_slice(packet.get(..8 + received).ok_or("packet prefix missing")?);
            let mut reader = PcapNgReader::new(Fragmented {
                inner: capture.as_slice(),
                limit: 3,
            })?;
            assert!(
                matches!(
                    reader.next_packet(),
                    Err(Error::UnexpectedEof { section: "PCAPNG block body", expected, received: actual })
                        if expected == body_len && actual == received
                ),
                "body received {received} of {body_len} bytes"
            );
            assert!(matches!(reader.next_packet(), Err(Error::ReaderTerminated)));
        }
    }
    Ok(())
}
