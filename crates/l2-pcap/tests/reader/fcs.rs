use super::common::{
    ByteOrder, CaptureConfig, PacketConfig, global_header, one_packet, record_header,
};
use l2_pcap::{CaptureReader, Error, FcsStatus, LinkType};
use std::io::Cursor;

#[test]
fn declared_fcs_lengths() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = [0x5a; 32];
    for order in [ByteOrder::Little, ByteOrder::Big] {
        for nanoseconds in [false, true] {
            for words in 0_u8..=15 {
                for link in [1_u16, 0xbeef] {
                    // The top nibble counts two-byte words when the P bit is set
                    let network = u32::from(link) | 0x0400_0000 | (u32::from(words) << 28);
                    let capture = one_packet(
                        CaptureConfig {
                            order,
                            nanoseconds,
                            snaplen: 64,
                            network,
                        },
                        PacketConfig {
                            seconds: 1,
                            fraction: 0,
                            bytes: &bytes,
                            original_len: 32,
                        },
                    );
                    let mut reader = CaptureReader::new(Cursor::new(capture))?;
                    assert_eq!(reader.link_type(), LinkType::from_raw(link));
                    let packet = reader.next_packet()?.ok_or("missing packet")?;
                    let expected = if words == 0 {
                        FcsStatus::Absent
                    } else {
                        FcsStatus::present(words * 2)?
                    };
                    assert_eq!(packet.metadata().fcs(), expected, "network {network:#010x}");
                    assert_eq!(packet.metadata().link_type(), LinkType::from_raw(link));
                    assert_eq!(packet.bytes(), bytes);
                    assert!(!packet.is_truncated());
                    assert!(reader.next_packet()?.is_none());
                }
            }
        }
    }
    Ok(())
}

#[test]
fn missing_fcs_length_is_unknown() -> Result<(), Box<dyn std::error::Error>> {
    for order in [ByteOrder::Little, ByteOrder::Big] {
        for words in 0_u32..=15 {
            // The length nibble has no meaning when the P bit is clear
            let capture = one_packet(
                CaptureConfig {
                    order,
                    nanoseconds: false,
                    snaplen: 64,
                    network: 1 | (words << 28),
                },
                PacketConfig {
                    seconds: 0,
                    fraction: 0,
                    bytes: &[1, 2, 3, 4],
                    original_len: 4,
                },
            );
            let mut reader = CaptureReader::new(Cursor::new(capture))?;
            assert_eq!(
                reader
                    .next_packet()?
                    .ok_or("missing packet")?
                    .metadata()
                    .fcs(),
                FcsStatus::Unknown,
                "length nibble {words}"
            );
        }
    }
    Ok(())
}

#[test]
fn truncated_packet_keeps_declaration() -> Result<(), Box<dyn std::error::Error>> {
    let bytes: Vec<u8> = (0..32).collect();
    for order in [ByteOrder::Little, ByteOrder::Big] {
        let mut capture = global_header(order, false, 64, 0x2400_0001);
        for captured in [0_u32, 4, 30, 32] {
            capture.extend_from_slice(&record_header(order, 0, 0, captured, 32));
            capture.extend_from_slice(
                bytes
                    .get(..usize::try_from(captured)?)
                    .ok_or("fixture length")?,
            );
        }

        let mut reader = CaptureReader::new(Cursor::new(capture))?;
        for captured in [0_usize, 4, 30, 32] {
            let packet = reader.next_packet()?.ok_or("missing packet")?;
            assert_eq!(packet.metadata().fcs(), FcsStatus::present(4)?);
            assert_eq!(
                packet.bytes(),
                bytes.get(..captured).ok_or("fixture length")?
            );
            assert_eq!(packet.is_truncated(), captured < bytes.len());
        }
        assert!(reader.next_packet()?.is_none());
    }
    Ok(())
}

#[test]
fn invalid_fcs_bits() {
    for order in [ByteOrder::Little, ByteOrder::Big] {
        // Reserved bits are invalid with or without a declared FCS length
        for bit in (16..=25).chain([27]) {
            for fcs in [0, 0x2400_0000, 0xf000_0000] {
                let network = 1 | (1_u32 << bit) | fcs;
                let capture = global_header(order, false, 64, network);
                assert!(
                    matches!(
                        CaptureReader::new(Cursor::new(capture)),
                        Err(Error::UnsupportedLinkMetadata { value }) if value == network
                    ),
                    "network {network:#010x}"
                );
            }
        }
    }
}
