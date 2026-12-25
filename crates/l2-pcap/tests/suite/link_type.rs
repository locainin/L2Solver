use crate::common::pcapng::{
    LE, TestResult, concat, enhanced_packet_without_options, interface_with_link, section_header,
};
use crate::reader::common as pcap_fixture;
use l2_capture::{
    CaptureMetadata, CaptureTimestamp, CapturedFrame, Direction, FcsStatus, InterfaceId, LinkType,
};
use l2_pcap::{
    CaptureReader, InterfaceConfig, PcapNgReader, PcapNgWriter, TimestampResolution,
    TimestampSource, WriterError,
};
use std::io::Cursor;

const IFACE: InterfaceId = InterfaceId {
    section: 0,
    index: 0,
};

fn frame(link_type: LinkType) -> TestResult<CapturedFrame> {
    let ts = CaptureTimestamp::new(
        1,
        TimestampResolution::MICROSECOND,
        0,
        TimestampSource::Unknown,
    );
    let meta = CaptureMetadata::new(
        IFACE,
        2,
        None,
        Some(ts),
        Direction::Unknown,
        None,
        FcsStatus::Unknown,
    )
    .with_link_type(link_type);
    Ok(CapturedFrame::new(vec![0xaa, 0xbb], meta)?)
}

#[test]
fn classic_maps_known_and_opaque_link_types() -> TestResult {
    let cases = [
        (1_u16, LinkType::Ethernet, &[0xaa, 0xbb][..], true),
        (105, LinkType::Ieee80211, &[0xaa, 0xbb], true),
        (127, LinkType::Ieee80211Radiotap, &[0xaa, 0xbb], true),
        (12, LinkType::Unknown(12), &[0x00, 0x45, 0x00, 0xff], false),
        (
            228,
            LinkType::Unknown(228),
            &[0x00, 0x45, 0x00, 0xff],
            false,
        ),
        (
            0x1234,
            LinkType::Unknown(0x1234),
            &[0x00, 0x45, 0x00, 0xff],
            false,
        ),
    ];
    for (raw, expected, payload, supported) in cases {
        let capture =
            pcap_fixture::le_packet(64, u32::from(raw), payload, u32::try_from(payload.len())?);
        let mut reader = CaptureReader::new(Cursor::new(capture))?;
        assert_eq!(reader.link_type(), expected);
        let frame = reader.next_packet()?.ok_or("missing frame")?;
        assert_eq!(
            (frame.bytes(), frame.metadata().link_type()),
            (payload, expected)
        );
        assert_eq!(frame.metadata().link_type().is_supported(), supported);
        assert!(reader.next_packet()?.is_none());
    }
    Ok(())
}

#[test]
fn interface_types_per_frame() -> TestResult {
    let entries = [
        (105_u16, LinkType::Ieee80211, [0x01, 0x02], true),
        (127, LinkType::Ieee80211Radiotap, [0x03, 0x04], true),
        (0x1234, LinkType::Unknown(0x1234), [0x05, 0x06], false),
    ];
    let mut blocks = vec![section_header(LE, -1)];
    for (idx, (raw, _, bytes, _)) in entries.iter().enumerate() {
        blocks.push(interface_with_link(LE, *raw, 64, &[]));
        blocks.push(enhanced_packet_without_options(
            LE,
            u32::try_from(idx)?,
            u64::try_from(idx + 1)?,
            bytes,
            2,
        ));
    }

    let mut reader = PcapNgReader::new(Cursor::new(concat(&blocks)))?;
    for (idx, (raw, expected, bytes, supported)) in entries.into_iter().enumerate() {
        let frame = reader.next_packet()?.ok_or("missing frame")?;
        assert_eq!(
            (frame.bytes(), frame.metadata().link_type()),
            (bytes.as_slice(), expected)
        );
        assert_eq!(frame.metadata().link_type().is_supported(), supported);
        let desc = reader
            .interface_descriptions()
            .get(idx)
            .ok_or("missing interface")?;
        assert_eq!((desc.link_type(), desc.link_type_raw()), (expected, raw));
    }
    Ok(())
}

#[test]
fn pcapng_writer_round_trips_type() -> TestResult {
    for link_type in [
        LinkType::Ethernet,
        LinkType::Ieee80211,
        LinkType::Ieee80211Radiotap,
        LinkType::Unknown(0x1234),
    ] {
        let mut writer = PcapNgWriter::new(Vec::new(), 1_048_576)?;
        let config =
            InterfaceConfig::new(64, TimestampResolution::MICROSECOND, 0, FcsStatus::Unknown)?
                .with_link_type(link_type);
        assert_eq!(config.link_type(), link_type);
        writer.add_interface_and_write_frame(IFACE, config, &frame(link_type)?)?;
        writer.finish()?;
        let mut reader = PcapNgReader::new(Cursor::new(writer.into_inner()))?;
        assert_eq!(
            reader
                .next_packet()?
                .ok_or("missing frame")?
                .metadata()
                .link_type(),
            link_type
        );
    }
    Ok(())
}

#[test]
fn frame_interface_type_mismatch() -> TestResult {
    let mut writer = PcapNgWriter::new(Vec::new(), 1_048_576)?;
    let cfg = InterfaceConfig::new_with_link_type(
        LinkType::Ethernet,
        64,
        TimestampResolution::MICROSECOND,
        0,
        FcsStatus::Unknown,
    )?;
    writer.add_interface(IFACE, cfg)?;
    assert!(matches!(
        writer.write_frame(&frame(LinkType::Ieee80211)?),
        Err(WriterError::LinkTypeConfigurationMismatch)
    ));
    Ok(())
}
