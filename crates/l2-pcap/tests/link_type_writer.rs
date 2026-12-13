use l2_capture::{
    CaptureMetadata, CaptureTimestamp, CapturedFrame, Direction, FcsStatus, InterfaceId, LinkType,
};
use l2_pcap::{InterfaceConfig, PcapNgReader, PcapNgWriter, TimestampResolution, TimestampSource};
use std::io::Cursor;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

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
        Err(l2_pcap::WriterError::LinkTypeConfigurationMismatch)
    ));
    Ok(())
}
