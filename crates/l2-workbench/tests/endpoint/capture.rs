//! Check exact source ranges when indexing captured packets

use super::support::TestResult;
use l2_capture::{
    CaptureMetadata, CaptureTimestamp, CapturedFrame, Direction, FcsStatus, TimestampResolution,
    TimestampSource,
};
use l2_pcap::{InterfaceConfig, PcapNgWriter};

#[test]
fn pcapng_packet_source_range() -> TestResult {
    let orig = super::client_tcp(101, 0x18, b"HELLO")?;
    let iface = orig.metadata().interface();
    let res = TimestampResolution::MICROSECOND;
    let ts = CaptureTimestamp::new(1, res, 0, TimestampSource::CaptureFile);
    let len = u32::try_from(orig.bytes().len())?;
    let meta = CaptureMetadata::new(
        iface,
        len,
        None,
        Some(ts),
        Direction::Unknown,
        None,
        FcsStatus::Unknown,
    );
    let frame = CapturedFrame::new(orig.bytes().to_vec(), meta)?;
    let cfg = InterfaceConfig::new(65_535, res, 0, FcsStatus::Unknown)?;
    let mut writer = PcapNgWriter::new(Vec::new(), 1_048_576)?;
    writer.add_interface_and_write_frame(iface, cfg, &frame)?;
    writer.finish()?;
    let capture = writer.into_inner();

    // The recorded offset must identify the actual frame within the source bytes
    let (case, _) = super::index_pcapng_packets(&capture)?;
    let node = case.nodes().first().ok_or("packet node missing")?;
    let range = node.ranges.first().ok_or("packet source range missing")?;
    let start = usize::try_from(range.offset)?;
    let end = start
        .checked_add(usize::try_from(range.length)?)
        .ok_or("range overflow")?;
    assert_eq!(range.packet, Some(1));
    assert_eq!(range.source, format!("sha256:{}", super::sha256(&capture)));
    assert_eq!(capture.get(start..end), Some(frame.bytes()));
    Ok(())
}
