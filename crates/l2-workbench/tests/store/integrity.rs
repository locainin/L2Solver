use super::{
    TestResult, capture, collect_flows, collect_relationships, dns, frames, ingest_frames, open_db,
    pcapng_single, sha256, source_pcap_path, temp_store, udp,
};
use l2_capture::{
    CaptureMetadata, CaptureTimestamp, CapturedFrame, Direction, FcsStatus, InterfaceId, LinkType,
    LinuxInterfaceIdentity, TimestampResolution, TimestampSource,
};
use l2_pcap::{InterfaceConfig, PcapNgWriter};
use l2_workbench::store::{Options, Store};
use std::{
    error::Error,
    io::{self, Cursor, Read},
    net::IpAddr,
    path::PathBuf,
};

struct MoveSourcesReader<R> {
    inner: R,
    source_directory: PathBuf,
    moved_directory: PathBuf,
    moved: bool,
}

impl<R: Read> Read for MoveSourcesReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if !self.moved {
            std::fs::rename(&self.source_directory, &self.moved_directory)?;
            std::fs::create_dir(&self.source_directory)?;
            self.moved = true;
        }
        self.inner.read(buffer)
    }
}

#[test]
fn flow_aggregation_and_dns_answer_range() -> TestResult {
    let (_tmp, mut store) = temp_store()?;
    let source = ingest_frames(
        &mut store,
        "flow-aggregate.pcap",
        &[
            frames::tcp(false, 10, 0x18, b"abc")?,
            frames::tcp(true, 20, 0x18, b"defg")?,
            frames::tcp(false, 13, 0x11, b"")?,
        ],
    )?;
    let flows = collect_flows(&store)?;
    assert_eq!(flows.len(), 1);
    let flow = flows.first().ok_or("flow missing")?;
    assert_eq!(flow.source_id, source.source_id);
    assert_eq!(
        (
            flow.first_packet,
            flow.last_packet,
            flow.packets,
            flow.payload_bytes
        ),
        (1, 3, 3, 7)
    );

    // DNS answer RDATA lies inside its indexed response packet bytes
    let (_t2, mut s2) = temp_store()?;
    let dns_src = ingest_frames(
        &mut s2,
        "dns-range.pcap",
        &[
            udp(false, &dns(false))?,
            udp(true, &dns(true))?,
            frames::tcp(false, 1, 0x18, b"")?,
        ],
    )?;
    let rels = collect_relationships(&s2, None)?;
    let rel = rels.first().ok_or("relationship missing")?;
    let packet = s2.packet(&dns_src.source_id, rel.response_packet)?;
    let frame = s2.frame(&dns_src.source_id, rel.response_packet)?;
    let relative = usize::try_from(
        rel.answer_range
            .offset
            .checked_sub(packet.range.offset)
            .ok_or("answer precedes response frame")?,
    )?;
    let end = relative
        .checked_add(usize::try_from(rel.answer_range.length)?)
        .ok_or("answer range overflow")?;
    let expected = match rel.answer_address {
        IpAddr::V4(addr) => addr.octets().to_vec(),
        IpAddr::V6(addr) => addr.octets().to_vec(),
    };
    assert_eq!(rel.answer_range.packet, Some(u64::from(packet.number)));
    assert_eq!(frame.bytes().get(relative..end), Some(expected.as_slice()));
    Ok(())
}

#[test]
fn indexed_pcapng_ranges_decoded_source() -> TestResult {
    let (_tmp, mut store) = temp_store()?;
    let bytes = frames::tcp(false, 1, 0x18, b"metadata")?.bytes().to_vec();
    let interface = InterfaceId {
        section: 0,
        index: 0,
    };
    let ts = CaptureTimestamp::new(
        123_456,
        TimestampResolution::binary(3)?,
        -2,
        TimestampSource::CaptureFile,
    );
    let identity = LinuxInterfaceIdentity::new(1, 2, 3, 4, 7)?;
    let fcs = FcsStatus::present(4)?;
    let orig_len = u32::try_from(bytes.len())?
        .checked_add(5)
        .ok_or("length overflow")?;
    let frame = CapturedFrame::new(
        bytes,
        CaptureMetadata::new(
            interface,
            orig_len,
            None,
            Some(ts),
            Direction::Outbound,
            None,
            fcs,
        )
        .with_link_type(LinkType::Ethernet)
        .with_linux_interface(identity),
    )?;
    let source = store.ingest("metadata.pcapng", Cursor::new(pcapng_single(&frame, None)?))?;
    let packet = store.packet(&source.source_id, 1)?;
    let indexed = store.frame(&source.source_id, 1)?;
    let meta = indexed.metadata();
    let data_offset = match meta.locator().ok_or("locator missing")? {
        l2_capture::CaptureLocator::ClassicPcap { data_offset, .. }
        | l2_capture::CaptureLocator::PcapNg { data_offset, .. } => data_offset,
    };
    assert_eq!(indexed.bytes(), frame.bytes());
    assert_eq!(
        (packet.range.offset, packet.range.length),
        (data_offset, u64::try_from(indexed.bytes().len())?)
    );
    assert_eq!(
        (
            meta.interface(),
            meta.link_type(),
            meta.direction(),
            meta.fcs(),
            meta.linux_interface(),
            meta.timestamp(),
            meta.original_len()
        ),
        (
            interface,
            LinkType::Ethernet,
            Direction::Outbound,
            fcs,
            Some(identity),
            Some(ts),
            orig_len
        )
    );
    store.verify_sources()?;
    Ok(())
}

#[test]
fn deep_verification_detects_tampered_counts_and_header_bytes() -> TestResult {
    // Extra flow row changes inventory flow count without matching listed flows
    let (tmp1, mut s1) = temp_store()?;
    ingest_frames(
        &mut s1,
        "one-flow.pcap",
        &[frames::tcp(false, 1, 0x18, b"payload")?],
    )?;
    open_db(tmp1.path())?.execute(
        "INSERT INTO flows(source,scope,protocol,a,ap,b,bp) SELECT source,scope,6,X'C0000201',40001,X'C0000202',9001 FROM flows LIMIT 1",
        [],
    )?;
    assert_eq!(s1.inventory()?.flows, 2);
    assert_eq!(collect_flows(&s1)?.len(), 1);
    assert!(s1.verify_sources().is_err());

    // Tampered unsupported counter
    let (tmp2, mut s2) = temp_store()?;
    ingest_frames(
        &mut s2,
        "supported-flow.pcap",
        &[frames::tcp(false, 1, 0x18, b"payload")?],
    )?;
    open_db(tmp2.path())?.execute("UPDATE sources SET unsupported=7", [])?;
    assert_eq!(s2.inventory()?.unsupported_transport_packets, 7);
    assert!(s2.verify_sources().is_err());

    // Header byte flip preserves decoded frames but fails source hash verification
    let (tmp3, mut s3) = temp_store()?;
    let original = capture(&[frames::tcp(false, 1, 0x18, b"payload")?])?;
    let mut changed = original.clone();
    *changed
        .get_mut(8)
        .ok_or("missing classic PCAP header field")? ^= 1;
    assert_eq!(original.len(), changed.len());
    assert_ne!(sha256(&original), sha256(&changed));
    let decode = |bytes: &[u8]| -> Result<Vec<CapturedFrame>, Box<dyn Error>> {
        let mut r = l2_pcap::CaptureSource::new(Cursor::new(bytes))?;
        let mut out = Vec::new();
        while let Some(f) = r.next_packet()? {
            out.push(f);
        }
        Ok(out)
    };
    assert_eq!(decode(&original)?, decode(&changed)?);
    let receipt = s3.ingest("reserved-header.pcap", Cursor::new(original))?;
    std::fs::write(source_pcap_path(tmp3.path(), &receipt.source_id)?, changed)?;
    assert!(s3.verify_sources().is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn ingest_rejects_moved_source_directory_before_and_during_read() -> TestResult {
    let payload = capture(&[frames::tcp(false, 1, 0x18, b"payload")?])?;
    for during_read in [false, true] {
        let (tmp, mut store) = temp_store()?;
        let src_dir = tmp.path().join("sources");
        let moved_dir = tmp.path().join("detached-sources");
        let import = if during_read {
            let reader = MoveSourcesReader {
                inner: Cursor::new(&payload),
                source_directory: src_dir.clone(),
                moved_directory: moved_dir.clone(),
                moved: false,
            };
            store.ingest("moving-source.pcap", reader)
        } else {
            std::fs::rename(&src_dir, &moved_dir)?;
            std::fs::create_dir(&src_dir)?;
            store.ingest("moved-directory.pcap", Cursor::new(&payload))
        };
        assert!(import.is_err());
        assert_eq!(store.inventory()?.sources, 0);
        assert_eq!(std::fs::read_dir(&src_dir)?.count(), 0);
        assert_eq!(std::fs::read_dir(&moved_dir)?.count(), 0);
    }
    Ok(())
}

#[test]
fn visit_frames_rejects_truncated_source_before_empty_packet() -> Result<(), Box<dyn Error>> {
    let resolution = TimestampResolution::decimal(6)?;
    let timestamp = CaptureTimestamp::new(1, resolution, 0, TimestampSource::Unknown);
    let raw_first = frames::tcp(false, 1, 0x18, b"payload")?;
    let interface = raw_first.metadata().interface();
    let first_len = u32::try_from(raw_first.bytes().len())?;
    let first = CapturedFrame::new(
        raw_first.bytes().to_vec(),
        CaptureMetadata::new(
            interface,
            first_len,
            None,
            Some(timestamp),
            Direction::Unknown,
            None,
            FcsStatus::Absent,
        ),
    )?;
    let empty = CapturedFrame::new(
        Vec::new(),
        CaptureMetadata::new(
            interface,
            0,
            None,
            Some(timestamp),
            Direction::Unknown,
            None,
            FcsStatus::Absent,
        ),
    )?;
    let mut writer = PcapNgWriter::new(Vec::new(), 1_048_576)?;
    let config = InterfaceConfig::new_with_link_type(
        LinkType::Ethernet,
        65_535,
        resolution,
        0,
        FcsStatus::Absent,
    )?;
    writer.add_interface_and_write_frame(interface, config, &first)?;
    writer.write_frame(&empty)?;
    writer.finish()?;

    let temporary = tempfile::tempdir()?;
    let mut store = Store::create(temporary.path(), Options::default())?;
    let receipt = store.ingest("empty-tail.pcapng", Cursor::new(writer.into_inner()))?;

    // Unchanged-source control visits both the nonempty packet and the trailing empty packet
    let mut visited_lengths = Vec::new();
    store.visit_frames(|_packet, frame| {
        visited_lengths.push(frame.bytes().len());
        Ok(())
    })?;
    assert_eq!(visited_lengths, vec![first.bytes().len(), 0]);

    // Truncating the retained capture below the empty packet's data offset must fail
    let _ = receipt;
    let retained_path = std::fs::read_dir(temporary.path().join("sources"))?
        .next()
        .ok_or("missing retained source file")??
        .path();
    let mut seen = 0usize;
    let error = store
        .visit_frames(|packet, _frame| {
            seen += 1;
            if seen == 1 {
                let truncate_at = packet.range.offset + packet.range.length;
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&retained_path)?
                    .set_len(truncate_at)?;
            }
            Ok(())
        })
        .err()
        .ok_or("expected truncated source before empty packet to fail")?;
    assert!(
        error
            .to_string()
            .contains("indexed frame range exceeds its retained source"),
        "unexpected error: {error}"
    );
    Ok(())
}
