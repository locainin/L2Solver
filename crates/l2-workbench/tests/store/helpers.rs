use crate::support::{captures as support, fragment as fragments};

use l2_capture::CapturedFrame;
use l2_workbench::{
    evidence::{
        Case, IndexFlowSelectionVerification, Node, ReceiptVerificationLimits,
        verify_index_flow_selection,
    },
    store::{Flow, IngestReceipt, Options, Relationship, Store},
};
use rusqlite::Connection;
use std::{
    error::Error,
    io::Cursor,
    path::{Path, PathBuf},
};
use support::capture;

pub use crate::support::TestResult;
pub fn temp_store() -> Result<(tempfile::TempDir, Store), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let store = Store::create(dir.path(), Options::default())?;
    Ok((dir, store))
}

pub fn ingest_frames(
    store: &mut Store,
    name: &str,
    frames: &[CapturedFrame],
) -> Result<IngestReceipt, Box<dyn Error>> {
    store.ingest(name, Cursor::new(capture(frames)?))
}

pub fn open_db(dir: &Path) -> Result<Connection, Box<dyn Error>> {
    Ok(Connection::open(dir.join("index.sqlite"))?)
}

pub fn flow_id(store: &Store, source: &str, packet: u32) -> Result<i64, Box<dyn Error>> {
    store
        .packet(source, packet)?
        .flow
        .ok_or_else(|| "packet has no indexed flow".into())
}

pub fn source_pcap_path(dir: &Path, source_id: &str) -> Result<PathBuf, Box<dyn Error>> {
    let digest = source_id
        .strip_prefix("sha256:")
        .ok_or("source identity lacks sha256 prefix")?;
    Ok(dir.join("sources").join(format!("{digest}.pcap")))
}

pub fn pcapng_single(
    frame: &CapturedFrame,
    report: Option<l2_pcap::CollectionReport>,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let meta = frame.metadata();
    let (res, off) = meta
        .timestamp()
        .map_or((l2_capture::TimestampResolution::MICROSECOND, 0), |ts| {
            (ts.resolution(), ts.offset_seconds())
        });
    let mut cfg = l2_pcap::InterfaceConfig::new_with_link_type(
        meta.link_type(),
        65_535,
        res,
        off,
        meta.fcs(),
    )?;
    if let Some(id) = meta.linux_interface() {
        cfg = cfg.with_linux_interface(id);
    }
    let mut writer = match report {
        Some(r) => l2_pcap::PcapNgWriter::new_with_collection_report(Vec::new(), 1_048_576, r)?,
        None => l2_pcap::PcapNgWriter::new(Vec::new(), 1_048_576)?,
    };
    writer.add_interface_and_write_frame(meta.interface(), cfg, frame)?;
    writer.finish()?;
    Ok(writer.into_inner())
}

pub fn classic_with_link(
    link_type: u16,
    seconds: u32,
    frames: &[CapturedFrame],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    bytes.extend_from_slice(&65_535_u32.to_le_bytes());
    bytes.extend_from_slice(&u32::from(link_type).to_le_bytes());
    for frame in frames {
        bytes.extend_from_slice(&seconds.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        let len = u32::try_from(frame.bytes().len())?;
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(frame.bytes());
    }
    Ok(bytes)
}

pub fn collect_relationships(
    store: &Store,
    max: Option<u64>,
) -> Result<Vec<Relationship>, Box<dyn Error>> {
    let mut out = Vec::new();
    store.visit_relationships(max, |rel| {
        out.push(rel);
        Ok(())
    })?;
    Ok(out)
}

pub fn collect_flows(store: &Store) -> Result<Vec<Flow>, Box<dyn Error>> {
    let mut out = Vec::new();
    store.visit_flows(0, None, |flow| {
        out.push(flow);
        Ok(())
    })?;
    Ok(out)
}

pub fn find_node<'a>(case: &'a Case, kind: &str) -> Result<&'a Node, Box<dyn Error>> {
    case.nodes()
        .iter()
        .find(|node| node.kind == kind)
        .ok_or_else(|| format!("missing {kind} node").into())
}

pub fn verify_selection(
    case: &Case,
) -> Result<(&Node, IndexFlowSelectionVerification), Box<dyn Error>> {
    let node = find_node(case, "index_flow_selection")?;
    let report = verify_index_flow_selection(case, node.id, ReceiptVerificationLimits::default())?;
    Ok((node, report))
}

pub fn packet_records(case: &Case) -> Vec<u64> {
    case.nodes()
        .iter()
        .filter(|node| node.kind == "packet")
        .filter_map(|node| {
            node.details
                .get("record")
                .and_then(serde_json::Value::as_u64)
        })
        .collect()
}

pub fn udp(reverse: bool, payload: &[u8]) -> Result<CapturedFrame, Box<dyn Error>> {
    let (src, dst) = if reverse {
        (53_u16, 44_000_u16)
    } else {
        (44_000, 53)
    };
    let mut body = src.to_be_bytes().to_vec();
    body.extend_from_slice(&dst.to_be_bytes());
    body.extend_from_slice(&u16::try_from(8 + payload.len())?.to_be_bytes());
    body.extend_from_slice(&[0; 2]);
    body.extend_from_slice(payload);
    let frame = fragments::fragment(0, &body)?;
    let mut bytes = frame.bytes().to_vec();
    if reverse {
        bytes
            .get_mut(26..30)
            .ok_or("missing source")?
            .copy_from_slice(&[192, 0, 2, 2]);
        bytes
            .get_mut(30..34)
            .ok_or("missing destination")?
            .copy_from_slice(&[192, 0, 2, 1]);
    }
    Ok(CapturedFrame::new(bytes, frame.metadata().clone())?)
}

pub fn dns(response: bool) -> Vec<u8> {
    let mut bytes = vec![0, 7];
    bytes.extend_from_slice(&if response { 0x8180_u16 } else { 0x0100 }.to_be_bytes());
    bytes.extend_from_slice(&[0, 1, 0, u8::from(response), 0, 0, 0, 0]);
    bytes.extend_from_slice(b"\x01x\x07invalid\x00\x00\x01\x00\x01");
    if response {
        bytes.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 2]);
    }
    bytes
}

pub fn vlan(frame: &CapturedFrame, vid: u16) -> Result<CapturedFrame, Box<dyn Error>> {
    let mut bytes = frame
        .bytes()
        .get(..12)
        .ok_or("missing Ethernet prefix")?
        .to_vec();
    bytes.extend_from_slice(&0x8100_u16.to_be_bytes());
    bytes.extend_from_slice(&vid.to_be_bytes());
    bytes.extend_from_slice(frame.bytes().get(12..).ok_or("missing EtherType")?);
    let meta = l2_capture::CaptureMetadata::unknown(
        l2_capture::InterfaceId {
            section: 0,
            index: 0,
        },
        u32::try_from(bytes.len())?,
    );
    Ok(CapturedFrame::new(bytes, meta)?)
}
