use crate::store::frames;
use l2_workbench::evidence::{Case, Node};
use serde_json::Value;
use std::error::Error;

pub(super) fn three_flow_frames() -> Result<Vec<l2_capture::CapturedFrame>, Box<dyn Error>> {
    Ok(vec![
        frames::tcp(false, 100, 2, b"first")?,
        frames::tcp_ports(false, (41_000, 8_000), 700, 2, b"middle")?,
        frames::tcp(false, 105, 0x10, b"last")?,
    ])
}

pub(super) fn sparse_records() -> Result<Vec<l2_capture::CapturedFrame>, Box<dyn Error>> {
    let mut packets = vec![
        frames::tcp_ports(false, (40_000, 8_000), 100, 2, b"first")?,
        frames::tcp_ports(false, (41_000, 8_000), 100, 2, b"other")?,
        frames::tcp_ports(false, (40_000, 8_000), 105, 0x10, b"last")?,
    ];
    for port in 41_001..=41_048 {
        packets.push(frames::tcp_ports(false, (port, 8_000), 100, 2, b"other")?);
    }
    Ok(packets)
}

pub(super) fn receipt_json(case: &Case, selection: &Node) -> Result<Value, Box<dyn Error>> {
    let id = selection
        .blob
        .as_deref()
        .ok_or("selection receipt missing")?;
    let blob = case
        .blobs()
        .iter()
        .find(|b| b.id == id)
        .ok_or("selection receipt blob missing")?;
    Ok(serde_json::from_slice(&blob.bytes)?)
}
