#[path = "../../../../tests/fixtures/truncated_tcp.rs"]
mod fixture;

use super::{TestResult, collect_flows, find_node, ingest_frames, open_db, temp_store};
use l2_workbench::{
    evidence::{Case, EvidenceStatus},
    store::{Options, Store},
};

const HTTP_PAYLOAD: &[u8] = b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc";

fn has_complete_http_body(case: &Case) -> bool {
    case.nodes().iter().any(|n| {
        n.kind == "http_body"
            && n.details.get("status").and_then(serde_json::Value::as_str) == Some("complete")
    })
}

#[test]
fn truncated_tcp_and_header_keep_flow_without_complete_body() -> TestResult {
    let mut conflict = HTTP_PAYLOAD.to_vec();
    let body_offset = conflict.len() - 3;
    *conflict.get_mut(body_offset).ok_or("missing body")? = b'x';
    let fin_seq = 101 + u32::try_from(HTTP_PAYLOAD.len())?;

    let (_tmp, mut store) = temp_store()?;
    let receipt = ingest_frames(
        &mut store,
        "truncated.pcap",
        &[
            fixture::tcp(100, 2, b"", 0)?,
            fixture::tcp(101, 0x18, HTTP_PAYLOAD, 0)?,
            fixture::tcp(101, 0x18, &conflict, 8)?,
            fixture::tcp(fin_seq, 0x11, b"", 0)?,
        ],
    )?;
    assert_eq!(receipt.transport_packets, 4);
    let flows = collect_flows(&store)?;
    let flow = flows.first().ok_or("missing flow")?;
    assert_eq!(flow.packets, 4);
    let result = store.investigate_flow(flow.id)?;
    assert!(!result.complete && !has_complete_http_body(&result.case));
    store.verify_sources()?;

    // Truncated TCP header preserves tuple and links unresolved edge to episode
    let partial = fixture::tcp(101, 0x18, HTTP_PAYLOAD, 0)?;
    let partial = l2_capture::CapturedFrame::new(
        partial
            .bytes()
            .get(..38)
            .ok_or("missing TCP ports")?
            .to_vec(),
        partial.metadata().clone(),
    )?;
    let (_t2, mut s2) = temp_store()?;
    let r2 = ingest_frames(
        &mut s2,
        "truncated.pcap",
        &[
            fixture::tcp(100, 2, b"", 0)?,
            fixture::tcp(101, 0x18, HTTP_PAYLOAD, 0)?,
            partial,
            fixture::tcp(fin_seq, 0x11, b"", 0)?,
        ],
    )?;
    assert_eq!(r2.transport_packets, 4);
    let f2 = collect_flows(&s2)?.first().ok_or("missing flow")?.id;
    let res2 = s2.investigate_flow(f2)?;
    assert!(!res2.complete && !has_complete_http_body(&res2.case));
    let packet = res2
        .case
        .nodes()
        .iter()
        .find(|n| {
            n.kind == "packet"
                && n.details.get("record").and_then(serde_json::Value::as_u64) == Some(3)
        })
        .ok_or("missing truncated packet")?;
    assert_eq!(
        packet
            .details
            .pointer("/truncated_tcp_header/captured_transport_bytes")
            .and_then(serde_json::Value::as_u64),
        Some(4)
    );
    let episode = find_node(&res2.case, "tcp_episode")?;
    assert!(res2.case.edges().iter().any(|e| e.from == packet.id
        && e.to == episode.id
        && e.status == EvidenceStatus::Unresolved));
    Ok(())
}

#[test]
fn old_index_requires_rebuild() -> TestResult {
    let (temp, store) = temp_store()?;
    drop(store);
    open_db(temp.path())?.pragma_update(None, "user_version", 6)?;
    let path = temp.path().join("index.sqlite");
    let before = std::fs::read(&path)?;
    let err = Store::open(temp.path(), Options::default())
        .err()
        .ok_or("old index accepted")?;
    assert!(err.to_string().contains("rebuild"));
    assert_eq!(std::fs::read(path)?, before);
    Ok(())
}
