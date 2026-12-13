use super::{CaseIndex, Executor, RecoveryExecutionPolicy, RecoveryPlan};
use l2_workbench::{
    evidence::{Case, Edge, EvidenceStatus, MAX_EDGES, MAX_NODES, Node},
    protocol::{
        ByteField, ByteOrder, IntegerField, RecordCount, RecordLengthMeaning, RecordSchema,
    },
};
use serde_json::{Value, json};
use std::{
    error::Error,
    io::{Cursor, Write},
};

pub(in crate::workbench::recovery_executor) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(super) fn test_schema() -> RecordSchema {
    RecordSchema {
        records_offset: 0,
        count: RecordCount::UntilEnd,
        identifier: ByteField {
            offset: 0,
            width: 1,
        },
        sequence: IntegerField {
            offset: 1,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        },
        length: IntegerField {
            offset: 2,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        },
        data_offset: 3,
        length_meaning: RecordLengthMeaning::PayloadBytes,
        sequence_base: 0,
        terminal_sequence: None,
    }
}

pub(super) fn record_case() -> TestResult<(Case, u64)> {
    let mut case = Case::new();
    let input = case.add_bytes_node(
        "custom_protocol_frame",
        &[0x21, 0, 1, b'x'],
        Vec::new(),
        json!({"fixture":"single valid record"}),
    )?;
    Ok((case, input))
}

pub(super) fn add_report(case: &mut Case, label: &str) -> TestResult<u64> {
    Ok(case.add_bytes_node(
        "recovery_record_discovery_report",
        label.as_bytes(),
        Vec::new(),
        json!({"fixture":label}),
    )?)
}

pub(super) fn build_executor<'a>(
    case: &'a mut Case,
    plan: &'a RecoveryPlan,
    policy: &RecoveryExecutionPolicy,
) -> Result<Executor<'a>, super::RecoveryExecutionError> {
    let case_index = CaseIndex::new(case)?;
    let mut executor = super::new_executor(case, plan, policy.clone(), true, None, None)?;
    executor.case_index = case_index;
    Ok(executor)
}

pub(in crate::workbench::recovery_executor) fn capture_with_size(
    case: &mut Case,
    label: &str,
    size: u64,
) -> TestResult<String> {
    let contents = format!("capture source for {label}");
    Ok(case.add_source(
        &format!("{label}.pcap"),
        "capture",
        size,
        &l2_workbench::sha256(contents.as_bytes()),
        None,
    )?)
}

pub(in crate::workbench::recovery_executor) fn capture(
    case: &mut Case,
    label: &str,
) -> TestResult<String> {
    capture_with_size(case, label, 1_000_000)
}

pub(in crate::workbench::recovery_executor) fn add_edge(
    case: &mut Case,
    from: u64,
    to: u64,
    relation: &str,
    status: EvidenceStatus,
    reason: &str,
) -> TestResult {
    case.add_edge(Edge {
        from,
        to,
        relation: relation.to_owned(),
        status,
        reason: reason.to_owned(),
    })?;
    Ok(())
}

pub(in crate::workbench::recovery_executor) fn decode_json_node(
    case: &Case,
    node_id: u64,
) -> TestResult<Value> {
    let node = case
        .nodes()
        .iter()
        .find(|n| n.id == node_id)
        .ok_or("report node is missing")?;
    let bytes = node_blob_bytes(case, node).ok_or("report blob is missing")?;
    Ok(serde_json::from_slice(bytes)?)
}

pub(in crate::workbench::recovery_executor) fn node_blob_bytes<'a>(
    case: &'a Case,
    node: &Node,
) -> Option<&'a [u8]> {
    let blob_id = node.blob.as_deref()?;
    case.blobs()
        .iter()
        .find(|b| b.id == blob_id)
        .map(|b| b.bytes.as_slice())
}

pub(in crate::workbench::recovery_executor) fn fill_case_nodes_to_quota(
    case: &mut Case,
) -> TestResult {
    while case.nodes().len() < MAX_NODES {
        case.add_node("unrelated_evidence", None, Vec::new(), json!({}))?;
    }
    Ok(())
}

pub(in crate::workbench::recovery_executor) fn fill_case_edges_to_quota(
    case: &mut Case,
    relation: &str,
    reason: &str,
) -> TestResult {
    let unrelated = case.add_node("unrelated_evidence", None, Vec::new(), json!({}))?;
    while case.edges().len() < MAX_EDGES {
        add_edge(
            case,
            unrelated,
            unrelated,
            relation,
            EvidenceStatus::Observed,
            reason,
        )?;
    }
    Ok(())
}

pub(in crate::workbench::recovery_executor) fn tiny_png_rgb(pixel: [u8; 3]) -> TestResult<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, 1, 1);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.write_header()?.write_image_data(&pixel)?;
    Ok(bytes)
}

pub(in crate::workbench::recovery_executor) fn tiny_png() -> TestResult<Vec<u8>> {
    tiny_png_rgb([1, 2, 3])
}

pub(in crate::workbench::recovery_executor) fn stored_zip_entries(
    entries: &[(&[u8], &[u8])],
) -> TestResult<Vec<u8>> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, payload) in entries {
        writer.start_file(std::str::from_utf8(name)?, opts)?;
        writer.write_all(payload)?;
    }
    Ok(writer.finish()?.into_inner())
}

pub(in crate::workbench::recovery_executor) fn tcp_coverage(length: usize) -> Value {
    json!({"length":length,"observed":length,"missing":0,"conflicting":0,"omitted":0,"omitted_observations":0})
}
