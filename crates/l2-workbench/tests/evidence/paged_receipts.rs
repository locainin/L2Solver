//! Paged automatic reports keep the same logical evidence and work charges

use super::TestResult;
use l2_workbench::{
    evidence::{Case, CaseSnapshotLimits, DiskGraph, EvidenceError, write_published_case},
    job::{MemoryBudget, MemoryClass},
};
use serde_json::{Value, json};

const KIND: &str = "recovery_framing_discovery_report";

fn report() -> TestResult<Vec<u8>> {
    // Unique text leaves enough entropy to exercise multiple physical chunks
    let text = (0..4096_u64)
        .map(|i| l2_workbench::sha256(&i.to_le_bytes()))
        .collect::<String>();
    Ok(serde_json::to_vec(&json!({"frames":text}))?)
}

fn add(case: &mut Case, bytes: &[u8]) -> Result<u64, EvidenceError> {
    case.add_export_receipt_node(KIND, bytes, json!({"representation":"json_blob"}))
}

fn publish(case: &Case) -> TestResult<Vec<u8>> {
    let mut wire = Vec::new();
    write_published_case(case, &json!({}), 1, &mut wire, case.memory_budget())?;
    Ok(wire)
}

#[test]
fn paged_reports_retain_logical_bytes_with_a_bounded_charge() -> TestResult {
    let body = report()?;
    let mut resident = Case::new();
    add(&mut resident, &body)?;
    let budget = MemoryBudget::new(16 << 20);
    let mut case = Case::with_memory_budget(&budget)?;
    case.enable_paged_relationships();
    let id = add(&mut case, &body)?;
    assert!(case.requires_disk_graph());
    assert!(case.charged_memory_bytes().ok_or("missing charge")? < 16 << 10);
    assert!(case.resource_usage().blob_bytes > 64 << 10);
    assert_eq!(case.analysis_blob_bytes(), body.len());
    let descriptor = case.blobs().first().ok_or("missing blob")?;
    assert_eq!(
        descriptor.id,
        format!("sha256:{}", l2_workbench::sha256(&descriptor.bytes))
    );
    assert_eq!(case.blob(&descriptor.id), Some(descriptor));
    assert_eq!(
        case.read_export_receipt::<Value>(id)?,
        serde_json::from_slice::<Value>(&body)?
    );
    assert_eq!(publish(&case)?, publish(&resident)?);
    assert!(case.to_json().is_err());
    let mut graph = Vec::new();
    let mut pack = Vec::new();
    assert!(
        case.write_snapshot(
            &mut graph,
            &mut pack,
            CaseSnapshotLimits::new(1 << 20, 1 << 20)
        )
        .is_err()
    );
    assert!(graph.is_empty() && pack.is_empty());
    let prior = budget.snapshot()?.used_bytes;
    // Leave room for the codec and its 32 KiB window, but not the package
    let lease = budget.try_reserve(MemoryClass::Executor, (16 << 20) - prior - (600 << 10))?;
    assert!(matches!(
        case.read_export_receipt::<Value>(id),
        Err(EvidenceError::Memory(_))
    ));
    drop(lease);
    assert_eq!(budget.snapshot()?.used_bytes, prior);
    drop(case);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn report_suffix_rollback_deduplication_and_clone_are_independent() -> TestResult {
    let body = report()?;
    let mut case = Case::new();
    case.enable_paged_relationships();
    let first = add(&mut case, &body)?;
    let usage = case.resource_usage();
    let mut suffix = body.clone();
    suffix.push(b' ');
    let rejected = case.transaction(|case| {
        add(case, &suffix)?;
        Err::<(), _>(EvidenceError::InvalidJson)
    });
    assert_eq!(rejected, Err(EvidenceError::InvalidJson));
    assert_eq!(case.resource_usage(), usage);
    let mut copy = case.try_clone()?;
    let second = add(&mut copy, &suffix)?;
    suffix.push(b' ');
    assert_eq!(add(&mut case, &suffix)?, second);
    assert_ne!(case.node(second), copy.node(second));
    let before = case.resource_usage();
    add(&mut case, &body)?;
    assert_eq!(case.resource_usage().blob_bytes, before.blob_bytes);
    assert_eq!(case.analysis_blob_bytes(), body.len() + suffix.len());
    drop(case);
    assert_eq!(
        copy.read_export_receipt::<Value>(first)?,
        copy.read_export_receipt::<Value>(second)?
    );
    copy.validate()?;
    Ok(())
}

#[test]
fn sealed_reports_restore_and_detect_damaged_external_chunks() -> TestResult {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("case.sqlite");
    let budget = MemoryBudget::new(16 << 20);
    let mut case = Case::with_memory_budget(&budget)?;
    case.enable_paged_relationships();
    let body = report()?;
    let id = add(&mut case, &body)?;
    let prefix = case.checkpoint_prefix()?;
    let expected = publish(&case)?;
    let mut graph = DiskGraph::create(&path)?;
    graph.transaction(|batch| batch.append_case(&case))?;
    drop(graph);
    let graph = DiskGraph::open(&path)?;
    graph.verify()?;
    assert_eq!(
        graph.metadata()?.blob_bytes,
        u64::try_from(case.resource_usage().blob_bytes)?
    );
    assert!(graph.restore_case().is_err());
    let restored = graph.restore_case_with_paged_relationships(Some(&budget))?;
    assert_eq!(case, restored);
    assert!(prefix.matches(&restored)?);
    assert_eq!(restored.analysis_blob_bytes(), body.len());
    assert_eq!(
        restored.read_export_receipt::<Value>(id)?,
        serde_json::from_slice::<Value>(&body)?
    );
    assert_eq!(publish(&restored)?, expected);
    let mut published = Vec::new();
    graph.write_published_case(&json!({}), 1, &mut published, Some(&budget))?;
    assert_eq!(published, expected);
    drop(graph);
    let edit = rusqlite::Connection::open(&path)?;
    assert_eq!(
        edit.execute(
            "UPDATE receipt_chunks SET content=zeroblob(length(content)) WHERE part=1",
            []
        )?,
        1
    );
    drop(edit);
    let graph = DiskGraph::open(&path)?;
    assert!(graph.verify().is_err());
    assert!(
        graph
            .restore_case_with_paged_relationships(Some(&budget))
            .is_err()
    );
    assert!(
        graph
            .write_published_case(&json!({}), 1, std::io::sink(), Some(&budget))
            .is_err()
    );
    assert_eq!(publish(&restored)?, expected);
    Ok(())
}

#[test]
fn paged_reports_reuse_resident_packages_and_preserve_literal_descriptors() -> TestResult {
    let body = report()?;
    let mut before = Case::new();
    add(&mut before, &body)?;
    before.enable_paged_relationships();
    add(&mut before, &body)?;
    assert_eq!(before.blobs().len(), 1);
    assert!(!before.requires_disk_graph());
    assert_eq!(before.analysis_blob_bytes(), body.len());
    publish(&before)?;

    let mut external = Case::new();
    external.enable_paged_relationships();
    add(&mut external, &body)?;
    let descriptor = &external.blobs().first().ok_or("no descriptor")?.bytes;
    let mut capture = Case::new();
    capture.enable_paged_relationships();
    capture.add_bytes_node("input", descriptor, Vec::new(), json!({}))?;
    let mut expected = capture.try_clone()?;
    expected.add_bytes_node(
        KIND,
        &body,
        Vec::new(),
        json!({"representation":"json_blob"}),
    )?;
    add(&mut capture, &body)?;
    assert_eq!(capture, expected);
    assert_eq!(publish(&capture)?, publish(&expected)?);
    Ok(())
}

#[test]
fn report_checkpoints_and_live_reads_stream_large_packages() -> TestResult {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("graph");
    let mut original = Case::new();
    original.enable_paged_relationships();
    let body = report()?;
    let id = add(&mut original, &body)?;
    let budget = MemoryBudget::new(96 << 10);
    assert!(original.resource_usage().blob_bytes > 96 << 10);
    let mut graph = DiskGraph::create(&path)?;
    graph.transaction(|batch| batch.append_case(&original))?;
    let restored = graph.restore_case_with_paged_relationships(Some(&budget))?;
    assert_eq!(restored, original);
    let copy = restored.try_clone()?;
    drop(restored);
    copy.validate()?;
    let mut replay = DiskGraph::create(&temp.path().join("copy"))?;
    replay.transaction(|batch| batch.append_case(&copy))?;
    assert_eq!(replay.metadata()?, graph.metadata()?);
    drop(copy);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    // Admit the codec and two windows but not a second copy of the whole package
    let budget = MemoryBudget::new(640 << 10);
    let live = replay.restore_case_with_paged_relationships(Some(&budget))?;
    live.read_export_receipt::<serde::de::IgnoredAny>(id)?;
    Ok(())
}
