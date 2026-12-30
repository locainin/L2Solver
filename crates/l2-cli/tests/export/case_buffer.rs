use super::BufferedResult;
use l2_workbench::{
    evidence::{Case, CaseSnapshotLimits},
    investigation::BuildResult,
    job::{MemoryBudget, MemoryClass},
};
use serde_json::json;
use std::error::Error;

type TestResult = Result<(), Box<dyn Error>>;

#[path = "case_buffer/qualification.rs"]
mod qualification;
#[path = "case_buffer/relational_qualification.rs"]
mod relational_qualification;

fn retained_result(memory: &MemoryBudget) -> Result<BuildResult, Box<dyn Error>> {
    let mut case = Case::with_memory_budget(memory)?;
    case.add_bytes_node(
        "original",
        b"retained original",
        Vec::new(),
        json!({"ordinal":7}),
    )?;
    Ok(BuildResult {
        case,
        complete: false,
    })
}

#[test]
fn spilling_releases_the_case_charge_and_restores_exact_evidence_and_coverage() -> TestResult {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build()?;
    let directory = tempfile::tempdir()?;
    let memory = MemoryBudget::new(16 * 1024 * 1024);
    let result = retained_result(&memory)?;
    let expected = result.case.to_json()?;
    assert!(memory.snapshot()?.used(MemoryClass::Case) > 0);
    let limits = CaseSnapshotLimits::new(4 * 1024 * 1024, 4 * 1024 * 1024);

    let buffered = BufferedResult::spill(result, directory.path(), limits, Some(&memory), None)?;
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    // Anonymous descriptors cannot be mistaken for a published or reusable completed result
    assert_eq!(directory.path().read_dir()?.count(), 0);
    let restored = buffered.restore(&pool, Some(&memory), None)?;
    assert!(!restored.complete);
    assert_eq!(restored.case.to_json()?, expected);
    drop(restored);
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}

fn oversized_result(
    memory: &MemoryBudget,
) -> Result<(BuildResult, l2_workbench::evidence::Edge), Box<dyn Error>> {
    use l2_workbench::evidence::{Edge, EvidenceStatus, MAX_EDGES};

    let mut result = retained_result(memory)?;
    result.case.enable_paged_relationships();
    let witness = result
        .case
        .add_node("witness", None, Vec::new(), json!({}))?;
    let edge = Edge {
        from: witness,
        to: 1,
        relation: "supports".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "repeated observation".to_owned(),
    };
    // Equal endpoints consume distinct slots in the legacy representation
    for _ in 0..=MAX_EDGES {
        result.case.add_edge(edge.clone())?;
    }
    Ok((result, edge))
}

#[cfg(target_pointer_width = "64")]
#[test]
fn enabling_paged_relationships_keeps_small_handoffs_compact() -> TestResult {
    use l2_workbench::evidence::MAX_PAGED_EDGES;

    let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build()?;
    let directory = tempfile::tempdir()?;
    let memory = MemoryBudget::new(16 << 20);
    let mut result = retained_result(&memory)?;
    result.case.enable_paged_relationships();
    let expected = result.case.to_json()?;
    let limits = CaseSnapshotLimits::new(4 << 20, 4 << 20);
    let buffered = BufferedResult::spill(result, directory.path(), limits, Some(&memory), None)?;
    assert!(matches!(buffered, BufferedResult::Snapshot { .. }));
    let restored = buffered.restore(&pool, Some(&memory), None)?;
    assert_eq!(restored.case.relationship_limit(), MAX_PAGED_EDGES);
    assert_eq!(restored.case.to_json()?, expected);
    Ok(())
}

#[cfg(target_pointer_width = "64")]
#[test]
fn workspace_spill_restores_details_beyond_the_stream_limit() -> TestResult {
    use l2_workbench::evidence::{MAX_NODE_DETAILS_BYTES, MAX_TOTAL_DETAILS_BYTES};

    let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build()?;
    let directory = tempfile::tempdir()?;
    let memory = MemoryBudget::new(64 << 20);
    let mut result = retained_result(&memory)?;
    result.case.enable_paged_relationships();
    let details = json!("d".repeat(MAX_NODE_DETAILS_BYTES - 2));
    for _ in 0..MAX_TOTAL_DETAILS_BYTES / MAX_NODE_DETAILS_BYTES {
        result
            .case
            .add_node("sample", None, vec![], details.clone())?;
    }
    let usage = result.case.resource_usage();
    assert!(usage.details_bytes > MAX_TOTAL_DETAILS_BYTES);
    let prefix = result.case.checkpoint_prefix()?;
    let limits = oversized_limits(&result.case)?;
    let buffered = BufferedResult::spill(result, directory.path(), limits, Some(&memory), None)?;
    assert!(matches!(buffered, BufferedResult::Workspace { .. }));
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    let restored = buffered.restore(&pool, Some(&memory), None)?;
    assert!(!restored.complete);
    assert!(prefix.matches(&restored.case)?);
    assert_eq!(restored.case.resource_usage(), usage);
    drop(restored);
    assert_eq!(directory.path().read_dir()?.count(), 0);
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}

#[cfg(target_pointer_width = "64")]
#[test]
fn workspace_spill_restores_more_than_legacy_relationship_slots() -> TestResult {
    use l2_workbench::evidence::{Edge, MAX_EDGES, MAX_PAGED_EDGES};

    let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build()?;
    let directory = tempfile::tempdir()?;
    let memory = MemoryBudget::new(32 << 20);
    let (result, edge) = oversized_result(&memory)?;
    let limits = oversized_limits(&result.case)?;
    let buffered = BufferedResult::spill(result, directory.path(), limits, Some(&memory), None)?;
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    assert_eq!(directory.path().read_dir()?.count(), 0);
    let restored = buffered.restore(&pool, Some(&memory), None)?;
    assert!(!restored.complete);
    assert_eq!(restored.case.relationship_limit(), MAX_PAGED_EDGES);
    assert_eq!(restored.case.edge_count(), MAX_EDGES + 1);
    let tail = restored
        .case
        .edge_pages(MAX_EDGES, None)
        .next()
        .ok_or("missing tail")??;
    assert_eq!(tail.first().map(Edge::from), Some(edge));
    // The live Case pins its verified relationship pages until publication
    assert_eq!(directory.path().read_dir()?.count(), 1);
    drop(tail);
    drop(restored);
    assert_eq!(directory.path().read_dir()?.count(), 0);
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}

#[cfg(target_pointer_width = "64")]
fn oversized_limits(case: &Case) -> Result<CaseSnapshotLimits, Box<dyn Error>> {
    use super::super::{RecoveryContext, handoff_limits};
    use crate::arguments::RecoveryOptions;
    use l2_workbench::job::cache::Cache;

    // A tiny optional cache must never block a disposable handoff
    let options = RecoveryOptions {
        memory_limit: 128 << 20,
        cache_max_bytes: 1,
        no_cache: true,
        ..RecoveryOptions::default()
    };
    let mut context = RecoveryContext {
        cache: None,
        job: None,
        memory: None,
        options: &options,
    };
    let limits = handoff_limits(case, &context, 32 << 20);
    assert_eq!(limits.maximum_storage_bytes(), 128 << 20);
    assert_eq!(limits.maximum_decoded_bytes(), 32 << 20);
    let directory = tempfile::tempdir()?;
    let shared = Cache::open_at(
        directory.path().join("shared"),
        directory.path().join("state"),
        1 << 20,
    )?;
    let enabled = RecoveryOptions {
        no_cache: false,
        ..options
    };
    context.options = &enabled;
    context.cache = Some(&shared);
    assert_eq!(
        handoff_limits(case, &context, 256 << 20).maximum_storage_bytes(),
        256 << 20
    );
    let job = Cache::open_job(&directory.path().join("job"), MemoryBudget::new(64 << 20))?;
    context.cache = Some(&job);
    assert_eq!(
        handoff_limits(case, &context, 256 << 20).maximum_storage_bytes(),
        1
    );
    Ok(limits)
}

#[test]
fn snapshot_write_limit_failure_releases_the_original_case() -> TestResult {
    let directory = tempfile::tempdir()?;
    let memory = MemoryBudget::new(16 * 1024 * 1024);
    let result = retained_result(&memory)?;
    let limits = CaseSnapshotLimits::new(1, 1);
    assert!(BufferedResult::spill(result, directory.path(), limits, Some(&memory), None).is_err());
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    assert_eq!(directory.path().read_dir()?.count(), 0);
    Ok(())
}

#[test]
fn snapshot_restore_admission_failure_is_typed_and_drops_private_files() -> TestResult {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build()?;
    let directory = tempfile::tempdir()?;
    let writer_memory = MemoryBudget::new(16 * 1024 * 1024);
    let result = retained_result(&writer_memory)?;
    let limits = CaseSnapshotLimits::new(4 * 1024 * 1024, 4 * 1024 * 1024);
    let buffered =
        BufferedResult::spill(result, directory.path(), limits, Some(&writer_memory), None)?;
    let reader_memory = MemoryBudget::new(1);
    let error = buffered
        .restore(&pool, Some(&reader_memory), None)
        .err()
        .ok_or("restore should exceed admission")?;
    assert!(crate::memory_error::find(error.as_ref()).is_some());
    assert_eq!(writer_memory.snapshot()?.used_bytes, 0);
    assert_eq!(reader_memory.snapshot()?.used_bytes, 0);
    assert_eq!(directory.path().read_dir()?.count(), 0);
    Ok(())
}

#[test]
fn damaged_handoff_snapshot_is_rejected_before_collection() -> TestResult {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build()?;
    let directory = tempfile::tempdir()?;
    let memory = MemoryBudget::new(32 << 20);
    let limits = CaseSnapshotLimits::new(128 << 20, 32 << 20);
    for workspace in [
        false,
        #[cfg(target_pointer_width = "64")]
        true,
    ] {
        let result = if workspace {
            oversized_result(&memory)?.0
        } else {
            retained_result(&memory)?
        };
        let mut buffered =
            BufferedResult::spill(result, directory.path(), limits, Some(&memory), None)?;
        let ((BufferedResult::Snapshot { graph, .. }, false)
        | (BufferedResult::Workspace { graph, .. }, true)) = (&mut buffered, workspace)
        else {
            return Err("unexpected spill format".into());
        };
        graph.set_len(0)?;
        assert!(buffered.restore(&pool, Some(&memory), None).is_err());
        assert_eq!(memory.snapshot()?.used_bytes, 0);
        assert_eq!(directory.path().read_dir()?.count(), 0);
    }
    Ok(())
}

#[test]
fn ordered_restoration_uses_the_pool_without_blocking_a_later_worker_waiting_for_the_prefix()
-> TestResult {
    let directory = tempfile::tempdir()?;
    let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build()?;
    let memory = MemoryBudget::new(16 * 1024 * 1024);
    let limits = CaseSnapshotLimits::new(4 * 1024 * 1024, 4 * 1024 * 1024);
    let mut items = Vec::new();
    for index in 0..2 {
        let buffered = BufferedResult::spill(
            retained_result(&memory)?,
            directory.path(),
            limits,
            Some(&memory),
            None,
        )?;
        items.push((index, buffered));
    }
    let (release, receiver) = std::sync::mpsc::channel();
    let receiver = std::sync::Mutex::new(receiver);
    let mut collected = Vec::new();
    super::super::process_ordered(
        &pool,
        items,
        |_, _| Ok(Some(())),
        |(index, buffered), ()| {
            if index == 1 {
                receiver
                    .lock()
                    .map_err(|error| error.to_string())?
                    .recv_timeout(std::time::Duration::from_secs(3))
                    .map_err(|error| error.to_string())?;
            }
            Ok::<_, String>((index, buffered))
        },
        |(index, buffered)| {
            let restored = buffered.restore(&pool, Some(&memory), None)?;
            assert_eq!(
                restored
                    .case
                    .blobs()
                    .first()
                    .ok_or("missing restored blob")?
                    .bytes,
                b"retained original"
            );
            drop(restored);
            collected.push(index);
            if index == 0 {
                release.send(())?;
            }
            Ok(())
        },
    )?;
    assert_eq!(collected, [0, 1]);
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}
