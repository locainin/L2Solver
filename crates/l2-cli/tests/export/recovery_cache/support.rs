use super::{RecoveryCaseKind, RecoveryContext, recover};
use crate::arguments::RecoveryOptions;
use l2_workbench::job::Job;
use l2_workbench::{
    evidence::{Case, Edge, EvidenceStatus, MAX_REASON_BYTES},
    job::cache::{Cache, SourceIdentity, StageKey, StageStatus},
    sha256,
};
use serde_json::{Value, json};
use std::{error::Error, fs, path::Path};

// Keep the cache and the job independent so uncached controls can still
// measure work and cached setup can run without altering a test's counters
pub(super) fn recover_flow(
    case: &mut Case,
    scope: &Value,
    options: &RecoveryOptions,
    cache: Option<&Cache>,
    job: Option<&Job>,
) -> super::super::Result<super::super::CachedRecovery> {
    recover(
        case,
        RecoveryCaseKind::Flow,
        scope,
        &RecoveryContext {
            memory: None,
            cache,
            job,
            options,
        },
    )
}

pub(super) fn open_cache(root: &Path) -> Result<Cache, Box<dyn Error>> {
    open_cache_with_limit(root, 16 * 1024 * 1024)
}

pub(super) fn open_cache_with_limit(
    root: &Path,
    maximum_bytes: u64,
) -> Result<Cache, Box<dyn Error>> {
    Ok(Cache::open_at(
        root.join("cache"),
        root.join("state"),
        maximum_bytes,
    )?)
}

pub(super) fn count_case_json_bytes(case: &Case) -> Result<u64, Box<dyn Error>> {
    struct ByteCounter(u64);

    impl std::io::Write for ByteCounter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_add(u64::try_from(bytes.len()).map_err(std::io::Error::other)?)
                .ok_or_else(|| std::io::Error::other("encoded Case byte count overflow"))?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut counter = ByteCounter(0);
    case.write_json(&mut counter)?;
    Ok(counter.0)
}

pub(super) fn snapshot_graph_decoded_bytes(metadata: &Value) -> Result<u64, Box<dyn Error>> {
    metadata
        .get("case_snapshot_usage")
        .and_then(Value::as_object)
        .and_then(|usage| usage.get("graph_decoded_bytes"))
        .and_then(Value::as_u64)
        .ok_or_else(|| "snapshot graph usage was not recorded".into())
}

pub(super) fn assert_snapshot_metadata(metadata: &Value) -> Result<(), Box<dyn Error>> {
    assert_eq!(
        metadata.get("case_storage_format").and_then(Value::as_u64),
        Some(u64::from(super::super::CASE_SNAPSHOT_FORMAT))
    );
    let usage = metadata
        .get("case_snapshot_usage")
        .and_then(Value::as_object)
        .ok_or("snapshot usage details are missing")?;
    for field in ["graph_bytes", "graph_decoded_bytes", "blob_pack_bytes"] {
        assert!(usage.get(field).and_then(Value::as_u64).is_some());
    }
    Ok(())
}

pub(super) fn assert_cases_equal(left: &Case, right: &Case) -> Result<(), Box<dyn Error>> {
    assert_eq!(left.sources(), right.sources());
    assert_eq!(left.blobs(), right.blobs());
    assert_eq!(left.nodes(), right.nodes());
    assert_eq!(left.edges()?, right.edges()?);
    assert_eq!(left.limitations(), right.limitations());
    Ok(())
}

pub(super) fn large_case_and_scope(edge_count: usize) -> Result<(Case, Value), Box<dyn Error>> {
    let (mut case, scope) = case_and_scope(b"4142", 101)?;
    let first = case.add_node("large_fixture_first", None, Vec::new(), json!({}))?;
    let second = case.add_node("large_fixture_second", None, Vec::new(), json!({}))?;
    let reason = "r".repeat(MAX_REASON_BYTES);
    for _ in 0..edge_count {
        case.add_edge(Edge {
            from: first,
            to: second,
            relation: String::from("fixture_relation"),
            status: EvidenceStatus::Observed,
            reason: reason.clone(),
        })?;
    }
    Ok((case, scope))
}

pub(super) fn case_and_scope(bytes: &[u8], flow_id: u64) -> Result<(Case, Value), Box<dyn Error>> {
    let digest = sha256(bytes);
    let mut case = Case::new();
    let source_id = case.add_source(
        "capture.pcap",
        "capture",
        u64::try_from(bytes.len())?,
        &digest,
        None,
    )?;
    case.add_bytes_node(
        "imported_source",
        bytes,
        Vec::new(),
        json!({"source_id": source_id}),
    )?;
    let scope = json!({
        "kind": "flow",
        "source_id": source_id,
        "flow_id": flow_id,
    });
    Ok((case, scope))
}

pub(super) fn prior_three_format_key(
    scope: &Value,
    options: &RecoveryOptions,
    version: u32,
) -> Result<StageKey, Box<dyn Error>> {
    // Keep each historical stage paired with its original native Case format
    let native = match version {
        32 => 5,
        33 => 6,
        34..=39 => 7,
        40..=44 => 8,
        // The paged native format follows each standalone format on 64-bit targets
        45..=50 => 8 + u32::from(cfg!(target_pointer_width = "64")),
        51..=52 => 10 + u32::from(cfg!(target_pointer_width = "64")),
        _ => return Err("unknown recovery policy fixture".into()),
    };
    let policy = json!({
        "native_case_version": native,
        "transform_proposal_version": 2,
        "xor_proposal_version": 1,
        "kind": "flow",
        "profile": "normal",
        "memory_limit_bytes": options.memory_limit,
        "scope": scope,
    });
    Ok(StageKey::new(
        "default_case_recovery",
        version,
        "l2-default-case-recovery",
        &policy,
        &SourceIdentity::from_sha256(sha256(b"4142"))?,
        &[],
    )?)
}

pub(super) fn previous_recovery_key(
    scope: &Value,
    options: &RecoveryOptions,
    version: u32,
) -> Result<StageKey, Box<dyn Error>> {
    // Preserve the exact old key format that replayed obsolete search omissions
    let policy = json!({
        "native_case_version": crate::workbench::full_source::NATIVE_CASE_VERSION,
        "transform_proposal_version": l2_workbench::recovery::proposals::TRANSFORM_PROPOSAL_FORMAT_VERSION,
        "kind": "flow",
        "profile": "normal",
        "memory_limit_bytes": options.memory_limit,
        "scope": scope,
    });
    Ok(StageKey::new(
        super::super::RECOVERY_STAGE,
        version,
        super::super::RECOVERY_ALGORITHM,
        &policy,
        &SourceIdentity::from_sha256(sha256(b"4142"))?,
        &[],
    )?)
}

pub(super) fn store_case_with_inaccurate_snapshot_usage(
    cache: &Cache,
    key: &StageKey,
    case: &Case,
    result: &super::super::CachedRecovery,
    options: &RecoveryOptions,
) -> Result<(), Box<dyn Error>> {
    let lease = cache.lease(key)?;
    let mut graph = Vec::new();
    let mut blob_pack = Vec::new();
    let mut usage = case.write_snapshot(
        &mut graph,
        &mut blob_pack,
        l2_workbench::evidence::CaseSnapshotLimits::new(
            options.cache_max_bytes,
            options.memory_limit,
        ),
    )?;
    fs::write(
        lease.directory().join(crate::case_snapshot::GRAPH_FILE),
        graph,
    )?;
    fs::write(
        lease.directory().join(crate::case_snapshot::BLOB_PACK_FILE),
        blob_pack,
    )?;
    usage.graph_decoded_bytes = usage
        .graph_decoded_bytes
        .checked_add(1)
        .ok_or("snapshot usage fixture overflow")?;
    // Keep the exact files valid while corrupting only their diagnostic usage receipt
    let metadata = serde_json::to_value(super::super::RecoveryMetadataRef {
        native_complete: None,
        coverage: &result.coverage,
        task_dispositions: &result.task_dispositions,
        omissions: &result.omissions,
        blocked_frames: &result.blocked_frames,
        case_storage_format: super::super::CASE_SNAPSHOT_FORMAT,
        case_snapshot_usage: Some(&usage),
    })?;
    let status = if result.coverage.is_complete() {
        StageStatus::Complete
    } else {
        StageStatus::Partial
    };
    drop(lease.commit(status, metadata)?);
    Ok(())
}
