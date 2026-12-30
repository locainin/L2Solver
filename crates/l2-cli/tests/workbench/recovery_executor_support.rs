use super::{
    CaseIndex, Executor, JobProgress, RecoveryExecutionError, RecoveryExecutionOutcome,
    RecoveryExecutionPolicy, RecoveryPlan, checkpoint,
    execution_state::{SchedulerCursor, step},
    resume::RecoveryResume,
};
use crate::arguments::{RecoveryOptions, RecoveryProfile};
use l2_workbench::{
    derivation::{Base64Alphabet, Base64Padding, Operation, Recipe},
    evidence::{ByteMapping, Case, Edge, EvidenceStatus, MAX_EDGES, MAX_NODES, Node, SourceRange},
    job::{
        Counter, Job, MemoryBudget, MemoryError,
        cache::{Cache, ExecutionCheckpointLimits, ExecutionGeneration, SourceIdentity, StageKey},
    },
    protocol::{
        ByteField, ByteOrder, IntegerField, RecordCount, RecordDiscoveryValidationBasis,
        RecordLengthMeaning, RecordSchema, RecordSchemaDiscoveryReport,
    },
};
use serde_json::{Value, json};
use std::{
    error::Error,
    io::{Cursor, Write},
    path::Path,
};

pub(in crate::workbench::recovery_executor) type TestResult<T = ()> = Result<T, Box<dyn Error>>;
pub(in crate::workbench::recovery_executor) const MIB: u64 = 1024 * 1024;

// Overlap two isolated scenarios and return their outcomes in input order
pub(super) fn run_pair<T: Send, R: Send>(
    [first, second]: [T; 2],
    run: impl Fn(T) -> TestResult<R> + Sync,
) -> TestResult<[R; 2]> {
    run_together(|| run(first), || run(second)).map(Into::into)
}

// Only the first result crosses a thread boundary
pub(super) fn run_together<L: Send, R>(
    first: impl FnOnce() -> TestResult<L> + Send,
    second: impl FnOnce() -> TestResult<R>,
) -> TestResult<(L, R)> {
    std::thread::scope(|scope| {
        // TestResult's boxed error cannot cross the thread boundary
        let worker = scope.spawn(|| first().map_err(|error| error.to_string()));
        let right = second();
        let left = worker
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
        Ok((left, right?))
    })
}

pub(in crate::workbench::recovery_executor) fn test_schema() -> RecordSchema {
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
    if matches!(
        node.kind.as_str(),
        "recovery_framing_discovery_report"
            | "recovery_record_discovery_report"
            | "recovery_transform_proposal_report"
            | "framing_transform_page"
            | "record_parse_receipt"
    ) {
        return Ok(case.read_export_receipt(node.id)?);
    }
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
    while case.edge_count() < MAX_EDGES {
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

pub(in crate::workbench::recovery_executor) fn stored_zip(
    name: &[u8],
    payload: &[u8],
) -> TestResult<Vec<u8>> {
    stored_zip_entries(&[(name, payload)])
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

pub(in crate::workbench::recovery_executor) fn aligned_stored_zip(
    name: &[u8],
    contents: &[u8],
    pad_byte: u8,
    width: usize,
) -> TestResult<Vec<u8>> {
    for padding in 0..width {
        let mut member = contents.to_vec();
        member.resize(member.len() + padding, pad_byte);
        let archive = stored_zip(name, &member)?;
        if archive.len().is_multiple_of(width) {
            return Ok(archive);
        }
    }
    Err("could not align stored ZIP length to the requested record payload width".into())
}

pub(in crate::workbench::recovery_executor) fn base64_decode_recipe() -> Recipe {
    Recipe {
        steps: vec![Operation::Base64Decode {
            alphabet: Base64Alphabet::Standard,
            padding: Base64Padding::Required,
        }],
        constraints: Vec::new(),
    }
}

pub(in crate::workbench::recovery_executor) fn add_tcp_episode(
    case: &mut Case,
    interface: &str,
    endpoints: &Value,
    first_packet: u64,
) -> TestResult<u64> {
    Ok(case.add_node(
        "tcp_episode",
        None,
        Vec::new(),
        json!({
            "scope": {"interface": interface, "link_type": 1},
            "endpoints": endpoints,
            "first_packet": first_packet,
            "generation_ambiguous": false
        }),
    )?)
}

pub(in crate::workbench::recovery_executor) fn add_tcp_run(
    case: &mut Case,
    source: &str,
    interface: &str,
    endpoints: &Value,
    first_packet: u64,
    bytes: &[u8],
    end_observed: bool,
) -> TestResult<(u64, u64, u64)> {
    let episode = add_tcp_episode(case, interface, endpoints, first_packet)?;
    let endpoint_array = endpoints
        .as_array()
        .ok_or("endpoint pair is not an array")?;
    let first_endpoint = endpoint_array.first().ok_or("first endpoint is missing")?;
    let second_endpoint = endpoint_array.get(1).ok_or("second endpoint is missing")?;
    let direction = case.add_node(
        "tcp_direction",
        None,
        Vec::new(),
        json!({
            "source": first_endpoint,
            "destination": second_endpoint,
            "sequence_ambiguous": false
        }),
    )?;
    add_edge(
        case,
        episode,
        direction,
        "contains",
        EvidenceStatus::Observed,
        "Direction belongs to the episode",
    )?;
    let run = case.add_mapped_bytes_node(
        "tcp_byte_run",
        bytes,
        &[ByteMapping {
            offset: 0,
            range: SourceRange {
                source: source.to_owned(),
                packet: Some(first_packet),
                offset: first_packet.checked_mul(10_000).ok_or("offset overflow")?,
                length: u64::try_from(bytes.len())?,
            },
        }],
        json!({
            "offset": 0,
            "length": bytes.len(),
            "start_known": true,
            "end_observed": end_observed,
            "generation_ambiguous": false
        }),
    )?;
    add_edge(
        case,
        direction,
        run,
        "contains",
        EvidenceStatus::Observed,
        "Run belongs to the direction",
    )?;
    Ok((episode, direction, run))
}

pub(in crate::workbench::recovery_executor) const fn empty_record_discovery_report(
    validation_basis: RecordDiscoveryValidationBasis,
) -> RecordSchemaDiscoveryReport {
    RecordSchemaDiscoveryReport {
        validation_basis,
        candidate_combinations: Some(0),
        examined_combinations: 0,
        unexamined_combinations: Some(0),
        search_exhaustive_within_plan: true,
        report_details_complete: true,
        surviving: Vec::new(),
        omitted_survivors: 0,
        falsifications: Vec::new(),
        falsified_count: 0,
        omitted_falsification_examples: 0,
        work_limit_reached: false,
        resource_limited_candidates: 0,
    }
}

pub(in crate::workbench::recovery_executor) fn tcp_coverage(length: usize) -> Value {
    json!({"length":length,"observed":length,"missing":0,"conflicting":0,"omitted":0,"omitted_observations":0})
}

pub(in crate::workbench::recovery_executor) fn open_cache(
    root: &Path,
    max_bytes: u64,
) -> TestResult<Cache> {
    Ok(Cache::open_at(
        root.join("cache"),
        root.join("state"),
        max_bytes,
    )?)
}

pub(in crate::workbench::recovery_executor) fn open_cache_with_budget(
    root: &Path,
    max_bytes: u64,
    memory: &MemoryBudget,
) -> TestResult<Cache> {
    Ok(Cache::open_at_with_memory_budget(
        root.join("cache"),
        root.join("state"),
        max_bytes,
        memory.clone(),
    )?)
}

pub(in crate::workbench::recovery_executor) fn stage_key(
    name: &str,
    hash_char: &str,
    params: &Value,
) -> TestResult<StageKey> {
    Ok(StageKey::new(
        name,
        1,
        name,
        params,
        &SourceIdentity::from_sha256(hash_char.repeat(64))?,
        &[],
    )?)
}

pub(in crate::workbench::recovery_executor) const fn checkpoint_limits(
    options: &RecoveryOptions,
) -> ExecutionCheckpointLimits {
    ExecutionCheckpointLimits {
        max_encoded_bytes: options.cache_max_bytes,
        max_executor_bytes: options.memory_limit / 8,
        max_metadata_bytes: 4 * MIB,
    }
}

pub(in crate::workbench::recovery_executor) fn discovery_plan() -> RecoveryPlan {
    RecoveryPlan {
        discover_transforms: true,
        discover_framing: true,
        discover_records: true,
        ..RecoveryPlan::default()
    }
}

pub(in crate::workbench::recovery_executor) fn assert_same_outcome_summary(
    actual: &RecoveryExecutionOutcome,
    expected: &RecoveryExecutionOutcome,
) {
    assert_eq!(actual.omissions, expected.omissions);
    assert_eq!(actual.resources, expected.resources);
    assert_eq!(actual.candidate_count, expected.candidate_count);
    assert_eq!(
        actual.validated_artifact_count,
        expected.validated_artifact_count
    );
}

pub(in crate::workbench::recovery_executor) fn write_checkpoint(
    executor: &Executor<'_>,
    cursor: &SchedulerCursor,
) -> TestResult<Vec<u8>> {
    let mut bytes = Vec::new();
    checkpoint::write(executor, cursor, &mut bytes, 1024 * 1024)?;
    Ok(bytes)
}

pub(in crate::workbench::recovery_executor) fn read_checkpoint<'a>(
    case: &'a mut Case,
    plan: &'a RecoveryPlan,
    policy: &RecoveryExecutionPolicy,
    bytes: &[u8],
    memory: Option<&MemoryBudget>,
) -> Result<(Executor<'a>, SchedulerCursor), RecoveryExecutionError> {
    checkpoint::read(case, plan, policy, bytes, 1024 * 1024, memory)
}

pub(in crate::workbench::recovery_executor) fn assert_memory_limit_error(
    error: &(dyn Error + 'static),
    expected_limit: Option<u64>,
) {
    assert!(matches!(
        crate::memory_error::find(error),
        Some(MemoryError::Limit { limit, .. })
            if expected_limit.is_none_or(|expected| limit == expected)
    ));
}

pub(in crate::workbench::recovery_executor) fn execute_profile(
    case: &mut Case,
    plan: &RecoveryPlan,
    profile: RecoveryProfile,
    policy_memory: u64,
    job: Option<&Job>,
    memory: Option<&MemoryBudget>,
    resume: Option<&mut RecoveryResume<'_>>,
) -> Result<RecoveryExecutionOutcome, RecoveryExecutionError> {
    let policy = super::policy::policy_for_profile(case, profile, policy_memory)?;
    let progress = job.cloned().map(JobProgress::new);
    super::execute_internal(
        case,
        plan,
        &policy,
        false,
        progress.as_ref(),
        memory,
        resume,
    )
}

pub(in crate::workbench::recovery_executor) fn active_generation(
    cache: &Cache,
    key: &StageKey,
    options: &RecoveryOptions,
) -> TestResult<ExecutionGeneration> {
    let lease = cache.lease(key)?;
    let active = lease.load_active(checkpoint_limits(options))?;
    Ok(active
        .ok_or("missing active generation")?
        .generation()
        .clone())
}

pub(in crate::workbench::recovery_executor) fn save_witness_checkpoint(
    mut case: Case,
    plan: &RecoveryPlan,
    options: &RecoveryOptions,
    key: &StageKey,
    cache: &Cache,
    memory: Option<&MemoryBudget>,
    witness_ready: impl Fn(&Case) -> bool,
) -> TestResult<u64> {
    let policy = super::policy::policy_for_profile(&case, options.profile, options.memory_limit)?;
    let mut lease = cache.lease(key)?;
    let mut resume = RecoveryResume::new(&mut lease, options, memory);
    resume.prepare(&mut case)?;
    let session = resume.session_memory();
    let scope = Job::with_memory_budget("interrupted", &session).work_scope(key.as_str())?;
    let progress = JobProgress::new(scope.clone());
    let policy = super::policy::resolve_policy(policy)?;
    let mut exec = super::new_executor(
        &mut case,
        plan,
        policy,
        false,
        Some(&progress),
        Some(&session),
    )?;
    let mut cursor = SchedulerCursor::default();
    for _ in 0..1_000 {
        assert!(step(&mut exec, &mut cursor)?, "no committed witness");
        if witness_ready(exec.case) {
            let committed = scope.work_snapshot()?.counter(Counter::CandidatesExamined);
            assert!(committed > 0);
            resume.save(&exec, &cursor)?;
            return Ok(committed);
        }
    }
    Err("no committed witness was reached".into())
}

// Deserialize only the evidence fields a fixture needs, including on large graphs
pub(in crate::workbench::recovery_executor) fn published_case<T: serde::de::DeserializeOwned>(
    case: &Case,
) -> TestResult<T> {
    use l2_workbench::evidence::{
        PUBLISHED_EVIDENCE_ENCODING_VERSION, PublishedEvidenceLimits, decode_published_evidence,
        write_published_case,
    };
    let mut encoded = Vec::new();
    write_published_case(
        case,
        &json!({"kind":"flow","flow_id":1}),
        1,
        &mut encoded,
        None,
    )?;
    let mut decoded = Vec::new();
    decode_published_evidence(
        PUBLISHED_EVIDENCE_ENCODING_VERSION,
        Cursor::new(encoded),
        &mut decoded,
        PublishedEvidenceLimits::new(512 << 20, 16 << 20),
    )?;
    Ok(serde_json::from_slice(&decoded)?)
}

// Decode the published wire format, then resolve the exact node's logical blob
// A graph digest alone is insufficient to replay a terminal transformation
pub(in crate::workbench::recovery_executor) fn published_transform_trace(
    case: &Case,
    node_id: u64,
) -> TestResult<Value> {
    let wire: Value = published_case(case)?;
    let node = wire
        .get("nodes")
        .and_then(Value::as_array)
        .and_then(|nodes| nodes.iter().find(|n| n.get("id") == Some(&json!(node_id))))
        .ok_or("missing published trace node")?;
    let case_node = case.node(node_id).ok_or("missing original node")?;
    assert_eq!(node.get("details"), Some(&case_node.details));
    let id = node
        .get("blob")
        .and_then(Value::as_str)
        .ok_or("missing published trace digest")?;
    let payload = wire
        .get("blobs")
        .and_then(Value::as_array)
        .and_then(|blobs| {
            blobs
                .iter()
                .find(|b| b.get("id").and_then(Value::as_str) == Some(id))
        })
        .and_then(|blob| blob.get("inline_payload"))
        .ok_or("missing inline trace")?;
    Ok(payload.clone())
}
