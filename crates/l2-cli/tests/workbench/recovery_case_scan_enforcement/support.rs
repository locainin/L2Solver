use super::*;

pub(super) type TestResult<T> = Result<T, Box<dyn Error>>;

pub(super) fn case_with_materialized_frame() -> TestResult<Case> {
    let mut case = Case::new();
    let bytes = b"abcd";
    let blob_id = case.add_blob(bytes)?;
    let source_id = case.add_source(
        "capture.pcap",
        "capture",
        u64::try_from(bytes.len())?,
        &l2_workbench::sha256(bytes),
        Some(&blob_id),
    )?;
    let direction = add_tcp_direction(&mut case)?;
    let run = add_tcp_byte_run(&mut case, bytes, source_id, direction)?;
    super::super::super::super::framing_materialize::apply_with_basis(
        &mut case,
        run,
        &FramingKind::FixedSize { bytes: 4 },
        super::super::super::super::framing_materialize::FramingSelectionBasis::CallerSupplied {},
    )?;
    Ok(case)
}

pub(super) fn add_tcp_direction(case: &mut Case) -> TestResult<u64> {
    let episode = case.add_node(
        "tcp_episode",
        None,
        Vec::new(),
        json!({
            "scope":{"interface":"test","link_type":1},
            "endpoints":[
                {"address":"endpoint-a","port":1000},
                {"address":"endpoint-b","port":2000}
            ],
            "first_packet":1,
            "generation_ambiguous":false
        }),
    )?;
    let direction = case.add_node(
        "tcp_direction",
        None,
        Vec::new(),
        json!({
            "source":{"address":"endpoint-a","port":1000},
            "destination":{"address":"endpoint-b","port":2000},
            "start_known":true,
            "end_observed":true,
            "sequence_ambiguous":false,
            "coverage":{
                "length":4,
                "observed":4,
                "missing":0,
                "conflicting":0,
                "omitted":0,
                "omitted_observations":0
            }
        }),
    )?;
    case.add_edge(Edge {
        from: episode,
        to: direction,
        relation: "contains".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "test direction".to_owned(),
    })?;
    Ok(direction)
}

pub(super) fn add_tcp_byte_run(
    case: &mut Case,
    bytes: &[u8],
    source_id: String,
    direction: u64,
) -> TestResult<u64> {
    let run = case.add_mapped_bytes_node(
        "tcp_byte_run",
        bytes,
        &[ByteMapping {
            offset: 0,
            range: SourceRange {
                source: source_id,
                packet: Some(1),
                offset: 0,
                length: u64::try_from(bytes.len())?,
            },
        }],
        json!({
            "offset":0,
            "length":4,
            "start_known":true,
            "end_observed":true,
            "generation_ambiguous":false
        }),
    )?;
    case.add_edge(Edge {
        from: direction,
        to: run,
        relation: "contains".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "test byte run".to_owned(),
    })?;
    Ok(run)
}

pub(super) fn case_with_invalidated_record_snapshot() -> TestResult<(
    Case,
    super::super::super::RecoveryExecutionPolicy,
    usize,
    usize,
    usize,
    usize,
)> {
    let mut case = Case::new();
    let policy = super::super::super::normal_policy(&case)?;
    let initial_scan_work = policy
        .record_discovery_snapshot
        .as_ref()
        .ok_or("normal policy must retain its initial record snapshot")?
        .scan_work();
    for _ in 0..128 {
        case.add_node("unrelated_evidence", None, Vec::new(), json!({}))?;
    }
    case.add_node("custom_protocol_frame", None, Vec::new(), json!({}))?;

    let suffix_scan_work = case
        .nodes()
        .iter()
        .map(|node| node.kind.len() + std::mem::size_of::<u64>())
        .sum::<usize>();
    let case_scan_bound = case_scan_work_bounds(&case)?.record;
    let plan = super::super::super::record_discovery::collect_plan(
        &case,
        RecordSchemaProposalLimits::default(),
    )?;
    let actual_scan_work = super::super::super::record_discovery::scan_work(&plan);
    assert!(actual_scan_work <= case_scan_bound);

    Ok((
        case,
        policy,
        initial_scan_work,
        suffix_scan_work,
        case_scan_bound,
        actual_scan_work,
    ))
}
