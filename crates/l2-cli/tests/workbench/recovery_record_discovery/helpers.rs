use super::*;

pub(super) fn conversation_endpoints() -> Value {
    json!([
        {"address":"endpoint-a","port":1000},
        {"address":"endpoint-b","port":2000}
    ])
}

pub(super) fn episode_details(scope_name: &str, first_packet: u64) -> Value {
    json!({
        "scope":{"interface":scope_name,"link_type":1},
        "endpoints":conversation_endpoints(),
        "first_packet":first_packet,
        "generation_ambiguous":false
    })
}

pub(super) fn add_framing_discovery_report(
    case: &mut Case,
    framing: &FramingKind,
) -> TestResult<u64> {
    let report = json!({
        "version":1,
        "case_scope":"current_case",
        "source_id":"synthetic-framing-source",
        "cohort":{"scope":"synthetic"},
        "bootstrap":{"hypotheses":[framing]}
    });
    let bytes = serde_json::to_vec(&report)?;
    Ok(case.add_bytes_node(
        "recovery_framing_discovery_report",
        &bytes,
        Vec::new(),
        json!({"report_schema_version":1}),
    )?)
}

pub(super) fn add_unmaterialized_frame(
    case: &mut Case,
    source: &str,
    packet: u64,
    selection_basis: Option<Value>,
) -> TestResult<u64> {
    let bytes = record(b"\x11\x22\x33", 1, b"rogue");
    let mut details = json!({
        "input_node":u64::MAX,
        "frame_index":0,
        "stream_range":{"start":0,"end":bytes.len()},
        "framing_rule":{"kind":"fixed_size","bytes":bytes.len()},
        "sha256":l2_workbench::sha256(&bytes),
    });
    if let Some(selection_basis) = selection_basis {
        details
            .as_object_mut()
            .ok_or("frame details are not an object")?
            .insert("selection_basis".to_owned(), selection_basis);
    }
    Ok(case.add_mapped_bytes_node(
        "custom_protocol_frame",
        &bytes,
        &[ByteMapping {
            offset: 0,
            range: SourceRange {
                source: source.to_owned(),
                packet: Some(packet),
                offset: packet.checked_mul(10_000).ok_or("source offset overflow")?,
                length: u64::try_from(bytes.len())?,
            },
        }],
        details,
    )?)
}

pub(super) fn duplicate_materialized_frame(case: &mut Case, frame_id: u64) -> TestResult<u64> {
    let frame = case
        .node(frame_id)
        .ok_or_else(|| std::io::Error::other("source frame is missing"))?;
    let blob_id = frame
        .blob
        .clone()
        .ok_or_else(|| std::io::Error::other("source frame has no blob"))?;
    let bytes = case
        .blob(&blob_id)
        .ok_or_else(|| std::io::Error::other("source frame blob is missing"))?
        .bytes
        .clone();
    let range = frame
        .ranges
        .first()
        .cloned()
        .ok_or_else(|| std::io::Error::other("source frame mapping is missing"))?;
    let details = frame.details.clone();
    let receipt_node_id = case
        .edges()?
        .iter()
        .find(|edge| edge.to == frame_id && edge.relation == "materialized")
        .map(|edge| edge.from)
        .ok_or_else(|| std::io::Error::other("source frame receipt is missing"))?;
    let duplicate = case.add_mapped_bytes_node(
        "custom_protocol_frame",
        &bytes,
        &[ByteMapping { offset: 0, range }],
        details,
    )?;
    case.add_edge(Edge {
        from: receipt_node_id,
        to: duplicate,
        relation: "materialized".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "Synthetic duplicate receipt index".to_owned(),
    })?;
    Ok(duplicate)
}

pub(super) fn recovery_plan() -> RecoveryPlan {
    RecoveryPlan {
        discover_records: true,
        ..RecoveryPlan::default()
    }
}

pub(super) fn decode_report(case: &Case, node_id: u64) -> TestResult<Value> {
    if case.node(node_id).is_none_or(|n| n.kind != REPORT_KIND) {
        return Err("record discovery report node is missing".into());
    }
    decode_json_node(case, node_id)
}

pub(super) fn report_schemas(report: &Value) -> TestResult<Vec<RecordSchema>> {
    report
        .pointer("/schema_discovery/surviving")
        .and_then(Value::as_array)
        .ok_or("automatic record discovery has no retained survivor list")?
        .iter()
        .map(|survivor| {
            let schema = survivor
                .get("schema")
                .cloned()
                .ok_or_else(|| std::io::Error::other("survivor schema is missing"))?;
            serde_json::from_value::<RecordSchema>(schema).map_err(std::io::Error::other)
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(Into::into)
}

pub(super) fn assert_synthetic_schema_survives_default_search(case: &Case) -> TestResult<()> {
    let expected_schema = synthetic_schema();
    let expected_framing = serde_json::to_value(FramingKind::LengthPrefix {
        offset: 0,
        width: 2,
        byte_order: ByteOrder::BigEndian,
        meaning: LengthMeaning::BytesAfterField,
    })?;
    let reports: Vec<Value> = case
        .nodes()
        .iter()
        .filter(|n| n.kind == REPORT_KIND)
        .map(|n| decode_report(case, n.id))
        .collect::<TestResult<_>>()?;
    let matching: Vec<_> = reports
        .iter()
        .filter(|r| r.pointer("/cohort/framing_rule") == Some(&expected_framing))
        .collect();
    assert_eq!(matching.len(), 2);
    for report in matching {
        let schemas = report_schemas(report)?;
        assert!(
            schemas.contains(&expected_schema),
            "default search omitted synthetic schema; survivors={schemas:#?}"
        );
    }
    Ok(())
}

pub(super) fn record_candidate<'a>(
    outcome: &'a super::super::RecoveryExecutionOutcome,
    expected_frames: &[u64],
) -> TestResult<&'a l2_workbench::recovery::RecoveryCandidate> {
    outcome
        .candidates
        .iter()
        .find(|candidate| {
            candidate.task() == &RecoveryTask::RecordDiscovery
                && candidate
                    .inputs()
                    .iter()
                    .flat_map(l2_workbench::recovery::RecoveryInput::origin_node_ids)
                    .copied()
                    .collect::<Vec<_>>()
                    == expected_frames
        })
        .ok_or_else(|| "record discovery candidate is missing".into())
}

pub(super) fn candidate_frame_ids(
    candidate: &l2_workbench::recovery::RecoveryCandidate,
) -> Vec<u64> {
    candidate
        .inputs()
        .iter()
        .flat_map(l2_workbench::recovery::RecoveryInput::origin_node_ids)
        .copied()
        .collect()
}

pub(super) fn expected_record_assembly_schedules(
    schemas: &[RecordSchema],
    session_frames: &[Vec<u64>],
) -> TestResult<std::collections::BTreeSet<(String, Vec<u64>)>> {
    let mut schedules = std::collections::BTreeSet::new();
    for schema in schemas {
        let schema_key = serde_json::to_string(schema)?;
        for frames in session_frames {
            schedules.insert((schema_key.clone(), frames.clone()));
        }
    }
    Ok(schedules)
}

pub(super) fn scheduled_record_assemblies(
    outcome: &super::super::RecoveryExecutionOutcome,
    cohort_frame_ids: &std::collections::BTreeSet<u64>,
) -> TestResult<std::collections::BTreeSet<(String, Vec<u64>)>> {
    let mut schedules = std::collections::BTreeSet::new();
    for candidate in &outcome.candidates {
        let RecoveryTask::AssembleRecords(schema) = candidate.task() else {
            continue;
        };
        let frame_ids = candidate_frame_ids(candidate);
        if frame_ids.is_empty()
            || frame_ids
                .iter()
                .any(|frame_id| !cohort_frame_ids.contains(frame_id))
        {
            continue;
        }
        schedules.insert((serde_json::to_string(schema)?, frame_ids));
    }
    Ok(schedules)
}

pub(super) fn assert_scheduled_record_assemblies(
    outcome: &super::super::RecoveryExecutionOutcome,
    schemas: &[RecordSchema],
    session_frames: &[Vec<u64>],
    cohort_frame_ids: &std::collections::BTreeSet<u64>,
) -> TestResult<()> {
    let observed = scheduled_record_assemblies(outcome, cohort_frame_ids)?;
    let expected = expected_record_assembly_schedules(schemas, session_frames)?;
    assert!(
        observed == expected,
        "record assembly schedule mismatch: observed {} schema/session pairs, expected {}",
        observed.len(),
        expected.len()
    );
    Ok(())
}

pub(super) fn frame_input_run(case: &Case, frame_id: u64) -> TestResult<u64> {
    case.nodes()
        .iter()
        .find(|node| node.id == frame_id)
        .and_then(|node| node.details.get("input_node"))
        .and_then(Value::as_u64)
        .ok_or_else(|| std::io::Error::other("framed input run is missing").into())
}

pub(super) fn candidate_run_ids(
    case: &Case,
    candidate: &l2_workbench::recovery::RecoveryCandidate,
) -> TestResult<std::collections::BTreeSet<u64>> {
    candidate_frame_ids(candidate)
        .into_iter()
        .map(|frame_id| frame_input_run(case, frame_id))
        .collect()
}

pub(super) fn fill_case_edges_to_quota(case: &mut Case) -> TestResult<()> {
    fill_edges_quota(
        case,
        "quota_fixture",
        "Synthetic edges fill the retained evidence quota",
    )
}

pub(super) fn assert_record_report_quota_rollback(
    case: &Case,
    before: &Case,
    outcome: &super::super::RecoveryExecutionOutcome,
    expected_frames: &[u64],
    resource: l2_workbench::recovery::RecoveryResource,
) -> TestResult<()> {
    assert!(
        case == before,
        "a rejected report transaction leaves no partial evidence"
    );
    let candidate = record_candidate(outcome, expected_frames)?;
    assert!(matches!(
        candidate.state(),
        RecoveryCandidateState::Finished {
            result: RecoveryResult::ResourceExhausted {
                resource: exhausted,
                requested: 1,
                ..
            },
            ..
        } if *exhausted == resource
    ));
    assert!(outcome.omissions.iter().any(|omission| matches!(
        omission,
        super::super::RecoveryOmission::ResourceExhausted {
            task: RecoveryTask::RecordDiscovery,
            input_node_ids,
            resource: exhausted,
            requested: 1,
            ..
        } if input_node_ids == expected_frames && *exhausted == resource
    )));
    assert!(!case.nodes().iter().any(|node| node.kind == REPORT_KIND));
    assert!(
        !outcome
            .candidates
            .iter()
            .any(|candidate| matches!(candidate.task(), RecoveryTask::AssembleRecords(_)))
    );
    assert!(!super::super::report_details_complete(&outcome.omissions));
    Ok(())
}

pub(super) fn run_record_discovery_only(
    case: &mut Case,
    plan: &RecoveryPlan,
    policy: &super::super::RecoveryExecutionPolicy,
) -> TestResult<super::super::RecoveryExecutionOutcome> {
    let case_index = super::super::CaseIndex::new(case)?;
    let mut executor = super::super::new_executor(case, plan, policy.clone(), true, None, None)?;
    executor.case_index = case_index;
    executor.enqueue_record_discovery_if_enabled()?;
    assert!(
        executor.coordinator.pop_next()?.is_none(),
        "raw record discovery waits behind the relational barrier"
    );
    assert!(
        executor.enqueue_deferred_record_discovery()?,
        "deferred raw record discovery should be admitted after the barrier"
    );
    let candidate_id = executor
        .coordinator
        .pop_next()?
        .ok_or("record discovery candidate was not queued")?;
    executor.run_record_discovery(candidate_id)?;
    Ok(super::super::finish_executor(executor)?)
}

pub(super) fn assert_cohort_record_scheduling(
    case: &Case,
    outcome: &super::super::RecoveryExecutionOutcome,
    candidate: &l2_workbench::recovery::RecoveryCandidate,
    sessions: &[&UnframedSession],
    scope: &str,
    limits: l2_workbench::protocol::RecordSchemaProposalLimits,
) -> TestResult<Vec<u64>> {
    let expected_runs = sessions
        .iter()
        .map(|session| session.run_node)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(expected_runs.len(), 2);
    assert_eq!(candidate_run_ids(case, candidate)?, expected_runs);

    let frame_ids = candidate_frame_ids(candidate);
    assert_eq!(frame_ids.len(), 6);
    let frames_by_run = cohort_frames_by_run(case, &frame_ids)?;
    assert_eq!(
        frames_by_run
            .keys()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        expected_runs
    );
    assert!(frames_by_run.values().all(|frames| frames.len() == 3));

    for session in sessions {
        let direction = case
            .edges()?
            .iter()
            .find(|edge| edge.to == session.run_node && edge.relation == "contains")
            .map(|edge| edge.from)
            .ok_or("session direction edge is missing")?;
        assert!(case.edges()?.iter().any(|edge| {
            edge.from == session.episode_node && edge.to == direction && edge.relation == "contains"
        }));
    }

    let report_node_id = report_node(candidate)?;
    let report = decode_report(case, report_node_id)?;
    let schemas = assert_cohort_record_report(
        case,
        report_node_id,
        &report,
        &frame_ids,
        sessions,
        scope,
        limits,
    )?;
    let expected_session_frames = frames_by_run.values().cloned().collect::<Vec<_>>();
    let cohort_frame_ids = frame_ids.iter().copied().collect();
    assert_scheduled_record_assemblies(
        outcome,
        &schemas,
        &expected_session_frames,
        &cohort_frame_ids,
    )?;
    Ok(frame_ids)
}

pub(super) fn cohort_frames_by_run(
    case: &Case,
    frame_ids: &[u64],
) -> TestResult<std::collections::BTreeMap<u64, Vec<u64>>> {
    let mut frames_by_run = std::collections::BTreeMap::<u64, Vec<u64>>::new();
    for frame_id in frame_ids {
        frames_by_run
            .entry(frame_input_run(case, *frame_id)?)
            .or_default()
            .push(*frame_id);
    }
    Ok(frames_by_run)
}

pub(super) fn assert_cohort_record_report(
    case: &Case,
    report_node_id: u64,
    report: &Value,
    frame_ids: &[u64],
    sessions: &[&UnframedSession],
    scope: &str,
    limits: l2_workbench::protocol::RecordSchemaProposalLimits,
) -> TestResult<Vec<RecordSchema>> {
    assert_eq!(
        report.pointer("/cohort/scope/interface"),
        Some(&json!(scope))
    );
    assert_eq!(
        report.pointer("/cohort/framing_rule"),
        Some(&json!({"kind":"fixed_size","bytes":14}))
    );
    assert_eq!(report.get("version"), Some(&json!(3)));
    let report_frames = report
        .pointer("/input_frame_refs")
        .and_then(Value::as_array)
        .ok_or("record report input references are missing")?
        .iter()
        .map(|reference| {
            let fields = reference
                .as_array()
                .ok_or("record report input reference is not a pair")?;
            let node_id = fields
                .first()
                .and_then(Value::as_u64)
                .ok_or("record report frame node reference is missing")?;
            let partition = fields
                .get(1)
                .and_then(Value::as_str)
                .ok_or("record report frame partition is missing")?;
            Ok((node_id, partition))
        })
        .collect::<TestResult<Vec<_>>>()?
        .into_iter()
        .map(|(node_id, _)| node_id)
        .collect::<Vec<_>>();
    assert_eq!(report_frames, frame_ids);
    assert_report_frame_references(case, report, report_node_id, frame_ids)?;

    let session_messages = sessions
        .iter()
        .map(|session| session.messages.clone())
        .collect::<Vec<_>>();
    let (schemas, _) = typed_survivor_schemas(&session_messages, limits)?;
    assert!(schemas.len() > 1, "fixture should retain competing schemas");
    let report_schemas = report
        .pointer("/schema_discovery/surviving")
        .and_then(Value::as_array)
        .ok_or("record report surviving schemas are missing")?
        .iter()
        .map(|hypothesis| {
            hypothesis
                .get("schema")
                .cloned()
                .ok_or_else(|| std::io::Error::other("surviving schema detail is missing"))
                .and_then(|value| {
                    serde_json::from_value::<l2_workbench::protocol::RecordSchema>(value)
                        .map_err(std::io::Error::other)
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(report_schemas, schemas);
    Ok(schemas)
}
