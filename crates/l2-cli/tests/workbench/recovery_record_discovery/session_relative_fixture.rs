use super::*;

pub(super) fn relational_output_sources(case: &Case, output: u64) -> TestResult<Vec<u64>> {
    let mut nodes = case
        .edges()
        .expect("read fixture relationships")
        .iter()
        .filter(|edge| edge.from == output && edge.relation == "derived_from")
        .map(|edge| edge.to)
        .collect::<Vec<_>>();
    let output_node = case.node(output).ok_or("missing relational output")?;
    if let Some(frame_ids) = output_node
        .details
        .get("input_frame_node_ids")
        .and_then(Value::as_array)
    {
        for frame_id in frame_ids {
            let frame_id = frame_id.as_u64().ok_or("invalid decoded frame id")?;
            let before = nodes.len();
            nodes.extend(
                case.edges()
                    .expect("read fixture relationships")
                    .iter()
                    .filter(|edge| edge.from == frame_id && edge.relation == "decoded_from")
                    .map(|edge| edge.to),
            );
            if nodes.len() == before {
                return Err("decoded frame is missing its source links".into());
            }
        }
    }
    nodes.sort_unstable();
    nodes.dedup();
    Ok(nodes)
}

pub(super) fn assert_session_relative_recovery(
    case: &Case,
    plaintext: &[u8],
    episode_nodes: &[u64],
) -> TestResult<u64> {
    assert_ne!(
        load_relational_reports(case).len(),
        0,
        "relational analysis was not scheduled"
    );
    let (report_node_id, report, output_node_id) = select_session_relative_report(case, plaintext)
        .ok_or("no relational report is linked to the exact expected output")?;
    let selected_receipts = selected_record_receipt_ids(case, report_node_id);
    assert_ne!(
        selected_receipts.len(),
        0,
        "selected report has no record receipts"
    );
    assert!(selected_receipts.iter().all(|id| *id > report_node_id));
    assert_report_links_exact_output(case, report_node_id, output_node_id, &report, plaintext)?;
    assert!(
        case.nodes()
            .iter()
            .filter(|n| n.kind == "relational_transform_output")
            .filter_map(|n| case.blob(n.blob.as_deref()?))
            .any(|b| b.bytes.as_slice() == plaintext)
    );

    let heldout = report
        .get("heldout_sessions")
        .and_then(Value::as_array)
        .ok_or("heldout_sessions")?;
    assert!(
        heldout
            .iter()
            .any(|s| s.as_u64() == episode_nodes.get(2).copied())
    );
    assert!(
        report
            .get("application_evidence_checks")
            .and_then(Value::as_array)
            .is_some_and(|cs| cs
                .iter()
                .any(|c| c.get("artifact_validated") == Some(&Value::Bool(true))))
    );
    assert_deferred_fallback_work_is_visible(&report)?;
    assert_relational_schema_handoff(case, report_node_id, &report, plaintext)?;
    assert_decoded_frames_feed_record_parser(case);
    Ok(output_node_id)
}

pub(super) fn assert_deferred_fallback_work_is_visible(report: &Value) -> TestResult<()> {
    let checks = report
        .get("application_evidence_checks")
        .and_then(Value::as_array)
        .ok_or("relational report omitted application evidence")?;
    assert!(
        checks.iter().any(|check| {
            check.pointer("/details/full_inference_fallback/attempted") == Some(&Value::Bool(true))
                && check
                    .pointer("/details/full_inference_fallback/work_bytes")
                    .and_then(Value::as_u64)
                    .is_some_and(|work| work > 0)
        }),
        "the automatic application path did not run deferred full inference"
    );
    Ok(())
}

pub(in super::super) fn build_session_relative_fixture() -> TestResult<SessionRelativeFixture> {
    build_session_relative_fixture_named("independent-relational-recovery")
}

pub fn build_session_relative_fixture_named(label: &str) -> TestResult<SessionRelativeFixture> {
    const SPLIT_NUMERATORS: [usize; 4] = [1, 3, 1, 2];
    const ARTIFACT_PART_BY_SESSION: [usize; 4] = [2, 3, 0, 1];

    let mut case = Case::new();
    let source = capture(&mut case, label)?;
    let plaintext = synthetic_png([31, 83, 137])?;
    let part_boundaries = [
        0,
        plaintext.len() / 5,
        plaintext.len() * 2 / 5,
        plaintext.len() * 3 / 5,
        plaintext.len(),
    ];
    let mut episode_nodes = Vec::new();
    episode_nodes
        .try_reserve_exact(ARTIFACT_PART_BY_SESSION.len())
        .map_err(|_| "synthetic session list allocation failed")?;

    // Each session carries one shuffled section and a different stream seed
    for (session_index, artifact_part) in ARTIFACT_PART_BY_SESSION.iter().copied().enumerate() {
        let split_numerator = *SPLIT_NUMERATORS
            .get(session_index)
            .ok_or("synthetic split ratio is unavailable")?;
        let wire = session_relative_session_wire(
            &plaintext,
            &part_boundaries,
            session_index,
            artifact_part,
            split_numerator,
        )?;
        let session_offset = u64::try_from(session_index)?
            .checked_mul(10)
            .ok_or("synthetic packet number overflow")?;
        let packet = 10_u64
            .checked_add(session_offset)
            .ok_or("synthetic packet number overflow")?;
        let context = add_session_context(
            &mut case,
            "independent-relational-scope",
            packet,
            0,
            wire.len(),
        )?;
        episode_nodes.push(context.episode_node);
        add_tcp_run_in_context(&mut case, &source, context.direction_node, packet, &wire)?;
    }

    Ok(SessionRelativeFixture {
        case,
        plaintext,
        episode_nodes,
    })
}

pub(super) fn session_relative_session_wire(
    plaintext: &[u8],
    part_boundaries: &[usize],
    session_index: usize,
    artifact_part: usize,
    split_numerator: usize,
) -> TestResult<Vec<u8>> {
    use l2_workbench::derivation::{
        CounterByteOrder, CounterWidth, OperandRef, Operation, Recipe, SeedCounterOrder, run,
    };

    let session_byte = u8::try_from(session_index)?;
    let seed = (0..8_u8)
        .map(|byte| byte.wrapping_add(session_byte.wrapping_mul(19)))
        .collect::<Vec<_>>();
    let part_start = *part_boundaries
        .get(artifact_part)
        .ok_or("synthetic artifact start is unavailable")?;
    let part_end = *part_boundaries
        .get(
            artifact_part
                .checked_add(1)
                .ok_or("artifact part overflow")?,
        )
        .ok_or("synthetic artifact end is unavailable")?;
    let session_part = plaintext
        .get(part_start..part_end)
        .ok_or("synthetic artifact split is invalid")?;
    let scaled_split = session_part
        .len()
        .checked_mul(split_numerator)
        .ok_or("synthetic payload split overflow")?
        / 4;
    let split = scaled_split.clamp(1, session_part.len().saturating_sub(1));
    let fragment_ranges = [0..split, split..session_part.len()];
    let mut wire = Vec::new();

    // Seed and payload markers preserve the fixture's independent record grammar
    let mut seed_payload = vec![0x6b];
    seed_payload.extend_from_slice(&seed);
    wire.extend_from_slice(&synthetic_protocol_record([0x1a, 0x73], 0, &seed_payload)?);

    let mut payload_records = Vec::with_capacity(fragment_ranges.len());
    for (fragment_index, range) in fragment_ranges.into_iter().enumerate() {
        let chunk = session_part
            .get(range)
            .ok_or("synthetic plaintext split is invalid")?;
        let encrypted = run(
            chunk,
            &Recipe {
                steps: vec![Operation::Sha256CounterXor {
                    seed: OperandRef::from(seed.clone()),
                    initial_counter: 0,
                    counter_width: CounterWidth::OneByte,
                    counter_byte_order: CounterByteOrder::BigEndian,
                    seed_order: SeedCounterOrder::SeedThenCounter,
                }],
                constraints: Vec::new(),
            },
        )?;
        let mut payload = vec![0x4d];
        payload.extend_from_slice(&encrypted.output);
        let sequence = u16::try_from(artifact_part * 2 + fragment_index)?;
        payload_records.push(synthetic_protocol_record([0xb2, 0x39], sequence, &payload)?);
    }
    if session_index.is_multiple_of(2) {
        for payload_record in payload_records {
            wire.extend_from_slice(&payload_record);
        }
    } else {
        for payload_record in payload_records.into_iter().rev() {
            wire.extend_from_slice(&payload_record);
        }
    }

    Ok(wire)
}

fn select_session_relative_report(
    case: &Case,
    expected_output: &[u8],
) -> Option<(u64, Value, u64)> {
    case.nodes()
        .iter()
        .filter(|n| n.kind == "recovery_relational_transform_report")
        .find_map(|node| {
            let report: Value =
                serde_json::from_slice(&case.blob(node.blob.as_deref()?)?.bytes).ok()?;
            let out_id = case
                .edges()
                .expect("read fixture relationships")
                .iter()
                .find_map(|edge| {
                    if edge.from != node.id || edge.relation != "supports_relational_output" {
                        return None;
                    }
                    let out = case.node(edge.to)?;
                    if out.kind != "relational_transform_output"
                        || out.details.get("report_node_id").and_then(Value::as_u64)
                            != Some(node.id)
                    {
                        return None;
                    }
                    (case.blob(out.blob.as_deref()?)?.bytes.as_slice() == expected_output)
                        .then_some(out.id)
                })?;
            Some((node.id, report, out_id))
        })
}

pub(super) fn assert_report_links_exact_output(
    case: &Case,
    report_node_id: u64,
    output_node_id: u64,
    report: &Value,
    expected_output: &[u8],
) -> TestResult<()> {
    assert!(
        case.edges()
            .expect("read fixture relationships")
            .iter()
            .any(|edge| {
                edge.from == report_node_id
                    && edge.to == output_node_id
                    && edge.relation == "supports_relational_output"
            }),
        "the selected exact output is not linked to its report"
    );
    let output = case
        .node(output_node_id)
        .filter(|node| node.kind == "relational_transform_output")
        .ok_or("the selected exact output node is missing")?;
    assert_eq!(
        output.details.get("report_node_id").and_then(Value::as_u64),
        Some(report_node_id),
        "the linked output must name its supporting report"
    );
    let candidate_index = output
        .details
        .get("candidate_index")
        .and_then(Value::as_u64)
        .ok_or("the linked output omitted its candidate identity")?;
    let accepted_check = report
        .get("application_evidence_checks")
        .and_then(Value::as_array)
        .and_then(|checks| {
            checks.iter().find(|check| {
                check.get("candidate_index").and_then(Value::as_u64) == Some(candidate_index)
                    && check.get("artifact_validated") == Some(&Value::Bool(true))
            })
        })
        .ok_or("the report omitted exact validation for the linked candidate")?;
    let accepted_artifact = accepted_check
        .pointer("/accepted_record_schema/artifact_receipt")
        .ok_or("the linked candidate omitted its accepted artifact receipt")?;
    let expected_sha256 = l2_workbench::sha256(expected_output);
    assert_eq!(
        accepted_artifact
            .get("output_sha256")
            .and_then(Value::as_str),
        Some(expected_sha256.as_str())
    );
    assert_eq!(
        accepted_artifact
            .get("output_length")
            .and_then(Value::as_u64),
        u64::try_from(expected_output.len()).ok()
    );
    assert_eq!(
        output.details.get("sha256").and_then(Value::as_str),
        Some(expected_sha256.as_str())
    );
    assert_eq!(
        output.details.get("length").and_then(Value::as_u64),
        u64::try_from(expected_output.len()).ok()
    );
    let blob_id = output
        .blob
        .as_deref()
        .ok_or("the linked relational output has no bytes")?;
    let blob = case
        .blob(blob_id)
        .ok_or("the linked relational output bytes are missing")?;
    assert_eq!(
        blob.bytes.as_slice(),
        expected_output,
        "the selected relational report must link the exact expected PNG bytes"
    );
    Ok(())
}
