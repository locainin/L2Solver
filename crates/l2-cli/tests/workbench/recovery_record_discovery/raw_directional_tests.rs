use super::*;

#[test]
fn default_recovery_decodes_raw_directional_runs_before_record_discovery() -> TestResult<()> {
    let RawDirectionalFixture {
        mut case,
        plaintext,
        run_nodes,
    } = build_raw_directional_fixture()?;
    let summary = recover_case_with_job(
        &mut case,
        RecoveryProfile::Normal,
        64 * 1024 * 1024,
        None,
        None,
        None,
        &std::env::temp_dir(),
    )?;
    assert!(summary.discovery.input_coverage_complete);
    assert!(reports_omit_observed_markers(&load_relational_reports(
        &case
    )));
    record_handoff::assert_exact_raw_handoff(&case, &plaintext, &run_nodes)
}

fn build_raw_directional_fixture() -> TestResult<RawDirectionalFixture> {
    let mut case = Case::new();
    let source = capture(&mut case, "raw-relational-recovery")?;
    let plaintext = synthetic_png([53, 109, 173])?;
    let chunk_weights = [1_usize, 2, 3, 1, 4, 2, 3, 4];
    let weight_total = chunk_weights.iter().sum::<usize>();
    let mut boundaries = Vec::with_capacity(chunk_weights.len() + 1);
    boundaries.push(0_usize);
    let mut cumulative_weight = 0_usize;
    for weight in chunk_weights {
        cumulative_weight = cumulative_weight
            .checked_add(weight)
            .ok_or("synthetic chunk weight overflow")?;
        boundaries.push(plaintext.len() * cumulative_weight / weight_total);
    }

    // Each raw direction contains two adjacent shuffled chunks from one PNG
    let artifact_part_by_session = [2_usize, 3, 0, 1];
    let mut run_nodes = Vec::with_capacity(artifact_part_by_session.len());
    for (session_index, artifact_part) in artifact_part_by_session.into_iter().enumerate() {
        let wire =
            raw_directional_session_wire(&plaintext, &boundaries, artifact_part, session_index)?;
        let packet = 50 + u64::try_from(session_index)? * 10;
        let context =
            add_session_context(&mut case, "raw-relational-direction", packet, 0, wire.len())?;
        let run_node =
            add_tcp_run_in_context(&mut case, &source, context.direction_node, packet, &wire)?;
        run_nodes.push(run_node);
    }

    Ok(RawDirectionalFixture {
        case,
        plaintext,
        run_nodes,
    })
}

fn raw_directional_session_wire(
    plaintext: &[u8],
    boundaries: &[usize],
    artifact_part: usize,
    session_index: usize,
) -> TestResult<Vec<u8>> {
    use l2_workbench::derivation::{
        CounterByteOrder, CounterWidth, OperandRef, Operation, Recipe, SeedCounterOrder, run,
    };

    let mut records = Vec::with_capacity(2);
    for fragment_index in 0..2_usize {
        let sequence_index = artifact_part * 2 + fragment_index;
        let start = *boundaries
            .get(sequence_index)
            .ok_or("synthetic chunk start is unavailable")?;
        let end = *boundaries
            .get(sequence_index + 1)
            .ok_or("synthetic chunk end is unavailable")?;
        let payload = plaintext
            .get(start..end)
            .ok_or("synthetic artifact chunk is invalid")?;
        records.push(record(b"\x35\xa1", u16::try_from(sequence_index)?, payload));
    }
    if session_index % 2 == 1 {
        records.reverse();
    }

    // Distinct seeds make each session require an independent learned transform
    let session_byte = u8::try_from(session_index)?;
    let seed = (0..8_u8)
        .map(|byte| byte.wrapping_add(session_byte.wrapping_mul(23)))
        .collect::<Vec<_>>();
    let clear_records = records.concat();
    let encrypted = run(
        &clear_records,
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
    let mut wire = vec![u8::try_from(seed.len())?];
    wire.extend_from_slice(&seed);
    wire.push(0x4d);
    wire.extend_from_slice(&encrypted.output);
    Ok(wire)
}

pub(super) fn load_relational_reports(case: &Case) -> Vec<Value> {
    case.nodes()
        .iter()
        .filter(|node| node.kind == "recovery_relational_transform_report")
        .filter_map(|node| node.blob.as_deref())
        .filter_map(|blob_id| case.blob(blob_id))
        .filter_map(|blob| serde_json::from_slice::<Value>(&blob.bytes).ok())
        .collect()
}

fn reports_omit_observed_markers(reports: &[Value]) -> bool {
    reports.iter().all(|report| {
        report
            .get("retained_rules")
            .and_then(Value::as_array)
            .is_none_or(|rules| {
                rules.iter().all(|rule| {
                    rule.pointer("/rule/seed_locator/marker").is_none()
                        && rule.pointer("/rule/payload_locator/marker").is_none()
                })
            })
    })
}

#[test]
fn clear_record_headers_do_not_admit_randomly_decoded_payloads() -> TestResult<()> {
    let mut case = Case::new();
    let source = capture(&mut case, "clear-header-random-payload")?;
    add_clear_header_random_sessions(&mut case, &source)?;
    let _summary = recover_case_with_job(
        &mut case,
        RecoveryProfile::Normal,
        64 * 1024 * 1024,
        None,
        None,
        None,
        &std::env::temp_dir(),
    )?;
    let reports = load_relational_reports(&case);
    assert!(reports.iter().any(|r| {
        r.get("application_evidence_checks")
            .and_then(Value::as_array)
            .is_some_and(|cs| {
                cs.iter().any(|c| {
                    c.get("status").and_then(Value::as_str) == Some("pending")
                        && c.pointer("/details/schema_only_constraints") == Some(&Value::Bool(true))
                })
            })
    }));
    assert!(!case.nodes().iter().any(|n| matches!(
        n.kind.as_str(),
        "relational_decoded_frame" | "relational_transform_output"
    )));
    Ok(())
}

fn add_clear_header_random_sessions(case: &mut Case, source: &str) -> TestResult<()> {
    use l2_workbench::derivation::{
        CounterByteOrder, CounterWidth, OperandRef, Operation, Recipe, SeedCounterOrder, run,
    };

    for session_index in 0..4_u64 {
        let session_byte = u8::try_from(session_index)?;
        let seed = (0..8_u8)
            .map(|byte| byte.wrapping_add(session_byte * 29))
            .collect::<Vec<_>>();
        let random_payload = (0..24_u8)
            .map(|byte| 0x31_u8.wrapping_add(byte.wrapping_add(session_byte * 3) % 47))
            .collect::<Vec<_>>();
        let encrypted = run(
            &random_payload,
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

        let mut seed_body = vec![0x6b];
        seed_body.extend_from_slice(&seed);
        let seed_message = synthetic_protocol_record([0x23, 0x71], 0, &seed_body)?;
        let mut payload_body = vec![0x4d];
        payload_body.extend_from_slice(&encrypted.output);
        let payload_message = synthetic_protocol_record([0xa4, 0x19], 0, &payload_body)?;
        let mut wire = seed_message;
        wire.extend_from_slice(&payload_message);

        let packet = 8 + session_index * 10;
        let context = add_session_context(
            case,
            "clear-header-random-payload-scope",
            packet,
            0,
            wire.len(),
        )?;
        add_tcp_run_in_context(case, source, context.direction_node, packet, &wire)?;
    }
    Ok(())
}
