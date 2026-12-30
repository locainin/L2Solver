use super::{find_node, schema_bytes};
use crate::workbench::records::service::{self, RecordServiceInput};
use l2_workbench::{
    evidence::{
        Case, EvidenceStatus, PublishedEvidenceLimits, decode_published_evidence,
        write_published_case,
    },
    protocol::{RecordLimits, RecordSchema},
};
use serde_json::{Value, json};
use std::{error::Error, io::Cursor};

type TestResult<T> = Result<T, Box<dyn Error>>;

fn append_record(bytes: &mut Vec<u8>, identifier: [u8; 2], sequence: u16, payload: u8) {
    bytes.extend_from_slice(&identifier);
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes.extend_from_slice(&1_u16.to_be_bytes());
    bytes.push(payload);
}

fn fixture() -> TestResult<(Case, [u64; 3], RecordSchema)> {
    let mut first = vec![2];
    append_record(&mut first, *b"A1", 0, b'a');
    append_record(&mut first, *b"B1", 4, b'b');
    let mut second = vec![2];
    append_record(&mut second, *b"A1", 2, b'c');
    append_record(&mut second, *b"A1", 2, b'd');
    let truncated = [1, b'A', b'1', 0, 0, 0, 3, b'x'];

    let mut case = Case::new();
    let inputs = [
        case.add_bytes_node("record_part", &first, Vec::new(), json!({}))?,
        case.add_bytes_node("record_part", &second, Vec::new(), json!({}))?,
        case.add_bytes_node("record_part", &truncated, Vec::new(), json!({}))?,
    ];
    Ok((case, inputs, serde_json::from_slice(schema_bytes())?))
}

fn receipt(case: &Case, node_id: u64) -> TestResult<Value> {
    let blob_id = find_node(case, node_id)?
        .blob
        .as_deref()
        .ok_or("record receipt has no blob")?;
    let blob = case.blob(blob_id).ok_or("record receipt blob is missing")?;
    Ok(serde_json::from_slice(&blob.bytes)?)
}

#[test]
fn discovered_groups_keep_exact_contradictions_and_inputs_in_one_receipt() -> TestResult<()> {
    let (mut case, inputs, schema) = fixture()?;
    let [first_input, second_input, rejected_input] = inputs;
    let prepared = service::prepare_recovery(
        &case,
        &RecordServiceInput {
            selected_node_ids: &inputs,
            count_sources: None,
            schema: &schema,
            limits: RecordLimits::default(),
        },
    )?;
    let outcome = service::commit_recovery(
        &mut case,
        prepared,
        service::RecordGroupIssues::Receipt(&service::CandidateIndex::default()),
        false,
    )?;
    let receipt_node = find_node(&case, outcome.outcome.receipt_node_id)?;
    assert_eq!(
        receipt_node.details.get("group_issue_representation"),
        Some(&json!("parse_receipt"))
    );
    assert_eq!(
        receipt_node.details.get("incomplete_group_count"),
        Some(&json!(2))
    );
    assert_eq!(outcome.outcome.issue_node_ids.len(), 0);
    assert_eq!(outcome.rejected_inputs.len(), 1);
    assert_eq!(
        outcome
            .rejected_inputs
            .first()
            .map(|item| item.input_node_id),
        Some(rejected_input)
    );
    assert_eq!(outcome.outcome.group_node_ids.len(), 2);
    assert!(!outcome.outcome.groups_complete);

    let parsed = receipt(&case, receipt_node.id)?;
    assert_diagnostics(&parsed, inputs);
    let candidate_id = *outcome
        .outcome
        .group_node_ids
        .first()
        .ok_or("candidate group is missing")?;
    assert_candidate(&case, candidate_id, [first_input, second_input])?;
    assert_published_receipt(&case, receipt_node.id, &parsed)?;
    Ok(())
}

fn assert_diagnostics(parsed: &Value, inputs: [u64; 3]) {
    let [first_input, second_input, rejected_input] = inputs;
    assert_eq!(parsed.get("assembly_input_indexes"), Some(&json!([0, 1])));
    assert_eq!(
        parsed.pointer("/inputs/0/input_node"),
        Some(&json!(first_input))
    );
    assert_eq!(
        parsed.pointer("/inputs/1/input_node"),
        Some(&json!(second_input))
    );
    assert_eq!(
        parsed.pointer("/inputs/2/input_node"),
        Some(&json!(rejected_input))
    );
    assert!(
        parsed
            .pointer("/inputs/2/parse_error")
            .and_then(Value::as_str)
            .is_some()
    );
    assert_eq!(
        parsed.pointer("/assembly/terminal_sequence"),
        Some(&json!(4))
    );
    assert_eq!(
        parsed.pointer("/assembly/groups/0/identifier"),
        Some(&json!([65, 49]))
    );
    assert_eq!(
        parsed.pointer("/assembly/groups/0/missing_sequences"),
        Some(&json!([1, 3, 4]))
    );
    assert_eq!(
        parsed.pointer("/assembly/groups/0/missing_sequence_count"),
        Some(&json!(3))
    );
    assert_eq!(
        parsed.pointer("/assembly/groups/0/duplicate_sequences"),
        Some(&json!([2]))
    );
    assert_eq!(
        parsed.pointer("/assembly/groups/0/parts/0/input_index"),
        Some(&json!(0))
    );
    assert_eq!(
        parsed.pointer("/assembly/groups/0/parts/1/input_index"),
        Some(&json!(1))
    );
    assert_eq!(
        parsed.pointer("/assembly/groups/1/identifier"),
        Some(&json!([66, 49]))
    );
    assert_eq!(
        parsed.pointer("/assembly/groups/1/missing_sequences"),
        Some(&json!([0, 1, 2, 3]))
    );
}

fn assert_candidate(case: &Case, candidate_id: u64, inputs: [u64; 2]) -> TestResult<()> {
    // Candidate payloads and their exact source links remain available to later tasks
    let candidate = find_node(case, candidate_id)?;
    assert_eq!(candidate.kind, "record_candidate");
    let candidate_blob = case
        .blob(
            candidate
                .blob
                .as_deref()
                .ok_or("candidate blob is missing")?,
        )
        .ok_or("candidate bytes are missing")?;
    assert_eq!(candidate_blob.bytes, b"acd");
    for input in inputs {
        assert!(case.edges()?.iter().any(|edge| {
            edge.from == input
                && edge.to == candidate.id
                && edge.relation == "candidate_from"
                && edge.status == EvidenceStatus::Observed
        }));
    }
    assert!(
        !case
            .nodes()
            .iter()
            .any(|node| node.kind == "record_group_issue")
    );
    Ok(())
}

fn assert_published_receipt(case: &Case, node_id: u64, parsed: &Value) -> TestResult<()> {
    // The published reader must recover the complete diagnostic payload
    let mut encoded = Vec::new();
    write_published_case(case, &json!({"kind":"test"}), 1, &mut encoded, None)?;
    let mut decoded = Vec::new();
    decode_published_evidence(
        l2_workbench::evidence::PUBLISHED_EVIDENCE_ENCODING_VERSION,
        Cursor::new(&encoded),
        &mut decoded,
        PublishedEvidenceLimits::new(1_000_000, 100_000),
    )?;
    let published: Value = serde_json::from_slice(&decoded)?;
    let receipt_blob_id = find_node(case, node_id)?
        .blob
        .as_deref()
        .ok_or("record receipt has no blob")?;
    let published_blob = published
        .get("blobs")
        .and_then(Value::as_array)
        .and_then(|blobs| {
            blobs
                .iter()
                .find(|blob| blob.get("id").and_then(Value::as_str) == Some(receipt_blob_id))
        })
        .ok_or("published receipt blob is missing")?;
    assert_eq!(published_blob.get("inline_payload"), Some(parsed));
    assert!(
        decode_published_evidence(
            l2_workbench::evidence::PUBLISHED_EVIDENCE_ENCODING_VERSION,
            Cursor::new(&encoded),
            Vec::new(),
            PublishedEvidenceLimits::new(1_000_000, 32),
        )
        .is_err()
    );
    let mut corrupted = encoded.clone();
    let marker = b"\"parse_receipt\"";
    let marker_start = corrupted
        .windows(marker.len())
        .position(|window| window == marker)
        .ok_or("receipt representation marker is missing")?;
    *corrupted
        .get_mut(marker_start + 1)
        .ok_or("receipt representation marker is truncated")? = b'P';
    assert!(
        decode_published_evidence(
            l2_workbench::evidence::PUBLISHED_EVIDENCE_ENCODING_VERSION,
            Cursor::new(&corrupted),
            Vec::new(),
            PublishedEvidenceLimits::new(1_000_000, 100_000),
        )
        .is_err(),
        "a changed receipt representation must fail the Case identity check"
    );
    Ok(())
}

#[test]
fn discovered_complete_objects_keep_their_exact_bytes_and_group_links() -> TestResult<()> {
    let mut bytes = vec![6];
    for sequence in 0_u16..=4 {
        append_record(&mut bytes, *b"A1", sequence, b'a' + u8::try_from(sequence)?);
    }
    append_record(&mut bytes, *b"B1", 4, b'z');
    let mut case = Case::new();
    let source = case.add_bytes_node("record_part", &bytes, Vec::new(), json!({}))?;
    let schema: RecordSchema = serde_json::from_slice(schema_bytes())?;
    let prepared = service::prepare_recovery(
        &case,
        &RecordServiceInput {
            selected_node_ids: &[source],
            count_sources: None,
            schema: &schema,
            limits: RecordLimits::default(),
        },
    )?;
    let outcome = service::commit_recovery(
        &mut case,
        prepared,
        service::RecordGroupIssues::Receipt(&service::CandidateIndex::default()),
        false,
    )?;
    let receipt_node = find_node(&case, outcome.outcome.receipt_node_id)?;
    assert_eq!(
        receipt_node.details.get("incomplete_group_count"),
        Some(&json!(1))
    );
    assert_eq!(outcome.outcome.group_node_ids.len(), 2);
    assert_eq!(outcome.outcome.issue_node_ids.len(), 0);
    let object = outcome
        .outcome
        .group_node_ids
        .iter()
        .find_map(|id| case.node(*id).filter(|node| node.kind == "record_object"))
        .ok_or("complete record object is missing")?;
    let object_bytes = case
        .blob(object.blob.as_deref().ok_or("record object has no blob")?)
        .ok_or("record object bytes are missing")?;
    assert_eq!(object_bytes.bytes, b"abcde");
    assert!(case.edges()?.iter().any(|edge| {
        edge.from == source && edge.to == object.id && edge.relation == "assembled_from"
    }));
    assert!(case.edges()?.iter().any(|edge| {
        edge.from == receipt_node.id && edge.to == object.id && edge.relation == "produced"
    }));
    let parsed = receipt(&case, receipt_node.id)?;
    assert_eq!(
        parsed.pointer("/assembly/groups/0/complete"),
        Some(&json!(true))
    );
    assert_eq!(
        parsed.pointer("/assembly/groups/1/complete"),
        Some(&json!(false))
    );
    Ok(())
}

#[test]
fn caller_supplied_record_schemas_keep_individual_issue_nodes() -> TestResult<()> {
    let (mut case, inputs, schema) = fixture()?;
    let prepared = service::prepare_recovery(
        &case,
        &RecordServiceInput {
            selected_node_ids: &inputs,
            count_sources: None,
            schema: &schema,
            limits: RecordLimits::default(),
        },
    )?;
    let outcome = service::commit_recovery(
        &mut case,
        prepared,
        service::RecordGroupIssues::Individual,
        false,
    )?;
    assert_eq!(outcome.outcome.issue_node_ids.len(), 2);
    assert!(
        find_node(&case, outcome.outcome.receipt_node_id)?
            .details
            .get("group_issue_representation")
            .is_none()
    );
    assert!(outcome.outcome.issue_node_ids.iter().all(|id| {
        case.node(*id)
            .is_some_and(|node| node.kind == "record_group_issue")
    }));
    Ok(())
}

#[test]
fn dense_single_frame_candidates_keep_exact_input_and_receipt_ids() -> TestResult<()> {
    let mut data = vec![1];
    append_record(&mut data, *b"AA", 1, 23);
    let mut case = Case::new();
    let input = case.add_bytes_node("custom_protocol_frame", &data, Vec::new(), json!({}))?;
    for _ in 0..l2_workbench::protocol::MAX_PROTOCOL_SAMPLES {
        case.add_node("observation", None, Vec::new(), json!({}))?;
    }
    let prepared = service::prepare_recovery(
        &case,
        &RecordServiceInput {
            selected_node_ids: &[input],
            count_sources: None,
            schema: &serde_json::from_slice(schema_bytes())?,
            limits: RecordLimits::default(),
        },
    )?;
    let result = service::commit_recovery(
        &mut case,
        prepared,
        service::RecordGroupIssues::Receipt(&service::CandidateIndex::default()),
        false,
    )?;
    let candidate = find_node(
        &case,
        *result
            .outcome
            .group_node_ids
            .first()
            .ok_or("missing candidate")?,
    )?;
    assert_eq!(candidate.kind, "record_candidate");
    assert_eq!(candidate.details.get("input_node"), Some(&json!(input)));
    assert_eq!(
        candidate.details.get("receipt_node"),
        Some(&json!(result.outcome.receipt_node_id))
    );
    assert_eq!(candidate.details.get("group_index"), Some(&json!(0)));
    assert_eq!(
        candidate.details.get("group_details"),
        Some(&json!("parse_receipt"))
    );
    assert!(candidate.details.get("identifier_preview").is_none());
    assert_eq!(candidate.details.get("group_complete"), Some(&json!(false)));
    assert_eq!(
        candidate.details.get("completion_basis"),
        Some(&json!("operator_terminal_sequence"))
    );
    let group = receipt(&case, result.outcome.receipt_node_id)?;
    assert_eq!(
        candidate.details.get("record_count"),
        group.pointer("/assembly/groups/0/record_count")
    );
    assert!(!case.edges()?.iter().any(|edge| edge.to == candidate.id
        && matches!(
            edge.relation.as_str(),
            "candidate_from" | "retained_candidate"
        )));
    let report = receipt(&case, result.outcome.receipt_node_id)?;
    assert_eq!(report.pointer("/inputs/0/input_node"), Some(&json!(input)));
    case.validate()?;
    Ok(())
}

#[test]
fn repeated_native_group_shares_bytes_only_with_the_same_frame_and_ordinal() -> TestResult<()> {
    let mut case = Case::new();
    let mut bytes = vec![1];
    append_record(&mut bytes, *b"AB", 1, 23);
    let input = case.add_bytes_node("custom_protocol_frame", &bytes, Vec::new(), json!({}))?;
    let other = case.add_bytes_node("custom_protocol_frame", &bytes, Vec::new(), json!({}))?;
    for _ in 0..l2_workbench::protocol::MAX_PROTOCOL_SAMPLES {
        case.add_node("observation", None, Vec::new(), json!({}))?;
    }
    let mut schema: RecordSchema = serde_json::from_slice(schema_bytes())?;
    schema.terminal_sequence = None;
    let mut retained = Vec::new();
    let mut index = service::CandidateIndex::default();
    for (id, identifier_width) in [(input, 2), (input, 1), (other, 1)] {
        schema.identifier.width = identifier_width;
        let prepared = service::prepare_recovery(
            &case,
            &RecordServiceInput {
                selected_node_ids: &[id],
                count_sources: None,
                schema: &schema,
                limits: RecordLimits::default(),
            },
        )?;
        let result = service::commit_recovery(
            &mut case,
            prepared,
            service::RecordGroupIssues::Receipt(&index),
            false,
        )?;
        let child = *result
            .outcome
            .group_node_ids
            .first()
            .ok_or("missing group")?;
        let key = service::candidate_key(find_node(&case, child)?).ok_or("missing group key")?;
        index.insert(key, child, &mut None)?;
        retained.push((child, result.outcome.receipt_node_id));
    }
    let [a, b, c] = retained.as_slice() else {
        return Err("lost results".into());
    };
    assert_eq!(a.0, b.0);
    assert_ne!(a.1, b.1);
    assert_ne!(b.0, c.0);
    let selector = "/assembly/groups/0/identifier";
    assert_eq!(
        receipt(&case, a.1)?.pointer(selector),
        Some(&json!([65, 66]))
    );
    assert_eq!(receipt(&case, b.1)?.pointer(selector), Some(&json!([65])));
    case.validate()?;
    Ok(())
}

#[test]
fn alternate_payloads_and_ordered_groups_keep_independent_representatives() -> TestResult<()> {
    let mut case = Case::new();
    let mut inputs = Vec::new();
    for sequence in [1, 2] {
        // Both layouts consume the entire frame. One includes the inner length byte
        let bytes = [1, b'A', b'B', 0, sequence, 0, 2, 1, 23];
        inputs.push(case.add_bytes_node("custom_protocol_frame", &bytes, Vec::new(), json!({}))?);
    }
    for _ in 0..l2_workbench::protocol::MAX_PROTOCOL_SAMPLES {
        case.add_node("observation", None, Vec::new(), json!({}))?;
    }
    let mut outer: RecordSchema = serde_json::from_slice(schema_bytes())?;
    outer.terminal_sequence = None;
    let mut inner = outer.clone();
    inner.length.offset = 6;
    inner.length.width = 1;
    inner.data_offset = 7;
    let mut index = service::CandidateIndex::default();
    let mut recover = |ids: &[u64], schema: &RecordSchema| -> TestResult<u64> {
        let prepared = service::prepare_recovery(
            &case,
            &RecordServiceInput {
                selected_node_ids: ids,
                count_sources: None,
                schema,
                limits: RecordLimits::default(),
            },
        )?;
        let result = service::commit_recovery(
            &mut case,
            prepared,
            service::RecordGroupIssues::Receipt(&index),
            false,
        )?;
        let child = *result
            .outcome
            .group_node_ids
            .first()
            .ok_or("missing candidate")?;
        if let Some(key) = service::candidate_key(find_node(&case, child)?) {
            index.insert(key, child, &mut None)?;
        }
        Ok(child)
    };
    let one = inputs.first_chunk::<1>().ok_or("missing input")?;
    let first = recover(one, &outer)?;
    let second = recover(one, &inner)?;
    assert_ne!(first, second);
    assert_eq!(recover(one, &inner)?, second);
    assert_eq!(recover(one, &outer)?, first);
    let pair = recover(&inputs, &outer)?;
    let mut reversed = inputs.clone();
    reversed.reverse();
    assert_ne!(pair, recover(&reversed, &outer)?);
    assert_eq!(recover(&inputs, &outer)?, pair);
    case.validate()?;
    Ok(())
}
