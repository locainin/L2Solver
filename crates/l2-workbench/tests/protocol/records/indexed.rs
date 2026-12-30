//! The disk index preserves byte provenance across independent frame parses

use super::{
    RecordLimits, TestResult, counted_bytes, counted_payload_schema, parse_records,
    schema_with_terminal_sequence,
};
use l2_workbench::protocol::{RecordInput, RecordRunIndex, assemble_record_groups};

#[test]
fn indexed_record_spans_match_direct_assembly() -> TestResult {
    let schema = schema_with_terminal_sequence(&counted_payload_schema(), 1)?;
    let limits = RecordLimits::default();
    let bytes = counted_bytes(&[
        (b"B2", 0, b"other"),
        (b"A1", 1, b"second"),
        (b"A1", 0, b"first"),
    ]);
    let report = parse_records(&bytes, &schema)?;
    let reference = assemble_record_groups(&bytes, &report, limits)?;
    let mut indexed = RecordRunIndex::new()?;
    indexed.append(0, &bytes, 0, &report, limits)?;
    let decoded: RecordRunIndex = serde_json::from_slice(&serde_json::to_vec(&indexed)?)?;
    // Logical rows in a checkpoint need independent validation before use
    assert!(
        decoded
            .assemble(&[RecordInput::new(&bytes)], &schema, limits)
            .is_err()
    );
    let result = indexed.assemble(&[RecordInput::new(&bytes)], &schema, limits)?;
    assert_eq!(
        serde_json::to_value(result.report())?,
        serde_json::to_value(reference.report())?
    );
    assert_eq!(
        result.group(b"A1").ok_or("A1")?.bytes(),
        Some(&b"firstsecond"[..])
    );
    Ok(())
}

#[test]
fn indexed_record_spans_bind_frame_and_source_contents() -> TestResult {
    let schema = counted_payload_schema();
    let limits = RecordLimits::default();
    let frame = counted_bytes(&[(b"A1", 0, b"first")]);
    let source = [b"gap".as_slice(), &frame].concat();
    let report = parse_records(&frame, &schema)?;
    let mut indexed = RecordRunIndex::new()?;
    assert!(indexed.append(0, &source, 0, &report, limits).is_err());
    indexed.append(0, &source, 3, &report, limits)?;
    let mut changed = source;
    *changed.last_mut().ok_or("empty source")? ^= 1;
    assert!(
        indexed
            .assemble(&[RecordInput::new(&changed)], &schema, limits)
            .is_err()
    );
    Ok(())
}

#[test]
fn indexed_record_spans_recheck_aggregate_limits() -> TestResult {
    use l2_workbench::protocol::RecordError;
    let schema = counted_payload_schema();
    let frame = counted_bytes(&[(b"A1", 0, b"first")]);
    let report = parse_records(&frame, &schema)?;
    let source = frame.repeat(2);
    let mut indexed = RecordRunIndex::new()?;
    indexed.append(0, &source, 0, &report, RecordLimits::default())?;
    indexed.append(0, &source, frame.len(), &report, RecordLimits::default())?;
    let smaller = RecordLimits {
        max_input_bytes: frame.len(),
        ..RecordLimits::default()
    };
    let Err(error) = indexed.assemble(&[RecordInput::new(&source)], &schema, smaller) else {
        return Err("assembled past the reduced input limit".into());
    };
    assert!(
        matches!(error.downcast_ref::<RecordError>(), Some(RecordError::InputTooLarge { length, maximum }) if *length == source.len() && *maximum == frame.len())
    );
    Ok(())
}

#[test]
fn indexed_runs_preserve_order_and_local_offsets() -> TestResult {
    use l2_workbench::protocol::{RecordAssemblyInput, assemble_record_groups_from_inputs};
    let schema = counted_payload_schema();
    let limits = RecordLimits::default();
    let first = counted_bytes(&[(b"A1", 1, b"second"), (b"A1", 1, b"tie")]);
    let second = counted_bytes(&[(b"A1", 0, b"first"), (b"A1", 1, b"last")]);
    let first_report = parse_records(&first, &schema)?;
    let second_report = parse_records(&second, &schema)?;
    let reference = assemble_record_groups_from_inputs(
        &[
            RecordAssemblyInput::new(&first, &first_report),
            RecordAssemblyInput::new(&second, &second_report),
        ],
        limits,
    )?;
    let mut indexed = RecordRunIndex::new()?;
    indexed.append(0, &first, 0, &first_report, limits)?;
    indexed.append(1, &second, 0, &second_report, limits)?;
    let actual = indexed.assemble(
        &[RecordInput::new(&first), RecordInput::new(&second)],
        &schema,
        limits,
    )?;
    assert_eq!(
        serde_json::to_value(actual.report())?,
        serde_json::to_value(reference.report())?
    );
    assert_eq!(
        actual.group(b"A1").ok_or("group")?.candidate_bytes(),
        b"firstsecondtielast"
    );
    Ok(())
}
