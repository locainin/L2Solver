use super::{
    counted_bytes, counted_payload_schema, parse_and_assemble, schema_with_terminal_sequence,
};
use crate::support::TestResult;
use l2_workbench::protocol::{
    RecordAssemblyInput, RecordAssemblyPart, RecordError, RecordGroupOutcome, RecordLimits,
    assemble_record_groups, assemble_record_groups_from_inputs, parse_records,
};

#[test]
fn parses_and_assembles_explicit_terminal_contiguous_missing_and_beyond_groups() -> TestResult {
    // 1. Explicit records, complete + incomplete groups, and JSON report
    let bytes = counted_bytes(&[
        (b"A1", 0, b"first"),
        (b"B2", 0, b"other"),
        (b"A1", 1, b"second"),
    ]);
    let s1 = schema_with_terminal_sequence(&counted_payload_schema(), 1)?;
    let parsed = parse_records(&bytes, &s1)?;
    assert_eq!(
        (parsed.declared_count(), parsed.records().len()),
        (Some(3), 3)
    );
    let r0 = parsed.records().first().ok_or("r0")?;
    assert_eq!((r0.record.start, r0.payload.start, r0.sequence), (1, 11, 0));
    assert_eq!(r0.identifier.as_slice(), b"A1");
    assert_eq!(parsed.input_sha256(), l2_workbench::sha256(&bytes));

    let assembled = assemble_record_groups(&bytes, &parsed, RecordLimits::default())?;
    let (a1, b2) = (
        assembled.group(b"A1").ok_or("A1")?,
        assembled.group(b"B2").ok_or("B2")?,
    );
    assert!(
        a1.receipt().complete
            && a1.receipt().record_count == 2
            && a1.receipt().output_sha256.is_some()
    );
    assert_eq!(a1.bytes(), Some(&b"firstsecond"[..]));
    let [p0, p1] = a1.receipt().parts.as_slice() else {
        return Err("expected 2 parts".into());
    };
    assert_eq!((p0.record_index, p0.sequence, p0.input.start), (0, 0, 11));
    assert_eq!((p0.output.start, p0.output.end), (0, 5));
    assert_eq!(
        (p1.record_index, p1.sequence, p1.output.start, p1.output.end),
        (2, 1, 5, 11)
    );
    assert!(!b2.receipt().complete && b2.bytes().is_none() && b2.candidate_bytes() == b"other");

    let json_rep = serde_json::to_value(assembled.report())?;
    assert_eq!(
        json_rep.get("terminal_sequence"),
        Some(&serde_json::json!(1))
    );
    assert_eq!(
        json_rep
            .get("groups")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(2)
    );
    Ok(())
}

#[test]
fn assembles_contiguous_missing_suffix_and_beyond_terminal_groups() -> TestResult {
    let base = counted_payload_schema();
    let two = counted_bytes(&[(b"A1", 0, b"first"), (b"A1", 1, b"second")]);

    // No terminal sequence
    let no_term = parse_and_assemble(&two, &base, RecordLimits::default())?;
    let g = no_term.group(b"A1").ok_or("nt")?;
    assert!(!g.receipt().complete && g.bytes().is_none() && g.candidate_bytes() == b"firstsecond");
    assert_eq!(
        (g.receipt().parts.len(), no_term.report().terminal_sequence),
        (2, None)
    );

    // Missing terminal suffix
    let s2 = schema_with_terminal_sequence(&base, 2)?;
    let suf = parse_and_assemble(&two, &s2, RecordLimits::default())?;
    let g = suf.group(b"A1").ok_or("suf")?;
    assert!(!g.receipt().complete && g.bytes().is_none() && g.candidate_bytes() == b"firstsecond");
    assert_eq!(g.receipt().missing_sequence_count, 1);
    assert_eq!(g.receipt().missing_sequences, [2]);

    // Beyond terminal sequence
    let three = counted_bytes(&[
        (b"A1", 0, b"first"),
        (b"A1", 1, b"second"),
        (b"A1", 2, b"extra"),
    ]);
    let s1 = schema_with_terminal_sequence(&base, 1)?;
    let bey = parse_and_assemble(&three, &s1, RecordLimits::default())?;
    let g = bey.group(b"A1").ok_or("bey")?;
    assert!(!g.receipt().complete && g.receipt().missing_sequence_count == 0);
    assert_eq!(g.receipt().sequences_after_terminal, [2]);
    assert_eq!(g.candidate_bytes(), b"firstsecondextra");
    Ok(())
}

#[test]
fn assembly_tracks_duplicates_missing_gaps_and_issue_examples() -> TestResult {
    // 1. Sequence base, duplicates, missing, and before-base tracking
    let mut schema = counted_payload_schema();
    schema.sequence_base = 2;
    let b1 = counted_bytes(&[
        (b"G5", 1, b"before"),
        (b"G5", 2, b"start"),
        (b"G5", 4, b"late"),
        (b"G5", 4, b"again"),
    ]);
    let a1 = parse_and_assemble(&b1, &schema, RecordLimits::default())?;
    let g1 = a1.group(b"G5").ok_or("G5")?;
    assert!(!g1.receipt().complete && g1.bytes().is_none() && g1.receipt().output_sha256.is_some());
    assert_eq!(g1.receipt().missing_sequence_count, 1);
    assert_eq!(g1.receipt().missing_sequences, [3]);
    assert_eq!(g1.receipt().duplicate_sequences, [4]);
    assert_eq!(g1.receipt().sequences_before_base, [1]);
    assert_eq!(
        (g1.receipt().output_length, g1.receipt().parts.len()),
        (Some(20), 4)
    );
    assert_eq!(g1.candidate_bytes(), b"beforestartlateagain");

    // 2. Duplicate conflict at terminal sequence stays incomplete
    let b2 = counted_bytes(&[(b"A1", 0, b"archive"), (b"A1", 0, b"conflicting payload")]);
    let s0 = schema_with_terminal_sequence(&counted_payload_schema(), 0)?;
    let a2 = parse_and_assemble(&b2, &s0, RecordLimits::default())?;
    let g2 = a2.group(b"A1").ok_or("A1")?;
    assert!(
        !g2.receipt().complete && g2.bytes().is_none() && g2.receipt().duplicate_sequences == [0]
    );
    assert_eq!(g2.candidate_bytes(), b"archiveconflicting payload");

    // 3. Duplicate example omission & sparse u32::MAX gap
    let b3 = counted_bytes(&[
        (b"D4", 0, b"zero"),
        (b"D4", 1, b"one-a"),
        (b"D4", 1, b"one-b"),
        (b"D4", 2, b"two-a"),
        (b"D4", 2, b"two-b"),
        (b"D4", 2, b"two-c"),
    ]);
    let a3 = parse_and_assemble(
        &b3,
        &counted_payload_schema(),
        RecordLimits {
            max_issue_examples: 1,
            ..RecordLimits::default()
        },
    )?;
    let g3 = a3.group(b"D4").ok_or("D4")?;
    assert!(!g3.receipt().complete && g3.bytes().is_none());
    assert_eq!(
        (
            g3.receipt().duplicate_sequences.as_slice(),
            g3.receipt().omitted_duplicate_sequences
        ),
        ([1].as_slice(), 1)
    );

    let b4 = counted_bytes(&[(b"H6", 0, b"a"), (b"H6", u32::MAX, b"z")]);
    let smax = schema_with_terminal_sequence(&counted_payload_schema(), u64::from(u32::MAX))?;
    let a4 = parse_and_assemble(
        &b4,
        &smax,
        RecordLimits {
            max_issue_examples: 3,
            ..RecordLimits::default()
        },
    )?;
    let g4 = a4.group(b"H6").ok_or("H6")?;
    assert_eq!(
        g4.receipt().missing_sequence_count,
        u128::from(u32::MAX) - 1
    );
    assert_eq!(g4.receipt().missing_sequences, [1, 2, 3]);
    assert_eq!(
        g4.receipt().omitted_missing_sequences,
        u128::from(u32::MAX) - 4
    );
    Ok(())
}

#[test]
fn assembly_enforces_group_output_hash_report_and_multi_input_budgets() -> TestResult {
    let base = counted_payload_schema();
    let def = RecordLimits::default();

    // 1. TooManyGroups, OutputTooLarge, and mutated-input InvalidReport
    let g_bytes = counted_bytes(&[(b"A1", 0, b"a"), (b"B2", 0, b"b"), (b"C3", 0, b"c")]);
    assert!(matches!(
        assemble_record_groups(
            &g_bytes,
            &parse_records(&g_bytes, &base)?,
            RecordLimits {
                max_groups: 1,
                ..def
            }
        ),
        Err(RecordError::TooManyGroups {
            count: 2,
            maximum: 1
        })
    ));

    let o_bytes = counted_bytes(&[(b"J7", 0, b"large")]);
    let s0 = schema_with_terminal_sequence(&base, 0)?;
    assert!(matches!(
        assemble_record_groups(
            &o_bytes,
            &parse_records(&o_bytes, &s0)?,
            RecordLimits {
                max_output_bytes: 4,
                ..def
            }
        ),
        Err(RecordError::OutputTooLarge {
            length: 5,
            maximum: 4
        })
    ));

    let h_bytes = counted_bytes(&[(b"K8", 0, b"same-size")]);
    let h_parsed = parse_records(&h_bytes, &base)?;
    let mut sub = h_bytes;
    *sub.last_mut().ok_or("last")? ^= 1;
    assert!(matches!(
        assemble_record_groups(&sub, &h_parsed, def),
        Err(RecordError::InvalidReport)
    ));

    // 2. ReportTooLarge charging mappings
    let r_bytes = counted_bytes(&[(b"A1", 0, b"first"), (b"A1", 1, b"second")]);
    let s1 = schema_with_terminal_sequence(&base, 1)?;
    let r_parsed = parse_records(&r_bytes, &s1)?;
    let req = r_parsed.metadata_bytes()
        + std::mem::size_of::<RecordGroupOutcome>()
        + b"A1".len()
        + std::mem::size_of::<[u8; 32]>() * 2
        + 2 * std::mem::size_of::<RecordAssemblyPart>();
    assert!(matches!(
        assemble_record_groups(&r_bytes, &r_parsed, RecordLimits { max_report_bytes: req - 1, ..def }),
        Err(RecordError::ReportTooLarge { maximum, .. }) if maximum == req - 1
    ));
    Ok(())
}

#[test]
fn assembly_multi_input_mappings_and_aggregate_limits() -> TestResult {
    let base = counted_payload_schema();
    let def = RecordLimits::default();
    let s1 = schema_with_terminal_sequence(&base, 1)?;
    // 3. Multi-input ordered mappings and aggregate input/record limits
    let m1 = counted_bytes(&[(b"M9", 0, b"first"), (b"N0", 0, b"other")]);
    let m2 = counted_bytes(&[(b"M9", 1, b"second")]);
    let (p1, p2) = (parse_records(&m1, &s1)?, parse_records(&m2, &s1)?);
    let ins = [
        RecordAssemblyInput::new(&m1, &p1),
        RecordAssemblyInput::new(&m2, &p2),
    ];
    let multi = assemble_record_groups_from_inputs(&ins, def)?;
    let grp = multi.group(b"M9").ok_or("M9")?;
    assert_eq!(
        (grp.bytes(), multi.report().input_length),
        (Some(&b"firstsecond"[..]), m1.len() + m2.len())
    );
    let [pt0, pt1] = grp.receipt().parts.as_slice() else {
        return Err("2 parts".into());
    };
    assert_eq!(
        (
            pt0.input_index,
            pt0.record_index,
            pt0.output.start,
            pt0.output.end
        ),
        (0, 0, 0, 5)
    );
    assert_eq!(
        (
            pt1.input_index,
            pt1.record_index,
            pt1.output.start,
            pt1.output.end
        ),
        (1, 0, 5, 11)
    );
    assert!(matches!(
        assemble_record_groups_from_inputs(
            &ins,
            RecordLimits {
                max_input_bytes: m1.len() + m2.len() - 1,
                ..def
            }
        ),
        Err(RecordError::InputTooLarge { .. })
    ));
    assert!(matches!(
        assemble_record_groups_from_inputs(
            &ins,
            RecordLimits {
                max_records: 1,
                ..def
            }
        ),
        Err(RecordError::TooManyRecords {
            count: 2,
            maximum: 1
        })
    ));
    Ok(())
}
