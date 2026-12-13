use l2_workbench::protocol::{
    ByteField, ByteOrder, HeaderParseTemplate, IntegerField, RecordAssemblyInput,
    RecordAssemblyOutcome, RecordAssemblyPart, RecordCount, RecordError, RecordGroupOutcome,
    RecordInput, RecordLengthMeaning, RecordLimits, RecordSchema, assemble_record_groups,
    assemble_record_groups_from_inputs, parse_records, parse_records_with_limits,
};
use std::error::Error;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const fn int_field(offset: usize, width: usize, byte_order: ByteOrder) -> IntegerField {
    IntegerField {
        offset,
        width,
        byte_order,
    }
}

const fn counted_schema(id_w: usize, seq_w: usize, len_w: usize) -> RecordSchema {
    let seq_o = id_w;
    let len_o = id_w + seq_w;
    RecordSchema {
        records_offset: 1,
        count: RecordCount::Field {
            field: int_field(0, 1, ByteOrder::BigEndian),
        },
        identifier: ByteField {
            offset: 0,
            width: id_w,
        },
        sequence: int_field(seq_o, seq_w, ByteOrder::BigEndian),
        length: int_field(len_o, len_w, ByteOrder::BigEndian),
        data_offset: len_o + len_w,
        length_meaning: RecordLengthMeaning::PayloadBytes,
        sequence_base: 0,
        terminal_sequence: None,
    }
}

const fn counted_payload_schema() -> RecordSchema {
    counted_schema(2, 4, 4)
}

const fn one_record_header_schema() -> RecordSchema {
    counted_schema(1, 1, 1)
}

const fn direct_schema(
    count: RecordCount,
    seq: IntegerField,
    length: IntegerField,
    data_offset: usize,
    length_meaning: RecordLengthMeaning,
    sequence_base: u64,
) -> RecordSchema {
    RecordSchema {
        records_offset: 0,
        count,
        identifier: ByteField {
            offset: 0,
            width: 1,
        },
        sequence: seq,
        length,
        data_offset,
        length_meaning,
        sequence_base,
        terminal_sequence: None,
    }
}

fn schema_with_terminal_sequence(schema: &RecordSchema, terminal: u64) -> TestResult<RecordSchema> {
    let mut value = serde_json::to_value(schema)?;
    value
        .as_object_mut()
        .ok_or("record schema is not a JSON object")?
        .insert("terminal_sequence".to_owned(), serde_json::json!(terminal));
    Ok(serde_json::from_value(value)?)
}

fn counted_bytes(records: &[(&[u8], u32, &[u8])]) -> Vec<u8> {
    let mut bytes = vec![u8::try_from(records.len()).unwrap_or(u8::MAX)];
    for (id, seq, data) in records {
        bytes.extend_from_slice(id);
        bytes.extend_from_slice(&seq.to_be_bytes());
        bytes.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_be_bytes());
        bytes.extend_from_slice(data);
    }
    bytes
}

fn one_record_frame(id: u8, seq: u8, payload: &[u8]) -> TestResult<Vec<u8>> {
    let mut bytes = vec![1, id, seq, u8::try_from(payload.len())?];
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

fn template_for(bytes: &[u8], header_end: usize) -> TestResult<HeaderParseTemplate> {
    let limits = RecordLimits::default();
    let input = RecordInput::new(bytes);
    input
        .parse(&one_record_header_schema(), limits)?
        .header_only_template(&input, header_end, limits)?
        .ok_or_else(|| "canonical one-record report did not produce a header template".into())
}

fn parse_and_assemble(
    bytes: &[u8],
    schema: &RecordSchema,
    limits: RecordLimits,
) -> TestResult<RecordAssemblyOutcome> {
    Ok(assemble_record_groups(
        bytes,
        &parse_records(bytes, schema)?,
        limits,
    )?)
}

#[test]
fn header_template_rebinds_payload_and_rejects_changes_or_multi_record_shapes() -> TestResult {
    let limits = RecordLimits::default();
    let schema = one_record_header_schema();
    let orig = one_record_frame(b'X', 0, b"old")?;
    let changed = one_record_frame(b'X', 0, b"new")?;
    let orig_in = RecordInput::new(&orig);
    let orig_rep = orig_in.parse(&schema, limits)?;
    let template = orig_rep
        .header_only_template(&orig_in, 4, limits)?
        .ok_or("template")?;

    let ch_in = RecordInput::new(&changed);
    let rebound = template.rebind(&ch_in, limits)?;
    assert_eq!(rebound.schema(), &schema);
    assert_eq!(rebound.records(), orig_rep.records());
    assert_eq!(rebound.input_length(), changed.len());
    assert_eq!(rebound.input_sha256(), l2_workbench::sha256(&changed));
    assert_ne!(rebound.input_sha256(), orig_rep.input_sha256());
    let assembled = assemble_record_groups_from_inputs(
        &[RecordAssemblyInput::from_input(&ch_in, &rebound)?],
        limits,
    )?;
    assert_eq!(
        assembled.group(b"X").ok_or("group")?.candidate_bytes(),
        b"new"
    );

    // Changed identifier, sequence, length, count, or limits are rejected
    let mut bad_count = orig.clone();
    *bad_count.first_mut().ok_or("count")? = 2;
    for bad in [
        one_record_frame(b'Y', 0, b"old")?,
        one_record_frame(b'X', 1, b"old")?,
        one_record_frame(b'X', 0, b"long")?,
        bad_count,
    ] {
        assert!(template.rebind(&RecordInput::new(&bad), limits).is_err());
    }
    let tight = RecordLimits {
        max_issue_examples: limits.max_issue_examples.saturating_sub(1),
        ..limits
    };
    assert!(template.rebind(&orig_in, tight).is_err());

    // Not created for multiple records or body fields beyond header_end
    let mut multi = vec![2];
    multi.extend_from_slice(one_record_frame(b'X', 0, b"a")?.get(1..).ok_or("s0")?);
    multi.extend_from_slice(one_record_frame(b'X', 1, b"b")?.get(1..).ok_or("s1")?);
    let m_in = RecordInput::new(&multi);
    assert!(
        m_in.parse(&schema, limits)?
            .header_only_template(&m_in, 4, limits)?
            .is_none()
    );

    let mut body_schema = schema;
    body_schema.data_offset = 4;
    let body_bytes = [1, b'X', 0, 2, 0, b'a', b'b'];
    let b_in = RecordInput::new(&body_bytes);
    assert!(
        b_in.parse(&body_schema, limits)?
            .header_only_template(&b_in, 4, limits)?
            .is_none()
    );
    let _ = template_for(&orig, 4)?;
    Ok(())
}

#[test]
fn header_template_creation_enforces_all_canonical_record_limits() -> TestResult {
    let limits = RecordLimits::default();
    let bytes = one_record_frame(b'X', 0, b"old")?;
    let input = RecordInput::new(&bytes);
    let report = input.parse(&one_record_header_schema(), limits)?;
    assert!(matches!(
        report.header_only_template(
            &input,
            4,
            RecordLimits {
                max_groups: 0,
                ..limits
            }
        ),
        Err(RecordError::InvalidLimits)
    ));
    assert!(matches!(
        report.header_only_template(
            &input,
            4,
            RecordLimits {
                max_input_bytes: bytes.len() - 1,
                ..limits
            }
        ),
        Err(RecordError::InputTooLarge { .. })
    ));
    assert!(matches!(
        report.header_only_template(
            &input,
            4,
            RecordLimits {
                max_report_bytes: report.metadata_bytes() - 1,
                ..limits
            }
        ),
        Err(RecordError::ReportTooLarge { .. })
    ));

    let wide = [1, b'X', b'Y', 0, 2, b'a', b'b'];
    let w_in = RecordInput::new(&wide);
    let w_rep = w_in.parse(&counted_schema(2, 1, 1), limits)?;
    assert!(matches!(
        w_rep.header_only_template(
            &w_in,
            5,
            RecordLimits {
                max_identifier_bytes: 1,
                ..limits
            }
        ),
        Err(RecordError::IdentifierTooLarge {
            width: 2,
            maximum: 1
        })
    ));
    Ok(())
}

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
fn endianness_whole_record_empty_payload_and_after_length_meanings() -> TestResult {
    // 1. Little-endian WholeRecord, invalid length < data_offset, and empty payload
    let le = direct_schema(
        RecordCount::UntilEnd,
        int_field(1, 2, ByteOrder::LittleEndian),
        int_field(3, 2, ByteOrder::LittleEndian),
        5,
        RecordLengthMeaning::WholeRecord,
        7,
    );
    let le_rep = parse_records(&[b'X', 2, 1, 8, 0, b'a', b'b', b'c'], &le)?;
    let [r] = le_rep.records() else {
        return Err("1 le rec".into());
    };
    assert_eq!((r.sequence, r.payload.start, r.payload.end), (0x0102, 5, 8));
    assert_eq!(le_rep.declared_count(), None);

    let exact_le = RecordSchema {
        count: RecordCount::Exact { records: 1 },
        sequence_base: 0,
        ..le
    };
    assert!(matches!(
        parse_records(&[b'X', 2, 1, 4, 0, b'a', b'b', b'c'], &exact_le),
        Err(RecordError::InvalidRecordLength {
            record: 0,
            encoded: 4
        })
    ));
    let empty_parsed = parse_records(&[b'X', 2, 1, 5, 0], &exact_le)?;
    let [empty] = empty_parsed.records() else {
        return Err("1 empty".into());
    };
    assert_eq!((empty.payload.start, empty.payload.end), (5, 5));

    // 2. Big-endian WholeRecord and BytesAfterLengthField
    let be = direct_schema(
        RecordCount::Exact { records: 1 },
        int_field(1, 4, ByteOrder::BigEndian),
        int_field(5, 2, ByteOrder::BigEndian),
        7,
        RecordLengthMeaning::WholeRecord,
        0,
    );
    let be_bytes = [b'Z', 1, 2, 3, 4, 0, 8, b'x'];
    let be_parsed = parse_records(&be_bytes, &be)?;
    let [be_rec] = be_parsed.records() else {
        return Err("1 be rec".into());
    };
    assert_eq!(
        (be_rec.sequence, be_rec.record.end),
        (0x0102_0304, be_bytes.len())
    );
    assert_eq!(
        be_bytes.get(be_rec.payload.start..be_rec.payload.end),
        Some(b"x".as_slice())
    );

    let after = direct_schema(
        RecordCount::Exact { records: 1 },
        int_field(1, 1, ByteOrder::BigEndian),
        int_field(2, 2, ByteOrder::BigEndian),
        6,
        RecordLengthMeaning::BytesAfterLengthField,
        0,
    );
    let after_bytes = [b'Q', 0, 0, 5, 0xaa, 0xbb, b'x', b'y', b'z'];
    let after_parsed = parse_records(&after_bytes, &after)?;
    let [after_rec] = after_parsed.records() else {
        return Err("1 after".into());
    };
    assert_eq!(
        (
            after_rec.record.end,
            after_rec.payload.start,
            after_rec.payload.end
        ),
        (9, 6, 9)
    );
    Ok(())
}

#[test]
fn parser_rejects_invalid_schemas_truncation_trailing_bytes_and_budgets() {
    let base = counted_payload_schema();
    let bad_schemas = [
        (
            RecordSchema {
                identifier: ByteField {
                    offset: 0,
                    width: 11,
                },
                ..base.clone()
            },
            "identifier",
        ),
        (
            RecordSchema {
                sequence: IntegerField {
                    width: 3,
                    ..base.sequence
                },
                ..base.clone()
            },
            "sequence",
        ),
        (
            RecordSchema {
                length: IntegerField {
                    width: 3,
                    ..base.length
                },
                ..base.clone()
            },
            "length",
        ),
        (
            RecordSchema {
                count: RecordCount::Field {
                    field: int_field(0, 3, ByteOrder::BigEndian),
                },
                ..base
            },
            "count",
        ),
    ];
    for (s, expected) in bad_schemas {
        assert!(
            matches!(parse_records(&[], &s), Err(RecordError::InvalidSchema { field }) if field == expected)
        );
    }

    let base = counted_payload_schema();
    let mut trunc = counted_bytes(&[(b"R3", 0, b"payload")]);
    trunc.pop();
    assert!(matches!(
        parse_records(&trunc, &base),
        Err(RecordError::TruncatedRecord { record: 0, .. })
    ));
    let mut trail = counted_bytes(&[(b"R3", 0, b"payload")]);
    trail.push(0xff);
    assert!(matches!(
        parse_records(&trail, &base),
        Err(RecordError::TrailingBytes { remaining: 1, .. })
    ));
}

#[test]
fn parser_enforces_input_record_identifier_and_report_budgets() {
    let base = counted_payload_schema();

    let valid = counted_bytes(&[(b"L4", 0, b"data")]);
    let def = RecordLimits::default();
    assert!(matches!(
        parse_records_with_limits(
            &valid,
            &base,
            RecordLimits {
                max_input_bytes: valid.len() - 1,
                ..def
            }
        ),
        Err(RecordError::InputTooLarge { .. })
    ));
    assert!(matches!(
        parse_records_with_limits(
            &valid,
            &base,
            RecordLimits {
                max_records: 0,
                ..def
            }
        ),
        Err(RecordError::InvalidLimits)
    ));
    assert!(matches!(
        parse_records_with_limits(
            &valid,
            &base,
            RecordLimits {
                max_identifier_bytes: 1,
                ..def
            }
        ),
        Err(RecordError::IdentifierTooLarge { .. })
    ));
    assert!(
        parse_records_with_limits(
            &valid,
            &base,
            RecordLimits {
                max_identifier_bytes: 2,
                ..def
            }
        )
        .is_ok()
    );
    assert!(matches!(
        parse_records_with_limits(
            &valid,
            &base,
            RecordLimits {
                max_report_bytes: 1,
                ..def
            }
        ),
        Err(RecordError::ReportTooLarge { .. })
    ));

    let huge = RecordSchema {
        count: RecordCount::Exact { records: 100_000 },
        ..base
    };
    let huge_lim = RecordLimits {
        max_records: 100_000,
        max_report_bytes: 1,
        ..def
    };
    assert!(matches!(
        parse_records_with_limits(&[0], &huge, huge_lim),
        Err(RecordError::ReportTooLarge { maximum: 1, .. })
    ));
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
