use super::{
    counted_bytes, counted_payload_schema, direct_schema, one_record_frame,
    one_record_header_schema, template_for,
};
use crate::support::{
    TestResult,
    protocol::{counted_schema, int_field},
};
use l2_workbench::protocol::{
    ByteField, ByteOrder, IntegerField, RecordAssemblyInput, RecordCount, RecordError, RecordInput,
    RecordLengthMeaning, RecordLimits, RecordSchema, assemble_record_groups_from_inputs,
    parse_records, parse_records_with_limits,
};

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
