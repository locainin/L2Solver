use l2_workbench::protocol::{
    ByteField, ByteOrder, IntegerField, ParsedRecord, RecordCount, RecordDiscoveryError,
    RecordDiscoveryLimits, RecordDiscoveryValidationBasis, RecordError, RecordLengthMeaning,
    RecordLimits, RecordSchemaDiscoveryReport, RecordSchemaDiscoverySpace, discover_record_schemas,
};
use std::error::Error;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn discovery_space(
    identifiers: Vec<ByteField>,
    sequences: Vec<IntegerField>,
    lengths: Vec<IntegerField>,
    data_offsets: Vec<usize>,
) -> RecordSchemaDiscoverySpace {
    RecordSchemaDiscoverySpace {
        identifier_fields: identifiers,
        sequence_fields: sequences,
        length_fields: lengths,
        records_offsets: vec![0],
        counts: vec![RecordCount::Exact { records: 1 }],
        data_offsets,
        length_meanings: vec![RecordLengthMeaning::PayloadBytes],
        sequence_base: 0,
    }
}

fn byte_sequence_space(
    id_specs: &[(usize, usize)],
    orders: &[ByteOrder],
) -> RecordSchemaDiscoverySpace {
    discovery_space(
        id_specs
            .iter()
            .map(|&(offset, width)| ByteField { offset, width })
            .collect(),
        orders
            .iter()
            .map(|&byte_order| IntegerField {
                offset: 2,
                width: 1,
                byte_order,
            })
            .collect(),
        vec![IntegerField {
            offset: 3,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        }],
        vec![4],
    )
}

fn list_space() -> RecordSchemaDiscoverySpace {
    let mut space = byte_sequence_space(&[(0, 2)], &[ByteOrder::BigEndian]);
    space.records_offsets = vec![0, 2];
    space.counts = vec![RecordCount::Exact { records: 2 }, RecordCount::UntilEnd];
    space.sequence_base = 10;
    space
}

fn discovery_limits(max_candidates: usize) -> RecordDiscoveryLimits {
    RecordDiscoveryLimits {
        max_candidates,
        max_messages: 16,
        max_survivors: 16,
        max_falsifications: 16,
        record_limits: RecordLimits::default(),
    }
}

fn rec(id: &[u8], seq: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(id.len() + 2 + payload.len());
    bytes.extend_from_slice(id);
    bytes.push(seq);
    bytes.push(u8::try_from(payload.len()).unwrap_or(u8::MAX));
    bytes.extend_from_slice(payload);
    bytes
}

fn list_msg(sequences: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0xa7, 0xe1];
    for &s in sequences {
        bytes.extend_from_slice(&rec(b"R1", s, &[s]));
    }
    bytes
}

#[test]
fn parses_interleaved_repeated_ambiguous_training_only_and_endian_schemas() -> TestResult {
    // 1. Interleaved identifiers + held-out
    let (m1, m2, m3, m4, held) = (
        rec(b"A1", 0, b"a0"),
        rec(b"B2", 1, b"b1"),
        rec(b"A1", 1, b"a1"),
        rec(b"B2", 2, b"b2"),
        rec(b"A1", 2, b"a2"),
    );
    let one_id = byte_sequence_space(&[(0, 2)], &[ByteOrder::BigEndian]);
    let rep = discover_record_schemas(
        &[&m1, &m2, &m3, &m4],
        &[&held],
        &one_id,
        discovery_limits(8),
    )?;
    let [h] = rep.surviving.as_slice() else {
        return Err("expected 1 survivor".into());
    };
    assert_eq!(
        (
            h.training_message_count,
            h.held_out_message_count,
            h.training_record_count,
            h.held_out_record_count
        ),
        (4, 1, 4, 1)
    );
    assert_eq!(
        (
            h.schema.terminal_sequence,
            rep.falsified_count,
            rep.unexamined_combinations
        ),
        (None, 0, Some(0))
    );
    assert!(rep.search_exhaustive_within_plan && rep.report_details_complete);

    // 2. One message with repeated records -> TrainingOnly
    let multi = [rec(b"A1", 0, b"first"), rec(b"A1", 1, b"second")].concat();
    let until_end = RecordSchemaDiscoverySpace {
        counts: vec![RecordCount::UntilEnd],
        ..one_id
    };
    let r_multi =
        discover_record_schemas(&[multi.as_slice()], &[], &until_end, discovery_limits(8))?;
    assert_eq!(
        (r_multi.validation_basis, r_multi.surviving.len()),
        (RecordDiscoveryValidationBasis::TrainingOnly, 1)
    );
    let hm = r_multi.surviving.first().ok_or("missing hyp")?;
    assert_eq!(
        (
            hm.training_message_count,
            hm.training_record_count,
            hm.held_out_message_count
        ),
        (1, 2, 0)
    );

    // 3. Ambiguous fields with and without held-out
    let (a, b) = (rec(b"A1", 0, b"one"), rec(b"B2", 1, b"two"));
    let amb_space = byte_sequence_space(&[(0, 1), (0, 2)], &[ByteOrder::BigEndian]);
    let r_amb = discover_record_schemas(&[&a, &b], &[&b], &amb_space, discovery_limits(8))?;
    assert_eq!(
        r_amb
            .surviving
            .iter()
            .map(|s| s.schema.identifier.width)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    let r_to = discover_record_schemas(&[&a, &b], &[], &amb_space, discovery_limits(8))?;
    assert_eq!(
        (r_to.validation_basis, r_to.surviving.len()),
        (RecordDiscoveryValidationBasis::TrainingOnly, 2)
    );
    assert!(r_to.surviving.iter().all(|s| s.held_out_message_count == 0));
    Ok(())
}

#[test]
fn keeps_endian_alternatives_and_cross_conversation_parse_counts() -> TestResult {
    let one_id = byte_sequence_space(&[(0, 2)], &[ByteOrder::BigEndian]);
    // 4. Endian alternatives retained + repeated conversation ids stay parse counts
    let wide = |seq: u16| {
        let mut out = b"ID".to_vec();
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&[1, b'x']);
        out
    };
    let (w1, w2) = (wide(1), wide(2));
    let w_space = discovery_space(
        vec![ByteField {
            offset: 0,
            width: 2,
        }],
        [ByteOrder::BigEndian, ByteOrder::LittleEndian]
            .into_iter()
            .map(|byte_order| IntegerField {
                offset: 2,
                width: 2,
                byte_order,
            })
            .collect(),
        vec![IntegerField {
            offset: 4,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        }],
        vec![5],
    );
    let r_end = discover_record_schemas(&[&w1, &w2], &[&w2], &w_space, discovery_limits(8))?;
    assert_eq!(
        r_end
            .surviving
            .iter()
            .map(|s| s.schema.sequence.byte_order)
            .collect::<Vec<_>>(),
        vec![ByteOrder::BigEndian, ByteOrder::LittleEndian]
    );
    assert!(r_end.surviving.iter().all(|s| s.training_record_count == 2
        && s.held_out_record_count == 1
        && s.schema.terminal_sequence.is_none()));

    let (c1, c2, c3, c4) = (
        rec(b"A1", 0, b"a0"),
        rec(b"A1", 1, b"a1"),
        rec(b"A1", 0, b"b0"),
        rec(b"A1", 1, b"b1"),
    );
    let r_conv = discover_record_schemas(&[&c1, &c2, &c3, &c4], &[], &one_id, discovery_limits(8))?;
    let [hc] = r_conv.surviving.as_slice() else {
        return Err("1 conv hyp".into());
    };
    assert_eq!(
        (
            hc.training_message_count,
            hc.training_record_count,
            hc.held_out_record_count
        ),
        (4, 4, 0)
    );
    Ok(())
}

#[test]
fn rejects_truncated_heldout_trailing_and_ignores_false_magic() -> TestResult {
    let space = byte_sequence_space(&[(0, 2)], &[ByteOrder::BigEndian]);
    let (valid, valid2) = (rec(b"A1", 0, b"valid"), rec(b"A1", 1, b"valid"));

    // 1. Truncated training record
    let r_tr = discover_record_schemas(
        &[&valid, b"A1\x01\x03x"],
        &[&valid],
        &space,
        discovery_limits(8),
    )?;
    assert_eq!((r_tr.surviving.len(), r_tr.falsifications.len()), (0, 1));
    let f_tr = r_tr.falsifications.first().ok_or("f_tr")?;
    assert_eq!(f_tr.message_index, 1);
    assert!(f_tr.error.to_string().contains("needs an end offset"));

    // 2. Held-out truncation contradiction
    let r_ho = discover_record_schemas(
        &[&valid, &valid2],
        &[b"A1\x02\x02x"],
        &space,
        discovery_limits(8),
    )?;
    assert_eq!((r_ho.surviving.len(), r_ho.falsifications.len()), (0, 1));
    let f_ho = r_ho.falsifications.first().ok_or("f_ho")?;
    assert_eq!(
        (f_ho.partition.as_str(), f_ho.message_index),
        ("held_out", 0)
    );

    // 3. Held-out trailing bytes
    let trail_rep = discover_record_schemas(
        &[&rec(b"A1", 0, b"one"), &rec(b"A1", 1, b"two")],
        &[b"A1\x02\x01xy"],
        &space,
        discovery_limits(8),
    )?;
    let trail_fail = trail_rep.falsifications.first().ok_or("trail_fail")?;
    assert_eq!(trail_fail.partition.as_str(), "held_out");
    assert!(matches!(
        trail_fail.error,
        RecordError::TrailingBytes { .. }
    ));

    // 4. Ignores unlisted false magic prefix
    let m1 = [b"\xde\xad".as_slice(), &rec(b"A1", 0, b"one")].concat();
    let m2 = [b"\xbe\xef".as_slice(), &rec(b"A1", 1, b"two")].concat();
    let shifted = discovery_space(
        vec![ByteField {
            offset: 2,
            width: 2,
        }],
        vec![IntegerField {
            offset: 4,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        }],
        vec![IntegerField {
            offset: 5,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        }],
        vec![6],
    );
    let r_sh = discover_record_schemas(&[&m1, &m2], &[&m2], &shifted, discovery_limits(8))?;
    assert_eq!(
        (r_sh.surviving.len(), r_sh.candidate_combinations),
        (1, Some(1))
    );
    assert_eq!(
        r_sh.surviving.first().ok_or("sh")?.schema.identifier.offset,
        2
    );
    Ok(())
}

#[test]
fn reports_candidate_falsification_and_survivor_retention_budgets() -> TestResult {
    let (a, b) = (rec(b"A1", 0, b"one"), rec(b"B2", 1, b"two"));
    let four_space = byte_sequence_space(
        &[(0, 1), (0, 2)],
        &[ByteOrder::BigEndian, ByteOrder::LittleEndian],
    );

    // 1. Candidate budget
    let c_rep = discover_record_schemas(&[&a, &b], &[&b], &four_space, discovery_limits(2))?;
    assert_eq!(
        (
            c_rep.examined_combinations,
            c_rep.candidate_combinations,
            c_rep.unexamined_combinations
        ),
        (2, Some(4), Some(2))
    );
    assert!(!c_rep.search_exhaustive_within_plan && c_rep.report_details_complete);

    // 2. Falsification omissions
    let bad_space = byte_sequence_space(&[(0, 0), (5, 1)], &[ByteOrder::BigEndian]);
    let mut f_lim = discovery_limits(8);
    f_lim.max_falsifications = 1;
    let f_rep = discover_record_schemas(&[&a, &b], &[&b], &bad_space, f_lim)?;
    assert_eq!(
        (
            f_rep.falsified_count,
            f_rep.falsifications.len(),
            f_rep.omitted_falsification_examples
        ),
        (2, 1, 1)
    );
    assert!(f_rep.search_exhaustive_within_plan && !f_rep.report_details_complete);

    // 3. Search and retention incompleteness tracked independently
    let mut both_lim = discovery_limits(3);
    both_lim.max_survivors = 1;
    let b_rep = discover_record_schemas(&[&a, &b], &[], &four_space, both_lim)?;
    assert_eq!(
        (
            b_rep.candidate_combinations,
            b_rep.examined_combinations,
            b_rep.unexamined_combinations,
            b_rep.omitted_survivors
        ),
        (Some(4), 3, Some(1), 2)
    );
    assert!(!b_rep.search_exhaustive_within_plan && !b_rep.report_details_complete);

    // 4. Exhaustive search with survivor retention omission
    let two_space = byte_sequence_space(&[(0, 1), (0, 2)], &[ByteOrder::BigEndian]);
    let mut s_lim = discovery_limits(8);
    s_lim.max_survivors = 1;
    let s_rep = discover_record_schemas(&[&a, &b], &[], &two_space, s_lim)?;
    assert_eq!((s_rep.surviving.len(), s_rep.omitted_survivors), (1, 1));
    assert!(s_rep.search_exhaustive_within_plan && !s_rep.report_details_complete);
    Ok(())
}

#[test]
fn discovers_concatenated_and_exact_lists_rejects_corruption_and_reports_budgets() -> TestResult {
    let (l1, l2, lh) = (
        list_msg(&[10, 12]),
        list_msg(&[12, 14, 15]),
        list_msg(&[13]),
    );
    let rep = discover_record_schemas(&[&l1, &l2], &[&lh], &list_space(), discovery_limits(8))?;
    let [h] = rep.surviving.as_slice() else {
        return Err("1 list schema".into());
    };
    assert_eq!(
        (
            h.schema.records_offset,
            h.schema.count,
            rep.validation_basis
        ),
        (
            2,
            RecordCount::UntilEnd,
            RecordDiscoveryValidationBasis::HeldOutMessages
        )
    );
    assert_eq!(
        (
            rep.candidate_combinations,
            rep.examined_combinations,
            rep.unexamined_combinations,
            rep.falsified_count
        ),
        (Some(4), 4, Some(0), 3)
    );
    assert!(rep.search_exhaustive_within_plan && rep.report_details_complete);
    assert_eq!((h.training_record_count, h.held_out_record_count), (5, 1));

    // Exact-count list
    let l2_exact = list_msg(&[14, 15]);
    let mut ex_space = list_space();
    ex_space.records_offsets = vec![2];
    ex_space.counts = vec![RecordCount::Exact { records: 2 }];
    let ex_rep = discover_record_schemas(
        &[&l1, &l2_exact],
        &[&l2_exact],
        &ex_space,
        discovery_limits(2),
    )?;
    let [hx] = ex_rep.surviving.as_slice() else {
        return Err("1 exact schema".into());
    };
    assert_eq!(
        (
            hx.schema.count,
            hx.training_record_count,
            hx.held_out_record_count
        ),
        (RecordCount::Exact { records: 2 }, 4, 2)
    );
    Ok(())
}

#[test]
fn rejects_corrupted_lists_and_reports_list_budget() -> TestResult {
    let (l1, l2) = (list_msg(&[10, 12]), list_msg(&[12, 14, 15]));
    // Corrupted list rejected on held-out
    let mut bad = list_msg(&[10]);
    bad.extend_from_slice(b"R1\x0b\x03x");
    let bad_rep =
        discover_record_schemas(&[&l1, &l2], &[&bad], &list_space(), discovery_limits(8))?;
    assert_eq!(bad_rep.surviving.len(), 0);
    let f = bad_rep
        .falsifications
        .iter()
        .find(|i| i.schema.records_offset == 2 && i.schema.count == RecordCount::UntilEnd)
        .ok_or("corrupt")?;
    assert_eq!((f.partition.as_str(), f.message_index), ("held_out", 0));
    assert!(matches!(
        f.error,
        RecordError::TruncatedRecord { record: 1, .. }
    ));

    // List budget stops after offset 0 candidates
    let bud = discover_record_schemas(&[&l1, &l2], &[], &list_space(), discovery_limits(2))?;
    assert_eq!(
        (
            bud.candidate_combinations,
            bud.examined_combinations,
            bud.unexamined_combinations,
            bud.falsified_count
        ),
        (Some(4), 2, Some(2), 2)
    );
    assert!(
        !bud.search_exhaustive_within_plan
            && bud
                .falsifications
                .iter()
                .all(|i| i.schema.records_offset == 0)
    );
    Ok(())
}

#[test]
fn enforces_aggregate_budgets_empty_domains_and_unresolved_resource_limits() -> TestResult {
    // 1. Aggregate record & metadata budgets
    let (l1, l2) = (list_msg(&[10, 11]), list_msg(&[12, 13]));
    let mut space = list_space();
    space.records_offsets = vec![2];
    space.counts = vec![RecordCount::UntilEnd];
    let mut lim = discovery_limits(8);
    lim.record_limits.max_records = 3;
    assert!(matches!(
        discover_record_schemas(&[&l1, &l2], &[], &space, lim),
        Err(RecordDiscoveryError::RecordOperation(
            RecordError::TooManyRecords { maximum: 3, .. }
        ))
    ));

    let agg_limit = (std::mem::size_of::<ParsedRecord>() + 2) * 3 - 1;
    let mut r_lim = discovery_limits(8);
    r_lim.record_limits.max_report_bytes = agg_limit;
    assert!(
        matches!(discover_record_schemas(&[&l1, &l2], &[], &space, r_lim), Err(RecordDiscoveryError::RecordOperation(RecordError::ReportTooLarge { maximum, .. })) if maximum == agg_limit)
    );

    // 2. Empty domains & invalid survivor limit
    let mut no_off = list_space();
    no_off.records_offsets.clear();
    let mut no_cnt = list_space();
    no_cnt.counts.clear();
    assert!(matches!(
        discover_record_schemas(&[], &[], &no_off, discovery_limits(8)),
        Err(RecordDiscoveryError::EmptyDomain {
            field: "records_offsets"
        })
    ));
    assert!(matches!(
        discover_record_schemas(&[], &[], &no_cnt, discovery_limits(8)),
        Err(RecordDiscoveryError::EmptyDomain { field: "counts" })
    ));
    let mut zero_surv = discovery_limits(8);
    zero_surv.max_survivors = 0;
    assert!(matches!(
        discover_record_schemas(&[], &[], &list_space(), zero_surv),
        Err(RecordDiscoveryError::InvalidLimits)
    ));

    // 3. Parser resource limits leave candidates unresolved instead of falsified
    let msg = rec(b"R1", 0, b"x");
    let mut res_space = byte_sequence_space(&[(0, 2)], &[ByteOrder::BigEndian]);
    res_space.counts = vec![RecordCount::Exact { records: 2 }];
    let mut res_lim = discovery_limits(1);
    res_lim.record_limits.max_records = 1;
    assert_unresolved_resource_candidate(&discover_record_schemas(
        &[msg.as_slice()],
        &[],
        &res_space,
        res_lim,
    )?);
    res_space.counts = vec![RecordCount::Exact { records: 1 }];
    res_lim.record_limits.max_report_bytes = 1;
    assert_unresolved_resource_candidate(&discover_record_schemas(
        &[msg.as_slice()],
        &[],
        &res_space,
        res_lim,
    )?);
    Ok(())
}

fn assert_unresolved_resource_candidate(report: &RecordSchemaDiscoveryReport) {
    assert_eq!(
        (
            report.resource_limited_candidates,
            report.examined_combinations,
            report.unexamined_combinations,
            report.falsified_count
        ),
        (1, 0, Some(1), 0)
    );
    assert!(!report.search_exhaustive_within_plan && !report.report_details_complete);
}
