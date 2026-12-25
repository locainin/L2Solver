use super::{
    assert_space_contains, four_byte_header_message, gap_record, has_survivor, payload_schema,
    proposal_limits, record, repeated_expected_schema, slices,
};
use crate::support::TestResult;
use l2_workbench::protocol::{
    ByteOrder, RecordBoundaryCue, RecordCount, RecordSchemaProposalValidationBasis,
    analyze_record_schemas_with_repeated_boundaries,
};

type RepeatedTrainingRecords = [[Vec<u8>; 2]; 4];

fn repeated_training_records() -> RepeatedTrainingRecords {
    [
        [record(b"OB", 0, b"a"), record(b"OB", 4, b"bc")],
        [record(b"OB", 6, b"def"), record(b"OB", 2, b"ghij")],
        [record(b"OB", 1, b"klmno"), record(b"OB", 7, b"p")],
        [record(b"OB", 3, b"qr"), record(b"OB", 5, b"stuv")],
    ]
}

fn assert_repeated_boundary_cues(cues: &[RecordBoundaryCue], training: &RepeatedTrainingRecords) {
    for (msg_idx, recs) in training.iter().enumerate() {
        let mut start = 0;
        for rec in recs {
            let end = start + rec.len();
            assert!(cues.iter().any(|c| {
                c.message_index == msg_idx && c.range.start == start && c.range.end == end
            }));
            start = end;
        }
    }
}

#[test]
fn repeated_records_propose_validate_and_respect_message_and_view_budgets() -> TestResult {
    let training_records = repeated_training_records();
    let train_owned: Vec<_> = training_records.iter().map(|r| r.concat()).collect();
    let held = [record(b"OB", 8, b"wxyz"), record(b"OB", 9, b"012")].concat();
    let expected = repeated_expected_schema();
    let analysis = analyze_record_schemas_with_repeated_boundaries(
        &slices(&train_owned),
        &[held.as_slice()],
        proposal_limits(100_000),
    )?;
    let rep = analysis
        .repeated_boundaries
        .as_ref()
        .ok_or("repeated report")?;
    let rep_lim = analysis.repeated_boundary_limits.ok_or("repeated limits")?;
    assert_eq!(
        analysis.fixed_layout_limits.max_length_checks + rep_lim.max_length_checks,
        proposal_limits(100_000).max_length_checks
    );
    assert_space_contains(
        rep.proposal.candidate_space.as_ref().ok_or("space")?,
        &expected,
    );
    assert!(has_survivor(rep.discovery.as_ref(), &expected));
    assert_repeated_boundary_cues(&rep.proposal.repeated_boundary_cues, &training_records);

    // Two multi-record training messages
    let two_train = [
        [record(b"OB", 4, b"a"), record(b"OB", 5, b"bc")].concat(),
        [record(b"OB", 2, b"def"), record(b"OB", 3, b"ghij")].concat(),
    ];
    let two_held = [record(b"OB", 0, b"klmno"), record(b"OB", 1, b"p")].concat();
    let two_rep = analyze_record_schemas_with_repeated_boundaries(
        &slices(&two_train),
        &[two_held.as_slice()],
        proposal_limits(100_000),
    )?
    .repeated_boundaries
    .ok_or("two-msg repeated")?;
    let sp2 = two_rep
        .proposal
        .candidate_space
        .as_ref()
        .ok_or("two-msg space")?;
    assert!(
        sp2.length_fields.contains(&expected.length)
            && sp2.data_offsets.contains(&expected.data_offset)
    );
    assert!(has_survivor(two_rep.discovery.as_ref(), &expected));
    Ok(())
}

#[test]
fn repeated_boundary_single_message_and_view_limit_accounting() -> TestResult {
    let train_owned: Vec<_> = repeated_training_records()
        .iter()
        .map(|r| r.concat())
        .collect();
    let one_msg = [record(b"OB", 0, b"first"), record(b"OB", 1, b"second")].concat();
    let one_rep = analyze_record_schemas_with_repeated_boundaries(
        &[one_msg.as_slice()],
        &[],
        proposal_limits(20_000),
    )?
    .repeated_boundaries
    .ok_or("one-msg repeated")?;
    assert!(
        one_rep
            .proposal
            .candidate_space
            .as_ref()
            .ok_or("space")?
            .counts
            .contains(&RecordCount::UntilEnd)
    );
    assert_eq!(
        one_rep.proposal.validation_basis,
        RecordSchemaProposalValidationBasis::DiscoveryOnly
    );
    assert_eq!(one_rep.proposal.held_out_message_count, 0);
    assert!(one_rep.discovery.is_some());

    let mut view_lim = proposal_limits(10_000);
    view_lim.max_field_offset = 8;
    view_lim.max_length_checks = 2_000;
    view_lim.discovery.record_limits.max_records = train_owned.len();
    let limited =
        analyze_record_schemas_with_repeated_boundaries(&slices(&train_owned), &[], view_lim)?
            .repeated_boundaries
            .ok_or("limited repeated")?;
    assert!(limited.proposal.omitted_record_views > 0);
    assert!(limited.proposal.repeated_boundary_cues.len() <= train_owned.len());
    assert!(!limited.proposal.search_exhaustive_within_plan && limited.discovery.is_none());
    Ok(())
}

#[test]
fn repeated_boundaries_reach_four_byte_and_compact_gap_headers_under_budget() -> TestResult {
    // 1. Four-byte header under split length-check budget
    let train4: Vec<_> = (0_u8..4)
        .map(|i| four_byte_header_message(0x8080_8080 + u32::from(i) * 2, i + 1))
        .collect();
    let held4 = [
        four_byte_header_message(0x8080_8088, 5),
        four_byte_header_message(0x8080_808a, 6),
    ];
    let exp4 = payload_schema(
        (0, 4),
        (4, 4, ByteOrder::BigEndian),
        (8, 4, ByteOrder::BigEndian),
        12,
    );
    let mut lim4 = proposal_limits(20_000);
    lim4.max_field_offset = 15;
    lim4.max_length_checks = 512;
    let a4 =
        analyze_record_schemas_with_repeated_boundaries(&slices(&train4), &slices(&held4), lim4)?;
    assert_eq!(
        a4.repeated_boundary_limits.ok_or("lim")?.max_length_checks,
        256
    );
    let r4 = a4.repeated_boundaries.as_ref().ok_or("rep4")?;
    assert_eq!(r4.proposal.examined_length_checks, 256);
    assert!(r4.proposal.omitted_length_checks > 0 && has_survivor(r4.discovery.as_ref(), &exp4));

    // 2. Compact header with 1-byte payload gap
    let train_gap = [
        [gap_record(*b"A1", 6, b"a"), gap_record(*b"A1", 2, b"bc")].concat(),
        [
            gap_record(*b"A1", 1, b"def"),
            gap_record(*b"A1", 5, b"ghij"),
        ]
        .concat(),
        [gap_record(*b"A1", 4, b"klmno"), gap_record(*b"A1", 0, b"p")].concat(),
        [gap_record(*b"A1", 7, b"qr"), gap_record(*b"A1", 3, b"stuv")].concat(),
    ];
    let held_gap = [
        gap_record(*b"A1", 8, b"wxyz"),
        gap_record(*b"A1", 9, b"012"),
    ]
    .concat();
    let exp_gap = payload_schema(
        (0, 2),
        (2, 2, ByteOrder::BigEndian),
        (4, 2, ByteOrder::LittleEndian),
        7,
    );
    let mut lim_gap = proposal_limits(100_000);
    lim_gap.max_field_offset = 15;
    lim_gap.max_length_checks = 512;
    lim_gap.max_field_checks_per_domain = 512;
    let rg = analyze_record_schemas_with_repeated_boundaries(
        &slices(&train_gap),
        &[held_gap.as_slice()],
        lim_gap,
    )?
    .repeated_boundaries
    .ok_or("rep gap")?;
    let spg = rg.proposal.candidate_space.as_ref().ok_or("space gap")?;
    assert!(
        spg.length_fields.contains(&exp_gap.length)
            && spg.data_offsets.contains(&exp_gap.data_offset)
    );
    assert_eq!(
        (
            rg.proposal.examined_length_checks,
            rg.proposal.omitted_length_checks
        ),
        (256, 1_418)
    );
    assert!(
        !rg.proposal.search_exhaustive_within_plan && has_survivor(rg.discovery.as_ref(), &exp_gap)
    );
    Ok(())
}
