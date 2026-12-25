use l2_workbench::protocol::{
    ByteField, ByteOrder, IntegerField, RecordAssemblyInput, RecordBoundaryCue, RecordCount,
    RecordDiscoveryError, RecordDiscoveryLimits, RecordDiscoveryPartition, RecordLengthMeaning,
    RecordLimits, RecordParseReport, RecordSchema, RecordSchemaDiscoveryReport,
    RecordSchemaDiscoverySpace, RecordSchemaHypothesis, RecordSchemaProposalLimits,
    RecordSchemaProposalValidationBasis, RecordSchemaStrategy, analyze_record_schemas,
    analyze_record_schemas_with_repeated_boundaries,
    analyze_record_schemas_with_repeated_boundaries_and_offsets,
    analyze_record_schemas_with_repeated_boundaries_and_offsets_observed,
    assemble_record_groups_from_inputs, discover_record_schemas, parse_records_with_limits,
    propose_record_schema_space,
};
use std::ops::ControlFlow;

use crate::support::TestResult;
type RepeatedTrainingRecords = [[Vec<u8>; 2]; 4];

fn proposal_limits(max_candidates: usize) -> RecordSchemaProposalLimits {
    RecordSchemaProposalLimits {
        discovery: RecordDiscoveryLimits {
            max_candidates,
            max_messages: 32,
            max_survivors: max_candidates,
            max_falsifications: max_candidates,
            record_limits: RecordLimits::default(),
        },
        max_field_offset: 16,
        max_field_checks_per_domain: 2_000,
        max_pair_checks: 20_000,
        max_length_checks: 20_000,
    }
}

fn offset_limits(max_survivors: usize) -> RecordSchemaProposalLimits {
    RecordSchemaProposalLimits {
        discovery: RecordDiscoveryLimits {
            max_survivors,
            ..proposal_limits(512).discovery
        },
        max_field_offset: 10,
        max_field_checks_per_domain: 512,
        max_pair_checks: 512,
        max_length_checks: 512,
    }
}

const fn payload_schema(
    id: (usize, usize),
    seq: (usize, usize, ByteOrder),
    len: (usize, usize, ByteOrder),
    data_offset: usize,
) -> RecordSchema {
    RecordSchema {
        records_offset: 0,
        count: RecordCount::UntilEnd,
        identifier: ByteField {
            offset: id.0,
            width: id.1,
        },
        sequence: IntegerField {
            offset: seq.0,
            width: seq.1,
            byte_order: seq.2,
        },
        length: IntegerField {
            offset: len.0,
            width: len.1,
            byte_order: len.2,
        },
        data_offset,
        length_meaning: RecordLengthMeaning::PayloadBytes,
        sequence_base: 0,
        terminal_sequence: None,
    }
}

const fn expected_schema() -> RecordSchema {
    payload_schema(
        (0, 3),
        (3, 2, ByteOrder::LittleEndian),
        (5, 4, ByteOrder::BigEndian),
        9,
    )
}

const fn repeated_expected_schema() -> RecordSchema {
    payload_schema(
        (0, 2),
        (2, 2, ByteOrder::LittleEndian),
        (4, 4, ByteOrder::BigEndian),
        8,
    )
}

const fn bounded_search_schema() -> RecordSchema {
    payload_schema(
        (3, 2),
        (5, 2, ByteOrder::BigEndian),
        (7, 2, ByteOrder::LittleEndian),
        9,
    )
}

fn assert_space_contains(space: &RecordSchemaDiscoverySpace, expected: &RecordSchema) {
    assert!(space.identifier_fields.contains(&expected.identifier));
    assert!(space.sequence_fields.contains(&expected.sequence));
    assert!(space.length_fields.contains(&expected.length));
    assert!(space.data_offsets.contains(&expected.data_offset));
    assert!(space.length_meanings.contains(&expected.length_meaning));
}

fn has_survivor(discovery: Option<&RecordSchemaDiscoveryReport>, expected: &RecordSchema) -> bool {
    discovery.is_some_and(|d| d.surviving.iter().any(|h| h.schema == *expected))
}

fn slices(owned: &[Vec<u8>]) -> Vec<&[u8]> {
    owned.iter().map(Vec::as_slice).collect()
}

fn record(identifier: &[u8], sequence: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(identifier.len() + 6 + payload.len());
    out.extend_from_slice(identifier);
    out.extend_from_slice(&sequence.to_le_bytes());
    out.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    out.extend_from_slice(payload);
    out
}

fn source_prefixed_record(sequence: u16, payload: &[u8]) -> Vec<u8> {
    [&[0x7a][..], &record(b"OBJ", sequence, payload)].concat()
}

fn four_byte_header_message(first_seq: u32, marker: u8) -> Vec<u8> {
    let make = |seq: u32, base: u8, extra: usize| {
        let payload = vec![base.wrapping_add(marker); extra + usize::from(marker)];
        let mut out = Vec::with_capacity(12 + payload.len());
        out.extend_from_slice(b"DATA");
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(
            &u32::try_from(payload.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(&payload);
        out
    };
    [make(first_seq, 0xa0, 24), make(first_seq + 1, 0xb0, 32)].concat()
}

fn source_framed_record(sequence: u16, payload: &[u8]) -> TestResult<Vec<u8>> {
    let enc_len = u16::try_from(payload.len().checked_add(1).ok_or("len overflow")?)?;
    let mut body = vec![0x2d, b'I', b'D'];
    body.extend_from_slice(&sequence.to_be_bytes());
    body.extend_from_slice(&enc_len.to_le_bytes());
    body.push(0x6e);
    body.extend_from_slice(payload);
    let mut out = u16::try_from(body.len())?.to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    Ok(out)
}

fn gap_record(id: [u8; 2], seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + payload.len());
    out.extend_from_slice(&id);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(
        &u16::try_from(payload.len())
            .unwrap_or(u16::MAX)
            .to_le_bytes(),
    );
    out.push(0x5a);
    out.extend_from_slice(payload);
    out
}

fn interleaved_search_message(id: [u8; 2], seq: u16, payload_len: usize) -> Vec<u8> {
    let mut msg = Vec::with_capacity(9 + payload_len);
    msg.extend_from_slice(
        &u16::try_from(7 + payload_len)
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    msg.push(0xd7);
    msg.extend_from_slice(&id);
    msg.extend_from_slice(&seq.to_be_bytes());
    msg.extend_from_slice(&u16::try_from(payload_len).unwrap_or(u16::MAX).to_le_bytes());
    msg.resize(9 + payload_len, b'x');
    msg
}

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

fn projected_candidate_count(space: &RecordSchemaDiscoverySpace) -> Option<usize> {
    [
        space.records_offsets.len(),
        space.counts.len(),
        space.identifier_fields.len(),
        space.sequence_fields.len(),
        space.length_fields.len(),
        space.data_offsets.len(),
        space.length_meanings.len(),
    ]
    .into_iter()
    .try_fold(1_usize, usize::checked_mul)
}

#[test]
fn proposes_unseen_and_shuffled_record_layouts_and_validates_heldout() -> TestResult {
    let expected = expected_schema();
    // 1. Multi-id unseen layout + held-out parsing
    let train1 = [
        record(b"\x19\x82\xd1", 4, b"alpha"),
        record(b"\x70\x03\xa4", 8, b"bravo"),
        record(b"\x19\x82\xd1", 5, b"alpha-next"),
        record(b"\x19\x82\xd1", 6, b"alpha-last"),
    ];
    let held1 = record(b"\x70\x03\xa4", 12, b"delta");
    let t1 = slices(&train1);
    let prop = propose_record_schema_space(&t1, &[held1.as_slice()], proposal_limits(100_000))?;
    assert_eq!(
        prop.validation_basis,
        RecordSchemaProposalValidationBasis::HeldOutMessagesAvailable
    );
    let space = prop.candidate_space.as_ref().ok_or("missing space")?;
    assert_space_contains(space, &expected);
    let disc = discover_record_schemas(
        &t1,
        &[held1.as_slice()],
        space,
        proposal_limits(100_000).discovery,
    )?;
    let hyp = disc
        .surviving
        .iter()
        .find(|c| c.schema == expected)
        .ok_or("missing hyp")?;
    assert_eq!(hyp.held_out_message_count, 1);
    assert_eq!(hyp.training_record_count, 4);
    assert_eq!(hyp.held_out_record_count, 1);

    // 2. Shuffled sequence order
    let train2 = [
        record(b"OBJ", 0, b"first"),
        record(b"OBJ", 3, b"third"),
        record(b"OBJ", 1, b"second"),
        record(b"OBJ", 2, b"fourth"),
    ];
    let held2 = record(b"OBJ", 4, b"fifth");
    let analysis = analyze_record_schemas(
        &slices(&train2),
        &[held2.as_slice()],
        proposal_limits(100_000),
    )?;
    assert_space_contains(
        analysis.proposal.candidate_space.as_ref().ok_or("space")?,
        &expected,
    );
    assert!(has_survivor(analysis.discovery.as_ref(), &expected));
    Ok(())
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

struct SourceFramedPartitions {
    training: Vec<Vec<u8>>,
    held_out: Vec<Vec<u8>>,
    expected: Vec<u8>,
}

fn source_framed_message_partitions() -> TestResult<SourceFramedPartitions> {
    let payloads = [
        b"header".as_slice(),
        b"valid",
        b"compressed",
        b"record",
        b"bytes",
        b"across",
        b"frames",
        b"end",
    ];
    let msgs: Vec<_> = payloads
        .iter()
        .enumerate()
        .map(|(i, p)| source_framed_record(u16::try_from(i)?, p))
        .collect::<TestResult<_>>()?;
    let pick = |idxs: &[usize]| -> TestResult<Vec<Vec<u8>>> {
        idxs.iter()
            .map(|&i| msgs.get(i).cloned().ok_or_else(|| "missing msg".into()))
            .collect()
    };
    Ok(SourceFramedPartitions {
        training: pick(&[4, 7, 5, 6])?,
        held_out: pick(&[0, 3, 1, 2])?,
        expected: payloads.concat(),
    })
}

fn assembles_exact(
    inputs: &[RecordAssemblyInput<'_>],
    limits: RecordLimits,
    expected: &[u8],
) -> bool {
    assemble_record_groups_from_inputs(inputs, limits)
        .is_ok_and(|a| a.groups().iter().any(|g| g.candidate_bytes() == expected))
}

fn surviving_schema_assembles_exact_bytes(
    discovery: &RecordSchemaDiscoveryReport,
    messages: &[&[u8]],
    limits: RecordLimits,
    expected: &[u8],
) -> bool {
    discovery.surviving.iter().any(|h| {
        let Ok(parsed) = messages
            .iter()
            .map(|m| parse_records_with_limits(m, &h.schema, limits))
            .collect::<Result<Vec<_>, _>>()
        else {
            return false;
        };
        let inputs: Vec<_> = messages
            .iter()
            .zip(&parsed)
            .map(|(b, r)| RecordAssemblyInput::new(b, r))
            .collect();
        assembles_exact(&inputs, limits, expected)
    })
}

#[test]
fn explicit_offsets_and_survivor_observer_assemble_source_framed_bytes() -> TestResult {
    // 1. Explicit training header offsets included in fixed search
    let train_pref = [
        source_prefixed_record(0, b"aa"),
        source_prefixed_record(1, b"bbb"),
        source_prefixed_record(2, b"cccc"),
        source_prefixed_record(3, b"ddddd"),
    ];
    let held_pref = [
        source_prefixed_record(4, b"eeeeee"),
        source_prefixed_record(5, b"fffffff"),
    ];
    let a_pref = analyze_record_schemas_with_repeated_boundaries_and_offsets(
        &slices(&train_pref),
        &slices(&held_pref),
        offset_limits(128),
        &[10; 4],
    )?;
    assert!(
        a_pref
            .fixed_layout
            .proposal
            .candidate_space
            .as_ref()
            .ok_or("space")?
            .data_offsets
            .contains(&10)
    );
    assert!(
        a_pref
            .fixed_layout
            .discovery
            .as_ref()
            .ok_or("disc")?
            .surviving
            .iter()
            .any(|h| {
                h.schema.data_offset == 10
                    && h.training_message_count == 4
                    && h.held_out_message_count == 2
            })
    );

    // 2. Source-framed partitions assemble exact bytes without pinned layout
    let parts = source_framed_message_partitions()?;
    let (t_msgs, h_msgs) = (slices(&parts.training), slices(&parts.held_out));
    let lim = offset_limits(128);
    let a_src = analyze_record_schemas_with_repeated_boundaries_and_offsets(
        &t_msgs, &h_msgs, lim, &[10; 4],
    )?;
    let all: Vec<_> = t_msgs.iter().chain(&h_msgs).copied().collect();
    assert!(surviving_schema_assembles_exact_bytes(
        a_src.fixed_layout.discovery.as_ref().ok_or("disc")?,
        &all,
        lim.discovery.record_limits,
        &parts.expected
    ));
    Ok(())
}

#[test]
fn survivor_observer_can_assemble_omitted_source_framed_schema() -> TestResult {
    let parts = source_framed_message_partitions()?;
    let (t_msgs, h_msgs) = (slices(&parts.training), slices(&parts.held_out));
    let obs_lim = offset_limits(2);
    let mut exact_schema = None;
    let mut observer = |strategy,
                        hyp: &RecordSchemaHypothesis,
                        t_rep: &[RecordParseReport],
                        h_rep: &[RecordParseReport]| {
        if strategy == RecordSchemaStrategy::FixedLayout
            && t_msgs.len() == t_rep.len()
            && h_msgs.len() == h_rep.len()
        {
            let inputs: Vec<_> = t_msgs
                .iter()
                .zip(t_rep)
                .chain(h_msgs.iter().zip(h_rep))
                .map(|(b, r)| RecordAssemblyInput::new(b, r))
                .collect();
            if assembles_exact(&inputs, obs_lim.discovery.record_limits, &parts.expected) {
                exact_schema = Some(hyp.schema.clone());
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    };
    let obs = analyze_record_schemas_with_repeated_boundaries_and_offsets_observed(
        &t_msgs,
        &h_msgs,
        obs_lim,
        &[10; 4],
        &mut observer,
    )?;
    let disc = obs.fixed_layout.discovery.as_ref().ok_or("obs disc")?;
    assert!(exact_schema.is_some() && disc.surviving.len() == 1 && disc.omitted_survivors > 0);
    assert!(!disc.search_exhaustive_within_plan && obs.repeated_boundaries.is_none());
    assert_eq!(
        Some(disc.examined_combinations + disc.unexamined_combinations.ok_or("unex")?),
        disc.candidate_combinations
    );
    assert!(
        disc.surviving
            .iter()
            .all(|h| Some(&h.schema) != exact_schema.as_ref())
    );
    Ok(())
}

#[test]
fn discovery_only_holdout_falsification_random_bytes_and_proposal_budgets() -> TestResult {
    let first = record(b"\x19\x82\xd1", 4, b"alpha");
    let second = record(b"\x19\x82\xd1", 7, b"beta");
    let pair = [first.as_slice(), second.as_slice()];

    // 1. Discovery-only without held-out messages
    let disc_only = propose_record_schema_space(&pair, &[], proposal_limits(100_000))?;
    assert_eq!(
        disc_only.validation_basis,
        RecordSchemaProposalValidationBasis::DiscoveryOnly
    );
    assert_eq!(
        (
            disc_only.training_message_count,
            disc_only.held_out_message_count
        ),
        (2, 0)
    );
    assert!(disc_only.search_exhaustive_within_plan);

    // 2. Held-out falsifies training-only length interpretation without changing training space
    let mut bad_held = record(b"\x19\x82\xd1", 9, b"gamma");
    *bad_held.get_mut(8).ok_or("len byte")? = 20;
    let prop =
        propose_record_schema_space(&pair, &[bad_held.as_slice()], proposal_limits(100_000))?;
    assert_eq!(prop.candidate_space, disc_only.candidate_space);
    let rep = discover_record_schemas(
        &pair,
        &[bad_held.as_slice()],
        prop.candidate_space.as_ref().ok_or("space")?,
        proposal_limits(100_000).discovery,
    )?;
    let matches_layout = |s: &RecordSchema| {
        s.identifier
            == ByteField {
                offset: 0,
                width: 3,
            }
            && s.sequence.offset == 3
            && s.length.offset == 5
    };
    // Held-out falsification may leave `rep.surviving` empty; any survivor must match the layout
    assert!(rep.surviving.iter().all(|c| matches_layout(&c.schema)));
    assert!(rep.falsifications.iter().any(|f| {
        f.partition == RecordDiscoveryPartition::HeldOut && matches_layout(&f.schema)
    }));

    // 3. Random bytes produce no schemas; constant message skips length search
    let rand: Vec<Vec<u8>> = [0x80_u8, 0xa0, 0xc0]
        .into_iter()
        .map(|b| (0..24).map(|v| b + v).collect())
        .collect();
    let r_rep = propose_record_schema_space(&slices(&rand), &[], proposal_limits(100_000))?;
    assert!(r_rep.candidate_space.is_none() && r_rep.candidate_combinations == Some(0));

    let zero_rep =
        propose_record_schema_space(&[&[0_u8; 24]], &[], RecordSchemaProposalLimits::default())?;
    assert!(
        zero_rep.candidate_space.is_none()
            && zero_rep.examined_pair_checks == 0
            && zero_rep.examined_length_checks == 0
            && zero_rep.omitted_length_checks == 0
            && zero_rep.search_exhaustive_within_plan
    );
    Ok(())
}

#[test]
fn proposal_order_is_deterministic_and_reports_budgets_and_errors() -> TestResult {
    let first = record(b"\x19\x82\xd1", 4, b"alpha");
    let m2 = record(b"\x70\x03\xa4", 8, b"bravo");
    let third = record(b"\x19\x82\xd1", 11, b"omega");
    let three = [first.as_slice(), m2.as_slice(), third.as_slice()];

    let d1 = propose_record_schema_space(&three, &[], proposal_limits(1))?;
    assert_eq!(
        d1,
        propose_record_schema_space(&three, &[], proposal_limits(1))?
    );
    assert!(!d1.search_exhaustive_within_plan && d1.omitted_schema_combinations.unwrap_or(0) > 0);

    let mut fl = proposal_limits(100_000);
    fl.max_field_checks_per_domain = 1;
    assert!(propose_record_schema_space(&three, &[], fl)?.omitted_field_checks > 0);
    let mut pl = proposal_limits(100_000);
    pl.max_pair_checks = 1;
    assert!(propose_record_schema_space(&three, &[], pl)?.omitted_pair_checks > 0);
    let mut ll = proposal_limits(100_000);
    ll.max_length_checks = 1;
    assert!(propose_record_schema_space(&three, &[], ll)?.omitted_length_checks > 0);

    let mut bad_lim = proposal_limits(1);
    bad_lim.max_field_checks_per_domain = 0;
    assert_eq!(
        propose_record_schema_space(&three, &[], bad_lim),
        Err(RecordDiscoveryError::InvalidLimits)
    );
    let mut msg_lim = proposal_limits(100_000);
    msg_lim.discovery.max_messages = 2;
    assert_eq!(
        propose_record_schema_space(&three, &[], msg_lim),
        Err(RecordDiscoveryError::TooManyMessages {
            count: 3,
            maximum: 2
        })
    );
    Ok(())
}

#[test]
fn field_and_length_search_clipping_ordering_and_boundary_accounting() -> TestResult {
    // 1. Complete clipped field search
    let clipped: Vec<_> = [(1_u16, b'a'), (2, b'b'), (3, b'c')]
        .into_iter()
        .map(|(s, p)| record(&[0xa0, 0x31, 0x42], s, &[p; 3]))
        .collect();
    let mut c_lim = proposal_limits(100_000);
    c_lim.max_field_offset = 9;
    c_lim.max_field_checks_per_domain = 10_000;
    c_lim.discovery.record_limits.max_identifier_bytes = 4;
    let c_rep = propose_record_schema_space(&slices(&clipped), &[], c_lim)?;
    assert!(
        c_rep
            .candidate_space
            .as_ref()
            .ok_or("space")?
            .identifier_fields
            .contains(&ByteField {
                offset: 1,
                width: 2
            })
    );
    assert_eq!(
        (c_rep.examined_field_checks, c_rep.omitted_field_checks),
        (97, 0)
    );

    // 2. Clips offsets/widths to shortest message
    let mut s_lim = proposal_limits(1);
    s_lim.max_field_offset = usize::MAX;
    s_lim.max_field_checks_per_domain = 10;
    s_lim.discovery.record_limits.max_identifier_bytes = 4;
    let s_rep = propose_record_schema_space(&[&[0_u8, 1], &[2, 3]], &[], s_lim)?;
    assert_eq!(
        (s_rep.examined_field_checks, s_rep.omitted_field_checks),
        (7, 0)
    );

    // 3. Bounded identifier search reaches later offsets before wide fields
    let wide: Vec<_> = [(0x10_u8, 1_u16, b'a'), (0x20, 2, b'b'), (0x30, 3, b'c')]
        .into_iter()
        .map(|(pref, seq, p)| {
            [&[pref][..], &record(b"\xa1\xb2\xc3", seq, &vec![p; 1_190])].concat()
        })
        .collect();
    let w_rep =
        propose_record_schema_space(&slices(&wide), &[], RecordSchemaProposalLimits::default())?;
    assert_eq!(
        w_rep,
        propose_record_schema_space(&slices(&wide), &[], RecordSchemaProposalLimits::default())?
    );
    assert!(
        w_rep
            .candidate_space
            .as_ref()
            .ok_or("space")?
            .identifier_fields
            .contains(&ByteField {
                offset: 1,
                width: 3
            })
    );
    assert_eq!(
        (w_rep.examined_field_checks, w_rep.omitted_field_checks),
        (1_136, 18_056)
    );
    assert!(!w_rep.search_exhaustive_within_plan);
    Ok(())
}

#[test]
fn length_search_reaches_later_fields_and_reports_exact_boundary() -> TestResult {
    // 1. Bounded length search keeps earlier and reaches later length fields
    let len_msgs: Vec<_> = [(1_u16, b'a'), (2, b'b'), (3, b'c')]
        .into_iter()
        .map(|(seq, p)| {
            let mut m = vec![23, b'i', b'd', b'!'];
            m.extend_from_slice(&seq.to_le_bytes());
            m.push(0x7e);
            m.extend_from_slice(&15_u16.to_be_bytes());
            m.extend_from_slice(&[p; 15]);
            m
        })
        .collect();
    let l_lim = RecordSchemaProposalLimits {
        max_length_checks: 1_024,
        ..RecordSchemaProposalLimits::default()
    };
    let l_rep = propose_record_schema_space(&slices(&len_msgs), &[], l_lim)?;
    let lsp = l_rep.candidate_space.as_ref().ok_or("space")?;
    assert!(lsp.length_fields.contains(&IntegerField {
        offset: 0,
        width: 1,
        byte_order: ByteOrder::BigEndian
    }));
    assert!(lsp.length_fields.contains(&IntegerField {
        offset: 7,
        width: 2,
        byte_order: ByteOrder::BigEndian
    }));
    assert!(lsp.data_offsets.contains(&1) && lsp.data_offsets.contains(&9));
    assert!(
        lsp.length_meanings
            .contains(&RecordLengthMeaning::PayloadBytes)
    );
    assert_eq!(
        (l_rep.examined_length_checks, l_rep.omitted_length_checks),
        (1_024, 650)
    );
    assert!(!l_rep.search_exhaustive_within_plan);

    // 2. Length budget boundary (exact 15 vs bounded 14)
    let mut b_lim = proposal_limits(100_000);
    b_lim.max_field_offset = 2;
    for (budget, examined, omitted, exhaustive) in [(15, 15, 0, true), (14, 14, 1, false)] {
        b_lim.max_length_checks = budget;
        let rep = propose_record_schema_space(&[&[0, 0, 0], &[0, 0, 1]], &[], b_lim)?;
        assert_eq!(
            (rep.examined_length_checks, rep.omitted_length_checks),
            (examined, omitted)
        );
        assert_eq!(rep.search_exhaustive_within_plan, exhaustive);
    }
    Ok(())
}

#[test]
fn bounded_discovery_reaches_later_and_interleaved_schemas_with_exact_accounting() -> TestResult {
    let expected = bounded_search_schema();
    let limits = proposal_limits(1_024);

    let single_msgs = [
        interleaved_search_message(*b"\x19\x82", 4, 3),
        interleaved_search_message(*b"\x19\x82", 5, 9),
        interleaved_search_message(*b"\x19\x82", 6, 4),
        interleaved_search_message(*b"\x19\x82", 7, 8),
    ];
    let train = slices(&single_msgs);
    let analysis = analyze_record_schemas(&train, &[], limits)?;
    let space = analysis.proposal.candidate_space.as_ref().ok_or("space")?;
    assert_space_contains(space, &expected);
    let projected = projected_candidate_count(space).ok_or("projected overflow")?;
    assert!(projected > limits.discovery.max_candidates);

    let cart = discover_record_schemas(&train, &[], space, limits.discovery)?;
    assert!(cart.surviving.iter().all(|c| c.schema != expected));
    assert_eq!(cart.candidate_combinations, Some(projected));
    assert_eq!(cart.examined_combinations, limits.discovery.max_candidates);
    assert_eq!(
        cart.unexamined_combinations,
        Some(projected - cart.examined_combinations)
    );

    let rep = analysis.discovery.as_ref().ok_or("disc")?;
    assert!(rep.surviving.iter().any(|c| c.schema == expected));
    let total = rep.candidate_combinations.ok_or("total")?;
    assert_eq!(rep.examined_combinations, limits.discovery.max_candidates);
    assert_eq!(
        rep.unexamined_combinations,
        Some(total - rep.examined_combinations)
    );
    assert!(!rep.search_exhaustive_within_plan);

    // Interleaved identifiers also reachable within bounded traversal
    let inter = [
        interleaved_search_message(*b"\x19\x82", 0, 17),
        interleaved_search_message(*b"\x70\x03", 0, 17),
        interleaved_search_message(*b"\x19\x82", 1, 18),
        interleaved_search_message(*b"\x70\x03", 1, 18),
        interleaved_search_message(*b"\x19\x82", 256, 37),
        interleaved_search_message(*b"\x70\x03", 256, 37),
    ];
    let inter_analysis = analyze_record_schemas(&slices(&inter), &[], limits)?;
    assert!(has_survivor(inter_analysis.discovery.as_ref(), &expected));
    Ok(())
}
