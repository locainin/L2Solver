use super::{
    assert_space_contains, bounded_search_schema, has_survivor, interleaved_search_message,
    projected_candidate_count, proposal_limits, record, slices,
};
use crate::support::TestResult;
use l2_workbench::protocol::{
    ByteField, ByteOrder, IntegerField, RecordDiscoveryError, RecordDiscoveryPartition,
    RecordLengthMeaning, RecordSchema, RecordSchemaProposalLimits,
    RecordSchemaProposalValidationBasis, analyze_record_schemas, discover_record_schemas,
    propose_record_schema_space,
};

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
    // Compare against the complete diagonal walk with enough checks for every width
    let reference = propose_record_schema_space(
        &slices(&wide),
        &[],
        RecordSchemaProposalLimits {
            max_field_checks_per_domain: 100_000,
            ..RecordSchemaProposalLimits::default()
        },
    )?;
    assert_eq!(w_rep.candidate_space, reference.candidate_space);
    assert_eq!(
        w_rep.candidate_combinations,
        reference.candidate_combinations
    );
    assert!(w_rep.examined_field_checks < reference.examined_field_checks);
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
        (149, 0)
    );
    assert_eq!(
        w_rep.search_exhaustive_within_plan,
        reference.search_exhaustive_within_plan
    );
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

#[test]
fn adaptive_search_prunes_only_distinct_identifier_prefixes() -> TestResult {
    let messages: &[&[u8]] = &[&[1; 2048], &[2; 2048], &[3; 2048]];
    let limits = RecordSchemaProposalLimits::default();
    let report = propose_record_schema_space(messages, &[], limits)?;
    assert_eq!(report.omitted_field_checks, 0);
    assert!(report.search_exhaustive_within_plan);
    let repeated: &[&[u8]] = &[&[1; 2048], &[1; 2048], &[3; 2048]];
    let partial = propose_record_schema_space(repeated, &[], limits)?;
    assert!(partial.omitted_field_checks > 0);
    Ok(())
}
