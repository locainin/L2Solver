use super::{
    assert_space_contains, expected_schema, has_survivor, offset_limits, proposal_limits, record,
    slices, source_framed_record, source_prefixed_record,
};
use crate::support::TestResult;
use l2_workbench::protocol::{
    RecordAssemblyInput, RecordLimits, RecordParseReport, RecordSchemaDiscoveryReport,
    RecordSchemaHypothesis, RecordSchemaProposalValidationBasis, RecordSchemaStrategy,
    analyze_record_schemas, analyze_record_schemas_with_repeated_boundaries_and_offsets,
    analyze_record_schemas_with_repeated_boundaries_and_offsets_observed,
    assemble_record_groups_from_inputs, discover_record_schemas, parse_records_with_limits,
    propose_record_schema_space,
};
use std::ops::ControlFlow;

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
