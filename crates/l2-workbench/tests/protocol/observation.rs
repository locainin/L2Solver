use l2_workbench::evidence::{ByteMapping, EvidenceStatus, SourceRange};
use l2_workbench::measurement::{ByteOrder, LengthMeaning};
use l2_workbench::protocol::observation::{
    ConstraintOutcome, ObservationError, ObservationInput, ObservationLimits, ObservationOrigin,
    ObservationPlan, ObservationProvenance, SampleRange, observe,
};
use l2_workbench::protocol::{
    ByteRange, Direction, FramingKind, MessageContext, MessageRole, MessageSample,
};
use std::error::Error;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const fn range(start: usize, end: usize) -> ByteRange {
    ByteRange { start, end }
}

const fn sr(sample: u64, start: usize, end: usize) -> SampleRange {
    SampleRange {
        sample,
        range: range(start, end),
    }
}

const fn len_hyp(
    offset: usize,
    width: usize,
    byte_order: ByteOrder,
    meaning: LengthMeaning,
) -> FramingKind {
    FramingKind::LengthPrefix {
        offset,
        width,
        byte_order,
        meaning,
    }
}

const fn literal_input(
    sample: u64,
    bytes: &[u8],
    context: Option<MessageContext>,
) -> ObservationInput<'_> {
    ObservationInput {
        message: MessageSample {
            sample,
            role: MessageRole::Unclassified,
            bytes,
            context,
        },
        provenance: ObservationProvenance::Literal { mappings: &[] },
    }
}

fn context(source: &str, session: u64) -> MessageContext {
    MessageContext {
        source: source.to_owned(),
        scope: "tcp".to_owned(),
        session,
        direction: Direction::FirstToSecond,
    }
}

#[test]
fn length_hypotheses_outcomes_and_canonical_order() -> TestResult {
    let be_whole = len_hyp(0, 1, ByteOrder::BigEndian, LengthMeaning::WholeMessage);

    // 1. Single unsequenced message supports 1-byte whole-message length
    let bytes = [4_u8, 0xaa, 0xbb, 0xcc];
    let report = observe(
        &[literal_input(7, &bytes, None)],
        &ObservationPlan::default(),
    )?;
    let c = report
        .partial_constraints
        .iter()
        .find(|c| c.hypothesis == be_whole)
        .ok_or("missing whole-message hypothesis")?;
    assert_eq!(
        (
            c.sample,
            c.expected,
            c.observed,
            c.outcome,
            c.semantic_status
        ),
        (
            7,
            Some(4),
            Some(4),
            ConstraintOutcome::Supported,
            EvidenceStatus::Hypothesis
        )
    );
    assert_eq!(report.coverage.omitted_samples, 0);

    // 2. Contradictory length values remain visible per sample
    let second = [5_u8, 0x11, 0x22, 0x33];
    let rep = observe(
        &[
            literal_input(1, &bytes, None),
            literal_input(2, &second, None),
        ],
        &ObservationPlan::default(),
    )?;
    let outcomes: Vec<_> = rep
        .partial_constraints
        .iter()
        .filter(|c| c.hypothesis == be_whole)
        .map(|c| (c.sample, c.outcome))
        .collect();
    assert_eq!(
        outcomes,
        [
            (1, ConstraintOutcome::Supported),
            (2, ConstraintOutcome::Contradicted)
        ]
    );

    // 3. Truncated fields are untestable rather than contradicted
    let trunc = observe(
        &[literal_input(3, &[0x10], None)],
        &ObservationPlan::default(),
    )?;
    let c = trunc
        .partial_constraints
        .iter()
        .find(|c| c.hypothesis == len_hyp(1, 2, ByteOrder::BigEndian, LengthMeaning::WholeMessage))
        .ok_or("missing truncated hypothesis")?;
    assert_eq!(
        (c.outcome, c.expected, c.observed, c.semantic_status),
        (
            ConstraintOutcome::Untestable,
            None,
            None,
            EvidenceStatus::Hypothesis
        )
    );
    Ok(())
}

#[test]
fn length_hypotheses_follow_canonical_order() -> TestResult {
    let be_whole = len_hyp(0, 1, ByteOrder::BigEndian, LengthMeaning::WholeMessage);
    // 4. Canonical offset/width/meaning ordering
    let canon = observe(
        &[literal_input(1, &[0_u8; 8], None)],
        &ObservationPlan::default(),
    )?;
    let first_three: Vec<_> = canon
        .partial_constraints
        .iter()
        .take(3)
        .map(|c| c.hypothesis.clone())
        .collect();
    assert_eq!(
        first_three,
        [
            be_whole,
            len_hyp(0, 1, ByteOrder::BigEndian, LengthMeaning::BytesAfterField),
            len_hyp(0, 2, ByteOrder::BigEndian, LengthMeaning::WholeMessage),
        ]
    );
    Ok(())
}

#[test]
fn limits_work_accounting_omissions_and_duplicate_rejection() -> TestResult {
    let first = [4_u8, 0xaa, 0xbb, 0xcc];
    let second = [4_u8, 0x11, 0x22, 0x33];

    // 1. Sample limit reports omissions
    let sample_rep = observe(
        &[
            literal_input(1, &first, None),
            literal_input(2, &second, None),
        ],
        &ObservationPlan {
            limits: ObservationLimits {
                max_samples: 1,
                ..ObservationLimits::default()
            },
            ..ObservationPlan::default()
        },
    )?;
    assert_eq!(
        (
            sample_rep.coverage.samples_seen,
            sample_rep.coverage.samples_retained,
            sample_rep.coverage.omitted_samples,
            sample_rep.coverage.complete
        ),
        (2, 1, 1, false)
    );
    assert_eq!(
        sample_rep.partial_constraints.first().map(|c| c.sample),
        Some(1)
    );

    // 2. Copied byte ranges consume proportional work
    let range_rep = observe(
        &[literal_input(1, &first, None)],
        &ObservationPlan {
            region_ranges: vec![sr(1, 0, 4)],
            limits: ObservationLimits {
                max_prefix_offset: 0,
                max_hypotheses: 1,
                max_work_units: 2,
                ..ObservationLimits::default()
            },
        },
    )?;
    assert_eq!(
        (
            range_rep.coverage.work_units,
            range_rep.byte_observations.len()
        ),
        (2, 1)
    );
    assert!(range_rep.coverage.omitted_byte_observations > 0 && !range_rep.coverage.complete);

    // 3. Copied origin identities consume work and can be omitted
    let one = [4_u8];
    let mappings = [ByteMapping {
        offset: 0,
        range: SourceRange {
            source: "capture-name".to_owned(),
            packet: Some(1),
            offset: 100,
            length: 1,
        },
    }];
    let mut origin_input = literal_input(1, &one, None);
    origin_input.provenance = ObservationProvenance::Literal {
        mappings: &mappings,
    };
    let origin_rep = observe(
        &[origin_input],
        &ObservationPlan {
            limits: ObservationLimits {
                max_prefix_offset: 0,
                max_hypotheses: 1,
                max_work_units: 2,
                ..ObservationLimits::default()
            },
            ..ObservationPlan::default()
        },
    )?;
    let fact = origin_rep.byte_observations.first().ok_or("byte fact")?;
    assert!(
        fact.origins.is_empty() && !fact.origin_complete && origin_rep.coverage.omitted_origins > 0
    );
    Ok(())
}

#[test]
fn region_omissions_and_duplicate_sample_rejection() -> TestResult {
    let first = [4_u8, 0xaa, 0xbb, 0xcc];
    // 4. Copied region values preserve omission counts
    let reg_rep = observe(
        &[literal_input(
            1,
            &[0x10, 0x20],
            Some(context("capture-a", 1)),
        )],
        &ObservationPlan {
            region_ranges: vec![sr(1, 0, 1)],
            limits: ObservationLimits {
                max_prefix_offset: 0,
                max_hypotheses: 0,
                max_work_units: 2,
                ..ObservationLimits::default()
            },
        },
    )?;
    let region = reg_rep.regions.first().ok_or("region")?;
    assert_eq!(
        (
            region.values.len(),
            region.coverage.omitted_occurrences,
            reg_rep.coverage.omitted_region_values,
            reg_rep.coverage.complete
        ),
        (0, 1, 1, false)
    );

    // 5. Duplicate identifiers rejected before oversized check
    let oversized = [4_u8, 0x11, 0x22, 0x33, 0x44];
    let dup_res = observe(
        &[
            literal_input(9, &first, None),
            literal_input(9, &oversized, None),
        ],
        &ObservationPlan {
            limits: ObservationLimits {
                max_message_bytes: 4,
                ..ObservationLimits::default()
            },
            ..ObservationPlan::default()
        },
    );
    assert!(matches!(
        dup_res,
        Err(ObservationError::DuplicateSample { sample: 9 })
    ));
    Ok(())
}

#[test]
fn alternate_values_cohorts_and_literal_vs_derived_origins() -> TestResult {
    // 1. Alternate region values keep separate occurrences
    let alt_rep = observe(
        &[
            literal_input(1, &[0x10, 0x20], Some(context("capture-a", 1))),
            literal_input(2, &[0x11, 0x30], Some(context("capture-a", 2))),
        ],
        &ObservationPlan {
            region_ranges: vec![sr(1, 0, 1), sr(2, 0, 1)],
            limits: ObservationLimits {
                max_prefix_offset: 0,
                max_hypotheses: 0,
                ..ObservationLimits::default()
            },
        },
    )?;
    let region = alt_rep.regions.first().ok_or("region")?;
    let vals: Vec<_> = region.values.iter().map(|v| v.bytes.as_slice()).collect();
    assert_eq!(vals, [&[0x10][..], &[0x11][..]]);
    assert_eq!(region.coverage.observed_occurrences, 2);

    // 2. Cohorts merge sessions per source while keeping full occurrence context
    let bytes = [0x10_u8, 0x20, 0x30];
    let coh_rep = observe(
        &[
            literal_input(1, &bytes, Some(context("capture-a", 10))),
            literal_input(2, &bytes, Some(context("capture-a", 11))),
            literal_input(3, &bytes, Some(context("capture-b", 10))),
        ],
        &ObservationPlan {
            region_ranges: vec![sr(1, 0, 2), sr(2, 0, 2), sr(3, 0, 2)],
            ..ObservationPlan::default()
        },
    )?;
    let cap_a = coh_rep
        .regions
        .iter()
        .find(|r| r.cohort.source == "capture-a")
        .ok_or("cap_a")?;
    let cap_b = coh_rep
        .regions
        .iter()
        .find(|r| r.cohort.source == "capture-b")
        .ok_or("cap_b")?;
    assert_eq!(
        (cap_a.cohort.direction, cap_a.range),
        (Direction::FirstToSecond, range(0, 2))
    );
    let rep_val = cap_a
        .values
        .iter()
        .find(|v| v.bytes == [0x10, 0x20])
        .ok_or("rep")?;
    let sng_val = cap_b
        .values
        .iter()
        .find(|v| v.bytes == [0x10, 0x20])
        .ok_or("sng")?;
    assert_eq!(
        (
            rep_val.observation_indices.len(),
            sng_val.observation_indices.len()
        ),
        (2, 1)
    );
    let obs_meta: Vec<_> = rep_val
        .observation_indices
        .iter()
        .filter_map(|&idx| coh_rep.byte_observations.get(idx))
        .map(|o| (o.sample, o.context.as_ref().map(|c| c.session)))
        .collect();
    assert_eq!(obs_meta, [(1, Some(10)), (2, Some(11))]);
    assert_eq!(coh_rep.coverage.unscoped_region_occurrences, 0);
    Ok(())
}

#[test]
fn literal_and_derived_origins_keep_distinct_coordinates() -> TestResult {
    // 3. Literal and derived origins keep distinct coordinate systems
    let four = [1_u8, 2, 3, 4];
    let mappings = [ByteMapping {
        offset: 0,
        range: SourceRange {
            source: "capture".to_owned(),
            packet: Some(3),
            offset: 100,
            length: 4,
        },
    }];
    let mut lit = literal_input(1, &four, None);
    lit.provenance = ObservationProvenance::Literal {
        mappings: &mappings,
    };
    let mut der = literal_input(2, &four, None);
    der.provenance = ObservationProvenance::Derived {
        identity: "decoded-view-v1",
        range: range(40, 44),
    };
    let orig_rep = observe(
        &[lit, der],
        &ObservationPlan {
            region_ranges: vec![sr(1, 2, 4), sr(2, 2, 4)],
            ..ObservationPlan::default()
        },
    )?;
    let lit_f = orig_rep
        .byte_observations
        .iter()
        .find(|f| f.sample == 1 && f.range == range(2, 4))
        .ok_or("lit")?;
    let der_f = orig_rep
        .byte_observations
        .iter()
        .find(|f| f.sample == 2 && f.range == range(2, 4))
        .ok_or("der")?;
    assert_eq!(
        lit_f.origins,
        [ObservationOrigin::Literal(SourceRange {
            source: "capture".to_owned(),
            packet: Some(3),
            offset: 102,
            length: 2,
        })]
    );
    assert_eq!(
        der_f.origins,
        [ObservationOrigin::Derived {
            identity: "decoded-view-v1".to_owned(),
            range: range(42, 44),
        }]
    );
    assert!(lit_f.origin_complete && der_f.origin_complete);
    Ok(())
}
