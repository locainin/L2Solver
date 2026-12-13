use super::{
    PrefixAdmission, PrefixPreparation, RelationalByteRangeLocator, RelationalCoordinateBasis,
    RelationalCounterReset, RelationalLengthField, RelationalOperationTemplate,
    RelationalParserScope, RelationalRecordSample, RelationalSha256CounterXor,
    RelationalTransformLimits, RelationalTransformRule, group_sessions, prepare_candidate_prefix,
    transform_prepared_prefix,
};
use crate::artifact::ArtifactValidationFormat;
use crate::derivation::{CounterByteOrder, CounterWidth, SeedCounterOrder};
use crate::protocol::relational::search::probe::{
    PrefixProbeOutcome, score_prepared_candidate_prefix,
};
use crate::protocol::{ByteOrder, Direction, MessageContext};
use std::error::Error;

type TestResult<T> = Result<T, Box<dyn Error>>;

fn prepare<'a>(
    samples: &[RelationalRecordSample<'a>],
    rule: &RelationalTransformRule,
) -> TestResult<PrefixPreparation<super::PreparedPrefixDiscovery<'a>>> {
    let limits = RelationalTransformLimits::default();
    let groups = group_sessions(samples, limits, &mut || Ok(()))?;
    Ok(prepare_candidate_prefix(
        samples, &groups, rule, limits, 32,
    )?)
}

fn ready_prefix_bytes() -> Vec<u8> {
    let mut bytes = vec![0xd2, 2, 0x11, 0x22, 0x57];
    bytes.extend([0x33; 64]);
    bytes
}

#[test]
fn positive_insufficient_work_never_starts_and_unfinished_probe_reports_spent_work()
-> TestResult<()> {
    let bytes = ready_prefix_bytes();
    let samples = [sample(1, &bytes)];
    let rule = rule();

    // Insufficient positive allowance stops before transforming
    let PrefixPreparation::Ready(prepared) = prepare(&samples, &rule)? else {
        return Err("the synthetic prefix should satisfy its selectors".into());
    };
    assert!(matches!(
        prepared.within_work_limit(66)?,
        PrefixAdmission::WorkLimited
    ));

    // Exact transform allowance admits the prefix and transforms it
    let PrefixPreparation::Ready(prepared) = prepare(&samples, &rule)? else {
        return Err("the synthetic prefix should satisfy its selectors".into());
    };
    let PrefixAdmission::Ready(ready) = prepared.within_work_limit(67)? else {
        return Err("the exact transform allowance should admit the prefix".into());
    };
    let output = transform_prepared_prefix(&samples, ready)?;
    assert_eq!((output.work_bytes, output.messages.len()), (67, 1));

    // Scoring with exact transform allowance stops at work limit and reports spent work
    let PrefixPreparation::Ready(prepared) = prepare(&samples, &rule)? else {
        return Err("the synthetic prefix should satisfy its selectors".into());
    };
    let PrefixAdmission::Ready(ready) = prepared.within_work_limit(67)? else {
        return Err("the transform should fit the allowance".into());
    };
    assert_eq!(
        score_prepared_candidate_prefix(&samples, ready, RelationalTransformLimits::default(), 67)?,
        PrefixProbeOutcome::WorkLimited { work_bytes: 67 }
    );
    Ok(())
}

#[test]
fn prefix_preparation_distinguishes_contradictions_from_unusable_probes() -> TestResult<()> {
    let contradiction_bytes = [0xc2, 2, 0x11, 0x22, 0x57, 0x33];
    assert!(matches!(
        prepare(&[sample(1, &contradiction_bytes)], &rule())?,
        PrefixPreparation::Contradicted
    ));

    let (seed, payload_a, payload_b) = ([0xd2, 2, 0x11, 0x22], [0x57, 0x33], [0x57, 0x44]);
    let mut multi_payload_rule = rule();
    multi_payload_rule.payload_locator.coordinate_basis = RelationalCoordinateBasis::MessageStartV1;
    assert!(matches!(
        prepare(
            &[
                sample(1, &seed),
                sample(2, &payload_a),
                sample(3, &payload_b)
            ],
            &multi_payload_rule,
        )?,
        PrefixPreparation::NotApplicable
    ));

    let mut exhausted = vec![0xd2, 2, 0x11, 0x22, 0x57];
    exhausted.extend(vec![0x33; 32 * 255 + 1]);
    assert!(matches!(
        prepare(&[sample(1, &exhausted)], &rule())?,
        PrefixPreparation::Contradicted
    ));
    Ok(())
}

fn sample(sample: u64, bytes: &[u8]) -> RelationalRecordSample<'_> {
    RelationalRecordSample {
        sample,
        context: MessageContext {
            source: String::from("synthetic"),
            scope: String::from("stream"),
            session: 1,
            direction: Direction::FirstToSecond,
        },
        session_order: 1,
        bytes,
    }
}

fn rule() -> RelationalTransformRule {
    RelationalTransformRule {
        seed_locator: RelationalByteRangeLocator {
            coordinate_basis: RelationalCoordinateBasis::MessageStartV1,
            direction: Direction::FirstToSecond,
            marker_offset: 0,
            marker: vec![0xd2],
            value_offset: 2,
            value_length: Some(2),
            declared_length: Some(RelationalLengthField {
                offset: 1,
                width: CounterWidth::OneByte,
                byte_order: ByteOrder::BigEndian,
            }),
        },
        payload_locator: RelationalByteRangeLocator {
            coordinate_basis: RelationalCoordinateBasis::SeedRangeEndV1,
            direction: Direction::FirstToSecond,
            marker_offset: 0,
            marker: vec![0x57],
            value_offset: 1,
            value_length: None,
            declared_length: None,
        },
        operation: RelationalOperationTemplate::Sha256CounterXor(RelationalSha256CounterXor {
            initial_counter: 1,
            counter_width: CounterWidth::OneByte,
            counter_byte_order: CounterByteOrder::BigEndian,
            seed_order: SeedCounterOrder::SeedThenCounter,
        }),
        counter_reset: RelationalCounterReset::Continuous,
        parser_scope: RelationalParserScope::EachSession,
        parser_format: ArtifactValidationFormat::Der,
    }
}
