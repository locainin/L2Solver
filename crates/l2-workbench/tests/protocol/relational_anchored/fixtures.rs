use crate::support::TestResult;
use l2_workbench::{
    artifact::ArtifactValidationFormat,
    derivation::{
        CounterByteOrder, CounterWidth, DerivationLimits, Operation, Recipe, SeedCounterOrder,
        run_with_limits,
    },
    protocol::{
        ByteOrder, Direction, MessageContext, RelationalAppliedOutput, RelationalByteRangeLocator,
        RelationalCoordinateBasis, RelationalCounterReset, RelationalLengthField,
        RelationalOperationTemplate, RelationalParserScope, RelationalRecordSample,
        RelationalSessionId, RelationalSha256CounterXor, RelationalTransformCandidate,
        RelationalTransformLimits, RelationalTransformPlan, RelationalTransformReport,
        RelationalTransformRule, infer_relational_transform_candidates,
    },
};

#[derive(Clone, Copy)]
pub(super) struct SeedShape {
    pub(super) seed_off: usize,
    pub(super) seed_len: usize,
    pub(super) sessions: u8,
    pub(super) stable_prefix: bool,
    pub(super) change_heldout_markers: bool,
    pub(super) width: CounterWidth,
}

impl SeedShape {
    pub(super) const fn default_with_markers(change_heldout_markers: bool) -> Self {
        Self {
            seed_off: 9,
            seed_len: 4,
            sessions: 4,
            stable_prefix: false,
            change_heldout_markers,
            width: CounterWidth::OneByte,
        }
    }
}

pub(super) fn single_sample(
    sample: u64,
    session: u64,
    order: u64,
    bytes: &[u8],
) -> RelationalRecordSample<'_> {
    RelationalRecordSample {
        sample,
        context: context(session),
        session_order: order,
        bytes,
    }
}

pub(super) fn write_seed_header(bytes: &mut [u8], seed_off: usize, seed: &[u8]) -> TestResult<()> {
    bytes
        .get_mut(0..2)
        .ok_or("marker")?
        .copy_from_slice(&[0xd2, 0x4c]);
    *bytes.get_mut(8).ok_or("len")? = u8::try_from(seed.len())?;
    bytes
        .get_mut(seed_off..seed_off + seed.len())
        .ok_or("seed")?
        .copy_from_slice(seed);
    Ok(())
}

pub(super) fn short_tail_records(extra_tail: &[u8]) -> TestResult<Vec<(u64, Vec<u8>)>> {
    (1_u8..=4)
        .map(|s| {
            let seed = [s, s.wrapping_add(1), s.wrapping_add(2), s.wrapping_add(3)];
            let mut bytes = vec![0_u8; 9 + seed.len()];
            write_seed_header(&mut bytes, 9, &seed)?;
            bytes.extend_from_slice(extra_tail);
            Ok((u64::from(s), bytes))
        })
        .collect()
}

pub(super) fn find_anchored(
    report: &RelationalTransformReport,
    seed_off: usize,
    seed_len: usize,
    width: CounterWidth,
) -> TestResult<&RelationalTransformCandidate> {
    report
        .candidates
        .iter()
        .find(|c| is_expected_anchored_rule(c, seed_off, seed_len, width))
        .ok_or_else(|| "expected anchored rule missing".into())
}

pub(super) fn is_short_marker_alias(
    c: &RelationalTransformCandidate,
    full: &RelationalTransformRule,
) -> bool {
    c.rule.seed_locator == full.seed_locator
        && c.rule.operation == full.operation
        && c.rule.counter_reset == full.counter_reset
        && c.rule.payload_locator.coordinate_basis == full.payload_locator.coordinate_basis
        && c.rule.payload_locator.direction == full.payload_locator.direction
        && c.rule.payload_locator.marker_offset == 8
        && c.rule.payload_locator.marker == [0x19]
        && c.rule.payload_locator.value_offset == 12
        && c.rule.payload_locator.value_length == full.payload_locator.value_length
        && c.rule.payload_locator.declared_length == full.payload_locator.declared_length
}

pub(super) fn widened_anchored_plan() -> RelationalTransformPlan {
    let mut plan = RelationalTransformPlan {
        limits: RelationalTransformLimits {
            max_marker_bytes: 4,
            max_marker_offset: 16,
            max_locator_offset: 16,
            max_seed_bytes: 64,
            max_locator_candidates: 32_768,
            max_candidates: 262_144,
            max_retained_candidates: 128,
            max_work_bytes: 256 * 1024 * 1024,
            ..RelationalTransformLimits::default()
        },
        ..RelationalTransformPlan::default()
    };
    plan.parser_scope = RelationalParserScope::EachSession;
    plan.parser_formats = vec![ArtifactValidationFormat::Der];
    plan
}

pub(super) fn expected_der_output(output: &RelationalAppliedOutput) -> bool {
    u8::try_from(output.session.session)
        .is_ok_and(|s| output.bytes.as_slice() == [0x04, 0x03, s, 0x11, 0x22])
}

pub(super) fn infer_anchored(
    shape: SeedShape,
    plan: &RelationalTransformPlan,
) -> TestResult<RelationalTransformReport> {
    let records = anchored_session_records(shape)?;
    infer_relational_transform_candidates(&samples_from_records(&records, 201)?, plan)
        .map_err(Into::into)
}

pub(super) fn anchored_session_records(shape: SeedShape) -> TestResult<Vec<(u64, Vec<u8>)>> {
    (1_u8..=shape.sessions)
        .map(|session| {
            let seed: Vec<u8> = (0..shape.seed_len)
                .map(|i| {
                    let b = u8::try_from(i)?;
                    Ok(session.wrapping_mul(b.wrapping_add(3)).wrapping_add(b))
                })
                .collect::<TestResult<_>>()?;
            let mut bytes = source_run_with_seed(
                &seed,
                &[0x04, 0x03, session, 0x11, 0x22],
                shape.seed_off,
                shape.width,
            )?;
            if shape.stable_prefix {
                for (offset, byte) in bytes.iter_mut().enumerate().take(8).skip(2) {
                    *byte = 0x40_u8.wrapping_add(u8::try_from(offset)?);
                }
            }
            if shape.change_heldout_markers && session > 2 {
                *bytes
                    .get_mut(shape.seed_off + seed.len() + 7)
                    .ok_or("held-out marker missing")? ^= 0xff;
            }
            Ok((u64::from(session), bytes))
        })
        .collect()
}

pub(super) fn samples_from_records(
    records: &[(u64, Vec<u8>)],
    first_sample: u64,
) -> TestResult<Vec<RelationalRecordSample<'_>>> {
    records
        .iter()
        .enumerate()
        .map(|(i, (session, bytes))| {
            let id = first_sample
                .checked_add(u64::try_from(i)?)
                .ok_or("sample id overflow")?;
            Ok(single_sample(id, *session, *session, bytes))
        })
        .collect()
}

pub(super) fn anchored_search_plan() -> RelationalTransformPlan {
    RelationalTransformPlan {
        limits: RelationalTransformLimits {
            max_locator_offset: 16,
            max_marker_offset: 8,
            max_locator_candidates: 8_192,
            max_candidates: 65_536,
            max_retained_candidates: 128,
            max_work_bytes: 64 * 1024 * 1024,
            ..RelationalTransformLimits::default()
        },
        parser_scope: RelationalParserScope::EachSession,
        parser_formats: vec![ArtifactValidationFormat::Der],
        counter_widths: vec![CounterWidth::OneByte],
        counter_byte_orders: vec![CounterByteOrder::BigEndian],
        seed_orders: vec![SeedCounterOrder::SeedThenCounter],
        initial_counters: vec![1],
        counter_resets: vec![RelationalCounterReset::Continuous],
    }
}

pub(super) fn is_expected_anchored_rule(
    c: &RelationalTransformCandidate,
    seed_off: usize,
    seed_len: usize,
    width: CounterWidth,
) -> bool {
    let expected = anchored_rule();
    c.rule.seed_locator.coordinate_basis == expected.seed_locator.coordinate_basis
        && c.rule.seed_locator.value_offset == seed_off
        && c.rule.seed_locator.value_length == Some(seed_len)
        && c.rule.seed_locator.declared_length == expected.seed_locator.declared_length
        && c.rule.payload_locator.coordinate_basis == expected.payload_locator.coordinate_basis
        && c.rule.payload_locator.marker_offset == expected.payload_locator.marker_offset
        && c.rule.payload_locator.marker == expected.payload_locator.marker
        && c.rule.payload_locator.value_offset == expected.payload_locator.value_offset
        && c.rule.counter_reset == expected.counter_reset
        && matches!(
            c.rule.operation,
            RelationalOperationTemplate::Sha256CounterXor(op)
                if op.initial_counter == 1
                    && op.counter_width == width
                    && op.counter_byte_order == CounterByteOrder::BigEndian
                    && op.seed_order == SeedCounterOrder::SeedThenCounter
        )
}

pub(super) fn anchored_rule() -> RelationalTransformRule {
    RelationalTransformRule {
        seed_locator: RelationalByteRangeLocator {
            coordinate_basis: RelationalCoordinateBasis::MessageStartV1,
            direction: Direction::FirstToSecond,
            marker_offset: 0,
            marker: vec![0xd2, 0x4c],
            value_offset: 9,
            value_length: Some(4),
            declared_length: Some(RelationalLengthField {
                offset: 8,
                width: CounterWidth::OneByte,
                byte_order: ByteOrder::BigEndian,
            }),
        },
        payload_locator: RelationalByteRangeLocator {
            coordinate_basis: RelationalCoordinateBasis::SeedRangeEndV1,
            direction: Direction::FirstToSecond,
            marker_offset: 7,
            marker: vec![0x57, 0x19],
            value_offset: 12,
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
        parser_scope: RelationalParserScope::AcrossSessions,
        parser_format: ArtifactValidationFormat::Png,
    }
}

pub(super) fn source_run(seed: [u8; 4], plaintext: &[u8]) -> TestResult<Vec<u8>> {
    source_run_with_seed(&seed, plaintext, 9, CounterWidth::OneByte)
}

fn source_run_with_seed(
    seed: &[u8],
    plaintext: &[u8],
    seed_off: usize,
    counter_width: CounterWidth,
) -> TestResult<Vec<u8>> {
    let recipe = Recipe {
        steps: vec![Operation::Sha256CounterXor {
            seed: seed.to_vec().into(),
            initial_counter: 1,
            counter_width,
            counter_byte_order: CounterByteOrder::BigEndian,
            seed_order: SeedCounterOrder::SeedThenCounter,
        }],
        constraints: Vec::new(),
    };
    let encrypted = run_with_limits(plaintext, &recipe, DerivationLimits::default())?.output;
    let seed_end = seed_off + seed.len();
    let mut bytes = vec![0_u8; seed_end + 12];
    write_seed_header(&mut bytes, seed_off, seed)?;
    for (offset, byte) in bytes.iter_mut().enumerate().take(8).skip(2) {
        let sb = *seed.get((offset - 2) % seed.len()).ok_or("seed byte")?;
        *byte = sb.wrapping_add(u8::try_from(offset)?);
    }
    for offset in 0..12 {
        if !(7..9).contains(&offset) {
            let sb = *seed.get(offset % seed.len()).ok_or("payload seed byte")?;
            *bytes.get_mut(seed_end + offset).ok_or("clear header")? =
                sb.wrapping_add(u8::try_from(offset)?);
        }
    }
    bytes
        .get_mut(seed_end + 7..seed_end + 9)
        .ok_or("payload marker")?
        .copy_from_slice(&[0x57, 0x19]);
    bytes.extend_from_slice(&encrypted);
    Ok(bytes)
}

pub(super) fn context(session: u64) -> MessageContext {
    MessageContext {
        source: "synthetic-source".to_owned(),
        scope: "synthetic-scope".to_owned(),
        session,
        direction: Direction::FirstToSecond,
    }
}

pub(super) fn session_id(ctx: &MessageContext) -> RelationalSessionId {
    RelationalSessionId {
        source: ctx.source.clone(),
        scope: ctx.scope.clone(),
        session: ctx.session,
    }
}
