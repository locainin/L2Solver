use crate::support::TestResult;
use l2_workbench::{
    artifact::{ArtifactValidationFormat, ArtifactValidationOutcome, ArtifactValidator},
    derivation::{
        CounterByteOrder, CounterWidth, OperandRef, Operation, Recipe, SeedCounterOrder, run,
    },
    protocol::{
        ByteOrder, Direction, MessageContext, RelationalAppliedOutput, RelationalCounterReset,
        RelationalOperationTemplate, RelationalParserScope, RelationalRecordSample,
        RelationalTransformCandidate, RelationalTransformLimits, RelationalTransformPlan,
        RelationalTransformRule, apply_relational_transform_rule,
    },
};

pub(super) const SEED_MARKER: u8 = 0x31;
pub(super) const PAYLOAD_MARKER: u8 = 0x82;
pub(super) const DECOY_MARKER: u8 = 0xee;
pub(super) const SEED_LENGTH: usize = 8;
pub(super) type OwnedRecord = (u32, Direction, Vec<u8>);

pub(super) fn session_samples<'a>(
    samples: &[RelationalRecordSample<'a>],
    session: u64,
) -> Vec<RelationalRecordSample<'a>> {
    samples
        .iter()
        .filter(|s| s.context.session == session)
        .cloned()
        .collect()
}

pub(super) fn marker_candidates(
    candidates: &[RelationalTransformCandidate],
    seed_marker: u8,
    seed_off: usize,
    seed_len: usize,
    payload_marker: u8,
    payload_off: usize,
) -> impl Iterator<Item = &RelationalTransformCandidate> {
    candidates.iter().filter(move |c| {
        c.rule.seed_locator.marker == [seed_marker]
            && c.rule.seed_locator.value_offset == seed_off
            && c.rule.seed_locator.value_length == Some(seed_len)
            && c.rule.payload_locator.marker == [payload_marker]
            && c.rule.payload_locator.value_offset == payload_off
    })
}

const fn base_limits() -> RelationalTransformLimits {
    RelationalTransformLimits {
        max_cohorts: 4,
        max_sessions: 4,
        max_records_per_session: 2,
        max_record_bytes: 128,
        max_total_bytes: 1024,
        max_marker_bytes: 1,
        max_marker_offset: 0,
        max_seed_bytes: SEED_LENGTH,
        max_locator_offset: 4,
        max_locator_candidates: 2048,
        max_candidates: 256,
        max_retained_candidates: 256,
        max_work_bytes: 1024 * 1024,
    }
}

fn base_plan(limits: RelationalTransformLimits) -> RelationalTransformPlan {
    RelationalTransformPlan {
        limits,
        parser_scope: RelationalParserScope::EachSession,
        parser_formats: vec![ArtifactValidationFormat::Der],
        counter_widths: vec![CounterWidth::OneByte],
        counter_byte_orders: vec![CounterByteOrder::BigEndian],
        seed_orders: vec![SeedCounterOrder::SeedThenCounter],
        initial_counters: vec![0],
        counter_resets: vec![RelationalCounterReset::Continuous],
    }
}

fn sha256_xor_encrypt(
    bytes: &[u8],
    seed: &[u8],
    initial_counter: u64,
    counter_width: CounterWidth,
    counter_byte_order: CounterByteOrder,
    seed_order: SeedCounterOrder,
) -> TestResult<Vec<u8>> {
    let recipe = Recipe {
        steps: vec![Operation::Sha256CounterXor {
            seed: OperandRef::from(seed.to_vec()),
            initial_counter,
            counter_width,
            counter_byte_order,
            seed_order,
        }],
        constraints: Vec::new(),
    };
    Ok(run(bytes, &recipe)?.output)
}

pub(super) fn find_synthetic_per_record(
    candidates: &[RelationalTransformCandidate],
) -> TestResult<&RelationalTransformCandidate> {
    marker_candidates(candidates, SEED_MARKER, 1, SEED_LENGTH, PAYLOAD_MARKER, 1)
        .find(|c| c.rule.counter_reset == RelationalCounterReset::PerRecord)
        .ok_or_else(|| "missing per-record synthetic relational rule".into())
}

pub(super) fn ordered_outputs<'a>(
    discovery: &'a [RelationalAppliedOutput],
    heldout: &'a [RelationalAppliedOutput],
) -> Vec<&'a RelationalAppliedOutput> {
    let mut outputs: Vec<_> = discovery.iter().chain(heldout).collect();
    outputs.sort_unstable_by_key(|o| o.session_order);
    outputs
}

pub(super) fn aggregate_outputs(outputs: &[&RelationalAppliedOutput]) -> TestResult<Vec<u8>> {
    let len = outputs
        .iter()
        .try_fold(0_usize, |acc, o| acc.checked_add(o.bytes.len()))
        .ok_or("overflow")?;
    let mut agg = Vec::with_capacity(len);
    for o in outputs {
        agg.extend_from_slice(&o.bytes);
    }
    Ok(agg)
}

pub(super) fn payload_output_mappings_are_valid(output: &RelationalAppliedOutput) -> bool {
    let mut expected = 0_usize;
    for m in &output.payload_mappings {
        let Some(src) = m.source_range.end.checked_sub(m.source_range.start) else {
            return false;
        };
        let Some(out) = m.output_range.end.checked_sub(m.output_range.start) else {
            return false;
        };
        if m.sample == 0
            || m.output_range.start != expected
            || out == 0
            || src != out
            || output
                .bytes
                .get(m.output_range.start..m.output_range.end)
                .is_none()
        {
            return false;
        }
        expected = m.output_range.end;
    }
    !output.payload_mappings.is_empty() && expected == output.bytes.len()
}

pub(super) fn candidate_ranges_are_disjoint(
    rule: &RelationalTransformRule,
    sample_len: usize,
) -> bool {
    let Some(seed_end) = rule
        .seed_locator
        .value_length
        .and_then(|l| rule.seed_locator.value_offset.checked_add(l))
    else {
        return false;
    };
    let payload_end = rule
        .payload_locator
        .value_length
        .and_then(|l| rule.payload_locator.value_offset.checked_add(l))
        .unwrap_or(sample_len);
    seed_end <= rule.payload_locator.value_offset || payload_end <= rule.seed_locator.value_offset
}

pub(super) fn same_message_plan() -> RelationalTransformPlan {
    base_plan(RelationalTransformLimits {
        max_marker_offset: 3,
        max_seed_bytes: 2,
        max_locator_candidates: 32,
        ..base_limits()
    })
}

pub(super) fn length_prefixed_seed_plan() -> RelationalTransformPlan {
    base_plan(RelationalTransformLimits {
        max_locator_offset: 18,
        max_candidates: 1,
        max_retained_candidates: 4,
        ..base_limits()
    })
}

pub(super) fn relational_retention_plan() -> RelationalTransformPlan {
    RelationalTransformPlan {
        parser_scope: RelationalParserScope::AcrossSessions,
        counter_widths: vec![CounterWidth::OneByte, CounterWidth::TwoBytes],
        counter_byte_orders: vec![CounterByteOrder::BigEndian, CounterByteOrder::LittleEndian],
        seed_orders: vec![
            SeedCounterOrder::SeedThenCounter,
            SeedCounterOrder::CounterThenSeed,
        ],
        counter_resets: vec![
            RelationalCounterReset::Continuous,
            RelationalCounterReset::PerRecord,
        ],
        ..base_plan(RelationalTransformLimits {
            max_records_per_session: 1,
            max_locator_offset: 10,
            max_candidates: 30_000,
            max_retained_candidates: 16,
            max_work_bytes: 32 * 1024 * 1024,
            ..base_limits()
        })
    }
}

pub(super) fn search_plan() -> RelationalTransformPlan {
    RelationalTransformPlan {
        counter_widths: vec![
            CounterWidth::OneByte,
            CounterWidth::TwoBytes,
            CounterWidth::EightBytes,
        ],
        counter_byte_orders: vec![CounterByteOrder::BigEndian, CounterByteOrder::LittleEndian],
        seed_orders: vec![
            SeedCounterOrder::SeedThenCounter,
            SeedCounterOrder::CounterThenSeed,
        ],
        initial_counters: vec![0, 1, 3],
        counter_resets: vec![
            RelationalCounterReset::Continuous,
            RelationalCounterReset::PerRecord,
        ],
        ..base_plan(RelationalTransformLimits {
            max_cohorts: 8,
            max_sessions: 8,
            max_records_per_session: 16,
            max_record_bytes: 256,
            max_total_bytes: 16 * 1024,
            max_locator_candidates: 2_000,
            max_candidates: 20_000,
            max_work_bytes: 32 * 1024 * 1024,
            ..base_limits()
        })
    }
}

pub(super) fn ranked_pair_schedule_plan(
    max_candidates: usize,
    records_per_session: usize,
) -> RelationalTransformPlan {
    RelationalTransformPlan {
        seed_orders: vec![
            SeedCounterOrder::CounterThenSeed,
            SeedCounterOrder::SeedThenCounter,
        ],
        counter_resets: vec![RelationalCounterReset::PerRecord],
        ..base_plan(RelationalTransformLimits {
            max_cohorts: 1,
            max_records_per_session: records_per_session,
            max_total_bytes: 2_048,
            max_seed_bytes: 1,
            max_locator_offset: 10,
            max_locator_candidates: 256,
            max_candidates,
            max_retained_candidates: 512,
            max_work_bytes: 16 * 1024 * 1024,
            ..base_limits()
        })
    }
}

fn synth_seed(session: u8, mul_s: u8, mul_i: u8) -> TestResult<Vec<u8>> {
    Ok((0_u8..u8::try_from(SEED_LENGTH)?)
        .map(|i| {
            session
                .wrapping_mul(mul_s)
                .wrapping_add(i.wrapping_mul(mul_i))
        })
        .collect())
}

pub(super) fn relational_retention_sessions() -> TestResult<Vec<OwnedRecord>> {
    let plaintext = der_sample(1);
    let boundaries = [15_usize, 30, 45, plaintext.len()];
    let mut records = Vec::new();
    let mut start = 0_usize;
    for session in 1_u8..=4 {
        let end = *boundaries
            .get(usize::from(session - 1))
            .ok_or("missing boundary")?;
        let chunk = plaintext.get(start..end).ok_or("invalid chunk")?;
        start = end;
        let seed = synth_seed(session, 31, 23)?;
        let ct = encrypt_continuous(chunk, &seed)?;
        let mut msg = vec![u8::try_from(SEED_LENGTH)?];
        msg.extend_from_slice(&seed);
        msg.push(DECOY_MARKER);
        msg.extend_from_slice(&ct);
        records.push((u32::from(session), Direction::FirstToSecond, msg));
    }
    Ok(records)
}

pub(super) fn is_target_retention_rule(
    c: &RelationalTransformCandidate,
    payload_offset: usize,
) -> bool {
    let RelationalOperationTemplate::Sha256CounterXor(op) = c.rule.operation;
    c.rule.seed_locator.value_offset == 1
        && c.rule.seed_locator.value_length == Some(SEED_LENGTH)
        && c.rule.seed_locator.declared_length.is_some()
        && c.rule.payload_locator.value_offset == payload_offset
        && c.rule.counter_reset == RelationalCounterReset::Continuous
        && op.initial_counter == 0
        && op.counter_width == CounterWidth::OneByte
        && op.counter_byte_order == CounterByteOrder::BigEndian
        && op.seed_order == SeedCounterOrder::SeedThenCounter
}

pub(super) fn aggregate_rule_output(
    samples: &[RelationalRecordSample<'_>],
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
) -> TestResult<Vec<u8>> {
    let outputs = (1..=4)
        .map(|session| {
            apply_relational_transform_rule(
                &session_samples(samples, session),
                rule,
                limits,
                limits.max_work_bytes,
            )
            .map_err(Into::into)
        })
        .collect::<TestResult<Vec<_>>>()?;
    aggregate_outputs(&ordered_outputs(&outputs, &[]))
}

pub(super) fn validates_exact_der(bytes: &[u8]) -> bool {
    matches!(
        ArtifactValidator::default().validate_as(ArtifactValidationFormat::Der, bytes),
        ArtifactValidationOutcome::Validated { range, .. } if range.offset == 0 && range.length == bytes.len()
    )
}

#[derive(Clone, Copy)]
pub(super) enum HeldoutPrefixMutation {
    Changed,
    Truncated,
}

#[derive(Clone, Copy)]
pub(super) struct SeedLengthEncoding {
    pub(super) width: CounterWidth,
    pub(super) byte_order: ByteOrder,
}

fn encode_seed_length(length: usize, enc: SeedLengthEncoding) -> TestResult<Vec<u8>> {
    let length = u64::try_from(length)?;
    let (bytes, w) = match enc.byte_order {
        ByteOrder::BigEndian => (length.to_be_bytes(), enc.width.byte_length()),
        ByteOrder::LittleEndian => (length.to_le_bytes(), enc.width.byte_length()),
    };
    let slice = match enc.byte_order {
        ByteOrder::BigEndian => bytes.get(8 - w..),
        ByteOrder::LittleEndian => bytes.get(..w),
    }
    .ok_or("invalid width")?;
    Ok(slice.to_vec())
}

fn session_noise(session: u8) -> Vec<u8> {
    let mut state = u32::from(session).wrapping_mul(0x9e37_79b9);
    (0..16)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            u8::try_from((state & 0xff) | 0x20).unwrap_or(0x20)
        })
        .collect()
}

pub(super) fn length_prefixed_seed_sessions(
    enc: SeedLengthEncoding,
    mutation: Option<HeldoutPrefixMutation>,
) -> TestResult<Vec<OwnedRecord>> {
    let mut records = Vec::new();
    for s in 1_u8..=4 {
        let seed = synth_seed(s, 37, 19)?;
        let mut msg = vec![SEED_MARKER];
        msg.extend(encode_seed_length(SEED_LENGTH, enc)?);
        msg.extend_from_slice(&seed);
        msg.extend(session_noise(s));
        let payload = tagged(PAYLOAD_MARKER, &encrypt_continuous(&der_sample(s), &seed)?);
        if s == 4 {
            match mutation {
                Some(HeldoutPrefixMutation::Changed) => {
                    let changed = encode_seed_length(SEED_LENGTH - 1, enc)?;
                    if let Some(p) = msg.get_mut(1..1 + enc.width.byte_length()) {
                        p.copy_from_slice(&changed);
                    }
                }
                Some(HeldoutPrefixMutation::Truncated) => msg.truncate(1),
                None => {}
            }
        }
        records.push((u32::from(s), Direction::FirstToSecond, msg));
        records.push((u32::from(s), Direction::SecondToFirst, payload));
    }
    Ok(records)
}

pub(super) fn same_message_sessions() -> TestResult<Vec<OwnedRecord>> {
    (1_u8..=4)
        .map(|s| {
            let seed = [
                s.wrapping_mul(17).wrapping_add(3),
                s.wrapping_mul(29).wrapping_add(11),
            ];
            let ct = encrypt_continuous(&der_sample(s), &seed)?;
            let mut msg = Vec::with_capacity(4 + ct.len());
            msg.push(SEED_MARKER);
            msg.extend_from_slice(&seed);
            msg.push(PAYLOAD_MARKER);
            msg.extend_from_slice(&ct);
            Ok((u32::from(s), Direction::FirstToSecond, msg))
        })
        .collect()
}

pub(super) fn overlapping_same_message_sessions() -> Vec<OwnedRecord> {
    (1_u8..=4)
        .map(|s| {
            (
                u32::from(s),
                Direction::FirstToSecond,
                vec![SEED_MARKER, s, PAYLOAD_MARKER, 0x41, 0x42],
            )
        })
        .collect()
}

pub(super) fn synthetic_sessions(corrupt_last_heldout: bool) -> TestResult<Vec<OwnedRecord>> {
    let mut owned = Vec::<OwnedRecord>::new();
    for sn in 1_u8..=4 {
        let session = u32::from(sn);
        let seed = synth_seed(sn, 17, 29)?;
        let split = match session {
            1 => [19, 43],
            2 => [7, 37],
            3 => [31, 52],
            _ => [13, 46],
        };
        let ct = encrypt_per_record(&der_sample(sn), &seed, split)?;
        let mut chunks = [
            ct.get(..split[0]).ok_or("split 0")?.to_vec(),
            ct.get(split[0]..split[1]).ok_or("split 1")?.to_vec(),
            ct.get(split[1]..).ok_or("split 2")?.to_vec(),
        ];
        if corrupt_last_heldout
            && session == 4
            && let Some(b) = chunks.first_mut().and_then(|chunk| chunk.first_mut())
        {
            *b ^= 0x04;
        }
        let [p0, p1, p2] = chunks.map(|c| tagged(PAYLOAD_MARKER, &c));
        let seed_rec = tagged(SEED_MARKER, &seed);
        let decoy = tagged(DECOY_MARKER, &[sn, 0x55, 0xaa]);
        let (f2s, s2f) = (Direction::FirstToSecond, Direction::SecondToFirst);
        if session % 2 == 0 {
            owned.extend([
                (session, f2s, seed_rec),
                (session, s2f, p0),
                (session, f2s, decoy),
            ]);
        } else {
            owned.extend([
                (session, s2f, p0),
                (session, f2s, decoy),
                (session, f2s, seed_rec),
            ]);
        }
        owned.extend([(session, s2f, p1), (session, s2f, p2)]);
    }
    Ok(owned)
}

pub(super) fn borrow_samples(
    records: &[OwnedRecord],
) -> TestResult<Vec<RelationalRecordSample<'_>>> {
    records
        .iter()
        .enumerate()
        .map(|(i, (session, direction, bytes))| {
            Ok(RelationalRecordSample {
                sample: u64::try_from(i + 1)?,
                context: MessageContext {
                    source: "synthetic-source".to_owned(),
                    scope: "synthetic-scope".to_owned(),
                    session: u64::from(*session),
                    direction: *direction,
                },
                session_order: u64::from(*session),
                bytes,
            })
        })
        .collect()
}

pub(super) fn padded_pair_schedule_sessions(
    first_seed: u8,
    target_seed_marker: u8,
    seed_off: usize,
    payload_marker: u8,
    payload_off: usize,
) -> TestResult<Vec<OwnedRecord>> {
    let seed_pad = seed_off
        .checked_sub(1)
        .ok_or("seed offset must follow marker")?;
    let payload_pad = payload_off
        .checked_sub(1)
        .ok_or("payload offset must follow marker")?;
    let mut records = Vec::new();
    for sn in 1_u8..=4 {
        let s = u32::from(sn);
        let target = target_seed_marker.wrapping_add(sn);
        for m in first_seed..=target_seed_marker {
            let msg = if m == target_seed_marker && seed_pad > 0 {
                let mut v = Vec::with_capacity(seed_off + 1);
                v.push(m);
                v.extend(std::iter::repeat_n(0x55, seed_pad));
                v.push(target);
                v
            } else {
                vec![m, m.wrapping_add(sn)]
            };
            records.push((s, Direction::FirstToSecond, msg));
        }
        let ct = encrypt_continuous(&der_sample(sn), &[target])?;
        let mut payload = Vec::with_capacity(payload_off + ct.len());
        payload.push(payload_marker);
        payload.extend(std::iter::repeat_n(0x55, payload_pad));
        payload.extend_from_slice(&ct);
        records.push((s, Direction::SecondToFirst, payload));
    }
    Ok(records)
}

fn tagged(marker: u8, body: &[u8]) -> Vec<u8> {
    let mut record = Vec::with_capacity(body.len() + 1);
    record.push(marker);
    record.extend_from_slice(body);
    record
}

pub(super) fn der_sample(session: u8) -> Vec<u8> {
    let mut bytes = vec![0x04, 60];
    bytes.extend((0_u8..60).map(|i| session.wrapping_add(i.wrapping_mul(13))));
    bytes
}

fn encrypt_per_record(bytes: &[u8], seed: &[u8], splits: [usize; 2]) -> TestResult<Vec<u8>> {
    let mut out = Vec::new();
    for chunk in [
        bytes.get(..splits[0]).ok_or("split 0")?,
        bytes.get(splits[0]..splits[1]).ok_or("split 1")?,
        bytes.get(splits[1]..).ok_or("split 2")?,
    ] {
        out.extend_from_slice(&sha256_xor_encrypt(
            chunk,
            seed,
            3,
            CounterWidth::EightBytes,
            CounterByteOrder::LittleEndian,
            SeedCounterOrder::CounterThenSeed,
        )?);
    }
    Ok(out)
}

fn encrypt_continuous(bytes: &[u8], seed: &[u8]) -> TestResult<Vec<u8>> {
    sha256_xor_encrypt(
        bytes,
        seed,
        0,
        CounterWidth::OneByte,
        CounterByteOrder::BigEndian,
        SeedCounterOrder::SeedThenCounter,
    )
}
