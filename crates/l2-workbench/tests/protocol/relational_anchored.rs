use l2_workbench::{
    artifact::ArtifactValidationFormat,
    derivation::{
        CounterByteOrder, CounterWidth, DerivationLimits, Operation, Recipe, SeedCounterOrder,
        run_with_limits,
    },
    protocol::{
        ByteOrder, Direction, MessageContext, RelationalAppliedOutput, RelationalByteRangeLocator,
        RelationalCandidateEvaluation, RelationalCoordinateBasis, RelationalCounterReset,
        RelationalFitStatus, RelationalLengthField, RelationalOperationTemplate,
        RelationalParserScope, RelationalRecordSample, RelationalSessionId,
        RelationalSha256CounterXor, RelationalTransformCandidate,
        RelationalTransformEvaluationOptions, RelationalTransformLimits, RelationalTransformPlan,
        RelationalTransformReport, RelationalTransformRule, RelationalTransformStatus,
        apply_relational_transform_rule, infer_relational_transform_candidates,
        infer_relational_transform_candidates_with_evaluator,
    },
};
use std::error::Error;

type TestResult<T> = Result<T, Box<dyn Error>>;

#[path = "relational/search/cursor_anchor.rs"]
mod cursor_anchor;

fn single_sample(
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

fn short_tail_records(extra_tail: &[u8]) -> TestResult<Vec<(u64, Vec<u8>)>> {
    (1_u8..=4)
        .map(|s| {
            let seed = [s, s.wrapping_add(1), s.wrapping_add(2), s.wrapping_add(3)];
            let mut bytes = vec![0_u8; 9 + seed.len()];
            bytes
                .get_mut(0..2)
                .ok_or("marker")?
                .copy_from_slice(&[0xd2, 0x4c]);
            *bytes.get_mut(8).ok_or("len")? = u8::try_from(seed.len())?;
            bytes.get_mut(9..13).ok_or("seed")?.copy_from_slice(&seed);
            bytes.extend_from_slice(extra_tail);
            Ok((u64::from(s), bytes))
        })
        .collect()
}

#[test]
fn anchored_payload_replay_preserves_ranges_and_rejects_invalid_rules_or_mutations()
-> TestResult<()> {
    let seed = [0x13, 0x27, 0x3b, 0x4f];
    let plaintext: Vec<u8> = (0_u8..64).map(|b| b.wrapping_mul(3)).collect();
    let sample_bytes = source_run(seed, &plaintext)?;
    let ctx = context(7);
    let sample = single_sample(101, 7, 4, &sample_bytes);
    let rule = anchored_rule();
    let limits = RelationalTransformLimits::default();

    let applied =
        apply_relational_transform_rule(std::slice::from_ref(&sample), &rule, limits, 1_000)?;
    assert_eq!(
        (
            applied.session,
            applied.seed_sample,
            applied.parser_validation_deferred
        ),
        (session_id(&ctx), 101, true)
    );
    assert_eq!(applied.bytes, plaintext);
    let mapping = applied.payload_mappings.first().ok_or("mapping missing")?;
    assert_eq!(mapping.sample, 101);
    assert_eq!(
        (mapping.source_range.start, mapping.source_range.end),
        (9 + seed.len() + 12, sample_bytes.len())
    );
    assert_eq!(
        (mapping.output_range.start, mapping.output_range.end),
        (0, plaintext.len())
    );

    // Mutated seed length or relative payload marker fails replay
    for (idx, flip) in [(8_usize, 1_u8), (9 + seed.len() + 7, 0xff)] {
        let mut mutated = source_run([0x18, 0x2c, 0x40, 0x54], &[0x5a; 48])?;
        let slot = mutated.get_mut(idx).ok_or("missing byte")?;
        *slot = if flip == 1 {
            slot.saturating_add(1)
        } else {
            *slot ^ flip
        };
        let s = single_sample(102, 8, 5, &mutated);
        assert!(
            apply_relational_transform_rule(std::slice::from_ref(&s), &rule, limits, 1_000)
                .is_err()
        );
    }

    // Payload marker in separate sample is rejected
    let mut seed_bytes = source_run([0x22, 0x36, 0x4a, 0x5e], &[0x6b; 48])?;
    let m_start = 9 + 4 + 7;
    seed_bytes
        .get_mut(m_start..m_start + 2)
        .ok_or("marker")?
        .fill(0);
    let sep = [0x57, 0x19];
    let split = [
        single_sample(104, 9, 6, &seed_bytes),
        single_sample(105, 9, 6, &sep),
    ];
    assert!(apply_relational_transform_rule(&split, &rule, limits, 1_000).is_err());

    // Seed-relative coordinates require a declared fixed message-relative seed
    let mut bad_basis = anchored_rule();
    bad_basis.seed_locator.coordinate_basis = RelationalCoordinateBasis::SeedRangeEndV1;
    let mut no_len = anchored_rule();
    no_len.seed_locator.declared_length = None;
    for invalid in [&bad_basis, &no_len] {
        assert!(
            apply_relational_transform_rule(std::slice::from_ref(&sample), invalid, limits, 1_000)
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn anchored_locator_learning_heldout_contradictions_and_prefix_alias_reuse() -> TestResult<()> {
    let supported = infer_anchored_sessions(false)?;
    let sup_c = supported
        .candidates
        .iter()
        .find(|c| is_expected_anchored_rule(c))
        .ok_or("supported rule missing")?;
    assert_eq!(
        (sup_c.discovery.status, sup_c.heldout.status),
        (
            RelationalFitStatus::ConstraintsSatisfied,
            RelationalFitStatus::ConstraintsSatisfied
        )
    );

    let contradicted = infer_anchored_sessions(true)?;
    let con_c = contradicted
        .candidates
        .iter()
        .find(|c| is_expected_anchored_rule(c))
        .ok_or("contradicted rule missing")?;
    assert_eq!(
        (con_c.discovery.status, con_c.heldout.status),
        (
            RelationalFitStatus::ConstraintsSatisfied,
            RelationalFitStatus::Contradicted
        )
    );
    assert_eq!(
        contradicted.prefix_probe_hypotheses_examined,
        supported.prefix_probe_hypotheses_examined
    );
    assert_eq!(
        contradicted.prefix_probe_work_bytes,
        supported.prefix_probe_work_bytes
    );
    assert_eq!(
        contradicted.prefix_probe_candidates_with_novelty,
        supported.prefix_probe_candidates_with_novelty
    );
    assert_eq!(
        (
            contradicted.discovery_sessions.len(),
            contradicted.heldout_sessions.len()
        ),
        (2, 2)
    );

    // Prefix score alias reuse keeps each heldout selector check
    let mut alias_plan = anchored_search_plan();
    alias_plan.counter_widths = vec![CounterWidth::TwoBytes, CounterWidth::OneByte];
    let alias_rep = infer_anchored_sessions_with_plan(true, &alias_plan)?;
    let full = alias_rep
        .candidates
        .iter()
        .find(|c| is_expected_anchored_rule(c))
        .ok_or("full marker missing")?;
    let short = alias_rep
        .candidates
        .iter()
        .find(|c| is_short_marker_alias(c, &full.rule))
        .ok_or("short marker missing")?;
    assert_eq!(
        (full.discovery.status, full.heldout.status),
        (
            RelationalFitStatus::ConstraintsSatisfied,
            RelationalFitStatus::Contradicted
        )
    );
    assert_eq!(
        (short.discovery.status, short.heldout.status),
        (
            RelationalFitStatus::ConstraintsSatisfied,
            RelationalFitStatus::ConstraintsSatisfied
        )
    );
    assert!(alias_rep.prefix_probe_cache_reuses > 0);
    Ok(())
}

#[test]
fn capacity_rejected_and_bounded_prefix_ranking_and_work_reserve() -> TestResult<()> {
    // 1. Capacity-rejected prefix hypotheses do not count as transform attempts
    let records = (1_u8..=4)
        .map(|s| {
            Ok((
                u64::from(s),
                source_run([s, s + 1, s + 2, s + 3], &[0x55; 64])?,
            ))
        })
        .collect::<TestResult<Vec<_>>>()?;
    let samples = samples_from_records(&records, 501)?;
    let mut cap_plan = anchored_search_plan();
    cap_plan.limits.max_seed_bytes = 4;
    cap_plan.initial_counters = vec![u64::from(u8::MAX)];
    let latest_start = cap_plan.limits.max_locator_offset * 2 + cap_plan.limits.max_seed_bytes;
    assert!(
        samples
            .iter()
            .all(|s| s.bytes.len().saturating_sub(latest_start) > 32)
    );
    let cap_rep = infer_relational_transform_candidates(&samples, &cap_plan)?;
    assert!(cap_rep.prefix_probe_hypotheses_examined > 0);
    assert_eq!(
        (
            cap_rep.prefix_probes_examined,
            cap_rep.prefix_probe_cache_reuses
        ),
        (0, 0)
    );
    assert!(cap_rep.work_bytes <= cap_plan.limits.max_work_bytes);

    // 2. Bounded search ranks a new decoded prefix before absolute locator domain
    let mut b_plan = anchored_search_plan();
    b_plan.limits.max_candidates = 1_024;
    let b_rep = infer_anchored_sessions_with_plan(false, &b_plan)?;
    let b_cand = b_rep
        .candidates
        .iter()
        .find(|c| is_expected_anchored_rule(c))
        .ok_or("bounded rule missing")?;
    assert_eq!(
        b_cand.status,
        RelationalTransformStatus::HeldoutConstraintsSatisfied
    );
    assert!(
        b_rep.candidates_examined <= 1_024
            && b_rep.prefix_probe_hypotheses_examined <= 1_024_usize.div_ceil(3)
    );
    assert!(
        b_rep.prefix_probe_hypotheses_examined > 0
            && b_rep.prefix_probes_examined > 0
            && b_rep.prefix_probe_candidates_with_novelty > 0
    );
    assert!(
        b_rep.prefix_probe_work_bytes <= b_rep.work_bytes
            && b_rep.work_bytes <= b_plan.limits.max_work_bytes
    );

    // 3. Anchor observation preserves work for first two absolute attempts
    let mut r_plan = anchored_search_plan();
    r_plan.limits.max_seed_bytes = 1;
    r_plan.limits.max_marker_bytes = 1;
    r_plan.limits.max_work_bytes = 100_000;
    let r_recs: Vec<_> = (1_u64..=4).map(|s| (s, vec![1_u8; 100])).collect();
    let r_rep =
        infer_relational_transform_candidates(&samples_from_records(&r_recs, 451)?, &r_plan)?;
    assert!(r_rep.candidates_examined >= 2 && r_rep.work_bytes <= r_plan.limits.max_work_bytes);
    Ok(())
}

#[test]
fn widened_search_still_retains_a_supported_seed_relative_candidate() -> TestResult<()> {
    let mut narrow_plan = anchored_search_plan();
    narrow_plan.counter_widths = vec![CounterWidth::FourBytes];
    let narrow_rep = infer_anchored_sessions_with_seed_shape(
        false,
        &narrow_plan,
        9,
        24,
        17,
        true,
        CounterWidth::FourBytes,
    )?;
    let narrow_c = narrow_rep
        .candidates
        .iter()
        .find(|c| is_expected_anchored_rule_for_width(c, 9, 24, CounterWidth::FourBytes))
        .ok_or("narrow profile missed supported rule")?;
    assert_eq!(
        narrow_c.status,
        RelationalTransformStatus::HeldoutConstraintsSatisfied
    );

    let wide_plan = widened_anchored_plan();
    let wide_records = anchored_session_records(9, 24, 17, true, false, CounterWidth::FourBytes)?;
    let wide_samples = samples_from_records(&wide_records, 201)?;
    let mut exact_reached = false;
    let wide_eval = infer_relational_transform_candidates_with_evaluator(
        &wide_samples,
        &wide_plan,
        None,
        RelationalTransformEvaluationOptions::default(),
        |_, candidate, disc, held| {
            let matches =
                is_expected_anchored_rule_for_width(candidate, 9, 24, CounterWidth::FourBytes)
                    && disc.len() + held.len() == 17
                    && disc.iter().chain(held).all(expected_der_output)
                    && candidate.status == RelationalTransformStatus::HeldoutConstraintsSatisfied;
            exact_reached |= matches;
            Ok::<_, std::convert::Infallible>(RelationalCandidateEvaluation {
                priority: u8::from(matches) * 3,
                work_bytes: 0,
                assessment: matches,
            })
        },
    )?;
    let rep = &wide_eval.report;
    assert!(exact_reached && rep.prefix_probe_hypotheses_examined > 0);
    assert!(
        rep.candidates
            .iter()
            .any(|c| is_expected_anchored_rule_for_width(c, 9, 24, CounterWidth::FourBytes))
    );
    assert!(
        rep.candidates_examined <= wide_plan.limits.max_candidates
            && rep.work_bytes <= wide_plan.limits.max_work_bytes
    );
    Ok(())
}

#[test]
fn short_seed_tails_large_offsets_and_repeated_prefixes_remain_complete() -> TestResult<()> {
    // 1. Fully observed short seed tails stay exhaustive
    let r1 = short_tail_records(&[])?;
    let mut p1 = anchored_search_plan();
    p1.limits.max_marker_offset = 0;
    let rep1 = infer_relational_transform_candidates(&samples_from_records(&r1, 301)?, &p1)?;
    assert!(
        rep1.search_exhaustive_within_plan
            && rep1.locator_candidates_examined > 0
            && rep1.prefix_probe_complete
    );
    assert_eq!(rep1.search_limit, None);

    // 2. Large locator offsets bounded by observed short tails stay complete
    let r2 = short_tail_records(&[0x91, 0x42])?;
    let mut p2 = anchored_search_plan();
    p2.limits.max_seed_bytes = 4;
    p2.limits.max_marker_offset = 0;
    p2.limits.max_locator_offset = 2_000_000;
    let rep2 = infer_relational_transform_candidates(&samples_from_records(&r2, 351)?, &p2)?;
    assert!(rep2.prefix_probe_complete && rep2.locator_candidates_examined > 0);

    // 3. Repeated ciphertext prefixes have zero novelty yet keep focused search complete
    let bytes = source_run([0x41, 0x52, 0x63, 0x74], &[0x04, 0x03, 0x02, 0x11, 0x22])?;
    let r3: Vec<_> = (1_u64..=4).map(|s| (s, bytes.clone())).collect();
    let mut p3 = anchored_search_plan();
    p3.limits.max_seed_bytes = 4;
    p3.limits.max_marker_offset = 7;
    p3.limits.max_locator_offset = 12;
    let rep3 = infer_relational_transform_candidates(&samples_from_records(&r3, 401)?, &p3)?;
    assert_eq!(rep3.prefix_probe_candidates_with_novelty, 0);
    let cand = rep3
        .candidates
        .iter()
        .find(|c| is_expected_anchored_rule(c))
        .ok_or("expected rule missing")?;
    assert_eq!(
        cand.status,
        RelationalTransformStatus::HeldoutConstraintsSatisfied
    );
    assert!(rep3.prefix_probes_examined > 0 && rep3.search_exhaustive_within_plan);
    Ok(())
}

fn is_short_marker_alias(c: &RelationalTransformCandidate, full: &RelationalTransformRule) -> bool {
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

fn widened_anchored_plan() -> RelationalTransformPlan {
    let mut plan = anchored_search_plan();
    let defaults = RelationalTransformPlan::default();
    plan.limits.max_marker_bytes = 4;
    plan.limits.max_marker_offset = 16;
    plan.limits.max_locator_offset = 16;
    plan.limits.max_seed_bytes = 64;
    plan.limits.max_locator_candidates = 32_768;
    plan.limits.max_candidates = 262_144;
    plan.limits.max_retained_candidates = 128;
    plan.limits.max_work_bytes = 256 * 1024 * 1024;
    plan.counter_widths = defaults.counter_widths;
    plan.counter_byte_orders = defaults.counter_byte_orders;
    plan.seed_orders = defaults.seed_orders;
    plan.initial_counters = defaults.initial_counters;
    plan.counter_resets = defaults.counter_resets;
    plan
}

fn expected_der_output(output: &RelationalAppliedOutput) -> bool {
    u8::try_from(output.session.session)
        .is_ok_and(|s| output.bytes.as_slice() == [0x04, 0x03, s, 0x11, 0x22])
}

fn infer_anchored_sessions(change_heldout_markers: bool) -> TestResult<RelationalTransformReport> {
    infer_anchored_sessions_with_plan(change_heldout_markers, &anchored_search_plan())
}

fn infer_anchored_sessions_with_plan(
    change_heldout_markers: bool,
    plan: &RelationalTransformPlan,
) -> TestResult<RelationalTransformReport> {
    infer_anchored_sessions_with_seed_shape(
        change_heldout_markers,
        plan,
        9,
        4,
        4,
        false,
        CounterWidth::OneByte,
    )
}

fn infer_anchored_sessions_with_seed_shape(
    change_heldout_markers: bool,
    plan: &RelationalTransformPlan,
    seed_value_offset: usize,
    seed_length: usize,
    session_count: u8,
    stable_prefix: bool,
    counter_width: CounterWidth,
) -> TestResult<RelationalTransformReport> {
    let records = anchored_session_records(
        seed_value_offset,
        seed_length,
        session_count,
        stable_prefix,
        change_heldout_markers,
        counter_width,
    )?;
    let samples = samples_from_records(&records, 201)?;
    infer_relational_transform_candidates(&samples, plan).map_err(Into::into)
}

fn anchored_session_records(
    seed_value_offset: usize,
    seed_length: usize,
    session_count: u8,
    stable_prefix: bool,
    change_heldout_markers: bool,
    counter_width: CounterWidth,
) -> TestResult<Vec<(u64, Vec<u8>)>> {
    let mut records = Vec::new();
    for session in 1_u8..=session_count {
        let seed: Vec<u8> = (0..seed_length)
            .map(|i| {
                let b = u8::try_from(i)?;
                Ok(session.wrapping_mul(b.wrapping_add(3)).wrapping_add(b))
            })
            .collect::<TestResult<_>>()?;
        let mut bytes = source_run_with_seed(
            &seed,
            &[0x04, 0x03, session, 0x11, 0x22],
            seed_value_offset,
            counter_width,
        )?;
        if stable_prefix {
            for (offset, byte) in bytes.iter_mut().enumerate().take(8).skip(2) {
                *byte = 0x40_u8.wrapping_add(u8::try_from(offset)?);
            }
        }
        if change_heldout_markers && session > 2 {
            *bytes
                .get_mut(seed_value_offset + seed.len() + 7)
                .ok_or("held-out marker missing")? ^= 0xff;
        }
        records.push((u64::from(session), bytes));
    }
    Ok(records)
}

fn samples_from_records(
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

fn anchored_search_plan() -> RelationalTransformPlan {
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

fn is_expected_anchored_rule(c: &RelationalTransformCandidate) -> bool {
    is_expected_anchored_rule_for_width(c, 9, 4, CounterWidth::OneByte)
}

fn is_expected_anchored_rule_for_width(
    c: &RelationalTransformCandidate,
    seed_off: usize,
    seed_len: usize,
    width: CounterWidth,
) -> bool {
    c.rule.seed_locator.coordinate_basis == RelationalCoordinateBasis::MessageStartV1
        && c.rule.seed_locator.value_offset == seed_off
        && c.rule.seed_locator.value_length == Some(seed_len)
        && c.rule.seed_locator.declared_length
            == Some(RelationalLengthField {
                offset: 8,
                width: CounterWidth::OneByte,
                byte_order: ByteOrder::BigEndian,
            })
        && c.rule.payload_locator.coordinate_basis == RelationalCoordinateBasis::SeedRangeEndV1
        && c.rule.payload_locator.marker_offset == 7
        && c.rule.payload_locator.marker == [0x57, 0x19]
        && c.rule.payload_locator.value_offset == 12
        && matches!(
            c.rule.operation,
            RelationalOperationTemplate::Sha256CounterXor(op)
                if op.initial_counter == 1
                    && op.counter_width == width
                    && op.counter_byte_order == CounterByteOrder::BigEndian
                    && op.seed_order == SeedCounterOrder::SeedThenCounter
        )
        && c.rule.counter_reset == RelationalCounterReset::Continuous
}

fn anchored_rule() -> RelationalTransformRule {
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

fn source_run(seed: [u8; 4], plaintext: &[u8]) -> TestResult<Vec<u8>> {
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
    let mut bytes = vec![0u8; seed_end + 12];
    bytes
        .get_mut(0..2)
        .ok_or("marker")?
        .copy_from_slice(&[0xd2, 0x4c]);
    for (offset, byte) in bytes.iter_mut().enumerate().take(8).skip(2) {
        let sb = *seed.get((offset - 2) % seed.len()).ok_or("seed byte")?;
        *byte = sb.wrapping_add(u8::try_from(offset)?);
    }
    *bytes.get_mut(8).ok_or("len")? = u8::try_from(seed.len())?;
    bytes
        .get_mut(seed_off..seed_end)
        .ok_or("seed")?
        .copy_from_slice(seed);
    for offset in 0..12 {
        if (7..9).contains(&offset) {
            continue;
        }
        let sb = *seed.get(offset % seed.len()).ok_or("payload seed byte")?;
        *bytes.get_mut(seed_end + offset).ok_or("clear header")? =
            sb.wrapping_add(u8::try_from(offset)?);
    }
    bytes
        .get_mut(seed_end + 7..seed_end + 9)
        .ok_or("payload marker")?
        .copy_from_slice(&[0x57, 0x19]);
    bytes.extend_from_slice(&encrypted);
    Ok(bytes)
}

fn context(session: u64) -> MessageContext {
    MessageContext {
        source: "synthetic-source".to_owned(),
        scope: "synthetic-scope".to_owned(),
        session,
        direction: Direction::FirstToSecond,
    }
}

fn session_id(ctx: &MessageContext) -> RelationalSessionId {
    RelationalSessionId {
        source: ctx.source.clone(),
        scope: ctx.scope.clone(),
        session: ctx.session,
    }
}
