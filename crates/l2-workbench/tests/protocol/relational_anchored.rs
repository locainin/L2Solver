#[path = "relational/search/cursor_anchor.rs"]
mod cursor_anchor;
mod fixtures;

use crate::support::TestResult;
use fixtures::{
    SeedShape, anchored_rule, anchored_search_plan, anchored_session_records, context,
    expected_der_output, find_anchored, infer_anchored, is_expected_anchored_rule,
    is_short_marker_alias, samples_from_records, session_id, short_tail_records, single_sample,
    source_run, widened_anchored_plan,
};
use l2_workbench::{
    derivation::CounterWidth,
    protocol::{
        RelationalCandidateEvaluation, RelationalCoordinateBasis, RelationalFitStatus,
        RelationalParserScope, RelationalTransformEvaluationOptions, RelationalTransformLimits,
        RelationalTransformStatus, apply_relational_transform_rule,
        infer_relational_transform_candidates,
        infer_relational_transform_candidates_with_evaluator,
    },
};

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
    assert_eq!(
        (
            mapping.sample,
            mapping.source_range.start,
            mapping.source_range.end,
            mapping.output_range.start,
            mapping.output_range.end,
        ),
        (
            101,
            9 + seed.len() + 12,
            sample_bytes.len(),
            0,
            plaintext.len()
        )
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
    seed_bytes.get_mut(20..22).ok_or("marker")?.fill(0);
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
    let base_plan = anchored_search_plan();
    let supported = infer_anchored(SeedShape::default_with_markers(false), &base_plan)?;
    let sup_c = find_anchored(&supported, 9, 4, CounterWidth::OneByte)?;
    assert_eq!(
        (sup_c.discovery.status, sup_c.heldout.status),
        (
            RelationalFitStatus::ConstraintsSatisfied,
            RelationalFitStatus::ConstraintsSatisfied
        )
    );

    let contradicted = infer_anchored(SeedShape::default_with_markers(true), &base_plan)?;
    let con_c = find_anchored(&contradicted, 9, 4, CounterWidth::OneByte)?;
    assert_eq!(
        (con_c.discovery.status, con_c.heldout.status),
        (
            RelationalFitStatus::ConstraintsSatisfied,
            RelationalFitStatus::Contradicted
        )
    );
    assert_eq!(
        (
            contradicted.prefix_probe_hypotheses_examined,
            contradicted.prefix_probe_work_bytes,
            contradicted.prefix_probe_candidates_with_novelty,
            contradicted.discovery_sessions.len(),
            contradicted.heldout_sessions.len(),
        ),
        (
            supported.prefix_probe_hypotheses_examined,
            supported.prefix_probe_work_bytes,
            supported.prefix_probe_candidates_with_novelty,
            2,
            2,
        )
    );

    // Prefix score alias reuse keeps each heldout selector check
    let mut alias_plan = base_plan;
    alias_plan.counter_widths = vec![CounterWidth::TwoBytes, CounterWidth::OneByte];
    let alias_rep = infer_anchored(SeedShape::default_with_markers(true), &alias_plan)?;
    let full = find_anchored(&alias_rep, 9, 4, CounterWidth::OneByte)?;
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
    let b_rep = infer_anchored(SeedShape::default_with_markers(false), &b_plan)?;
    let b_cand = find_anchored(&b_rep, 9, 4, CounterWidth::OneByte)?;
    assert_eq!(
        b_cand.status,
        RelationalTransformStatus::HeldoutConstraintsSatisfied
    );
    assert!(
        b_rep.candidates_examined <= 1_024
            && b_rep.prefix_probe_hypotheses_examined <= 1_024_usize.div_ceil(3)
            && b_rep.prefix_probe_hypotheses_examined > 0
            && b_rep.prefix_probes_examined > 0
            && b_rep.prefix_probe_candidates_with_novelty > 0
            && b_rep.prefix_probe_work_bytes <= b_rep.work_bytes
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
    let shape = SeedShape {
        seed_off: 9,
        seed_len: 24,
        sessions: 17,
        stable_prefix: true,
        change_heldout_markers: false,
        width: CounterWidth::FourBytes,
    };
    let mut narrow_plan = anchored_search_plan();
    narrow_plan.counter_widths = vec![CounterWidth::FourBytes];
    let narrow_rep = infer_anchored(shape, &narrow_plan)?;
    let narrow_c = find_anchored(&narrow_rep, 9, 24, CounterWidth::FourBytes)?;
    assert_eq!(
        narrow_c.status,
        RelationalTransformStatus::HeldoutConstraintsSatisfied
    );

    let wide_plan = widened_anchored_plan();
    let wide_records = anchored_session_records(shape)?;
    let wide_samples = samples_from_records(&wide_records, 201)?;
    let mut exact_reached = false;
    let wide_eval = infer_relational_transform_candidates_with_evaluator(
        &wide_samples,
        &wide_plan,
        None,
        RelationalTransformEvaluationOptions::default(),
        |_, candidate, disc, held| {
            let matches = is_expected_anchored_rule(candidate, 9, 24, CounterWidth::FourBytes)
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
    assert!(rep.candidates.iter().any(|c| is_expected_anchored_rule(
        c,
        9,
        24,
        CounterWidth::FourBytes
    )));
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
    let cand = find_anchored(&rep3, 9, 4, CounterWidth::OneByte)?;
    assert_eq!(
        cand.status,
        RelationalTransformStatus::HeldoutConstraintsSatisfied
    );
    assert!(rep3.prefix_probes_examined > 0 && rep3.search_exhaustive_within_plan);
    Ok(())
}
