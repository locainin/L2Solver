use super::{PrefixProbeCache, PrefixSelectionIdentity, PrefixSessionSelection};
use crate::derivation::{CounterByteOrder, CounterWidth, SeedCounterOrder};
use crate::protocol::relational::model::{RelationalSha256CounterXor, RelationalTransformError};
use crate::protocol::relational::search::probe::{PrefixProbeOutcome, PrefixProbeScore};

fn score(
    cache: &mut PrefixProbeCache,
    sel: PrefixSelectionIdentity,
    op: RelationalSha256CounterXor,
    outcome: PrefixProbeOutcome,
) -> Result<(PrefixProbeOutcome, bool), RelationalTransformError> {
    cache.score_or_compute(Some(sel), op, || Ok(outcome))
}

#[test]
fn full_cache_falls_back_and_retains_existing_entries() -> Result<(), RelationalTransformError> {
    for keep_selection in [false, true] {
        let mut cache = PrefixProbeCache::new(usize::MAX);
        let sel = selection(0, 3);
        if keep_selection {
            assert!(cache.intern_selection(sel.clone()).is_some());
            cache.maximum_bytes = cache.retained_bytes;
        } else {
            cache.maximum_bytes = 0;
        }
        let mut attempts = 0;
        for _ in 0..2 {
            let (out, reused) = cache.score_or_compute(Some(sel.clone()), operation(), || {
                attempts += 1;
                Ok(PrefixProbeOutcome::Scored(complete_score()))
            })?;
            assert!(
                !reused
                    && matches!(
                        out,
                        PrefixProbeOutcome::Scored(PrefixProbeScore { novelty: 2, .. })
                    )
            );
        }
        assert_eq!(
            attempts, 2,
            "a full cache must compute every requested score"
        );
    }

    // Full cache keeps existing scores and declines new entries
    let mut cache = PrefixProbeCache::new(usize::MAX);
    let first = selection(0, 3);
    assert!(
        !score(
            &mut cache,
            first.clone(),
            operation(),
            PrefixProbeOutcome::Scored(complete_score())
        )?
        .1
    );
    cache.maximum_bytes = cache.retained_bytes;
    assert!(
        !score(
            &mut cache,
            selection(0, 4),
            operation(),
            PrefixProbeOutcome::Scored(complete_score())
        )?
        .1
    );
    assert!(
        score(
            &mut cache,
            first,
            operation(),
            PrefixProbeOutcome::NotApplicable
        )?
        .1
    );
    Ok(())
}

#[test]
fn non_score_or_failed_outcomes_are_never_cached_and_complete_scores_reuse()
-> Result<(), RelationalTransformError> {
    let mut cache = PrefixProbeCache::new(usize::MAX);
    let sel = selection(0, 3);
    let mut attempts = 0;

    // Non-score outcomes never cache or reuse
    for expected in [
        PrefixProbeOutcome::WorkLimited { work_bytes: 1 },
        PrefixProbeOutcome::Contradicted,
        PrefixProbeOutcome::NotApplicable,
        PrefixProbeOutcome::Incomplete { work_bytes: 5 },
        PrefixProbeOutcome::WorkLimited { work_bytes: 7 },
    ] {
        let (outcome, reused) = cache.score_or_compute(Some(sel.clone()), operation(), || {
            attempts += 1;
            Ok(expected)
        })?;
        assert_eq!((outcome, reused), (expected, false));
    }

    // Failed computations never cache
    assert!(
        cache
            .score_or_compute(Some(sel.clone()), operation(), || {
                Err(RelationalTransformError::InvalidPlan("test failure"))
            })
            .is_err()
    );

    // First complete score is computed, subsequent identical lookup reuses it
    let (out, reused) = cache.score_or_compute(Some(sel.clone()), operation(), || {
        attempts += 1;
        Ok(PrefixProbeOutcome::Scored(complete_score()))
    })?;
    assert_eq!(
        (out, reused),
        (PrefixProbeOutcome::Scored(complete_score()), false)
    );
    let (out, reused) = cache.score_or_compute(Some(sel), operation(), || {
        attempts += 1;
        Ok(PrefixProbeOutcome::NotApplicable)
    })?;
    assert!(
        reused
            && matches!(
                out,
                PrefixProbeOutcome::Scored(PrefixProbeScore { novelty: 2, .. })
            )
    );
    assert_eq!(attempts, 6);
    Ok(())
}

#[test]
fn operation_fields_and_ordered_selection_ranges_each_separate_cached_scores()
-> Result<(), RelationalTransformError> {
    // 1. Every operation parameter field distinguishes cached entries
    let mut cache = PrefixProbeCache::new(usize::MAX);
    let sel = selection(0, 3);
    let baseline = RelationalSha256CounterXor {
        counter_width: CounterWidth::FourBytes,
        ..operation()
    };
    let op_variants = [
        baseline,
        RelationalSha256CounterXor {
            initial_counter: 2,
            ..baseline
        },
        RelationalSha256CounterXor {
            counter_width: CounterWidth::TwoBytes,
            ..baseline
        },
        RelationalSha256CounterXor {
            counter_byte_order: CounterByteOrder::LittleEndian,
            ..baseline
        },
        RelationalSha256CounterXor {
            seed_order: SeedCounterOrder::CounterThenSeed,
            ..baseline
        },
    ];
    let mut attempts = 0;
    for variant in op_variants {
        let (out, reused) = cache.score_or_compute(Some(sel.clone()), variant, || {
            attempts += 1;
            Ok(PrefixProbeOutcome::Scored(complete_score()))
        })?;
        assert!(!reused && matches!(out, PrefixProbeOutcome::Scored(_)));
    }
    assert_eq!(attempts, op_variants.len());
    assert!(score(&mut cache, sel, baseline, PrefixProbeOutcome::NotApplicable)?.1);

    // 2. Ordered training samples and selection ranges each separate cached scores
    let mut cache = PrefixProbeCache::new(usize::MAX);
    let first_record = session_selection(0, 3);
    let second_record = session_selection(1, 3);
    let first = PrefixSelectionIdentity(vec![first_record]);
    let sel_variants = [
        first.clone(),
        PrefixSelectionIdentity(vec![second_record]),
        selection(0, 4),
        PrefixSelectionIdentity(vec![PrefixSessionSelection {
            prefix_end: 3,
            ..first_record
        }]),
        PrefixSelectionIdentity(vec![PrefixSessionSelection {
            seed_end: 2,
            ..first_record
        }]),
        PrefixSelectionIdentity(vec![first_record, second_record]),
        PrefixSelectionIdentity(vec![second_record, first_record]),
    ];
    for variant in sel_variants {
        assert!(
            !score(
                &mut cache,
                variant,
                operation(),
                PrefixProbeOutcome::Scored(complete_score())
            )?
            .1
        );
    }
    assert!(
        score(
            &mut cache,
            first,
            operation(),
            PrefixProbeOutcome::NotApplicable
        )?
        .1
    );
    Ok(())
}

fn selection(sample_index: usize, payload_end: usize) -> PrefixSelectionIdentity {
    PrefixSelectionIdentity(vec![session_selection(sample_index, payload_end)])
}

fn session_selection(sample_index: usize, payload_end: usize) -> PrefixSessionSelection {
    PrefixSessionSelection {
        session_index: 0,
        seed_sample_index: sample_index,
        seed_start: 0,
        seed_end: 1,
        payload_sample_index: sample_index,
        payload_start: 1,
        payload_end,
        prefix_end: 2,
    }
}

const fn complete_score() -> PrefixProbeScore {
    PrefixProbeScore {
        novelty: 2,
        work_bytes: 4,
    }
}

const fn operation() -> RelationalSha256CounterXor {
    RelationalSha256CounterXor {
        initial_counter: 1,
        counter_width: CounterWidth::OneByte,
        counter_byte_order: CounterByteOrder::BigEndian,
        seed_order: SeedCounterOrder::SeedThenCounter,
    }
}
