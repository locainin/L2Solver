use super::PerCaseBudgetRange;
use std::collections::BTreeSet;

#[test]
fn added_bounds_match_every_small_budget_assignment() {
    let mut ranges = vec![PerCaseBudgetRange::default()];
    for low in 0..=3 {
        for high in low..=3 {
            ranges.push(PerCaseBudgetRange {
                minimum: Some(low),
                maximum: Some(high),
            });
        }
    }
    for prior in ranges.iter().copied() {
        for total in ranges.iter().copied() {
            for added in 0..=3 {
                // Two bits for each unknown ceiling produce all combinations
                let mut expected = BTreeSet::new();
                for bits in 0..(1u64 << (added * 2)) {
                    let mut range = prior;
                    let mut sum = 0u128;
                    for index in 0..added {
                        let ceiling = (bits >> (index * 2)) & 3;
                        range.record(ceiling);
                        sum += u128::from(ceiling);
                    }
                    if range == total {
                        expected.insert(sum);
                    }
                }
                let possible = total.added_bounds(prior, added);
                for cost in 0..=10 {
                    assert_eq!(
                        possible.as_ref().is_some_and(|set| set.contains(&cost)),
                        expected.contains(&cost),
                        "{prior:?} -> {total:?}, added={added}, cost={cost}"
                    );
                }
            }
        }
    }
}

#[test]
fn two_full_u64_ceilings_do_not_wrap() {
    let mut range = PerCaseBudgetRange::default();
    range.record(u64::MAX);
    let sum = 2 * u128::from(u64::MAX);
    assert_eq!(
        range.added_bounds(PerCaseBudgetRange::default(), 2),
        Some(sum..=sum)
    );
}
