use super::{RangeKind, SequenceBudget};
use crate::job::{MemoryBudget, MemoryClass, MemoryLease};
use std::error::Error;

fn sequence_budget(memory: Option<MemoryLease>) -> SequenceBudget {
    SequenceBudget {
        remaining: 64,
        omitted: 0,
        unmeasured_omitted_ranges: 0,
        omitted_tcp_bytes: 0,
        omitted_tcp_observations: 0,
        omitted_fragment_bytes: 0,
        omitted_fragment_observations: 0,
        range_observations: 8,
        range_retained_bytes: 64,
        memory,
        memory_before: 0,
    }
}

#[test]
fn range_admission() -> Result<(), Box<dyn Error>> {
    let memory = MemoryBudget::new(1024 * 1024);
    let lease = memory.try_reserve(MemoryClass::Base, 0)?;
    let charged = sequence_budget(Some(lease));
    let mut range = charged.range(0, 8, 3, RangeKind::Tcp)?;
    assert!(range.admit_observations(1).is_err());

    let ordinary = sequence_budget(None);
    let mut range = ordinary.range(0, 8, 3, RangeKind::Fragment)?;
    range.admit_observations(1)?;
    Ok(())
}
