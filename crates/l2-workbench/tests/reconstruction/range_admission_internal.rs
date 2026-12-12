use super::{Coverage, RangeKind, SequenceBudget};
use crate::job::{MemoryBudget, MemoryClass, MemoryLease};
use crate::tcp_range::{Segment, Span, TcpRange, range_memory_bound};
use std::{error::Error, mem::size_of};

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

fn one_byte_coverage() -> Result<Coverage, Box<dyn Error>> {
    let mut range = TcpRange::new(0, 1)?;
    range.admit_observations(1)?;
    assert!(range.observe(Segment {
        packet_index: 1,
        payload_frame_offset: 0,
        sequence: 0,
        flags: 0x10,
        payload: b"x",
    })?);
    Ok(Coverage::from_range(range.finish()))
}

fn coverage_bytes(coverage: &Coverage) -> usize {
    coverage.spans.capacity() * size_of::<Span>()
        + coverage
            .spans
            .iter()
            .filter_map(|span| span.bytes.as_ref())
            .map(Vec::capacity)
            .sum::<usize>()
}

#[test]
fn retained_coverage_budget() -> Result<(), Box<dyn Error>> {
    let sample = one_byte_coverage()?;
    let first_bytes = u64::try_from(coverage_bytes(&sample))?;
    drop(sample);
    let peak = range_memory_bound(1, 1, 1).ok_or("range bound overflowed")?;
    // Leave exactly enough room for the next range and the first retained coverage
    let memory = MemoryBudget::new(first_bytes + peak);
    let lease = memory.try_reserve(MemoryClass::Base, 0)?;
    let mut budget = sequence_budget(Some(lease));
    assert!(budget.reserve(1, RangeKind::Tcp, 1, 1)?);
    let first = budget.retain_coverage(one_byte_coverage()?, RangeKind::Tcp)?;
    let first_charge = budget
        .memory
        .as_ref()
        .ok_or("missing memory lease")?
        .bytes();

    assert!(
        budget.reserve(1, RangeKind::Tcp, 1, 1)?,
        "retained coverage must leave enough room for the next range"
    );
    let second = budget.retain_coverage(one_byte_coverage()?, RangeKind::Tcp)?;
    let second_bytes = u64::try_from(coverage_bytes(&second))?;
    assert_eq!(first_charge, first_bytes);
    assert_eq!(
        budget
            .memory
            .as_ref()
            .ok_or("missing memory lease")?
            .bytes(),
        first_bytes + second_bytes
    );
    assert_eq!(first.observed_bytes, 1);
    assert_eq!(second.observed_bytes, 1);
    assert_eq!(budget.omitted, 0);
    Ok(())
}
