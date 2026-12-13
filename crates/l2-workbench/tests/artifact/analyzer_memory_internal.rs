use super::reserve_one;
use crate::job::{MemoryBudget, MemoryClass, MemoryError};
use std::error::Error;

#[test]
fn vector_growth_charges_overlap_and_denies_before_replacement() -> Result<(), Box<dyn Error>> {
    let budget = MemoryBudget::new(1024);
    let mut charge = Some(budget.try_reserve(MemoryClass::Executor, 0)?);
    let mut values = Vec::new();
    reserve_one::<u64>(&mut values, &mut charge)?;
    values.extend([1, 2, 3, 4]);
    let current = charge.as_ref().ok_or("vector lease missing")?.bytes();
    let blocker = budget.try_reserve(MemoryClass::Cache, 1024 - current)?;
    assert!(matches!(
        reserve_one(&mut values, &mut charge),
        Err(super::AnalyzerError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!(values, [1, 2, 3, 4]);
    assert_eq!(
        charge.as_ref().ok_or("vector lease missing")?.bytes(),
        current
    );
    drop(blocker);

    let old_bytes = u64::try_from(values.capacity() * size_of::<u64>())?;
    reserve_one(&mut values, &mut charge)?;
    let new_bytes = u64::try_from(values.capacity() * size_of::<u64>())?;
    assert_eq!(
        charge.as_ref().ok_or("vector lease missing")?.bytes(),
        new_bytes
    );
    assert!(budget.snapshot()?.peak_bytes >= old_bytes + new_bytes);
    assert_eq!(values, [1, 2, 3, 4]);
    drop((values, charge));
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn cue_copy_charges_capacity_until_drop() -> Result<(), Box<dyn Error>> {
    let budget = MemoryBudget::new(1024);
    let template = Some(budget.try_reserve(MemoryClass::Executor, 0)?);
    let cues = [super::RegionCueOrigin::RepeatedObservation { region_index: 7 }];
    let (copy, charge) = super::copy_cues(&cues, &template)?;
    assert_eq!(copy, cues);
    let bytes = u64::try_from(copy.capacity() * size_of::<super::RegionCueOrigin>())?;
    assert_eq!(budget.snapshot()?.used_bytes, bytes);
    drop((copy, charge));
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}
