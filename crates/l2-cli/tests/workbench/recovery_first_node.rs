use super::{FirstNode, RESIDENT};

#[test]
fn lost_or_changed_witnesses_stop_lookup() -> Result<(), Box<dyn std::error::Error>> {
    let mut index = FirstNode::default();
    for id in 1..=u64::try_from(RESIDENT + 1)? {
        index.insert(id.to_le_bytes(), id, &mut None)?;
    }
    let store = index.store.as_ref().ok_or("missing spill")?;
    assert!(index.inline.is_empty());
    store
        .db
        .execute("UPDATE outputs SET node=17 WHERE node=1", [])?;
    assert!(index.get(&1u64.to_le_bytes()).is_err());
    store.db.execute("DELETE FROM outputs WHERE node=2", [])?;
    assert!(index.insert(2u64.to_le_bytes(), 20, &mut None).is_err());
    Ok(())
}

#[test]
fn denied_migration_keeps_the_resident_prefix() -> Result<(), Box<dyn std::error::Error>> {
    use l2_workbench::job::{MemoryBudget, MemoryClass};
    let budget = MemoryBudget::new(2 << 20);
    let mut memory = super::case_index_memory::new(Some(&budget))?;
    let mut index = FirstNode::default();
    for id in 1..=u64::try_from(RESIDENT)? {
        index.insert(id.to_le_bytes(), id, &mut memory)?;
    }
    let before = budget.snapshot()?;
    let held = budget.try_reserve(
        MemoryClass::Executor,
        before.limit_bytes - before.used_bytes,
    )?;
    let next = u64::try_from(RESIDENT + 1)?;
    assert!(index.insert(next.to_le_bytes(), next, &mut memory).is_err());
    assert_eq!(index.get(&1u64.to_le_bytes())?, Some(1));
    assert_eq!(index.get(&next.to_le_bytes())?, None);
    drop(held);
    index.insert(next.to_le_bytes(), next, &mut memory)?;
    assert_eq!(index.get(&next.to_le_bytes())?, Some(next));
    assert!(budget.snapshot()?.used_bytes < before.used_bytes);
    Ok(())
}
