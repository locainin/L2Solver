use super::super::{TestResult, assert_mem_limit, bytes_node};
use l2_workbench::{
    evidence::{Case, EvidenceError},
    job::{MemoryBudget, MemoryError},
};
use serde_json::json;

fn retained_case(budget: Option<&MemoryBudget>) -> TestResult<Case> {
    let mut case = match budget {
        Some(budget) => Case::with_memory_budget(budget)?,
        None => Case::new(),
    };
    bytes_node(&mut case, "original", b"retained bytes", json!({}))?;
    Ok(case)
}

#[test]
fn existing_and_uncharged_cases_move_into_a_working_set_cleanly() -> TestResult {
    let root = MemoryBudget::new(4 * 1024 * 1024);
    let mut charged = retained_case(Some(&root))?;
    let expected = charged.to_json()?;
    let work = root.try_working_set(1024 * 1024)?;
    let before = root.snapshot()?;
    charged.use_working_set(&work)?;
    assert_eq!(
        (root.snapshot()?, charged.to_json()?),
        (before, expected.clone())
    );
    drop(work);
    assert_eq!(root.snapshot()?.working_sets.reserved_bytes, 0);
    assert!(root.snapshot()?.used_bytes > 0);
    drop(charged);
    assert_eq!(root.snapshot()?.used_bytes, 0);

    let mut uncharged = retained_case(None)?;
    let work = root.try_working_set(1024 * 1024)?;
    let before = root.snapshot()?;
    uncharged.use_working_set(&work)?;
    let after = root.snapshot()?;
    assert_eq!(
        after.used_bytes - before.used_bytes,
        uncharged
            .charged_memory_bytes()
            .ok_or("Case memory was not attached")?
    );
    assert_eq!(
        after.working_sets.reserved_bytes,
        before.working_sets.reserved_bytes
    );
    assert_eq!(uncharged.to_json()?, expected);
    drop((uncharged, work));
    assert_eq!(root.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn case_admission_rejects_foreign_ledgers_and_tight_budgets() -> TestResult {
    let (root, foreign) = (
        MemoryBudget::new(4 * 1024 * 1024),
        MemoryBudget::new(4 * 1024 * 1024),
    );
    let mut charged = retained_case(Some(&root))?;
    let foreign_work = foreign.try_working_set(1024 * 1024)?;
    let before = root.snapshot()?;
    assert!(matches!(
        charged.use_working_set(&foreign_work),
        Err(EvidenceError::Memory(MemoryError::IncompatibleWorkingSet))
    ));
    assert_eq!(root.snapshot()?, before);
    drop((charged, foreign_work));
    assert_eq!(
        (root.snapshot()?.used_bytes, foreign.snapshot()?.used_bytes),
        (0, 0)
    );

    let mut case = retained_case(None)?;
    let expected = case.to_json()?;
    case.admit_memory_budget(&root)?;
    let charge = case.charged_memory_bytes().ok_or("Case was not charged")?;
    assert!(charge > 0 && root.snapshot()?.used_bytes == charge);
    let worker = root.try_working_set(1024)?;
    case.admit_memory_budget(worker.budget())?;
    assert!(matches!(
        case.admit_memory_budget(&foreign),
        Err(EvidenceError::Memory(MemoryError::IncompatibleWorkingSet))
    ));
    assert_eq!(
        (case.to_json()?, foreign.snapshot()?.used_bytes),
        (expected.clone(), 0)
    );
    drop((worker, case));
    assert_eq!(root.snapshot()?.used_bytes, 0);

    let mut uncharged = retained_case(None)?;
    let tiny = MemoryBudget::new(1);
    assert_mem_limit(&uncharged.admit_memory_budget(&tiny));
    assert_eq!(
        (uncharged.to_json()?, uncharged.charged_memory_bytes()),
        (expected, None)
    );
    assert_eq!(tiny.snapshot()?.used_bytes, 0);
    Ok(())
}
