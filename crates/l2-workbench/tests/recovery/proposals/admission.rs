use super::{ProposalMemoryError, TransformProposalBudget, propose_transforms_with_memory};
use crate::job::{MemoryBudget, MemoryClass, MemoryError};
use std::error::Error;

#[test]
fn proposal_memory_admission_rollback_and_live_retention() -> Result<(), Box<dyn Error>> {
    // Zero-result proposal needs no heap workspace even with exhausted budget
    let tight = MemoryBudget::new(1);
    let blocker = tight.try_reserve(MemoryClass::Cache, 1)?;
    let mut retained = tight.try_reserve(MemoryClass::Executor, 0)?;
    let report = propose_transforms_with_memory(
        b"not encoded!",
        TransformProposalBudget {
            max_candidates: 0,
            max_reports: 0,
        },
        &mut retained,
    )?;
    assert_eq!(
        (
            report.proposals.len(),
            report.assessments.len(),
            retained.bytes()
        ),
        (0, 0, 0)
    );
    drop((report, retained, blocker));

    // Exhausted budget denies memory before retaining results and rolls back cleanly
    let full = MemoryBudget::new(128);
    let blocker = full.try_reserve(MemoryClass::Cache, 128)?;
    let mut retained = full.try_reserve(MemoryClass::Executor, 0)?;
    let default_budget = TransformProposalBudget {
        max_candidates: 7,
        max_reports: 7,
    };
    assert!(matches!(
        propose_transforms_with_memory(b"4142", default_budget, &mut retained),
        Err(ProposalMemoryError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!(retained.bytes(), 0);
    drop((retained, blocker));
    assert_eq!(full.snapshot()?.used_bytes, 0);

    // Sufficient budget retains only live results and releases on drop
    let ample = MemoryBudget::new(64 * 1024);
    let mut retained = ample.try_reserve(MemoryClass::Executor, 0)?;
    let report = propose_transforms_with_memory(b"4142", default_budget, &mut retained)?;
    assert_ne!(report.proposals.len(), 0);
    assert_eq!(report.assessments.len(), 7);
    assert!(retained.bytes() > 0);
    drop((report, retained));
    assert_eq!(ample.snapshot()?.used_bytes, 0);
    Ok(())
}
