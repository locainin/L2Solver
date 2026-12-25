use super::{RegionMemoryError, TransformRegionLimits, propose_region_transforms_with_memory};
use crate::{
    derivation::Operation,
    job::{MemoryBudget, MemoryClass, MemoryError},
    recovery::proposals::TransformProposalBudget,
};
use std::error::Error;

const PROPOSALS: TransformProposalBudget = TransformProposalBudget {
    max_candidates: 7,
    max_reports: 7,
};

#[test]
fn region_memory_admission_rollback_and_live_retention() -> Result<(), Box<dyn Error>> {
    // Input without candidates needs no heap reservation even when budget is full
    let empty_input = [0x91, 0x92];
    let tight = MemoryBudget::new(1);
    let blocker = tight.try_reserve(MemoryClass::Cache, 1)?;
    let mut retained = tight.try_reserve(MemoryClass::Executor, 0)?;
    let report = propose_region_transforms_with_memory(
        &empty_input,
        &[],
        TransformRegionLimits::for_input(empty_input.len()),
        PROPOSALS,
        &mut retained,
    )?;
    assert_eq!((report.regions.len(), retained.bytes()), (0, 0));
    drop(report);

    // Candidate memory is admitted before allocation and rolls back on limit
    let input = b":4142:";
    let limits = TransformRegionLimits::for_input(input.len());
    assert!(matches!(
        propose_region_transforms_with_memory(input, &[], limits, PROPOSALS, &mut retained),
        Err(RegionMemoryError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!(retained.bytes(), 0);
    drop((retained, blocker));
    assert_eq!(tight.snapshot()?.used_bytes, 0);

    // Sufficient budget keeps admitted origins and recipes live until drop
    let ample = MemoryBudget::new(64 * 1024);
    let mut retained = ample.try_reserve(MemoryClass::Executor, 0)?;
    let report =
        propose_region_transforms_with_memory(input, &[], limits, PROPOSALS, &mut retained)?;
    let region = report.regions.first().ok_or("region missing")?;
    assert_eq!(region.cue_origins.len(), 2);
    assert!(region.proposal_report.proposals.iter().any(|proposal| {
        matches!(
            proposal.recipe.steps.as_slice(),
            [Operation::Slice { .. }, Operation::HexDecode {}]
        )
    }));
    assert!(retained.bytes() > 0);
    drop((report, retained));
    assert_eq!(ample.snapshot()?.used_bytes, 0);
    Ok(())
}
