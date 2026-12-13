use crate::{Harness, TestResult, queued_id, record_schema};
use l2_workbench::recovery::{
    EnqueueOutcome as Eo, RecoveryCandidateId, RecoveryError as Er, RecoveryResource as Res,
    RecoveryResult as RRes, RecoveryTask as T,
};

fn prio_harness(max_candidates: usize, max_frontier: usize, max_lineage: Option<usize>) -> Harness {
    Harness::with_policy(|r| {
        r.max_candidates = max_candidates;
        r.max_frontier = max_frontier;
        if let Some(work) = max_lineage {
            r.max_lineage_work = work;
        }
    })
}

fn has_priority(h: &Harness, id: RecoveryCandidateId) -> TestResult<bool> {
    Ok(h.cand(id)?.completion_priority())
}

struct PriorityFixture {
    h: Harness,
    ord_parent: RecoveryCandidateId,
    prio_parent: RecoveryCandidateId,
    ord_child: u64,
    prio_child: u64,
}

fn priority_fixture(
    max_candidates: usize,
    max_frontier: usize,
    max_lineage: Option<usize>,
) -> TestResult<PriorityFixture> {
    let mut h = prio_harness(max_candidates, max_frontier, max_lineage);
    let (ord_in, prio_in) = (h.node(b"input")?, h.node(b"record")?);
    let (ord_rec, prio_rec) = (h.node(b"ordinary receipt")?, h.node(b"priority receipt")?);
    let (ord_child, prio_child) = (h.node(b"ordinary")?, h.node(b"record object")?);
    h.derived_all(&[
        (ord_rec, ord_in),
        (prio_rec, prio_in),
        (ord_child, ord_rec),
        (ord_child, prio_rec),
        (prio_child, ord_rec),
        (prio_child, prio_rec),
    ])?;

    let ord_parent = h.q(ord_in, T::EmbeddedDiscovery)?;
    let prio_out = h.enq(prio_in, T::AssembleRecords(record_schema(1)))?;
    let prio_parent = queued_id(prio_out)?;
    h.coord.prioritize_newly_queued(&prio_out)?;
    assert!(has_priority(&h, prio_parent)?);
    h.finish_derived(prio_parent, prio_rec)?;
    h.finish_derived(ord_parent, ord_rec)?;
    assert!(has_priority(&h, prio_parent)?);
    Ok(PriorityFixture {
        h,
        ord_parent,
        prio_parent,
        ord_child,
        prio_child,
    })
}

#[test]
fn default_enqueue_and_pop_remain_fifo() -> TestResult {
    let mut h = prio_harness(3, 3, None);
    let n = h.node(b"input")?;
    let (first, second) = (h.q(n, T::EmbeddedDiscovery)?, h.q(n, T::RecordDiscovery)?);
    assert_eq!(
        (
            h.coord.peek_next_id(),
            h.pop(),
            h.pop(),
            h.coord.peek_next_id()
        ),
        (Some(first), Ok(Some(first)), Ok(Some(second)), None)
    );
    Ok(())
}

#[test]
fn priority_moves_only_the_new_tail_and_keeps_quota_accounting() -> TestResult {
    let mut h = prio_harness(2, 3, None);
    let n = h.node(b"input")?;
    let first_out = h.enq(n, T::EmbeddedDiscovery)?;
    let first = queued_id(first_out)?;
    let second_out = h.enq(n, T::RecordDiscovery)?;
    let second = queued_id(second_out)?;

    assert_eq!(
        h.coord.prioritize_newly_queued(&first_out),
        Err(Er::InvariantFailure)
    );
    assert_eq!(h.coord.peek_next_id(), Some(first));
    h.coord.prioritize_newly_queued(&second_out)?;

    let merged = h.enq(n, T::RecordDiscovery)?;
    assert_eq!(merged, Eo::Merged(second));
    h.coord.prioritize_newly_queued(&merged)?;

    let exhausted = h.enq(n, T::StructuralValidation)?;
    assert!(matches!(
        exhausted,
        Eo::ResourceExhausted {
            resource: Res::CandidateCount,
            ..
        }
    ));
    h.coord.prioritize_newly_queued(&exhausted)?;
    assert_eq!((h.count(), h.coord.peek_next_id()), (2, Some(second)));
    assert_eq!(
        (h.pop(), h.pop(), h.pop()),
        (Ok(Some(second)), Ok(Some(first)), Ok(None))
    );
    Ok(())
}

#[test]
fn prioritizing_does_not_expand_frontier_capacity() -> TestResult {
    let mut h = prio_harness(4, 2, None);
    let n = h.node(b"input")?;
    let first = h.q(n, T::EmbeddedDiscovery)?;
    let second_out = h.enq(n, T::RecordDiscovery)?;
    let second = queued_id(second_out)?;
    h.coord.prioritize_newly_queued(&second_out)?;

    let exhausted = h.enq(n, T::StructuralValidation)?;
    assert!(matches!(
        exhausted,
        Eo::ResourceExhausted {
            resource: Res::FrontierCount,
            ..
        }
    ));
    assert_eq!((h.count(), h.coord.peek_next_id()), (2, Some(second)));
    assert_eq!((h.pop(), h.pop()), (Ok(Some(second)), Ok(Some(first))));
    Ok(())
}

fn assert_merge_priority(
    h: &mut Harness,
    parent: RecoveryCandidateId,
    child_node: u64,
    child_id: RecoveryCandidateId,
    expected_next: Option<RecoveryCandidateId>,
    expected_prio: bool,
) -> TestResult {
    let merged = h.enq_derived(parent, &[child_node], T::StructuralValidation)?;
    assert_eq!(merged, Eo::Merged(child_id));
    h.coord.prioritize_queued_from_parent(&merged, parent)?;
    assert_eq!(
        (h.coord.peek_next_id(), has_priority(h, child_id)?),
        (expected_next, expected_prio)
    );
    Ok(())
}

#[test]
fn newly_queued_children_inherit_priority_only_from_prioritized_parents() -> TestResult {
    let mut f = priority_fixture(6, 6, None)?;
    let blocker = f.h.q(f.prio_child, T::EmbeddedDiscovery)?;

    let ord_out =
        f.h.enq_derived(f.ord_parent, &[f.ord_child], T::StructuralValidation)?;
    f.h.coord
        .prioritize_queued_from_parent(&ord_out, f.ord_parent)?;
    let ord_id = queued_id(ord_out)?;
    assert_eq!(f.h.coord.peek_next_id(), Some(blocker));
    assert_merge_priority(
        &mut f.h,
        f.ord_parent,
        f.ord_child,
        ord_id,
        Some(blocker),
        false,
    )?;
    assert_merge_priority(
        &mut f.h,
        f.prio_parent,
        f.ord_child,
        ord_id,
        Some(ord_id),
        true,
    )?;

    let prio_id =
        f.h.q_derived(f.ord_parent, &[f.prio_child], T::StructuralValidation)?;
    f.h.pop_finish(ord_id, RRes::Omitted)?;
    f.h.pop_finish(blocker, RRes::Omitted)?;
    assert_eq!(f.h.pop(), Ok(Some(prio_id)));
    assert_merge_priority(&mut f.h, f.prio_parent, f.prio_child, prio_id, None, false)?;
    f.h.finish(prio_id, RRes::Omitted)?;
    assert_merge_priority(&mut f.h, f.prio_parent, f.prio_child, prio_id, None, false)?;
    assert_eq!(f.h.pop(), Ok(None));
    Ok(())
}

#[test]
fn merged_completion_promotion_stops_at_lineage_budget_without_repeating() -> TestResult {
    let mut f = priority_fixture(6, 6, Some(4))?;
    let blocker = f.h.q(f.prio_child, T::EmbeddedDiscovery)?;
    let task = T::AssembleRecords(record_schema(1));
    let target = f.h.q_derived(f.ord_parent, &[f.ord_child], task.clone())?;
    assert_eq!(
        (
            f.h.coord.lineage_work_charged(),
            has_priority(&f.h, target)?
        ),
        (2, false)
    );
    let merged = f.h.enq_derived(f.prio_parent, &[f.ord_child], task)?;
    assert_eq!(
        (merged, f.h.coord.peek_next_id()),
        (Eo::Merged(target), Some(blocker))
    );
    let tail_node = f.h.node(b"tail")?;
    let tail = f.h.q(tail_node, T::EmbeddedDiscovery)?;

    // Two inspections fit, but the middle entry cannot move without one more work unit
    f.h.coord
        .prioritize_queued_from_parent(&merged, f.prio_parent)?;
    assert_eq!(
        (
            f.h.coord.lineage_work_charged(),
            f.h.coord.remaining_lineage_work(),
            f.h.coord.peek_next_id(),
            f.h.count(),
            has_priority(&f.h, target)?
        ),
        (4, 0, Some(blocker), 5, true)
    );
    // The retained marker prevents another partial scan and keeps the child path eligible
    f.h.coord
        .prioritize_queued_from_parent(&merged, f.prio_parent)?;
    assert_eq!(
        (f.h.coord.lineage_work_charged(), f.h.coord.peek_next_id()),
        (4, Some(blocker))
    );
    for expected in [Some(blocker), Some(target), Some(tail), None] {
        assert_eq!(f.h.pop(), Ok(expected));
    }
    Ok(())
}

#[test]
fn merged_completion_promotion_charges_near_tail_shift_exactly() -> TestResult {
    let mut f = priority_fixture(8, 5, Some(7))?;
    let mut blockers = Vec::new();
    for (label, task) in [
        (b"blocker one".as_slice(), T::EmbeddedDiscovery),
        (b"blocker two", T::RecordDiscovery),
        (b"blocker three", T::FramingDiscovery),
    ] {
        let n = f.h.node(label)?;
        blockers.push(f.h.q(n, task)?);
    }
    let task = T::AssembleRecords(record_schema(1));
    let target = f.h.q_derived(f.ord_parent, &[f.ord_child], task.clone())?;
    let tail_node = f.h.node(b"tail input")?;
    let tail = f.h.q(tail_node, T::EmbeddedDiscovery)?;

    assert_eq!(
        (
            f.h.count(),
            f.h.coord.lineage_work_charged(),
            f.h.coord.peek_next_id()
        ),
        (7, 2, blockers.first().copied())
    );
    let merged = f.h.enq_derived(f.prio_parent, &[f.ord_child], task)?;
    assert_eq!(merged, Eo::Merged(target));

    f.h.coord
        .prioritize_queued_from_parent(&merged, f.prio_parent)?;
    assert_eq!(
        (
            f.h.coord.lineage_work_charged(),
            f.h.coord.remaining_lineage_work(),
            f.h.coord.peek_next_id(),
            has_priority(&f.h, target)?
        ),
        (7, 0, Some(target), true)
    );
    assert_eq!(f.h.pop(), Ok(Some(target)));
    for b in blockers {
        assert_eq!(f.h.pop(), Ok(Some(b)));
    }
    assert_eq!((f.h.pop(), f.h.pop()), (Ok(Some(tail)), Ok(None)));
    Ok(())
}
