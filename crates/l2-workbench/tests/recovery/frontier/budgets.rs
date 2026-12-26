use super::helpers::two_parents;
use crate::recovery::{Harness, TestResult, exhausted, policy, policy_with, rev, transform};
use l2_workbench::{
    derivation::Operation,
    recovery::{
        BudgetCheck, EnqueueOutcome as Eo, RecoveryCandidateState as St, RecoveryCoordinator,
        RecoveryResource as Res, RecoveryResourcePolicy, RecoveryResult as RRes, RecoveryTask as T,
    },
};

#[test]
fn lineage_work_and_parent_links_accept_boundaries_and_reject_atomically() -> TestResult {
    let mut ex = Harness::with_policy(|r| {
        r.max_parent_links = 1;
        r.max_lineage_work = 8;
    });
    let (root, mid_in) =
        ex.finished_parent_task(b"same input", b"root receipt", b"middle input", rev())?;
    let (mid_rec, cyc_in) = (ex.node(b"middle receipt")?, ex.node(b"same input")?);
    ex.derived_all(&[(mid_rec, mid_in), (cyc_in, mid_rec)])?;
    let middle = ex.q_derived(root, &[mid_in], T::RecursiveExpansion)?;
    assert_eq!(
        (
            ex.coord.lineage_work_charged(),
            ex.coord.parent_links_retained()
        ),
        (2, 1)
    );
    ex.finish_derived(middle, mid_rec)?;
    assert_eq!(
        ex.enq_derived(middle, &[cyc_in], rev())?,
        Eo::CycleSkipped { candidate_id: root }
    );
    assert_eq!(
        (
            ex.coord.lineage_work_charged(),
            ex.coord.remaining_lineage_work(),
            ex.coord.parent_links_retained()
        ),
        (8, 0, 1)
    );

    let (mut ph, [(p1, c1), (p2, c2)]) = two_parents(
        policy_with(|r| r.max_parent_links = 1),
        b"same child",
        b"same child",
    )?;
    let child = ph.q_derived(p1, &[c1], rev())?;
    let work_before = ph.coord.lineage_work_charged();
    assert_eq!(
        ph.enq_derived(p2, &[c2], rev())?,
        exhausted(Res::ParentLinks, 1, 1, 1)
    );
    assert_eq!(
        (
            ph.count(),
            ph.coord.parent_links_retained(),
            ph.coord.lineage_work_charged()
        ),
        (3, 1, work_before)
    );
    assert_eq!(
        (
            ph.cand(child)?.parent_ids(),
            ph.origins(child)?,
            ph.state(child)
        ),
        ([p1].as_slice(), vec![vec![c1]], Some(&St::Queued))
    );
    Ok(())
}

#[test]
fn exact_identity_merge_at_candidate_capacity_does_not_scan_lineage() -> TestResult {
    let res = policy_with(|r| {
        r.max_candidates = 3;
        r.max_parent_links = 2;
        r.max_lineage_work = 2;
    });
    let (mut h, [(p1, c1), (p2, c2)]) = two_parents(res, b"same child", b"same child")?;
    let child = h.q_derived(p1, &[c1], rev())?;
    assert_eq!((h.coord.lineage_work_charged(), h.count()), (2, 3));
    assert_eq!(h.enq_derived(p2, &[c2], rev())?, Eo::Merged(child));
    assert_eq!(
        (
            h.coord.lineage_work_charged(),
            h.coord.parent_links_retained(),
            h.cand(child)?.parent_ids()
        ),
        (2, 2, [p1, p2].as_slice())
    );

    let St::Finished {
        result: RRes::Derived { evidence_node_id },
        ..
    } = *h.cand(p2)?.state()
    else {
        return Err("expected a finished derivation parent".into());
    };
    let extra = h.node(b"extra child")?;
    h.derived(extra, evidence_node_id)?;
    assert_eq!(
        h.enq_derived(p2, &[extra], transform(Operation::ByteAdd { value: 1 }))?,
        exhausted(Res::CandidateCount, 3, 3, 1)
    );
    assert_eq!(h.coord.lineage_work_charged(), 2);
    Ok(())
}

#[test]
fn high_fan_in_lineage_exhaustion_is_stable_on_retry() -> TestResult {
    let mut h = Harness::with_policy(|r| {
        r.max_parent_links = 4;
        r.max_lineage_work = 16;
    });
    let mut parents = Vec::new();
    for i in 0..4 {
        parents.push(h.finished_parent(
            format!("parent {i}").as_bytes(),
            format!("receipt {i}").as_bytes(),
            b"same batch child",
        )?);
    }
    let fan_in = h.q_many(&parents, T::EmbeddedDiscovery)?;
    assert_eq!(
        (
            h.coord.lineage_work_charged(),
            h.coord.parent_links_retained()
        ),
        (8, 4)
    );
    let receipt = h.node(b"fan-in receipt")?;
    for (_, child) in &parents {
        h.derived(receipt, *child)?;
    }
    h.finish_derived(fan_in, receipt)?;
    let grandchild = h.node(b"new grandchild")?;
    h.derived(grandchild, receipt)?;

    let (parent_ids, input_origins, state, count) = (
        h.cand(fan_in)?.parent_ids().to_vec(),
        h.origins(fan_in)?,
        h.cand(fan_in)?.state().clone(),
        h.count(),
    );
    for _ in 0..2 {
        assert_eq!(
            h.enq_derived(fan_in, &[grandchild], T::RecordDiscovery)?,
            exhausted(Res::LineageWork, 16, 16, 1)
        );
        assert_eq!(
            (
                h.coord.lineage_work_charged(),
                h.count(),
                h.cand(fan_in)?.parent_ids()
            ),
            (16, count, parent_ids.as_slice())
        );
        assert_eq!(
            (h.origins(fan_in)?, h.cand(fan_in)?.state()),
            (input_origins.clone(), &state)
        );
    }
    assert_eq!(h.pop(), Ok(None));
    Ok(())
}

#[test]
fn origin_limits_enforce_exact_atomic_and_deduplication() -> TestResult {
    let mut ex = Harness::with_policy(|r| r.max_origins_per_candidate = 3);
    let (f, s, fa) = (ex.node(b"first")?, ex.node(b"second")?, ex.node(b"first")?);
    let id = ex.q_nodes(&[f, s], T::EmbeddedDiscovery)?;
    assert_eq!(
        ex.enq_nodes(&[fa, s], T::EmbeddedDiscovery)?,
        Eo::Merged(id)
    );
    assert_eq!(ex.origins(id)?, vec![vec![f, fa], vec![s]]);

    let mut at = Harness::with_policy(|r| r.max_origins_per_candidate = 2);
    let (a1, a2, a1a, a2a) = (
        at.node(b"first")?,
        at.node(b"second")?,
        at.node(b"first")?,
        at.node(b"second")?,
    );
    let aid = at.q_nodes(&[a1, a2], T::EmbeddedDiscovery)?;
    assert_eq!(
        at.enq_nodes(&[a1a, a2a], T::EmbeddedDiscovery)?,
        exhausted(Res::OriginCount, 2, 2, 2)
    );
    assert_eq!(at.origins(aid)?, vec![vec![a1], vec![a2]]);

    let mut dedup = Harness::with_policy(|r| r.max_origins_per_candidate = 1);
    let input = dedup.node(b"repeated")?;
    let dup_id = dedup.q_nodes(&[input, input], T::EmbeddedDiscovery)?;
    assert_eq!(dedup.cand(dup_id)?.inputs().len(), 2);
    Ok(())
}

#[test]
fn policy_work_and_output_budgets_track_and_finish() -> TestResult {
    let explicit = RecoveryResourcePolicy {
        max_candidates: 11,
        max_frontier: 7,
        max_inputs_per_candidate: 13,
        max_origins_per_candidate: 17,
        max_input_bytes_per_item: 101,
        max_total_input_bytes_per_candidate: 307,
        max_depth: 5,
        max_output_bytes: 79,
        max_work_bytes: 503,
        max_candidate_task_identity_bytes: 509,
        max_transform_proposal_identity_bytes: 521,
        max_transform_proposal_associations: 541,
        max_parent_links: 19,
        max_lineage_work: 509,
        max_context_aliases: 521,
        max_pending_origin_links: 523,
    };
    let coord = RecoveryCoordinator::new(explicit);
    assert_eq!(coord.resources(), explicit);
    assert_eq!(
        (
            coord.parent_links_retained(),
            coord.lineage_work_charged(),
            coord.remaining_lineage_work(),
            coord.context_aliases_retained(),
            coord.pending_origin_links_retained()
        ),
        (0, 0, 509, 0, 0)
    );

    let mut tr = Harness::new();
    let work_node = tr.node(b"work")?;
    let tid = tr.q(work_node, rev())?;
    assert_eq!(
        (tr.coord.remaining_work_bytes(), tr.pop()),
        (policy().max_work_bytes, Ok(Some(tid)))
    );
    assert_eq!(tr.coord.charge_work(tid, 7), Ok(BudgetCheck::WithinBudget));
    assert_eq!(
        (
            tr.coord.remaining_work_bytes(),
            tr.coord.work_bytes_charged()
        ),
        (policy().max_work_bytes - 7, 7)
    );

    for check_output in [false, true] {
        let mut h = Harness::with_policy(|r| {
            r.max_work_bytes = 1;
            r.max_output_bytes = 1;
        });
        let two_bytes = h.node(b"two bytes")?;
        let id = h.q(two_bytes, rev())?;
        assert_eq!(h.pop(), Ok(Some(id)));
        let (actual, res) = if check_output {
            (h.coord.check_output(id, 2), Res::OutputBytes)
        } else {
            (h.coord.charge_work(id, 2), Res::WorkBytes)
        };
        assert_eq!(
            actual,
            Ok(BudgetCheck::Exhausted {
                resource: res,
                limit: 1,
                used: 0,
                requested: 2
            })
        );
        assert!(
            matches!(h.state(id), Some(St::Finished { result: RRes::ResourceExhausted { resource, .. }, .. }) if *resource == res)
        );
    }
    Ok(())
}
