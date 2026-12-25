use super::helpers::two_parents;
use crate::recovery::{Harness, TestResult, derived_link, edge, exhausted, node, policy, rev};
use l2_workbench::{
    evidence::EvidenceStatus as Ev,
    recovery::{
        ContextRegistration as Ctx, EnqueueOutcome as Eo, RecoveryCandidateId,
        RecoveryCandidateState as St, RecoveryError as Er, RecoveryResource as Res,
        RecoveryResult as RRes, RecoveryStage as S, RecoveryTask as T,
    },
};

#[test]
fn late_context_registration_for_derived_and_rejected_results() -> TestResult {
    let mut d = Harness::with_policy(|r| r.max_candidates = 1);
    let (d1, d2, out) = (
        d.node(b"same transform input")?,
        d.node(b"same transform input")?,
        d.node(b"transformed output")?,
    );
    d.derived(out, d1)?;
    let did = d.q(d1, rev())?;
    d.finish_derived(did, out)?;
    assert_eq!(d.enq(d2, rev())?, Eo::MergedNeedsContext(did));
    assert_eq!(d.refresh(did), Ok(Ctx::Pending { origins: 1 }));
    d.derived(out, d2)?;
    assert_eq!(d.refresh(did), Ok(Ctx::Complete));
    assert_eq!(
        d.state(did),
        Some(&St::Finished {
            stage: S::Transform,
            result: RRes::Derived {
                evidence_node_id: out
            }
        })
    );

    let mut r = Harness::new();
    let (r1, r2, ev) = (
        r.node(b"same parser input")?,
        r.node(b"same parser input")?,
        r.node(b"parser rejection evidence")?,
    );
    r.link(ev, r1, Ev::Observed)?;
    let rid = r.q(r1, rev())?;
    assert_eq!(r.pop(), Ok(Some(rid)));
    let res = RRes::Rejected { node_id: ev };
    assert_eq!(
        r.finish(rid, res.clone()),
        Err(Er::UnlinkedResultEvidence {
            candidate_id: rid,
            evidence_node_id: ev,
            origin_node_id: r1
        })
    );
    r.link(ev, r1, Ev::ConstraintFailed)?;
    r.finish(rid, res.clone())?;
    assert_eq!(r.enq(r2, rev())?, Eo::MergedNeedsContext(rid));
    r.link(ev, r2, Ev::ConstraintFailed)?;
    assert_eq!(r.refresh(rid), Ok(Ctx::Complete));
    assert_eq!(
        r.state(rid),
        Some(&St::Finished {
            stage: S::Transform,
            result: res
        })
    );
    Ok(())
}

#[test]
fn late_context_registration_for_validated_results_requires_contract() -> TestResult {
    let mut h = Harness::new();
    let (v1, v2, val) = (
        h.node(b"same input")?,
        h.node(b"same input")?,
        h.node(b"validated output")?,
    );
    h.link(val, v1, Ev::ConstraintSatisfied)?;
    let id = h.finished_val_root(v1, val)?;
    assert_eq!(
        h.enq(v2, T::StructuralValidation)?,
        Eo::MergedNeedsContext(id)
    );
    let obs = RRes::ObservedValidation { node_id: val };
    assert_eq!(
        h.state(id),
        Some(&St::ContextPending {
            stage: S::StructuralValidation,
            result: obs.clone()
        })
    );
    assert_eq!(h.cand(id)?.pending_origin_node_ids(), &[v2]);
    assert_eq!(h.refresh(id), Ok(Ctx::Pending { origins: 1 }));
    edge(&mut h.case, val, v2, "same_value", Ev::ConstraintSatisfied)?;
    assert_eq!(h.refresh(id), Ok(Ctx::Pending { origins: 1 }));
    h.link(val, v2, Ev::ConstraintSatisfied)?;
    assert_eq!(h.refresh(id), Ok(Ctx::Complete));
    assert_eq!(
        h.state(id),
        Some(&St::Finished {
            stage: S::StructuralValidation,
            result: obs
        })
    );
    Ok(())
}

#[test]
fn failed_terminal_merge_after_case_rollback_is_atomic() -> TestResult {
    let (mut h, [(p1, c1), (p2, c2)]) = two_parents(policy(), b"same child", b"same child")?;
    let task = T::RecursiveExpansion;
    let child = h.q_derived(p1, &[c1], task.clone())?;
    assert_eq!(h.pop(), Ok(Some(child)));

    let mut rolled_back = None;
    let rollback = h.case.transaction(|c| -> TestResult {
        let res = node(c, b"child result")?;
        derived_link(c, res, c1)?;
        h.coord.finish(
            c,
            child,
            RRes::Derived {
                evidence_node_id: res,
            },
        )?;
        rolled_back = Some(res);
        Err("force Case rollback".into())
    });
    assert!(rollback.is_err());
    let rolled_back = rolled_back.ok_or("transaction did not finish the candidate")?;
    assert!(h.case.nodes().iter().all(|n| n.id != rolled_back));

    let (before, count_before, parents_before, work_before) = (
        h.cand(child)?.clone(),
        h.count(),
        h.coord.parent_links_retained(),
        h.coord.lineage_work_charged(),
    );
    assert_eq!(
        h.enq_derived(p2, &[c2], task.clone()),
        Err(Er::UnknownEvidenceNode {
            node_id: rolled_back
        })
    );
    assert_eq!(h.cand(child)?, &before);
    assert_eq!(
        (
            h.count(),
            h.coord.parent_links_retained(),
            h.coord.lineage_work_charged(),
            h.pop()
        ),
        (count_before, parents_before, work_before, Ok(None))
    );

    let restored = h.node(b"child result")?;
    assert_eq!(restored, rolled_back);
    h.derived_all(&[(restored, c1), (restored, c2)])?;
    assert_eq!(h.enq_derived(p2, &[c2], task)?, Eo::Merged(child));
    assert_eq!(
        (h.cand(child)?.parent_ids(), h.coord.parent_links_retained()),
        ([p1, p2].as_slice(), parents_before + 1)
    );
    Ok(())
}

#[test]
fn context_alias_budgets_enforce_boundaries_atomicity_and_sharing() -> TestResult {
    let mut exact = Harness::with_policy(|r| r.max_context_aliases = 3);
    let (f, a) = (exact.node(b"same input")?, exact.node(b"same input")?);
    let id = exact.q_nodes(&[f, f], T::EmbeddedDiscovery)?;
    assert_eq!(exact.coord.context_aliases_retained(), 2);
    assert_eq!(
        exact.enq_nodes(&[a, f], T::EmbeddedDiscovery)?,
        Eo::Merged(id)
    );
    assert_eq!(
        (exact.coord.context_aliases_retained(), exact.origins(id)?),
        (3, vec![vec![f, a], vec![f]])
    );
    assert_eq!(
        exact.enq_nodes(&[a, f], T::EmbeddedDiscovery)?,
        Eo::Merged(id)
    );
    assert_eq!(exact.coord.context_aliases_retained(), 3);

    let mut at = Harness::with_policy(|r| r.max_context_aliases = 3);
    let (a0, a1, a2) = (
        at.node(b"same input")?,
        at.node(b"same input")?,
        at.node(b"same input")?,
    );
    let aid = at.q_nodes(&[a0, a0], T::EmbeddedDiscovery)?;
    assert_eq!(
        at.enq_nodes(&[a1, a2], T::EmbeddedDiscovery)?,
        exhausted(Res::ContextAliases, 3, 2, 2)
    );
    assert_eq!(
        (
            at.coord.context_aliases_retained(),
            at.origins(aid)?,
            at.state(aid)
        ),
        (2, vec![vec![a0], vec![a0]], Some(&St::Queued))
    );
    assert_eq!(at.pop(), Ok(Some(aid)));

    let mut rep = Harness::with_policy(|r| r.max_context_aliases = 1);
    let r_in = rep.node(b"repeated position")?;
    assert_eq!(
        rep.enq_nodes(&[r_in, r_in], T::EmbeddedDiscovery)?,
        exhausted(Res::ContextAliases, 1, 0, 2)
    );
    assert_eq!((rep.coord.context_aliases_retained(), rep.count()), (0, 0));

    let mut sh = Harness::with_policy(|r| r.max_context_aliases = 2);
    let (s1, s2) = (sh.node(b"first input")?, sh.node(b"second input")?);
    sh.q(s1, T::EmbeddedDiscovery)?;
    assert_eq!(
        sh.enq_nodes(&[s2, s2], T::EmbeddedDiscovery)?,
        exhausted(Res::ContextAliases, 2, 1, 2)
    );
    assert_eq!((sh.coord.context_aliases_retained(), sh.count()), (1, 1));
    Ok(())
}

struct TerminalCtx {
    h: Harness,
    id: RecoveryCandidateId,
    first_origin: u64,
    val_node: u64,
}

fn terminal_ctx(max_aliases: usize, max_pending: usize) -> TestResult<TerminalCtx> {
    let mut h = Harness::with_policy(|r| {
        r.max_context_aliases = max_aliases;
        r.max_origins_per_candidate = max_pending + 2;
        r.max_pending_origin_links = max_pending;
    });
    let (first_origin, val_node) = (h.node(b"same input")?, h.node(b"validation")?);
    h.link(val_node, first_origin, Ev::ConstraintSatisfied)?;
    let id = h.finished_val_root(first_origin, val_node)?;
    Ok(TerminalCtx {
        h,
        id,
        first_origin,
        val_node,
    })
}

fn assert_terminal_ctx(f: &TerminalCtx, late: &[u64]) -> TestResult {
    let term = f.h.cand(f.id)?;
    let [input] = term.inputs() else {
        return Err("expected one candidate input".into());
    };
    assert_eq!(input.origin_node_ids().first(), Some(&f.first_origin));
    assert_eq!(
        input
            .origin_node_ids()
            .get(1..)
            .ok_or("initial origin is missing")?,
        late
    );
    assert_eq!(term.pending_origin_node_ids(), late);
    assert_eq!(
        term.state(),
        &St::ContextPending {
            stage: S::StructuralValidation,
            result: RRes::ObservedValidation {
                node_id: f.val_node
            }
        }
    );
    Ok(())
}

#[test]
fn late_terminal_pending_origin_links_are_metered_and_atomic() -> TestResult {
    let mut s = terminal_ctx(2, 1)?;
    let later = s.h.node(b"same input")?;
    assert_eq!(
        s.h.enq(later, T::StructuralValidation)?,
        Eo::MergedNeedsContext(s.id)
    );
    assert_eq!(
        (s.h.coord.pending_origin_links_retained(), s.h.refresh(s.id)),
        (1, Ok(Ctx::Pending { origins: 1 }))
    );
    assert_eq!(s.h.coord.pending_origin_links_retained(), 1);
    s.h.link(s.val_node, later, Ev::ConstraintSatisfied)?;
    assert_eq!(
        (s.h.refresh(s.id), s.h.coord.pending_origin_links_retained()),
        (Ok(Ctx::Complete), 0)
    );

    let mut z = terminal_ctx(8, 0)?;
    let z_later = z.h.node(b"same input")?;
    assert_eq!(
        z.h.enq(z_later, T::StructuralValidation)?,
        exhausted(Res::PendingOriginLinks, 0, 0, 1)
    );
    assert_eq!(
        (
            z.h.coord.context_aliases_retained(),
            z.h.coord.pending_origin_links_retained(),
            z.h.origins(z.id)?
        ),
        (1, 0, vec![vec![z.first_origin]])
    );
    assert_eq!(
        z.h.state(z.id),
        Some(&St::Finished {
            stage: S::StructuralValidation,
            result: RRes::ObservedValidation {
                node_id: z.val_node
            }
        })
    );
    Ok(())
}

#[test]
fn late_terminal_origins_append_linearly_and_respect_pending_link_boundary() -> TestResult {
    const LATE: usize = 64;
    let mut f = terminal_ctx(LATE + 2, LATE)?;
    let mut late = Vec::with_capacity(LATE);
    for expected in 1..=LATE {
        let origin = f.h.node(b"same input")?;
        assert_eq!(
            f.h.enq(origin, T::StructuralValidation)?,
            Eo::MergedNeedsContext(f.id)
        );
        late.push(origin);
        assert_eq!(
            (
                f.h.cand(f.id)?.pending_origin_node_ids(),
                f.h.coord.pending_origin_links_retained()
            ),
            (late.as_slice(), expected)
        );
    }
    assert_terminal_ctx(&f, &late)?;

    let (extra, aliases_before) = (
        f.h.node(b"same input")?,
        f.h.coord.context_aliases_retained(),
    );
    assert_eq!(
        f.h.enq(extra, T::StructuralValidation)?,
        exhausted(Res::PendingOriginLinks, LATE, LATE, 1)
    );
    assert_eq!(f.h.coord.context_aliases_retained(), aliases_before);
    assert_terminal_ctx(&f, &late)?;

    for origin in &late {
        f.h.link(f.val_node, *origin, Ev::ConstraintSatisfied)?;
    }
    assert_eq!(
        (f.h.refresh(f.id), f.h.coord.pending_origin_links_retained()),
        (Ok(Ctx::Complete), 0)
    );
    Ok(())
}
