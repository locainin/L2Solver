use super::helpers::finish_derived_step;
use crate::recovery::{Harness, TestResult, edge, exhausted, policy, policy_with, rev, transform};
use l2_workbench::{
    derivation::{Constraint, Operation, Recipe},
    evidence::EvidenceStatus as Ev,
    recovery::{
        ContextRegistration as Ctx, EnqueueOutcome as Eo, RecoveryCandidateId,
        RecoveryCandidateState as St, RecoveryError as Er, RecoveryResource as Res,
        RecoveryResourcePolicy, RecoveryResult as RRes, RecoveryStage as S, RecoveryTask as T,
    },
};

fn validated_merged_parent(
    resources: RecoveryResourcePolicy,
) -> TestResult<(Harness, RecoveryCandidateId, u64, u64)> {
    let mut h = Harness::with_resources(resources);
    let (input, alias, val) = (
        h.node(b"artifact")?,
        h.node(b"artifact")?,
        h.node(b"validation receipt")?,
    );
    let parent = h.q(input, T::StructuralValidation)?;
    assert_eq!(
        h.enq_nodes(&[alias], T::StructuralValidation)?,
        Eo::Merged(parent)
    );
    h.link(val, input, Ev::ConstraintSatisfied)?;
    h.link(val, alias, Ev::ConstraintSatisfied)?;
    edge(&mut h.case, input, val, "validated_range", Ev::Observed)?;
    h.finish_val(parent, val)?;
    Ok((h, parent, input, alias))
}

#[test]
fn validated_parent_enqueues_exact_bytes_respects_alias_budget_and_requires_range_link()
-> TestResult {
    let (mut h, parent, input, alias) = validated_merged_parent(policy())?;
    let child = h.q_val(parent, &[input], T::RecursiveExpansion)?;
    assert_eq!(
        (h.depth(child), h.cand(child)?.parent_ids()),
        (Some(0), [parent].as_slice())
    );
    assert_eq!(h.origins(child)?, vec![vec![input, alias]]);
    assert_eq!(h.coord.context_aliases_retained(), 4);

    let (mut th, t_parent, t_in, _) =
        validated_merged_parent(policy_with(|r| r.max_context_aliases = 3))?;
    assert_eq!(
        th.enq_val(t_parent, &[t_in], T::RecursiveExpansion)?,
        exhausted(Res::ContextAliases, 3, 2, 2)
    );

    let mut ul = Harness::new();
    let (u_in, u_val, unrelated) = (
        ul.node(b"input")?,
        ul.node(b"validation receipt")?,
        ul.node(b"unrelated")?,
    );
    ul.link(u_val, u_in, Ev::ConstraintSatisfied)?;
    let u_parent = ul.finished_val_root(u_in, u_val)?;
    assert_eq!(
        ul.enq_val(u_parent, &[unrelated], T::RecursiveExpansion),
        Err(Er::UnlinkedValidatedInput {
            parent_candidate_id: u_parent,
            child_node_id: unrelated
        })
    );
    Ok(())
}

#[test]
fn observed_validation_stage_and_origin_coverage() -> TestResult {
    let mut h = Harness::new();
    let (input, val) = (h.node(b"candidate")?, h.node(b"validated result")?);
    h.link(val, input, Ev::ConstraintSatisfied)?;
    let id = h.q(input, T::StructuralValidation)?;
    assert_eq!(h.pop(), Ok(Some(id)));
    assert_eq!(
        h.finish(
            id,
            RRes::Derived {
                evidence_node_id: val
            }
        ),
        Err(Er::InvalidResultStage)
    );
    let obs = RRes::ObservedValidation { node_id: val };
    h.finish(id, obs.clone())?;
    assert_eq!(
        h.state(id),
        Some(&St::Finished {
            stage: S::StructuralValidation,
            result: obs
        })
    );

    let mut ul = Harness::new();
    let (ul_in, ul_val) = (ul.node(b"candidate")?, ul.node(b"unrelated validation")?);
    let ul_cand = ul.q(ul_in, T::StructuralValidation)?;
    assert_eq!(ul.pop(), Ok(Some(ul_cand)));
    assert_eq!(
        ul.finish(ul_cand, RRes::ObservedValidation { node_id: ul_val }),
        Err(Er::UnlinkedResultEvidence {
            candidate_id: ul_cand,
            evidence_node_id: ul_val,
            origin_node_id: ul_in
        })
    );
    assert_eq!(
        ul.state(ul_cand),
        Some(&St::Running(S::StructuralValidation))
    );

    let mut m = Harness::new();
    let (f, s, fa, sa, out) = (
        m.node(b"first input")?,
        m.node(b"second input")?,
        m.node(b"first input")?,
        m.node(b"second input")?,
        m.node(b"validated output")?,
    );
    m.link(out, f, Ev::ConstraintSatisfied)?;
    let mid = m.q_nodes(&[f, s], T::StructuralValidation)?;
    assert_eq!(m.pop(), Ok(Some(mid)));
    let m_obs = RRes::ObservedValidation { node_id: out };
    let unlinked = |origin_node_id| {
        Err(Er::UnlinkedResultEvidence {
            candidate_id: mid,
            evidence_node_id: out,
            origin_node_id,
        })
    };
    assert_eq!(m.finish(mid, m_obs.clone()), unlinked(s));
    m.link(out, s, Ev::ConstraintSatisfied)?;
    assert_eq!(
        m.enq_nodes(&[fa, sa], T::StructuralValidation)?,
        Eo::Merged(mid)
    );
    assert_eq!(m.finish(mid, m_obs.clone()), unlinked(fa));
    m.link(out, fa, Ev::ConstraintSatisfied)?;
    m.link(out, sa, Ev::ConstraintSatisfied)?;
    m.finish(mid, m_obs)?;
    Ok(())
}

#[test]
fn hypothesis_and_transform_discovery_contracts() -> TestResult {
    let mut h = Harness::new();
    let (input, hyp) = (
        h.node(b"record candidate")?,
        h.node(b"record schema hypothesis")?,
    );
    h.link(hyp, input, Ev::Hypothesis)?;
    let id = h.q(input, T::RecordDiscovery)?;
    let res = RRes::Hypothesis { node_id: hyp };
    h.pop_finish(id, res.clone())?;
    assert_eq!(
        h.state(id),
        Some(&St::Finished {
            stage: S::RecordDiscovery,
            result: res
        })
    );

    let mut td = Harness::new();
    let (o1, o2, report) = (
        td.node(b"same discovery input")?,
        td.node(b"same discovery input")?,
        td.node(b"proposal report")?,
    );
    td.link(report, o1, Ev::Hypothesis)?;
    let (first, second) = (
        td.q(o1, T::TransformDiscovery)?,
        td.q(o2, T::TransformDiscovery)?,
    );
    assert_ne!(first, second);
    td.pop_finish(first, RRes::Hypothesis { node_id: report })?;
    assert_eq!(
        td.enq_derived(first, &[o1], T::transform(Operation::Reverse {})),
        Err(Er::ParentNotDerived { id: first })
    );
    Ok(())
}

#[test]
fn result_edges_require_contracts() -> TestResult {
    let cases = [
        (true, Ev::ConstraintSatisfied, T::StructuralValidation, 0_u8),
        (false, Ev::Observed, rev(), 1),
        (true, Ev::Hypothesis, T::RecordDiscovery, 2),
        (false, Ev::Observed, T::RecordDiscovery, 3),
    ];
    for (reverse_edge, status, task, kind) in cases {
        let mut h = Harness::new();
        let (input, res_node) = (h.node(b"input")?, h.node(b"result")?);
        let (from, to) = if reverse_edge {
            (input, res_node)
        } else {
            (res_node, input)
        };
        edge(&mut h.case, from, to, "recovery_result", status)?;
        let result = match kind {
            0 => RRes::ObservedValidation { node_id: res_node },
            1 => RRes::Derived {
                evidence_node_id: res_node,
            },
            2 => RRes::Hypothesis { node_id: res_node },
            _ => RRes::Rejected { node_id: res_node },
        };
        let id = h.q(input, task)?;
        assert_eq!(h.pop(), Ok(Some(id)));
        assert_eq!(
            h.finish(id, result),
            Err(Er::UnlinkedResultEvidence {
                candidate_id: id,
                evidence_node_id: res_node,
                origin_node_id: input
            })
        );
    }
    Ok(())
}

#[test]
fn reversible_cycles_stop_early_and_distinct_tasks_survive() -> TestResult {
    let mut h = Harness::new();
    let (root, first_in) = h.finished_parent_task(b"abc", b"root receipt", b"cba", rev())?;
    let (child_rec, cycle_in) = (h.node(b"child receipt")?, h.node(b"abc")?);
    h.derived_all(&[(child_rec, first_in), (cycle_in, child_rec)])?;
    let rev_child = finish_derived_step(&mut h, root, first_in, child_rec, rev())?;

    assert_eq!(
        h.enq_derived(rev_child, &[cycle_in], rev()),
        Ok(Eo::CycleSkipped { candidate_id: root })
    );
    assert_eq!((h.coord.lineage_work_charged(), h.count()), (8, 2));
    assert!(h.coord.remaining_lineage_work() > 0);
    assert_eq!(h.cand(root)?.pending_origin_node_ids(), &[cycle_in]);
    let Some(St::ContextPending {
        result: RRes::Derived { evidence_node_id },
        ..
    }) = h.state(root).cloned()
    else {
        return Err("expected ContextPending derived state".into());
    };
    h.derived(evidence_node_id, cycle_in)?;
    assert_eq!((h.refresh(root), h.pop()), (Ok(Ctx::Complete), Ok(None)));

    let mut distinct = Harness::new();
    let (parent, ch_in) =
        distinct.finished_parent_task(b"same bytes", b"same bytes", b"same bytes", rev())?;
    let constrained = T::Transform(Recipe {
        steps: vec![Operation::Reverse {}],
        constraints: vec![Constraint::Length { bytes: 9 }],
    });
    let derived = distinct.q_derived(parent, &[ch_in], constrained)?;
    assert_eq!(distinct.depth(derived), Some(1));
    Ok(())
}

#[test]
fn validated_same_depth_and_merged_parents_keep_cycle_analysis_topological() -> TestResult {
    let mut same = Harness::new();
    let (v_in, v_rec, v_ch, t_rec, cyc) = (
        same.node(b"same bytes")?,
        same.node(b"validation receipt")?,
        same.node(b"same bytes")?,
        same.node(b"transform receipt")?,
        same.node(b"same bytes")?,
    );
    same.val_link(v_rec, v_in, v_ch)?;
    same.derived_all(&[(t_rec, v_in), (t_rec, v_ch), (cyc, t_rec)])?;
    let v_root = same.finished_val_root(v_in, v_rec)?;
    let same_ch = same.q_val(v_root, &[v_ch], rev())?;
    same.finish_derived(same_ch, t_rec)?;
    assert_eq!(
        same.enq_derived(same_ch, &[cyc], T::StructuralValidation),
        Ok(Eo::CycleSkipped {
            candidate_id: v_root
        })
    );
    assert_eq!(same.count(), 2);

    let mut m = Harness::new();
    let (r1_in, r1_val, val_in, ch_rec) = (
        m.node(b"root")?,
        m.node(b"root validation")?,
        m.node(b"validated")?,
        m.node(b"child receipt")?,
    );
    let (r2_in, r2_val, ch_out, desc_rec, cyc_in) = (
        m.node(b"second root")?,
        m.node(b"second root validation")?,
        m.node(b"child output")?,
        m.node(b"descendant receipt")?,
        m.node(b"root")?,
    );
    m.val_link(r1_val, r1_in, val_in)?;
    m.val_link(r2_val, r2_in, val_in)?;
    m.derived_all(&[
        (ch_rec, val_in),
        (ch_out, ch_rec),
        (desc_rec, ch_out),
        (cyc_in, desc_rec),
    ])?;
    let root = m.finished_val_root(r1_in, r1_val)?;
    let child = m.q_val(root, &[val_in], rev())?;
    m.finish_derived(child, ch_rec)?;
    let r2 = m.finished_val_root(r2_in, r2_val)?;
    assert_eq!(m.enq_val(r2, &[val_in], rev()), Ok(Eo::Merged(child)));
    let desc = finish_derived_step(&mut m, child, ch_out, desc_rec, T::RecursiveExpansion)?;
    let next = m.q_derived(desc, &[cyc_in], T::StructuralValidation)?;
    assert_eq!(m.depth(next), Some(2));
    Ok(())
}

#[test]
fn cyclic_merged_lineage_keeps_clean_alternate_parent() -> TestResult {
    let mut h = Harness::new();
    let (root_in, root_val, joined_in, joined_val) = (
        h.node(b"root")?,
        h.node(b"root validation")?,
        h.node(b"joined")?,
        h.node(b"joined validation")?,
    );
    let (cycle_in, cycle_val, alt_in, alt_val) = (
        h.node(b"cycle")?,
        h.node(b"cycle validation")?,
        h.node(b"alternate root")?,
        h.node(b"alternate validation")?,
    );
    let (derived_rec, desc_in, desc_rec, repeated_root) = (
        h.node(b"derived receipt")?,
        h.node(b"descendant")?,
        h.node(b"descendant receipt")?,
        h.node(b"root")?,
    );

    h.val_link(root_val, root_in, joined_in)?;
    h.val_link(joined_val, joined_in, cycle_in)?;
    h.val_link(cycle_val, cycle_in, joined_in)?;
    h.val_link(alt_val, alt_in, joined_in)?;
    h.derived_all(&[
        (derived_rec, cycle_in),
        (desc_in, derived_rec),
        (desc_rec, desc_in),
        (repeated_root, desc_rec),
    ])?;

    let root = h.finished_val_root(root_in, root_val)?;
    let joined = h.q_val(root, &[joined_in], T::StructuralValidation)?;
    h.finish_val(joined, joined_val)?;
    let cycle = h.q_val(joined, &[cycle_in], T::StructuralValidation)?;
    h.finish_val(cycle, cycle_val)?;
    let alt_root = h.finished_val_root(alt_in, alt_val)?;
    for parent in [cycle, alt_root] {
        assert_eq!(
            h.enq_val(parent, &[joined_in], T::StructuralValidation),
            Ok(Eo::Merged(joined))
        );
    }
    let t_child = h.q_val(joined, &[cycle_in], rev())?;
    h.finish_derived(t_child, derived_rec)?;
    let desc = finish_derived_step(&mut h, t_child, desc_in, desc_rec, T::RecursiveExpansion)?;
    let next = h.q_derived(desc, &[repeated_root], T::StructuralValidation)?;
    assert_eq!(h.depth(next), Some(2));
    Ok(())
}

struct Convergent {
    h: Harness,
    acyc_p: RecoveryCandidateId,
    joined: RecoveryCandidateId,
    cyc_join_in: u64,
    acyc_join_in: u64,
    cycle_child: u64,
    alt_in: u64,
    alt_out: u64,
    alt_child: u64,
}

fn convergent_lineage() -> TestResult<Convergent> {
    let mut h = Harness::new();
    let (cyc_in, acyc_in, cyc_out, acyc_out) = (
        h.node(b"loop")?,
        h.node(b"00")?,
        h.node(b"p")?,
        h.node(b"p")?,
    );
    let (cyc_join_in, acyc_join_in, joined_out, cycle_child) = (
        h.node(b"p")?,
        h.node(b"p")?,
        h.node(b"joined")?,
        h.node(b"loop")?,
    );
    let (alt_in, alt_out, alt_child) = (h.node(b"p")?, h.node(b"alternate")?, h.node(b"loop")?);
    h.derived_all(&[
        (cyc_out, cyc_in),
        (acyc_out, acyc_in),
        (cyc_join_in, cyc_out),
        (acyc_join_in, acyc_out),
        (alt_in, acyc_out),
        (joined_out, cyc_join_in),
        (joined_out, acyc_join_in),
        (alt_out, alt_in),
        (cycle_child, joined_out),
        (alt_child, alt_out),
    ])?;
    let (cyc_p, acyc_p) = (
        h.q(cyc_in, rev())?,
        h.q(acyc_in, transform(Operation::HexDecode {}))?,
    );
    h.finish_derived(cyc_p, cyc_out)?;
    h.finish_derived(acyc_p, acyc_out)?;
    let joined = h.q_derived(cyc_p, &[cyc_join_in], T::RecursiveExpansion)?;
    assert_eq!(
        h.enq_derived(acyc_p, &[acyc_join_in], T::RecursiveExpansion)?,
        Eo::Merged(joined)
    );
    h.finish_derived(joined, joined_out)?;
    Ok(Convergent {
        h,
        acyc_p,
        joined,
        cyc_join_in,
        acyc_join_in,
        cycle_child,
        alt_in,
        alt_out,
        alt_child,
    })
}

#[test]
fn convergent_lineage_preserves_origins_clean_path_and_same_depth_merges() -> TestResult {
    let mut clean = convergent_lineage()?;
    assert_eq!(
        clean.h.origins(clean.joined)?,
        vec![vec![clean.cyc_join_in, clean.acyc_join_in]]
    );
    let next = clean
        .h
        .q_derived(clean.joined, &[clean.cycle_child], rev())?;
    assert_eq!(clean.h.depth(next), Some(2));

    let mut m = convergent_lineage()?;
    let alt_p = finish_derived_step(
        &mut m.h,
        m.acyc_p,
        m.alt_in,
        m.alt_out,
        transform(Operation::HexDecode {}),
    )?;
    let pre = m.h.q_derived(alt_p, &[m.alt_child], rev())?;
    assert_eq!(
        m.h.enq_derived(m.joined, &[m.cycle_child], rev())?,
        Eo::Merged(pre)
    );
    assert_eq!(m.h.origins(pre)?, vec![vec![m.alt_child, m.cycle_child]]);
    Ok(())
}
