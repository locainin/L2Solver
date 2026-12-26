use super::helpers::{finish_derived_step, two_parents};
use crate::recovery::{Harness, TestResult, edge, exhausted, policy, policy_with, rev};
use l2_workbench::{
    evidence::{Case, EvidenceStatus as Ev},
    recovery::{
        EnqueueOutcome as Eo, RecoveryError as Er, RecoveryResource as Res, RecoveryResourcePolicy,
        RecoveryResult as RRes, RecoveryTask as T,
    },
};

#[test]
fn batch_input_order_positions_merging_and_discovery_contexts() -> TestResult {
    let mut order = Harness::new();
    let (first, second) = (order.node(b"first")?, order.node(b"second")?);
    assert_ne!(
        order.q_nodes(&[first, second], T::FramingDiscovery)?,
        order.q_nodes(&[second, first], T::FramingDiscovery)?
    );
    assert_eq!(order.count(), 2);

    let mut batch = Harness::new();
    let (m1, m1a, m2, m2a) = (
        batch.node(b"first message")?,
        batch.node(b"first message")?,
        batch.node(b"second message")?,
        batch.node(b"second message")?,
    );
    let rep = batch.q_nodes(&[m1, m1a], T::RecordDiscovery)?;
    let [p0, p1] = batch.cand(rep)?.inputs() else {
        return Err("expected two candidate inputs".into());
    };
    assert_eq!(p0.blob_id(), p1.blob_id());
    assert_eq!(batch.origins(rep)?, vec![vec![m1], vec![m1a]]);
    assert_eq!(batch.coord.input_blobs(&batch.case, rep)?.len(), 2);

    let emb = batch.q_nodes(&[m1, m2], T::EmbeddedDiscovery)?;
    assert_eq!(
        batch.enq_nodes(&[m1a, m2a], T::EmbeddedDiscovery)?,
        Eo::Merged(emb)
    );
    assert_eq!(batch.origins(emb)?, vec![vec![m1, m1a], vec![m2, m2a]]);

    let mut disc = Harness::new();
    let (s1, s2) = (disc.node(b"same sample")?, disc.node(b"same sample")?);
    for task in [
        T::FramingDiscovery,
        T::RecordDiscovery,
        T::RelationalTransformDiscovery,
    ] {
        let (id1, id2) = (disc.q(s1, task.clone())?, disc.q(s2, task.clone())?);
        assert_ne!(id1, id2);
        assert_eq!(disc.enq(s1, task.clone())?, Eo::Merged(id1));
        assert_eq!(disc.enq(s2, task)?, Eo::Merged(id2));
    }
    let rev_id = disc.q(s1, rev())?;
    assert_eq!(disc.enq(s2, rev())?, Eo::Merged(rev_id));
    assert_eq!(disc.count(), 7);
    Ok(())
}

#[test]
fn input_and_candidate_budgets_and_empty_or_blobless_inputs() -> TestResult {
    for (bytes, limit, task) in [
        (b"three".as_slice(), 2, T::EmbeddedDiscovery),
        (b"two".as_slice(), 1, T::RecordDiscovery),
    ] {
        let mut h = Harness::with_policy(|r| r.max_input_bytes_per_item = limit);
        let origin = h.node(bytes)?;
        assert_eq!(
            h.enq(origin, task),
            Ok(exhausted(Res::InputBytesPerItem, limit, 0, bytes.len()))
        );
    }

    let mut cnt = Harness::with_policy(|r| r.max_inputs_per_candidate = 1);
    let cnt_nodes = [cnt.node(b"first")?, cnt.node(b"second")?];
    assert_eq!(
        cnt.enq_nodes(&cnt_nodes, T::RecordDiscovery),
        Ok(exhausted(Res::InputCount, 1, 0, 2))
    );

    let mut agg = Harness::with_policy(|r| {
        r.max_input_bytes_per_item = 8;
        r.max_total_input_bytes_per_candidate = 5;
    });
    let agg_nodes = [agg.node(b"123")?, agg.node(b"456")?];
    assert_eq!(
        agg.enq_nodes(&agg_nodes, T::RecordDiscovery),
        Ok(exhausted(Res::TotalInputBytes, 5, 3, 3))
    );

    let mut empty = Harness::new();
    assert_eq!(
        empty.enq_nodes(&[], T::RecursiveExpansion),
        Err(Er::EmptyInputBatch)
    );
    assert_eq!(
        empty.enq_many(&[], T::RecordDiscovery),
        Err(Er::EmptyInputBatch)
    );
    assert_eq!(empty.count(), 0);
    let blobless = empty
        .case
        .add_node("metadata_only", None, Vec::new(), serde_json::json!({}))?;
    assert_eq!(
        empty.enq(blobless, T::RecordDiscovery),
        Err(Er::InputBlobMissing { node_id: blobless })
    );

    let mut cap = Harness::with_policy(|r| r.max_candidates = 1);
    let (n1, n2) = (cap.node(b"one")?, cap.node(b"two")?);
    cap.q(n1, rev())?;
    assert_eq!(
        cap.enq(n2, rev()),
        Ok(exhausted(Res::CandidateCount, 1, 1, 1))
    );
    Ok(())
}

#[test]
fn roots_and_derived_depth_rules() -> TestResult {
    let mut h = Harness::new();
    let (root, child_node) = h.finished_parent(b"root", b"parent output", b"derived")?;
    assert_eq!(h.depth(root), Some(0));
    let derived = h.q_derived(root, &[child_node], T::RecordDiscovery)?;
    assert_eq!(h.depth(derived), Some(1));

    let mut bounded = Harness::with_policy(|r| r.max_depth = 0);
    let (b_root, b_child) = bounded.finished_parent(b"root", b"parent output", b"derived")?;
    assert_eq!(
        bounded.enq_derived(b_root, &[b_child], T::RecordDiscovery),
        Ok(exhausted(Res::RecursionDepth, 0, 0, 1))
    );

    let mut d = Harness::with_policy(|r| r.max_depth = 1);
    let (parent, deep_in) = d.finished_parent(b"parent", b"parent output", b"same content")?;
    let root_in = d.node(b"same content")?;
    let child = d.q_derived(parent, &[deep_in], T::RecordDiscovery)?;
    assert_eq!(d.depth(child), Some(1));
    d.pop_finish(child, RRes::Unsupported)?;

    let shallow = d.q(root_in, T::RecordDiscovery)?;
    assert_ne!(child, shallow);
    assert_eq!((d.count(), d.depth(shallow)), (3, Some(0)));
    assert_eq!(d.pop(), Ok(Some(shallow)));
    Ok(())
}

#[test]
fn derived_batches_keep_positions_and_parents() -> TestResult {
    let (mut h, [(p1, c1), (p2, c2)]) = two_parents(policy(), b"first child", b"second child")?;
    let batch = h.q_many(&[(p1, c1), (p2, c2), (p1, c1)], T::RecordDiscovery)?;
    assert_eq!(h.origins(batch)?, vec![vec![c1], vec![c2], vec![c1]]);
    assert_eq!(h.cand(batch)?.parent_ids(), &[p1, p2]);
    assert_eq!(h.depth(batch), Some(1));
    Ok(())
}

#[test]
fn derived_batch_validation_errors_are_atomic() -> TestResult {
    let mut mm = Harness::new();
    let (p1, c1) = mm.finished_parent(b"first parent", b"first receipt", b"first child")?;
    let (root2, in2) =
        mm.finished_parent(b"second root", b"second root receipt", b"second parent")?;
    let (rec2, ch2) = (mm.node(b"second receipt")?, mm.node(b"second child")?);
    mm.derived_all(&[(rec2, in2), (ch2, rec2)])?;
    let p2 = finish_derived_step(&mut mm, root2, in2, rec2, T::RecursiveExpansion)?;
    let cnt = mm.count();
    assert_eq!(
        mm.enq_many(&[(p1, c1), (p2, ch2)], T::RecordDiscovery),
        Err(Er::ParentDepthMismatch {
            first: 0,
            second: 1
        })
    );
    assert_eq!((mm.count(), mm.pop()), (cnt, Ok(None)));

    let mut unf = Harness::new();
    let (up1, uc1) = unf.finished_parent(b"p1", b"r1", b"c1")?;
    let (up2_in, uc2) = (unf.node(b"p2")?, unf.node(b"c2")?);
    let up2 = unf.q(up2_in, T::RecursiveExpansion)?;
    assert_eq!(
        unf.enq_many(&[(up1, uc1), (up2, uc2)], T::RecordDiscovery),
        Err(Er::ParentNotDerived { id: up2 })
    );
    assert_eq!((unf.count(), unf.pop()), (2, Ok(Some(up2))));

    let mut bf = Harness::with_policy(|r| r.max_inputs_per_candidate = 1);
    let (b1_in, b1_ch, b2_in, b2_ch) = (
        bf.node(b"first")?,
        bf.node(b"first child")?,
        bf.node(b"second")?,
        bf.node(b"second child")?,
    );
    let (bp1, bp2) = (
        bf.q(b1_in, T::RecursiveExpansion)?,
        bf.q(b2_in, T::RecursiveExpansion)?,
    );
    assert_eq!(
        bf.enq_many(&[(bp1, b1_ch), (bp2, b2_ch)], T::RecordDiscovery),
        Ok(exhausted(Res::InputCount, 1, 0, 2))
    );
    assert_eq!((bf.count(), bf.pop()), (2, Ok(Some(bp1))));

    let (mut ul, [(u1, u1c), (u2, _)]) = two_parents(policy(), b"child 1", b"child 2")?;
    let stray = ul.node(b"unlinked child")?;
    assert_eq!(
        ul.enq_many(&[(u1, u1c), (u2, stray)], T::RecordDiscovery),
        Err(Er::UnlinkedDerivedInput {
            parent_candidate_id: u2,
            child_node_id: stray
        })
    );
    assert_eq!((ul.count(), ul.pop()), (2, Ok(None)));
    assert_eq!(
        ul.coord
            .enqueue_derived_many(&Case::new(), &[(u1, u1c), (u2, stray)], T::RecordDiscovery),
        Err(Er::DifferentCase)
    );
    assert_eq!(ul.count(), 2);
    Ok(())
}

#[test]
fn derived_batch_limits_and_frontier_fail_atomically() -> TestResult {
    type BatchCase<'a> = (fn(&mut RecoveryResourcePolicy), &'a [u8], &'a [u8], Eo);
    let cases: [BatchCase<'_>; 5] = [
        (
            |r| r.max_inputs_per_candidate = 1,
            b"a",
            b"b",
            exhausted(Res::InputCount, 1, 0, 2),
        ),
        (
            |r| r.max_total_input_bytes_per_candidate = 5,
            b"123",
            b"456",
            exhausted(Res::TotalInputBytes, 5, 3, 3),
        ),
        (
            |r| r.max_origins_per_candidate = 1,
            b"a",
            b"b",
            exhausted(Res::OriginCount, 1, 0, 2),
        ),
        (
            |r| r.max_depth = 0,
            b"a",
            b"b",
            exhausted(Res::RecursionDepth, 0, 0, 1),
        ),
        (
            |r| r.max_candidates = 2,
            b"a",
            b"b",
            exhausted(Res::CandidateCount, 2, 2, 1),
        ),
    ];
    for (configure, first, second, expected) in cases {
        let (mut h, [p1, p2]) = two_parents(policy_with(configure), first, second)?;
        let before = h.count();
        assert_eq!(h.enq_many(&[p1, p2], T::RecordDiscovery), Ok(expected));
        assert_eq!((h.count(), h.pop()), (before, Ok(None)));
    }

    let (mut h, [first, second]) = two_parents(policy_with(|r| r.max_frontier = 1), b"a", b"b")?;
    let pending_node = h.node(b"pending first")?;
    let pending_id = h.q(pending_node, T::EmbeddedDiscovery)?;
    let before = h.count();
    assert_eq!(
        h.enq_many(&[first, second], T::RecordDiscovery),
        Ok(exhausted(Res::FrontierCount, 1, 1, 1))
    );
    assert_eq!((h.count(), h.pop()), (before, Ok(Some(pending_id))));
    Ok(())
}

#[test]
fn derived_batch_preserves_clean_cycle_path() -> TestResult {
    let mut h = Harness::new();
    let (anc1, anc2, anc_rec) = (
        h.node(b"target first")?,
        h.node(b"target second")?,
        h.node(b"ancestor receipt")?,
    );
    let (cyc_in, cyc_rec, clean_rec) = (
        h.node(b"cyclic parent")?,
        h.node(b"cyclic parent receipt")?,
        h.node(b"clean parent receipt")?,
    );
    let (cycle_child, clean_child) = (h.node(b"target first")?, h.node(b"target second")?);
    h.derived_all(&[
        (anc_rec, anc1),
        (anc_rec, anc2),
        (cyc_in, anc_rec),
        (cyc_rec, cyc_in),
        (cycle_child, cyc_rec),
        (clean_child, clean_rec),
    ])?;

    let ancestor = h.q_nodes(&[anc1, anc2], rev())?;
    h.finish_derived(ancestor, anc_rec)?;
    let cyclic_parent =
        finish_derived_step(&mut h, ancestor, cyc_in, cyc_rec, T::RecursiveExpansion)?;

    let (clean_root, clean_in) =
        h.finished_parent(b"clean root", b"clean root receipt", b"clean parent")?;
    h.derived(clean_rec, clean_in)?;
    let clean_parent = finish_derived_step(
        &mut h,
        clean_root,
        clean_in,
        clean_rec,
        T::RecursiveExpansion,
    )?;

    let id = h.q_many(
        &[(cyclic_parent, cycle_child), (clean_parent, clean_child)],
        rev(),
    )?;
    assert_eq!(h.depth(id), Some(2));
    Ok(())
}

#[test]
fn derived_parent_and_edge_contracts() -> TestResult {
    let mut h = Harness::new();
    let (parent_in, child_in) = (h.node(b"parent")?, h.node(b"child")?);
    h.derived(child_in, parent_in)?;
    let parent = h.q(parent_in, T::RecursiveExpansion)?;
    assert_eq!(
        h.enq_derived(parent, &[child_in], T::RecordDiscovery),
        Err(Er::ParentNotDerived { id: parent })
    );
    h.pop_finish(parent, RRes::Unsupported)?;
    assert_eq!(
        h.enq_derived(parent, &[child_in], T::RecordDiscovery),
        Err(Er::ParentNotDerived { id: parent })
    );

    for wrong_rel in [false, true] {
        let mut c = Harness::new();
        let (p_in, p_out, c_in) = (
            c.node(b"parent")?,
            c.node(b"parent output")?,
            c.node(b"child")?,
        );
        c.derived(p_out, p_in)?;
        if wrong_rel {
            edge(&mut c.case, c_in, p_out, "same_value", Ev::Observed)?;
        } else {
            c.derived(c_in, p_in)?;
        }
        let pid = c.q(p_in, T::RecursiveExpansion)?;
        c.finish_derived(pid, p_out)?;
        assert_eq!(
            c.enq_derived(pid, &[c_in], T::RecordDiscovery),
            Err(Er::UnlinkedDerivedInput {
                parent_candidate_id: pid,
                child_node_id: c_in
            })
        );
    }

    let mut nb = Harness::new();
    let input = nb.node(b"candidate")?;
    let output = nb
        .case
        .add_node("metadata_only", None, Vec::new(), serde_json::json!({}))?;
    nb.derived(output, input)?;
    let id = nb.q(input, rev())?;
    assert_eq!(nb.pop(), Ok(Some(id)));
    assert_eq!(
        nb.finish(
            id,
            RRes::Derived {
                evidence_node_id: output
            }
        ),
        Err(Er::InputBlobMissing { node_id: output })
    );
    Ok(())
}
