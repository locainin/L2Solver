use super::{
    Harness, TestResult, derived_link, edge, exhausted, link, node, policy, policy_with, queued_id,
    record_schema, rev, sha256_xor, transform, xor_task,
};
use l2_workbench::{
    derivation::{
        Constraint, CounterWidth, DerivationError, DerivationLimits, OperandRef, Operation, Recipe,
    },
    evidence::{Case, EvidenceStatus as Ev, SourceRange},
    protocol::FramingKind,
    recovery::{
        BudgetCheck, ContextRegistration as Ctx, EnqueueOutcome as Eo, RecoveryCandidateId,
        RecoveryCandidateState as St, RecoveryCoordinator, RecoveryError as Er,
        RecoveryResource as Res, RecoveryResourcePolicy, RecoveryResult as RRes,
        RecoveryStage as S, RecoveryTask as T,
    },
};

fn mapped_duplicate_nodes(case: &mut Case) -> TestResult<(u64, u64)> {
    let backing = b"same bytes|same bytes";
    let src = case.add_source(
        "mapped.bin",
        "file",
        u64::try_from(backing.len())?,
        &l2_workbench::sha256(backing),
        None,
    )?;
    let add = |c: &mut Case, offset| -> TestResult<u64> {
        let range = SourceRange {
            source: src.clone(),
            packet: None,
            offset,
            length: 10,
        };
        Ok(c.add_bytes_node(
            "mapped_input",
            b"same bytes",
            vec![range],
            serde_json::json!({}),
        )?)
    };
    Ok((add(case, 0)?, add(case, 11)?))
}

fn two_parents(
    resources: RecoveryResourcePolicy,
    first_child: &[u8],
    second_child: &[u8],
) -> TestResult<(Harness, [(RecoveryCandidateId, u64); 2])> {
    let mut h = Harness::with_resources(resources);
    let first = h.finished_parent(b"1", b"r1", first_child)?;
    let second = h.finished_parent(b"2", b"r2", second_child)?;
    Ok((h, [first, second]))
}

fn finish_derived_step(
    h: &mut Harness,
    parent: RecoveryCandidateId,
    input: u64,
    receipt: u64,
    task: T,
) -> TestResult<RecoveryCandidateId> {
    let id = h.q_derived(parent, &[input], task)?;
    h.finish_derived(id, receipt)?;
    Ok(id)
}

#[test]
fn fifo_preserves_task_order_and_stable_ids() -> TestResult {
    let mut h = Harness::new();
    let origin = h.node(b"source")?;
    let tasks = [
        (rev(), S::Transform),
        (T::TransformDiscovery, S::TransformDiscovery),
        (T::FramingDiscovery, S::FramingDiscovery),
        (
            T::MaterializeFraming(FramingKind::FixedSize { bytes: 2 }),
            S::MaterializeFraming,
        ),
        (T::RecordDiscovery, S::RecordDiscovery),
        (T::RelationalTransformDiscovery, S::TransformDiscovery),
        (T::AssembleRecords(record_schema(1)), S::AssembleRecords),
        (T::EmbeddedDiscovery, S::EmbeddedDiscovery),
        (T::StructuralValidation, S::StructuralValidation),
        (T::RecursiveExpansion, S::RecursiveExpansion),
    ];
    let mut ids = Vec::with_capacity(tasks.len());
    for (task, _) in &tasks {
        ids.push(h.q(origin, task.clone())?);
    }
    assert_eq!(
        ids.first().copied().map(RecoveryCandidateId::index),
        Some(0)
    );
    for ((_, stage), id) in tasks.into_iter().zip(ids) {
        assert_eq!(h.pop(), Ok(Some(id)));
        assert_eq!(h.state(id), Some(&St::Running(stage)));
    }
    assert_eq!(h.pop(), Ok(None));
    Ok(())
}

#[test]
fn relational_discovery_can_finish_with_derived_evidence_without_widening_other_tasks() -> TestResult
{
    for (task, allowed) in [
        (T::RelationalTransformDiscovery, true),
        (T::RelationalTransformDiscoveryIncremental, true),
        (T::TransformDiscovery, false),
    ] {
        let mut h = Harness::new();
        let (origin, receipt) = (h.node(b"source")?, h.node(b"report")?);
        h.derived(receipt, origin)?;
        let id = h.q(origin, task)?;
        assert_eq!(h.pop(), Ok(Some(id)));
        assert_eq!(
            h.finish(
                id,
                RRes::Derived {
                    evidence_node_id: receipt
                }
            )
            .is_ok(),
            allowed
        );
    }
    Ok(())
}

#[test]
fn duplicate_merges_origins_and_reuses_case_storage() -> TestResult {
    let mut h = Harness::new();
    let (first, second) = (h.node(b"same bytes")?, h.node(b"same bytes")?);
    let id = h.q(first, rev())?;
    assert_eq!(h.enq(second, rev())?, Eo::Merged(id));
    assert_eq!(h.origins(id)?, vec![vec![first, second]]);
    let expected = h
        .case
        .blobs()
        .first()
        .ok_or("retained test blob should exist")?;
    assert!(std::ptr::eq(h.coord.input_blob(&h.case, id)?, expected));
    Ok(())
}

#[test]
fn coordinator_rejects_different_cases_on_lookup_merge_and_finish() -> TestResult {
    let mut h = Harness::new();
    let origin = h.node(b"retained input")?;
    let id = h.q(origin, rev())?;
    let mut shifted = Case::new();
    shifted.add_blob(b"unreferenced first blob")?;
    assert_eq!(node(&mut shifted, b"retained input")?, origin);
    let _ = node(&mut shifted, b"additional blob")?;
    assert_eq!(h.coord.input_blob(&shifted, id), Err(Er::DifferentCase));
    assert_eq!(
        h.coord.input_blob(&h.case.try_clone()?, id),
        Err(Er::DifferentCase)
    );

    let mut done = Harness::new();
    let (done_in, done_out) = (done.node(b"same input")?, done.node(b"derived output")?);
    done.derived(done_out, done_in)?;
    let finished_cand = done.q(done_in, rev())?;
    done.finish_derived(finished_cand, done_out)?;
    let mut other = Case::new();
    let other_in = node(&mut other, b"same input")?;
    let _ = node(&mut other, b"unrelated node two")?;
    assert_eq!(other_in, done_in);
    assert_eq!(
        done.coord.enqueue(&other, other_in, rev()),
        Err(Er::DifferentCase)
    );
    assert_eq!(done.count(), 1);
    assert!(matches!(
        done.state(finished_cand),
        Some(St::Finished { .. })
    ));

    let mut val = Harness::new();
    let (val_in, val_res) = (val.node(b"same retained input")?, val.node(b"result")?);
    val.link(val_res, val_in, Ev::ConstraintSatisfied)?;
    let mut alt = Case::new();
    let (alt_in, alt_res) = (
        node(&mut alt, b"same retained input")?,
        node(&mut alt, b"result")?,
    );
    edge(
        &mut alt,
        alt_in,
        alt_res,
        "unrelated",
        Ev::ConstraintSatisfied,
    )?;
    let val_cand = val.q(val_in, T::StructuralValidation)?;
    assert_eq!(val.pop(), Ok(Some(val_cand)));
    assert_eq!(
        val.coord.finish(
            &alt,
            val_cand,
            RRes::ObservedValidation { node_id: alt_res }
        ),
        Err(Er::DifferentCase)
    );
    Ok(())
}

#[test]
fn edge_index_keeps_preexisting_link_after_transaction_rollback() -> TestResult {
    let mut h = Harness::new();
    let (origin, result) = (h.node(b"input")?, h.node(b"validated result")?);
    h.link(result, origin, Ev::ConstraintSatisfied)?;
    let rollback: TestResult = h.case.transaction(|c| {
        link(c, result, origin, Ev::ConstraintSatisfied)?;
        Err("rollback duplicate relation".into())
    });
    assert!(rollback.is_err());
    let id = h.q(origin, T::StructuralValidation)?;
    h.finish_val(id, result)
}

#[test]
fn candidate_task_identity_bytes_use_exact_budget_and_reject_atomically() -> TestResult {
    let task = xor_task(vec![0xa5; 256], 0);
    let task_bytes = serde_json::to_vec(&task)?.len();
    let mut h = Harness::with_policy(|r| r.max_candidate_task_identity_bytes = task_bytes);
    let (first, second) = (h.node(b"first")?, h.node(b"second")?);
    h.q(first, task.clone())?;
    assert_eq!(h.coord.candidate_task_identity_bytes_charged(), task_bytes);
    assert_eq!(h.coord.remaining_candidate_task_identity_bytes(), 0);
    assert_eq!(
        h.enq(second, task)?,
        exhausted(
            Res::CandidateTaskIdentityBytes,
            task_bytes,
            task_bytes,
            task_bytes
        )
    );
    assert_eq!(h.count(), 1);
    assert_eq!(h.coord.candidate_task_identity_bytes_charged(), task_bytes);
    Ok(())
}

#[test]
fn oversized_transform_task_is_rejected_before_case_binding() -> TestResult {
    let mut h = Harness::new();
    let first = h.node(b"first")?;
    let lim = DerivationLimits::default();
    let cases = [
        (
            T::Transform(Recipe {
                steps: vec![Operation::Reverse {}; lim.max_steps + 1],
                constraints: Vec::new(),
            }),
            DerivationError::TooManySteps {
                count: lim.max_steps + 1,
                limit: lim.max_steps,
            },
        ),
        (
            T::Transform(Recipe {
                steps: vec![Operation::Reverse {}],
                constraints: vec![Constraint::Length { bytes: 1 }; lim.max_constraints + 1],
            }),
            DerivationError::TooManyConstraints {
                count: lim.max_constraints + 1,
                limit: lim.max_constraints,
            },
        ),
        (
            xor_task(vec![0; lim.max_recipe_parameter_bytes + 1], 0),
            DerivationError::RecipeParametersTooLarge {
                limit: lim.max_recipe_parameter_bytes,
            },
        ),
    ];
    for (task, err) in cases {
        assert_eq!(h.enq(first, task), Err(Er::InvalidTaskIdentity(err)));
        assert_eq!(h.count(), 0);
    }
    let mut other = Case::new();
    let second = node(&mut other, b"second")?;
    queued_id(h.coord.enqueue(&other, second, rev())?)?;
    Ok(())
}

#[test]
fn distinct_task_identities_stay_separate() -> TestResult {
    let rec = |steps, constraints| T::Transform(Recipe { steps, constraints });
    let groups: Vec<Vec<T>> = vec![
        vec![
            rev(),
            transform(Operation::HexDecode {}),
            T::RecordDiscovery,
        ],
        vec![
            T::RelationalTransformDiscovery,
            T::RelationalTransformDiscoveryIncremental,
        ],
        vec![
            rec(
                vec![Operation::Reverse {}],
                vec![Constraint::Length { bytes: 2 }],
            ),
            rec(
                vec![Operation::Reverse {}],
                vec![Constraint::Length { bytes: 3 }],
            ),
        ],
        vec![
            transform(Operation::RotateBits { count: 1 }),
            transform(Operation::RotateBits { count: 2 }),
            xor_task(vec![1, 2, 3, 4], 1),
            xor_task(vec![1, 2, 3, 4], 2),
        ],
        vec![
            rec(
                vec![Operation::RotateBits { count: 1 }, Operation::Reverse {}],
                Vec::new(),
            ),
            rec(
                vec![Operation::Reverse {}, Operation::RotateBits { count: 1 }],
                Vec::new(),
            ),
        ],
        vec![
            rec(
                vec![Operation::Reverse {}],
                vec![Constraint::Length { bytes: 10 }, Constraint::Utf8 {}],
            ),
            rec(
                vec![Operation::Reverse {}],
                vec![Constraint::Utf8 {}, Constraint::Length { bytes: 10 }],
            ),
        ],
        vec![xor_task(Vec::new(), 0), xor_task(Vec::new(), 1)],
        vec![
            T::MaterializeFraming(FramingKind::FixedSize { bytes: 2 }),
            T::MaterializeFraming(FramingKind::FixedSize { bytes: 3 }),
        ],
        vec![
            T::AssembleRecords(record_schema(1)),
            T::AssembleRecords(record_schema(2)),
        ],
    ];
    for tasks in groups {
        let mut h = Harness::new();
        let origin = h.node(b"same bytes")?;
        let mut ids = Vec::with_capacity(tasks.len());
        for task in tasks {
            ids.push(h.q(origin, task)?);
        }
        assert_eq!(h.count(), ids.len());
        for expected in ids {
            assert_eq!(h.pop(), Ok(Some(expected)));
        }
    }
    Ok(())
}

#[test]
fn transform_normalization_and_repeating_xor_identity() -> TestResult {
    for (first_task, alias_task) in [
        (
            transform(Operation::RotateBits { count: 9 }),
            transform(Operation::RotateBits { count: 1 }),
        ),
        (xor_task(vec![1, 2, 3, 4], 5), xor_task(vec![1, 2, 3, 4], 1)),
    ] {
        let mut h = Harness::new();
        let origin = h.node(b"same bytes")?;
        let first = h.q(origin, first_task.clone())?;
        assert_eq!(h.enq(origin, alias_task)?, Eo::Merged(first));
        assert_eq!(h.count(), 1);
        assert_eq!(h.cand(first)?.task(), &first_task);
    }

    let mut h = Harness::new();
    let origin = h.node(b"same bytes")?;
    let first = h.q(origin, xor_task(vec![1, 2], 0))?;
    for equiv in [xor_task(vec![1, 2, 1, 2], 0), xor_task(vec![1, 2, 1, 2], 2)] {
        assert_eq!(h.enq(origin, equiv)?, Eo::Merged(first));
    }
    let rotated = h.q(origin, xor_task(vec![1, 2, 3], 1))?;
    assert_eq!(
        h.enq(origin, xor_task(vec![2, 3, 1], 0))?,
        Eo::Merged(rotated)
    );
    assert_ne!(first, h.q(origin, xor_task(vec![1, 2], 1))?);
    assert_ne!(first, h.q(origin, xor_task(vec![1, 2, 1], 0))?);
    assert_eq!(h.count(), 4);
    assert_eq!(h.cand(first)?.task(), &xor_task(vec![1, 2], 0));

    let mut cycle = Harness::new();
    let (root, child) = cycle.finished_parent_task(
        b"same bytes",
        b"receipt",
        b"same bytes",
        xor_task(vec![1, 2], 0),
    )?;
    assert_eq!(
        cycle.enq_derived(root, &[child], xor_task(vec![1, 2, 1, 2], 0))?,
        Eo::CycleSkipped { candidate_id: root }
    );
    assert_eq!(cycle.count(), 1);
    Ok(())
}

#[test]
fn mapped_origins_and_operand_context_isolation() -> TestResult {
    let mut case = Case::new();
    let (first, second) = mapped_duplicate_nodes(&mut case)?;
    let sel = OperandRef::SelectedInputRange {
        offset: 0,
        length: 4,
    };
    let separate = [
        T::MaterializeFraming(FramingKind::FixedSize { bytes: 2 }),
        T::AssembleRecords(record_schema(1)),
        transform(sha256_xor(sel.clone(), CounterWidth::FourBytes)),
        T::Transform(Recipe {
            steps: vec![Operation::Reverse {}],
            constraints: vec![Constraint::AesGcm {
                key: sel,
                nonce: vec![0; 12].into(),
                associated_data: Vec::new().into(),
            }],
        }),
    ];
    for task in separate {
        let mut coord = RecoveryCoordinator::new(policy());
        queued_id(coord.enqueue(&case, first, task.clone())?)?;
        queued_id(coord.enqueue(&case, second, task)?)?;
        assert_eq!(coord.candidate_count(), 2);
    }

    let mut coord = RecoveryCoordinator::new(policy());
    for task in [
        transform(sha256_xor(b"seed".to_vec().into(), CounterWidth::FourBytes)),
        transform(sha256_xor(
            OperandRef::NodeRange {
                node_id: first,
                offset: 0,
                length: 4,
            },
            CounterWidth::FourBytes,
        )),
    ] {
        let id = queued_id(coord.enqueue(&case, first, task.clone())?)?;
        assert_eq!(coord.enqueue(&case, second, task)?, Eo::Merged(id));
    }
    assert_eq!(coord.candidate_count(), 2);
    Ok(())
}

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
