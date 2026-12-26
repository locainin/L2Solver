use super::helpers::mapped_duplicate_nodes;
use crate::recovery::{
    Harness, TestResult, edge, exhausted, link, node, policy, queued_id, record_schema, rev,
    sha256_xor, transform, xor_task,
};
use l2_workbench::{
    derivation::{
        Constraint, CounterWidth, DerivationError, DerivationLimits, OperandRef, Operation, Recipe,
    },
    evidence::{Case, EvidenceStatus as Ev},
    protocol::FramingKind,
    recovery::{
        EnqueueOutcome as Eo, RecoveryCandidateId, RecoveryCandidateState as St,
        RecoveryCoordinator, RecoveryError as Er, RecoveryResource as Res, RecoveryResult as RRes,
        RecoveryStage as S, RecoveryTask as T,
    },
};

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
