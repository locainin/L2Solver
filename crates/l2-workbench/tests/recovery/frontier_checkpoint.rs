use crate::{Harness, TestResult, node, queued_id, recipe, sha256_xor, xor_task};
use l2_workbench::{
    derivation::{AesGcmTagLayout, Constraint, CounterWidth, OperandRef, Operation, Recipe},
    evidence::{Case, CaseSnapshotLimits},
    recovery::{
        BudgetCheck, ContextRegistration, EnqueueOutcome as Eo, RecoveryCandidate,
        RecoveryCandidateId, RecoveryCandidateState as St, RecoveryCoordinator,
        RecoveryError as Er, RecoveryResource, RecoveryResourcePolicy, RecoveryResult as RRes,
        RecoveryTask as T, TransformProposalAssociationOutcome as Assoc,
    },
};
use serde_json::{Value, json};

const MAX_BYTES: usize = 1024 * 1024;

const fn cp_policy() -> RecoveryResourcePolicy {
    RecoveryResourcePolicy {
        max_candidates: 20,
        max_frontier: 20,
        max_inputs_per_candidate: 4,
        max_origins_per_candidate: 8,
        max_input_bytes_per_item: 64,
        max_total_input_bytes_per_candidate: 128,
        max_depth: 5,
        max_output_bytes: 64,
        max_work_bytes: 512,
        max_candidate_task_identity_bytes: 16384,
        max_transform_proposal_identity_bytes: 16384,
        max_transform_proposal_associations: 10,
        max_parent_links: 30,
        max_lineage_work: 256,
        max_context_aliases: 100,
        max_pending_origin_links: 30,
    }
}

fn cp_harness() -> Harness {
    Harness::with_resources(cp_policy())
}

fn restore(case: &Case, encoded: &[u8]) -> Result<RecoveryCoordinator, Er> {
    RecoveryCoordinator::restore(case, cp_policy(), encoded, MAX_BYTES)
}

fn capture(coord: &RecoveryCoordinator, case: &Case) -> Result<Vec<u8>, Er> {
    let mut bytes = Vec::new();
    coord.write_checkpoint(case, &mut bytes, MAX_BYTES)?;
    Ok(bytes)
}

fn single_queued() -> TestResult<(Harness, u64, Vec<u8>)> {
    let mut h = cp_harness();
    let input = h.node(b"input")?;
    h.q(input, T::EmbeddedDiscovery)?;
    let encoded = capture(&h.coord, &h.case)?;
    Ok((h, input, encoded))
}

fn assert_invalid(
    case: &Case,
    original: &Value,
    changes: &[(&str, Value)],
    reason: &str,
) -> TestResult {
    let mut invalid = original.clone();
    for (pointer, value) in changes {
        *invalid
            .pointer_mut(pointer)
            .ok_or("missing checkpoint fixture field")? = value.clone();
    }
    assert!(
        restore(case, &serde_json::to_vec(&invalid)?).is_err(),
        "{reason}"
    );
    Ok(())
}

#[test]
fn checkpoint_stream_obeys_byte_limit_and_writes_no_secret_bytes() -> TestResult {
    let (h, input, expected) = single_queued()?;
    let mut exact = Vec::new();
    assert_eq!(
        h.coord
            .write_checkpoint(&h.case, &mut exact, expected.len())?,
        expected.len()
    );
    assert_eq!(exact, expected);
    let mut short = Vec::new();
    assert!(
        h.coord
            .write_checkpoint(&h.case, &mut short, expected.len() - 1)
            .is_err()
    );
    assert!(short.len() < expected.len());

    let mut secret = RecoveryCoordinator::new(cp_policy());
    queued_id(secret.enqueue(&h.case, input, xor_task(b"sensitive-key".to_vec(), 0))?)?;
    let mut output = b"existing".to_vec();
    assert!(
        secret
            .write_checkpoint(&h.case, &mut output, MAX_BYTES)
            .is_err()
    );
    assert_eq!(output, b"existing");
    Ok(())
}

#[test]
fn checkpoint_restores_fifo_pending_origins_lineage_and_charges() -> TestResult {
    let mut h = cp_harness();
    let (first_in, late_in, receipt, child_in) = (
        h.node(b"input")?,
        h.node(b"input")?,
        h.node(b"receipt")?,
        h.node(b"child")?,
    );
    h.derived_all(&[(receipt, first_in), (child_in, receipt)])?;
    let parent = h.q(first_in, T::EmbeddedDiscovery)?;
    assert_eq!(h.pop()?, Some(parent));
    assert_eq!(h.coord.charge_work(parent, 23)?, BudgetCheck::WithinBudget);
    h.finish(
        parent,
        RRes::Derived {
            evidence_node_id: receipt,
        },
    )?;
    let child = h.q_derived(parent, &[child_in], T::StructuralValidation)?;
    let tail_out = h.enq(first_in, T::RecordDiscovery)?;
    let tail = queued_id(tail_out)?;
    h.coord.prioritize_newly_queued(&tail_out)?;
    assert_eq!(
        h.enq(late_in, T::EmbeddedDiscovery)?,
        Eo::MergedNeedsContext(parent)
    );
    // A later Case update must not silently consume the saved pending origin
    h.derived(receipt, late_in)?;
    let hex = recipe(Operation::HexDecode {});
    assert_eq!(
        h.coord
            .admit_transform_proposal_association(receipt, &hex)?,
        Assoc::Admitted
    );

    let encoded = capture(&h.coord, &h.case)?;
    let restored_case = h.case.try_clone()?;
    let mut resumed = restore(&restored_case, &encoded)?;
    assert_saved_accounting(&h.coord, &resumed);
    for id in [parent, child, tail] {
        assert_eq!(resumed.candidate(id), h.coord.candidate(id));
    }
    assert!(matches!(
        resumed.candidate(parent).map(RecoveryCandidate::state),
        Some(St::ContextPending { .. })
    ));
    assert_eq!(
        resumed
            .candidate(parent)
            .ok_or("missing parent")?
            .pending_origin_node_ids(),
        &[late_in]
    );
    assert_eq!(
        resumed.refresh_context(&restored_case, parent)?,
        ContextRegistration::Complete
    );
    assert_eq!(
        resumed.admit_transform_proposal_association(receipt, &hex)?,
        Assoc::AlreadyRetained
    );
    assert_eq!(
        resumed.enqueue(&restored_case, first_in, T::RecordDiscovery)?,
        Eo::Merged(tail)
    );
    assert_eq!(
        (
            resumed.pop_next()?,
            resumed.pop_next()?,
            resumed.pop_next()?
        ),
        (Some(tail), Some(child), None)
    );
    Ok(())
}

fn assert_saved_accounting(orig: &RecoveryCoordinator, res: &RecoveryCoordinator) {
    assert_eq!(res.resources(), orig.resources());
    assert_eq!(
        (
            res.candidate_count(),
            res.work_bytes_charged(),
            res.lineage_work_charged(),
            res.parent_links_retained(),
            res.context_aliases_retained(),
            res.pending_origin_links_retained(),
            res.candidate_task_identity_bytes_charged(),
            res.transform_proposal_identity_bytes_charged(),
        ),
        (
            orig.candidate_count(),
            23,
            orig.lineage_work_charged(),
            orig.parent_links_retained(),
            orig.context_aliases_retained(),
            1,
            orig.candidate_task_identity_bytes_charged(),
            orig.transform_proposal_identity_bytes_charged(),
        )
    );
}

#[test]
fn restored_work_budget_cannot_be_reset_by_a_second_checkpoint() -> TestResult {
    let mut h = cp_harness();
    let input = h.node(b"input")?;
    let (first, next) = (
        h.q(input, T::EmbeddedDiscovery)?,
        h.q(input, T::RecordDiscovery)?,
    );
    assert_eq!(h.pop()?, Some(first));
    assert_eq!(h.coord.charge_work(first, 500)?, BudgetCheck::WithinBudget);
    h.finish(first, RRes::Unsupported)?;
    let saved = capture(&h.coord, &h.case)?;
    let case = h.case.try_clone()?;
    let mut restored = restore(&case, &saved)?;
    assert_eq!(restored.pop_next()?, Some(next));
    assert_eq!(restored.charge_work(next, 12)?, BudgetCheck::WithinBudget);
    assert_eq!(
        restored.charge_work(next, 1)?,
        BudgetCheck::Exhausted {
            resource: RecoveryResource::WorkBytes,
            limit: 512,
            used: 512,
            requested: 1
        }
    );
    // A rejected charge is terminal and the next save still carries all spent work
    let restored = restore(&case, &capture(&restored, &case)?)?;
    assert_eq!(
        (
            restored.work_bytes_charged(),
            restored.remaining_work_bytes()
        ),
        (512, 0)
    );
    Ok(())
}

#[test]
fn checkpoint_rejects_running_candidate_and_foreign_case() -> TestResult {
    let mut h = cp_harness();
    let input = h.node(b"input")?;
    let id = h.q(input, T::EmbeddedDiscovery)?;
    assert!(capture(&h.coord, &h.case.try_clone()?).is_err());
    assert_eq!(h.pop()?, Some(id));
    assert!(capture(&h.coord, &h.case).is_err());
    Ok(())
}

#[test]
fn restored_pre_candidate_work_remains_bound_to_its_evidence_case() -> TestResult {
    for retain_association in [false, true] {
        let mut h = cp_harness();
        let input = h.node(b"input")?;
        assert_eq!(h.coord.charge_case_work(7), BudgetCheck::WithinBudget);
        if retain_association {
            h.coord
                .admit_transform_proposal_association(input, &recipe(Operation::HexDecode {}))?;
        }
        let encoded = capture(&h.coord, &h.case)?;
        let restored_case = h.case.try_clone()?;
        let mut restored = restore(&restored_case, &encoded)?;
        assert_eq!(restored.work_bytes_charged(), 7);
        // Equal bytes do not make two separate evidence Cases interchangeable
        assert_eq!(
            restored.enqueue(&h.case, input, T::EmbeddedDiscovery),
            Err(Er::DifferentCase)
        );
        assert_eq!(restored.candidate_count(), 0);
        queued_id(restored.enqueue(&restored_case, input, T::EmbeddedDiscovery)?)?;
        assert_eq!(restored.work_bytes_charged(), 7);
    }
    Ok(())
}

#[test]
fn restore_rejects_policy_size_version_case_and_corrupt_queue() -> TestResult {
    let (h, _, encoded) = single_queued()?;
    let mut changed_case = h.case.try_clone()?;
    node(&mut changed_case, b"unrelated")?;
    assert!(restore(&changed_case, &encoded).is_err());
    assert!(
        RecoveryCoordinator::restore(&h.case, cp_policy(), &encoded, encoded.len() - 1).is_err()
    );
    let mut other_policy = cp_policy();
    other_policy.max_work_bytes -= 1;
    assert!(RecoveryCoordinator::restore(&h.case, other_policy, &encoded, MAX_BYTES).is_err());
    let original: Value = serde_json::from_slice(&encoded)?;
    for (ptr, val, reason) in [
        ("/version", json!(999), "version"),
        ("/frontier", json!([0, 0]), "frontier"),
        ("/work_bytes", json!(513), "work_bytes"),
    ] {
        assert_invalid(&h.case, &original, &[(ptr, val)], reason)?;
    }
    Ok(())
}

#[test]
fn checkpoint_rejects_literal_secret_tasks_and_proposal_associations() -> TestResult {
    let mut case = Case::new();
    let input = node(&mut case, b"input")?;
    let lit = || OperandRef::from(b"secret".to_vec());
    let sel = || OperandRef::SelectedInputRange {
        offset: 0,
        length: 1,
    };
    let recipes = [
        recipe(Operation::XorRepeat {
            key: b"secret".to_vec(),
            offset: 0,
        }),
        recipe(sha256_xor(lit(), CounterWidth::OneByte)),
        recipe(Operation::AesGcmDecrypt {
            key: lit(),
            nonce: sel(),
            associated_data: sel(),
            tag_layout: AesGcmTagLayout::Appended,
        }),
        recipe(Operation::ScryptDerive {
            salt: lit(),
            log_n: 1,
            r: 1,
            p: 1,
            output_length: 1,
        }),
        Recipe {
            steps: Vec::new(),
            constraints: vec![Constraint::AesGcm {
                key: lit(),
                nonce: sel(),
                associated_data: sel(),
            }],
        },
    ];
    for rec in recipes {
        let mut cand = RecoveryCoordinator::new(cp_policy());
        queued_id(cand.enqueue(&case, input, T::Transform(rec.clone()))?)?;
        assert!(capture(&cand, &case).is_err(), "literal candidate accepted");
        let mut assoc = RecoveryCoordinator::new(cp_policy());
        assoc.admit_transform_proposal_association(input, &rec)?;
        let mut dest = b"existing".to_vec();
        assert!(
            assoc.write_checkpoint(&case, &mut dest, MAX_BYTES).is_err(),
            "literal association accepted"
        );
        assert_eq!(dest, b"existing");
    }
    Ok(())
}

#[test]
fn checkpoint_restores_automatic_transforms_and_reference_operands() -> TestResult {
    let mut h = cp_harness();
    let input = h.node(b"input")?;
    let sel = OperandRef::SelectedInputRange {
        offset: 0,
        length: 1,
    };
    let ops = l2_workbench::recovery::proposals::transform_proposal_operations()
        .chain(std::iter::once(sha256_xor(sel, CounterWidth::OneByte)));
    for op in ops {
        let rec = recipe(op);
        h.q(input, T::Transform(rec.clone()))?;
        h.coord.admit_transform_proposal_association(input, &rec)?;
    }
    let encoded = capture(&h.coord, &h.case)?;
    let mut resumed = restore(&h.case.try_clone()?, &encoded)?;
    assert_eq!(resumed.candidate_count(), h.count());
    assert_eq!(
        resumed.transform_proposal_associations_charged(),
        h.coord.transform_proposal_associations_charged()
    );
    while let Some(id) = h.pop()? {
        assert_eq!(resumed.pop_next()?, Some(id));
        assert_eq!(resumed.candidate(id), h.coord.candidate(id));
    }
    assert_eq!(resumed.pop_next()?, None);
    Ok(())
}

#[test]
fn restore_rejects_invalid_candidate_references_and_duplicate_identities() -> TestResult {
    let (h, input, encoded) = single_queued()?;
    let original: Value = serde_json::from_slice(&encoded)?;
    for (ptr, val, reason) in [
        ("/frontier", json!([]), "missing FIFO entry"),
        ("/frontier", json!([7]), "unknown FIFO entry"),
        (
            "/candidates/0/inputs/0/origin_node_ids",
            json!([input, input]),
            "repeated origin",
        ),
        (
            "/candidates/0/inputs/0/origin_node_ids",
            json!([999]),
            "unknown origin",
        ),
        (
            "/candidates/0/inputs/0/blob_id",
            json!("sha256:wrong"),
            "wrong blob",
        ),
        ("/candidates/0/parent_ids", json!([42]), "unknown parent"),
        (
            "/candidates/0/task",
            json!({"task":"embedded_discovery","unknown_rule":true}),
            "unknown task field",
        ),
        (
            "/candidates/0/pending_origin_node_ids",
            json!([input]),
            "pending queued candidate",
        ),
        (
            "/candidates/0/task",
            json!({"task":"transform","operation":{"steps":[{"kind":"xor_repeat","key":[115,101,99,114,101,116],"offset":0}],"constraints":[]}}),
            "injected XOR key",
        ),
    ] {
        assert_invalid(&h.case, &original, &[(ptr, val)], reason)?;
    }
    assert_invalid(
        &h.case,
        &original,
        &[
            (
                "/candidates/0/state",
                json!({"Running": "EmbeddedDiscovery"}),
            ),
            ("/frontier", json!([])),
        ],
        "running candidate",
    )?;
    let mut dup = original;
    let cand = dup
        .pointer("/candidates/0")
        .ok_or("missing candidate")?
        .clone();
    dup.get_mut("candidates")
        .and_then(Value::as_array_mut)
        .ok_or("missing candidates")?
        .push(cand);
    *dup.pointer_mut("/frontier").ok_or("missing frontier")? = json!([0, 1]);
    assert!(
        restore(&h.case, &serde_json::to_vec(&dup)?).is_err(),
        "duplicate candidate identity"
    );
    Ok(())
}

#[test]
fn restore_rejects_invalid_parent_links_and_result_evidence() -> TestResult {
    let mut h = cp_harness();
    let (parent, child_in) =
        h.finished_parent_task(b"input", b"receipt", b"child", T::EmbeddedDiscovery)?;
    h.q_derived(parent, &[child_in], T::StructuralValidation)?;
    let original: Value = serde_json::from_slice(&capture(&h.coord, &h.case)?)?;
    for (ptr, val, reason) in [
        (
            "/candidates/0/state/Finished/result",
            json!({"Derived":{"evidence_node_id":999}}),
            "unknown result node",
        ),
        (
            "/candidates/0/state/Finished/stage",
            json!("RecordDiscovery"),
            "wrong terminal stage",
        ),
        ("/candidates/1/depth", json!(5), "invalid parent depth"),
        (
            "/candidates/1/parent_ids",
            json!([0, 0]),
            "duplicate parent",
        ),
    ] {
        assert_invalid(&h.case, &original, &[(ptr, val)], reason)?;
    }
    Ok(())
}

#[test]
fn checkpoint_restores_with_case_snapshot_roundtrip() -> TestResult {
    let (h, _, checkpoint) = single_queued()?;
    let max_bytes = u64::try_from(MAX_BYTES)?;
    let limits = CaseSnapshotLimits::new(max_bytes, max_bytes);
    let (mut graph, mut blobs) = (Vec::new(), Vec::new());
    h.case.write_snapshot(&mut graph, &mut blobs, limits)?;
    let (restored_case, _) = Case::from_snapshot(graph.as_slice(), blobs.as_slice(), limits)?;
    let mut restored = restore(&restored_case, &checkpoint)?;
    assert_eq!(
        restored.pop_next()?.map(RecoveryCandidateId::index),
        Some(0)
    );
    Ok(())
}

#[test]
fn checkpoint_rejects_secret_recipe_in_completed_ancestor() -> TestResult {
    let mut h = cp_harness();
    let (parent, child) = h.finished_parent_task(
        b"input",
        b"receipt",
        b"child",
        xor_task(b"ancestor-secret".to_vec(), 0),
    )?;
    h.q_derived(parent, &[child], T::EmbeddedDiscovery)?;
    assert!(capture(&h.coord, &h.case).is_err());
    Ok(())
}

#[test]
fn restore_rejects_invalid_proposal_associations_and_collection_limits() -> TestResult {
    let mut h = cp_harness();
    let input = h.node(b"input")?;
    h.q(input, T::EmbeddedDiscovery)?;
    let hex = recipe(Operation::HexDecode {});
    h.coord.admit_transform_proposal_association(input, &hex)?;
    let encoded = capture(&h.coord, &h.case)?;
    let saved = String::from_utf8(encoded.clone())?;

    let unknown_report = saved.replacen(
        &format!("\"report_node_id\":{input}"),
        "\"report_node_id\":999",
        1,
    );
    assert!(
        restore(&h.case, unknown_report.as_bytes()).is_err(),
        "unknown report node"
    );

    let assoc = saved
        .split_once("\"associations\":[")
        .ok_or("missing associations")?
        .1
        .strip_suffix("]}")
        .ok_or("missing association end")?;
    let duplicated = saved.replacen(
        &format!("\"associations\":[{assoc}]"),
        &format!("\"associations\":[{assoc},{assoc}]"),
        1,
    );
    assert!(
        restore(&h.case, duplicated.as_bytes()).is_err(),
        "duplicate association"
    );

    let original: Value = serde_json::from_slice(&encoded)?;
    assert_invalid(
        &h.case,
        &original,
        &[(
            "/candidates/0/inputs/0/origin_node_ids",
            json!(vec![input; cp_policy().max_origins_per_candidate + 1]),
        )],
        "too many origins",
    )?;
    let safe_id = serde_json::to_string(&T::Transform(hex))?;
    let secret_id = serde_json::to_string(&xor_task(vec![1, 2, 3], 0))?;
    let injected = saved.replacen(
        &format!("\"identity\":{safe_id}"),
        &format!("\"identity\":{secret_id}"),
        1,
    );
    assert_ne!(injected, saved);
    assert!(
        matches!(
            restore(&h.case, injected.as_bytes()),
            Err(Er::CheckpointSecret)
        ),
        "injected proposal key"
    );
    Ok(())
}

#[test]
fn checkpoint_stream_handles_partial_writes_and_destination_failure() -> TestResult {
    struct FragmentedWriter {
        bytes: Vec<u8>,
        remaining: Option<usize>,
    }
    impl std::io::Write for FragmentedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.remaining == Some(0) {
                return Err(std::io::Error::other("destination failed"));
            }
            let count = bytes.len().min(3).min(self.remaining.unwrap_or(usize::MAX));
            let part = bytes
                .get(..count)
                .ok_or_else(|| std::io::Error::other("invalid fragment"))?;
            self.bytes.extend_from_slice(part);
            if let Some(remaining) = &mut self.remaining {
                *remaining -= count;
            }
            Ok(count)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (h, _, expected) = single_queued()?;
    let mut fragments = FragmentedWriter {
        bytes: Vec::new(),
        remaining: None,
    };
    assert_eq!(
        h.coord
            .write_checkpoint(&h.case, &mut fragments, expected.len())?,
        expected.len()
    );
    assert_eq!(fragments.bytes, expected);
    let mut failing = FragmentedWriter {
        bytes: Vec::new(),
        remaining: Some(17),
    };
    assert_eq!(
        h.coord.write_checkpoint(&h.case, &mut failing, MAX_BYTES),
        Err(Er::CheckpointWrite)
    );
    assert_eq!(failing.bytes.len(), 17);
    Ok(())
}
