use super::helpers::{MAX_BYTES, capture, cp_harness, cp_policy, restore, single_queued};
use crate::recovery::{TestResult, queued_id, recipe, sha256_xor, xor_task};
use l2_workbench::{
    derivation::{CounterWidth, OperandRef, Operation},
    evidence::{Case, CaseSnapshotLimits},
    recovery::{
        BudgetCheck, ContextRegistration, EnqueueOutcome as Eo, RecoveryCandidate,
        RecoveryCandidateId, RecoveryCandidateState as St, RecoveryCoordinator,
        RecoveryError as Er, RecoveryResource, RecoveryResult as RRes, RecoveryTask as T,
        TransformProposalAssociationOutcome as Assoc,
    },
};

#[test]
fn checkpoint_binds_paged_relationships_past_legacy_slots() -> TestResult {
    use l2_workbench::evidence::{DiskGraph, Edge, EvidenceStatus, MAX_EDGES};

    let (mut h, input, legacy) = single_queued()?;
    h.case.enable_paged_relationships();
    // The backing policy cannot change an already representable checkpoint
    assert_eq!(capture(&h.coord, &h.case)?, legacy);
    let saved: serde_json::Value = serde_json::from_slice(&legacy)?;
    assert_eq!(
        saved.get("case_sha256"),
        Some(&serde_json::json!(l2_workbench::sha256(&h.case.to_json()?)))
    );
    let receipt = h.node(b"receipt")?;
    let edge = Edge {
        from: input,
        to: receipt,
        relation: "supports".into(),
        status: EvidenceStatus::Observed,
        reason: "retained occurrence".into(),
    };
    for _ in 0..MAX_EDGES {
        h.case.add_edge(edge.clone())?;
    }
    let mut altered = h.case.try_clone()?;
    h.case.add_edge(edge.clone())?;
    altered.add_edge(Edge {
        reason: "different final observation".into(),
        ..edge
    })?;
    assert!(h.case.to_json().is_err());
    let checkpoint = capture(&h.coord, &h.case)?;
    let root = tempfile::tempdir()?;
    let mut graph = DiskGraph::create(&root.path().join("checkpoint.sqlite"))?;
    graph.transaction(|batch| batch.append_case(&h.case))?;
    let replay = graph.restore_case_with_paged_relationships(None)?;
    let coordinator = restore(&replay, &checkpoint)?;
    assert_eq!(capture(&coordinator, &replay)?, checkpoint);
    // Equal counts and an identical legacy-sized prefix cannot conceal a changed tail
    assert_eq!(altered.edge_count(), replay.edge_count());
    assert!(matches!(
        restore(&altered, &checkpoint),
        Err(Er::InvalidCheckpoint)
    ));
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
