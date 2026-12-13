use l2_workbench::{
    derivation::{
        Constraint, CounterByteOrder, CounterWidth, DerivationError, DerivationLimits, OperandRef,
        Operation, Recipe, SeedCounterOrder,
    },
    evidence::{Case, Edge, EvidenceStatus, SourceRange},
    protocol::{
        ByteField, ByteOrder, FramingKind, IntegerField, RecordCount, RecordLengthMeaning,
        RecordSchema,
    },
    recovery::{
        BudgetCheck, ContextRegistration, EnqueueOutcome, RecoveryCandidate, RecoveryCandidateId,
        RecoveryCandidateState, RecoveryCoordinator, RecoveryError, RecoveryResource,
        RecoveryResourcePolicy, RecoveryResult, RecoveryStage, RecoveryTask,
    },
};
use std::error::Error;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const fn policy() -> RecoveryResourcePolicy {
    RecoveryResourcePolicy {
        max_candidates: 16,
        max_frontier: 16,
        max_inputs_per_candidate: 8,
        max_origins_per_candidate: 16,
        max_input_bytes_per_item: 32,
        max_total_input_bytes_per_candidate: 128,
        max_depth: 4,
        max_output_bytes: 32,
        max_work_bytes: 128,
        max_candidate_task_identity_bytes: 16 * 1024 * 1024,
        max_transform_proposal_identity_bytes: 16 * 1024 * 1024,
        max_transform_proposal_associations: 64,
        max_parent_links: 256,
        max_lineage_work: 4096,
        max_context_aliases: 4096,
        max_pending_origin_links: 4096,
    }
}

const fn exhausted(
    resource: RecoveryResource,
    limit: usize,
    used: usize,
    requested: usize,
) -> EnqueueOutcome {
    EnqueueOutcome::ResourceExhausted {
        resource,
        limit,
        used,
        requested,
    }
}

fn node(case: &mut Case, bytes: &[u8]) -> TestResult<u64> {
    Ok(case.add_bytes_node("recovery_input", bytes, Vec::new(), serde_json::json!({}))?)
}

fn mapped_duplicate_nodes(case: &mut Case) -> TestResult<(u64, u64)> {
    let backing = b"same bytes|same bytes";
    let source = case.add_source(
        "mapped.bin",
        "file",
        u64::try_from(backing.len())?,
        &l2_workbench::sha256(backing),
        None,
    )?;
    let add = |case: &mut Case, offset| -> TestResult<u64> {
        let range = SourceRange {
            source: source.clone(),
            packet: None,
            offset,
            length: 10,
        };
        Ok(case.add_bytes_node(
            "mapped_input",
            b"same bytes",
            vec![range],
            serde_json::json!({}),
        )?)
    };
    Ok((add(case, 0)?, add(case, 11)?))
}

const fn sha256_xor(seed: OperandRef) -> Operation {
    Operation::Sha256CounterXor {
        seed,
        initial_counter: 0,
        counter_width: CounterWidth::FourBytes,
        counter_byte_order: CounterByteOrder::BigEndian,
        seed_order: SeedCounterOrder::SeedThenCounter,
    }
}

fn queued_id(outcome: EnqueueOutcome) -> TestResult<RecoveryCandidateId> {
    match outcome {
        EnqueueOutcome::Queued(id) => Ok(id),
        other => Err(std::io::Error::other(format!("unexpected enqueue result: {other:?}")).into()),
    }
}

fn transform(operation: Operation) -> RecoveryTask {
    RecoveryTask::Transform(Recipe {
        steps: vec![operation],
        constraints: Vec::new(),
    })
}

fn rev() -> RecoveryTask {
    transform(Operation::Reverse {})
}

fn xor_task(key: Vec<u8>, offset: usize) -> RecoveryTask {
    transform(Operation::XorRepeat { key, offset })
}

fn edge(case: &mut Case, from: u64, to: u64, rel: &str, status: EvidenceStatus) -> TestResult {
    case.add_edge(Edge {
        from,
        to,
        relation: rel.to_owned(),
        status,
        reason: "The recovery result is linked to its supporting input node".to_owned(),
    })?;
    Ok(())
}

fn link(case: &mut Case, from: u64, to: u64, status: EvidenceStatus) -> TestResult {
    edge(case, from, to, "recovery_result", status)
}

fn derived_link(case: &mut Case, output: u64, parent: u64) -> TestResult {
    edge(
        case,
        output,
        parent,
        "derived_from",
        EvidenceStatus::Observed,
    )
}

fn validation_link(case: &mut Case, val: u64, input: u64, validated: u64) -> TestResult {
    link(case, val, input, EvidenceStatus::ConstraintSatisfied)?;
    edge(
        case,
        validated,
        val,
        "validated_range",
        EvidenceStatus::Observed,
    )
}

const fn record_schema(sequence_offset: usize) -> RecordSchema {
    RecordSchema {
        records_offset: 0,
        count: RecordCount::UntilEnd,
        identifier: ByteField {
            offset: 0,
            width: 1,
        },
        sequence: IntegerField {
            offset: sequence_offset,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        },
        length: IntegerField {
            offset: 2,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        },
        data_offset: 3,
        length_meaning: RecordLengthMeaning::PayloadBytes,
        sequence_base: 0,
        terminal_sequence: None,
    }
}

struct Harness {
    case: Case,
    coord: RecoveryCoordinator,
}

impl Harness {
    fn new() -> Self {
        Self::with_resources(policy())
    }

    fn with_resources(resources: RecoveryResourcePolicy) -> Self {
        Self {
            case: Case::new(),
            coord: RecoveryCoordinator::new(resources),
        }
    }

    fn with_policy(configure: impl FnOnce(&mut RecoveryResourcePolicy)) -> Self {
        let mut resources = policy();
        configure(&mut resources);
        Self::with_resources(resources)
    }

    fn node(&mut self, bytes: &[u8]) -> TestResult<u64> {
        node(&mut self.case, bytes)
    }

    fn link(&mut self, from: u64, to: u64, status: EvidenceStatus) -> TestResult {
        link(&mut self.case, from, to, status)
    }

    fn derived_link(&mut self, out: u64, parent: u64) -> TestResult {
        derived_link(&mut self.case, out, parent)
    }

    fn val_link(&mut self, val: u64, input: u64, validated: u64) -> TestResult {
        validation_link(&mut self.case, val, input, validated)
    }

    fn enqueue(
        &mut self,
        node_id: u64,
        task: RecoveryTask,
    ) -> Result<EnqueueOutcome, RecoveryError> {
        self.coord.enqueue(&self.case, node_id, task)
    }

    fn enqueue_nodes(
        &mut self,
        ids: &[u64],
        task: RecoveryTask,
    ) -> Result<EnqueueOutcome, RecoveryError> {
        self.coord.enqueue_nodes(&self.case, ids, task)
    }

    fn enqueue_derived(
        &mut self,
        parent: RecoveryCandidateId,
        children: &[u64],
        task: RecoveryTask,
    ) -> Result<EnqueueOutcome, RecoveryError> {
        self.coord
            .enqueue_derived(parent, &self.case, children, task)
    }

    fn enqueue_many(
        &mut self,
        pairs: &[(RecoveryCandidateId, u64)],
        task: RecoveryTask,
    ) -> Result<EnqueueOutcome, RecoveryError> {
        self.coord.enqueue_derived_many(&self.case, pairs, task)
    }

    fn enqueue_validated(
        &mut self,
        parent: RecoveryCandidateId,
        children: &[u64],
        task: RecoveryTask,
    ) -> Result<EnqueueOutcome, RecoveryError> {
        self.coord
            .enqueue_validated(parent, &self.case, children, task)
    }

    fn queue(&mut self, node_id: u64, task: RecoveryTask) -> TestResult<RecoveryCandidateId> {
        queued_id(self.enqueue(node_id, task)?)
    }

    fn queue_nodes(&mut self, ids: &[u64], task: RecoveryTask) -> TestResult<RecoveryCandidateId> {
        queued_id(self.enqueue_nodes(ids, task)?)
    }

    fn queue_derived(
        &mut self,
        parent: RecoveryCandidateId,
        children: &[u64],
        task: RecoveryTask,
    ) -> TestResult<RecoveryCandidateId> {
        queued_id(self.enqueue_derived(parent, children, task)?)
    }

    fn queue_many(
        &mut self,
        pairs: &[(RecoveryCandidateId, u64)],
        task: RecoveryTask,
    ) -> TestResult<RecoveryCandidateId> {
        queued_id(self.enqueue_many(pairs, task)?)
    }

    fn queue_validated(
        &mut self,
        parent: RecoveryCandidateId,
        children: &[u64],
        task: RecoveryTask,
    ) -> TestResult<RecoveryCandidateId> {
        queued_id(self.enqueue_validated(parent, children, task)?)
    }

    fn pop(&mut self) -> Result<Option<RecoveryCandidateId>, RecoveryError> {
        self.coord.pop_next()
    }

    fn finish(
        &mut self,
        id: RecoveryCandidateId,
        res: RecoveryResult,
    ) -> Result<(), RecoveryError> {
        self.coord.finish(&self.case, id, res)
    }

    fn refresh(&mut self, id: RecoveryCandidateId) -> Result<ContextRegistration, RecoveryError> {
        self.coord.refresh_context(&self.case, id)
    }

    fn pop_and_finish(&mut self, id: RecoveryCandidateId, res: RecoveryResult) -> TestResult {
        assert_eq!(self.pop(), Ok(Some(id)));
        self.finish(id, res)?;
        Ok(())
    }

    fn finish_derived(&mut self, id: RecoveryCandidateId, evidence_node_id: u64) -> TestResult {
        self.pop_and_finish(id, RecoveryResult::Derived { evidence_node_id })
    }

    fn finish_val(&mut self, id: RecoveryCandidateId, node_id: u64) -> TestResult {
        self.pop_and_finish(id, RecoveryResult::ObservedValidation { node_id })
    }

    fn finished_parent(
        &mut self,
        input: &[u8],
        receipt: &[u8],
        child: &[u8],
    ) -> TestResult<(RecoveryCandidateId, u64)> {
        self.finished_parent_task(input, receipt, child, RecoveryTask::RecursiveExpansion)
    }

    fn finished_parent_task(
        &mut self,
        input: &[u8],
        receipt: &[u8],
        child: &[u8],
        task: RecoveryTask,
    ) -> TestResult<(RecoveryCandidateId, u64)> {
        let in_id = self.node(input)?;
        let rec_id = self.node(receipt)?;
        let ch_id = self.node(child)?;
        self.derived_link(rec_id, in_id)?;
        self.derived_link(ch_id, rec_id)?;
        let parent = self.queue(in_id, task)?;
        self.finish_derived(parent, rec_id)?;
        Ok((parent, ch_id))
    }

    fn finished_val_root(&mut self, input: u64, val: u64) -> TestResult<RecoveryCandidateId> {
        let id = self.queue(input, RecoveryTask::StructuralValidation)?;
        self.finish_val(id, val)?;
        Ok(id)
    }

    fn candidate(&self, id: RecoveryCandidateId) -> TestResult<&RecoveryCandidate> {
        self.coord
            .candidate(id)
            .ok_or_else(|| "candidate should exist".into())
    }

    fn origins(&self, id: RecoveryCandidateId) -> TestResult<Vec<Vec<u64>>> {
        Ok(self
            .candidate(id)?
            .inputs()
            .iter()
            .map(|i| i.origin_node_ids().to_vec())
            .collect())
    }

    fn depth(&self, id: RecoveryCandidateId) -> Option<usize> {
        self.coord.candidate(id).map(RecoveryCandidate::depth)
    }

    fn state(&self, id: RecoveryCandidateId) -> Option<&RecoveryCandidateState> {
        self.coord.candidate(id).map(RecoveryCandidate::state)
    }

    const fn count(&self) -> usize {
        self.coord.candidate_count()
    }
}

fn two_parent_fixture(
    resources: RecoveryResourcePolicy,
    first_child: &[u8],
    second_child: &[u8],
) -> TestResult<(Harness, [(RecoveryCandidateId, u64); 2])> {
    let mut h = Harness::with_resources(resources);
    let first = h.finished_parent(b"1", b"r1", first_child)?;
    let second = h.finished_parent(b"2", b"r2", second_child)?;
    Ok((h, [first, second]))
}

fn assert_batch_budget(
    resources: RecoveryResourcePolicy,
    first_child: &[u8],
    second_child: &[u8],
    expected: EnqueueOutcome,
) -> TestResult {
    let (mut h, [first, second]) = two_parent_fixture(resources, first_child, second_child)?;
    let count_before = h.count();
    assert_eq!(
        h.enqueue_many(&[first, second], RecoveryTask::RecordDiscovery),
        Ok(expected)
    );
    assert_eq!(h.count(), count_before);
    assert_eq!(h.pop(), Ok(None));
    Ok(())
}

#[test]
fn fifo_preserves_task_order_and_stable_ids() -> TestResult {
    let mut h = Harness::new();
    let origin = h.node(b"source")?;
    let tasks = [
        (rev(), RecoveryStage::Transform),
        (
            RecoveryTask::TransformDiscovery,
            RecoveryStage::TransformDiscovery,
        ),
        (
            RecoveryTask::FramingDiscovery,
            RecoveryStage::FramingDiscovery,
        ),
        (
            RecoveryTask::MaterializeFraming(FramingKind::FixedSize { bytes: 2 }),
            RecoveryStage::MaterializeFraming,
        ),
        (
            RecoveryTask::RecordDiscovery,
            RecoveryStage::RecordDiscovery,
        ),
        (
            RecoveryTask::RelationalTransformDiscovery,
            RecoveryStage::TransformDiscovery,
        ),
        (
            RecoveryTask::AssembleRecords(record_schema(1)),
            RecoveryStage::AssembleRecords,
        ),
        (
            RecoveryTask::EmbeddedDiscovery,
            RecoveryStage::EmbeddedDiscovery,
        ),
        (
            RecoveryTask::StructuralValidation,
            RecoveryStage::StructuralValidation,
        ),
        (
            RecoveryTask::RecursiveExpansion,
            RecoveryStage::RecursiveExpansion,
        ),
    ];
    let mut ids = Vec::with_capacity(tasks.len());
    for (task, _) in &tasks {
        ids.push(h.queue(origin, task.clone())?);
    }
    assert_eq!(ids.first().map(|id| id.index()), Some(0));
    for ((_, stage), id) in tasks.into_iter().zip(ids) {
        assert_eq!(h.pop(), Ok(Some(id)));
        assert_eq!(h.state(id), Some(&RecoveryCandidateState::Running(stage)));
    }
    assert_eq!(h.pop(), Ok(None));
    Ok(())
}

#[test]
fn relational_discovery_can_finish_with_derived_evidence_without_widening_other_tasks() -> TestResult
{
    for (task, allowed) in [
        (RecoveryTask::RelationalTransformDiscovery, true),
        (RecoveryTask::RelationalTransformDiscoveryIncremental, true),
        (RecoveryTask::TransformDiscovery, false),
    ] {
        let mut h = Harness::new();
        let origin = h.node(b"source")?;
        let receipt = h.node(b"report")?;
        h.derived_link(receipt, origin)?;
        let id = h.queue(origin, task)?;
        assert_eq!(h.pop(), Ok(Some(id)));
        let res = h.finish(
            id,
            RecoveryResult::Derived {
                evidence_node_id: receipt,
            },
        );
        assert_eq!(res.is_ok(), allowed);
    }
    Ok(())
}

#[test]
fn duplicate_merges_origins_and_reuses_case_storage() -> TestResult {
    let mut h = Harness::new();
    let first = h.node(b"same bytes")?;
    let second = h.node(b"same bytes")?;
    let id = h.queue(first, rev())?;
    assert_eq!(h.enqueue(second, rev())?, EnqueueOutcome::Merged(id));
    assert_eq!(h.origins(id)?, vec![vec![first, second]]);

    let expected = h
        .case
        .blobs()
        .first()
        .ok_or("retained test blob should exist")?;
    let actual = h.coord.input_blob(&h.case, id)?;
    assert!(std::ptr::eq(actual, expected));
    Ok(())
}

#[test]
fn coordinator_rejects_different_cases_on_lookup_merge_and_finish() -> TestResult {
    let mut h = Harness::new();
    let origin = h.node(b"retained input")?;
    let id = h.queue(origin, rev())?;

    let mut shifted = Case::new();
    shifted.add_blob(b"unreferenced first blob")?;
    assert_eq!(node(&mut shifted, b"retained input")?, origin);
    let _extra = node(&mut shifted, b"additional blob")?;
    assert_eq!(
        h.coord.input_blob(&shifted, id),
        Err(RecoveryError::DifferentCase)
    );
    let clone = h.case.try_clone()?;
    assert_eq!(
        h.coord.input_blob(&clone, id),
        Err(RecoveryError::DifferentCase)
    );

    let mut done = Harness::new();
    let done_input = done.node(b"same input")?;
    let done_out = done.node(b"derived output")?;
    done.derived_link(done_out, done_input)?;
    let done_id = done.queue(done_input, rev())?;
    done.finish_derived(done_id, done_out)?;
    let mut other = Case::new();
    let other_in = node(&mut other, b"same input")?;
    let _unrelated = node(&mut other, b"unrelated node two")?;
    assert_eq!(other_in, done_input);
    assert_eq!(
        done.coord.enqueue(&other, other_in, rev()),
        Err(RecoveryError::DifferentCase)
    );
    assert_eq!(done.count(), 1);
    assert!(matches!(
        done.state(done_id),
        Some(RecoveryCandidateState::Finished { .. })
    ));

    let mut val = Harness::new();
    let val_in = val.node(b"same retained input")?;
    let val_res = val.node(b"result")?;
    val.link(val_res, val_in, EvidenceStatus::ConstraintSatisfied)?;
    let mut alt = Case::new();
    let alt_in = node(&mut alt, b"same retained input")?;
    let alt_res = node(&mut alt, b"result")?;
    edge(
        &mut alt,
        alt_in,
        alt_res,
        "unrelated",
        EvidenceStatus::ConstraintSatisfied,
    )?;
    let val_cand = val.queue(val_in, RecoveryTask::StructuralValidation)?;
    assert_eq!(val.pop(), Ok(Some(val_cand)));
    assert_eq!(
        val.coord.finish(
            &alt,
            val_cand,
            RecoveryResult::ObservedValidation { node_id: alt_res }
        ),
        Err(RecoveryError::DifferentCase)
    );
    Ok(())
}

#[test]
fn edge_index_keeps_preexisting_link_after_transaction_rollback() -> TestResult {
    let mut h = Harness::new();
    let origin = h.node(b"input")?;
    let result = h.node(b"validated result")?;
    h.link(result, origin, EvidenceStatus::ConstraintSatisfied)?;
    let rollback: TestResult = h.case.transaction(|case| {
        link(case, result, origin, EvidenceStatus::ConstraintSatisfied)?;
        Err("rollback duplicate relation".into())
    });
    assert!(rollback.is_err());
    let id = h.queue(origin, RecoveryTask::StructuralValidation)?;
    h.finish_val(id, result)
}

#[test]
fn candidate_task_identity_bytes_use_exact_budget_and_reject_atomically() -> TestResult {
    let task = xor_task(vec![0xa5; 256], 0);
    let task_bytes = serde_json::to_vec(&task)?.len();
    let mut h = Harness::with_policy(|r| r.max_candidate_task_identity_bytes = task_bytes);
    let first = h.node(b"first")?;
    let second = h.node(b"second")?;
    assert!(matches!(
        h.enqueue(first, task.clone())?,
        EnqueueOutcome::Queued(_)
    ));
    assert_eq!(h.coord.candidate_task_identity_bytes_charged(), task_bytes);
    assert_eq!(h.coord.remaining_candidate_task_identity_bytes(), 0);
    let expected = exhausted(
        RecoveryResource::CandidateTaskIdentityBytes,
        task_bytes,
        task_bytes,
        task_bytes,
    );
    assert_eq!(h.enqueue(second, task)?, expected);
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
            RecoveryTask::Transform(Recipe {
                steps: vec![Operation::Reverse {}; lim.max_steps + 1],
                constraints: Vec::new(),
            }),
            DerivationError::TooManySteps {
                count: lim.max_steps + 1,
                limit: lim.max_steps,
            },
        ),
        (
            RecoveryTask::Transform(Recipe {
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
        assert_eq!(
            h.enqueue(first, task),
            Err(RecoveryError::InvalidTaskIdentity(err))
        );
        assert_eq!(h.count(), 0);
    }
    let mut other = Case::new();
    let second = node(&mut other, b"second")?;
    assert!(matches!(
        h.coord.enqueue(&other, second, rev())?,
        EnqueueOutcome::Queued(_)
    ));
    Ok(())
}

#[test]
fn distinct_task_identities_stay_separate() -> TestResult {
    let recipe = |steps, constraints| RecoveryTask::Transform(Recipe { steps, constraints });
    let groups: Vec<Vec<RecoveryTask>> = vec![
        vec![
            rev(),
            transform(Operation::HexDecode {}),
            RecoveryTask::RecordDiscovery,
        ],
        vec![
            RecoveryTask::RelationalTransformDiscovery,
            RecoveryTask::RelationalTransformDiscoveryIncremental,
        ],
        vec![
            recipe(
                vec![Operation::Reverse {}],
                vec![Constraint::Length { bytes: 2 }],
            ),
            recipe(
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
            recipe(
                vec![Operation::RotateBits { count: 1 }, Operation::Reverse {}],
                Vec::new(),
            ),
            recipe(
                vec![Operation::Reverse {}, Operation::RotateBits { count: 1 }],
                Vec::new(),
            ),
        ],
        vec![
            recipe(
                vec![Operation::Reverse {}],
                vec![Constraint::Length { bytes: 10 }, Constraint::Utf8 {}],
            ),
            recipe(
                vec![Operation::Reverse {}],
                vec![Constraint::Utf8 {}, Constraint::Length { bytes: 10 }],
            ),
        ],
        vec![xor_task(Vec::new(), 0), xor_task(Vec::new(), 1)],
        vec![
            RecoveryTask::MaterializeFraming(FramingKind::FixedSize { bytes: 2 }),
            RecoveryTask::MaterializeFraming(FramingKind::FixedSize { bytes: 3 }),
        ],
        vec![
            RecoveryTask::AssembleRecords(record_schema(1)),
            RecoveryTask::AssembleRecords(record_schema(2)),
        ],
    ];
    for tasks in groups {
        let mut h = Harness::new();
        let origin = h.node(b"same bytes")?;
        let mut ids = Vec::with_capacity(tasks.len());
        for task in tasks {
            ids.push(h.queue(origin, task)?);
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
        let first = h.queue(origin, first_task.clone())?;
        assert_eq!(
            h.enqueue(origin, alias_task)?,
            EnqueueOutcome::Merged(first)
        );
        assert_eq!(h.count(), 1);
        assert_eq!(h.candidate(first)?.task(), &first_task);
    }

    let mut h = Harness::new();
    let origin = h.node(b"same bytes")?;
    let first = h.queue(origin, xor_task(vec![1, 2], 0))?;
    for equiv in [xor_task(vec![1, 2, 1, 2], 0), xor_task(vec![1, 2, 1, 2], 2)] {
        assert_eq!(h.enqueue(origin, equiv)?, EnqueueOutcome::Merged(first));
    }
    let rotated = h.queue(origin, xor_task(vec![1, 2, 3], 1))?;
    assert_eq!(
        h.enqueue(origin, xor_task(vec![2, 3, 1], 0))?,
        EnqueueOutcome::Merged(rotated)
    );
    let shifted = h.queue(origin, xor_task(vec![1, 2], 1))?;
    let longer = h.queue(origin, xor_task(vec![1, 2, 1], 0))?;
    assert_ne!(first, shifted);
    assert_ne!(first, longer);
    assert_eq!(h.count(), 4);
    assert_eq!(h.candidate(first)?.task(), &xor_task(vec![1, 2], 0));

    let mut cycle = Harness::new();
    let (root, child) = cycle.finished_parent_task(
        b"same bytes",
        b"receipt",
        b"same bytes",
        xor_task(vec![1, 2], 0),
    )?;
    assert_eq!(
        cycle.enqueue_derived(root, &[child], xor_task(vec![1, 2, 1, 2], 0))?,
        EnqueueOutcome::CycleSkipped { candidate_id: root }
    );
    assert_eq!(cycle.count(), 1);
    Ok(())
}

#[test]
fn mapped_origins_and_operand_context_isolation() -> TestResult {
    let mut case = Case::new();
    let (first, second) = mapped_duplicate_nodes(&mut case)?;
    let selected = OperandRef::SelectedInputRange {
        offset: 0,
        length: 4,
    };
    let separate_tasks = [
        RecoveryTask::MaterializeFraming(FramingKind::FixedSize { bytes: 2 }),
        RecoveryTask::AssembleRecords(record_schema(1)),
        transform(sha256_xor(selected.clone())),
        RecoveryTask::Transform(Recipe {
            steps: vec![Operation::Reverse {}],
            constraints: vec![Constraint::AesGcm {
                key: selected,
                nonce: vec![0; 12].into(),
                associated_data: Vec::new().into(),
            }],
        }),
    ];
    for task in separate_tasks {
        let mut coord = RecoveryCoordinator::new(policy());
        queued_id(coord.enqueue(&case, first, task.clone())?)?;
        assert!(matches!(
            coord.enqueue(&case, second, task)?,
            EnqueueOutcome::Queued(_)
        ));
        assert_eq!(coord.candidate_count(), 2);
    }

    let mut coord = RecoveryCoordinator::new(policy());
    for task in [
        transform(sha256_xor(b"seed".to_vec().into())),
        transform(sha256_xor(OperandRef::NodeRange {
            node_id: first,
            offset: 0,
            length: 4,
        })),
    ] {
        let id = queued_id(coord.enqueue(&case, first, task.clone())?)?;
        assert_eq!(
            coord.enqueue(&case, second, task)?,
            EnqueueOutcome::Merged(id)
        );
    }
    assert_eq!(coord.candidate_count(), 2);
    Ok(())
}

#[test]
fn batch_input_order_positions_merging_and_discovery_contexts() -> TestResult {
    let mut order = Harness::new();
    let first = order.node(b"first")?;
    let second = order.node(b"second")?;
    let ordered = order.queue_nodes(&[first, second], RecoveryTask::FramingDiscovery)?;
    let reversed = order.queue_nodes(&[second, first], RecoveryTask::FramingDiscovery)?;
    assert_ne!(ordered, reversed);
    assert_eq!(order.count(), 2);

    let mut batch = Harness::new();
    let m1 = batch.node(b"first message")?;
    let m1a = batch.node(b"first message")?;
    let m2 = batch.node(b"second message")?;
    let m2a = batch.node(b"second message")?;
    let rep = batch.queue_nodes(&[m1, m1a], RecoveryTask::RecordDiscovery)?;
    let [p0, p1] = batch.candidate(rep)?.inputs() else {
        return Err("expected two candidate inputs".into());
    };
    assert_eq!(p0.blob_id(), p1.blob_id());
    assert_eq!(batch.origins(rep)?, vec![vec![m1], vec![m1a]]);
    assert_eq!(batch.coord.input_blobs(&batch.case, rep)?.len(), 2);

    let emb = batch.queue_nodes(&[m1, m2], RecoveryTask::EmbeddedDiscovery)?;
    assert_eq!(
        batch.enqueue_nodes(&[m1a, m2a], RecoveryTask::EmbeddedDiscovery)?,
        EnqueueOutcome::Merged(emb)
    );
    assert_eq!(batch.origins(emb)?, vec![vec![m1, m1a], vec![m2, m2a]]);

    let mut disc = Harness::new();
    let s1 = disc.node(b"same sample")?;
    let s2 = disc.node(b"same sample")?;
    for task in [
        RecoveryTask::FramingDiscovery,
        RecoveryTask::RecordDiscovery,
        RecoveryTask::RelationalTransformDiscovery,
    ] {
        let id1 = disc.queue(s1, task.clone())?;
        let id2 = disc.queue(s2, task.clone())?;
        assert_ne!(id1, id2);
        assert_eq!(disc.enqueue(s1, task.clone())?, EnqueueOutcome::Merged(id1));
        assert_eq!(disc.enqueue(s2, task)?, EnqueueOutcome::Merged(id2));
    }
    let rev_id = disc.queue(s1, rev())?;
    assert_eq!(disc.enqueue(s2, rev())?, EnqueueOutcome::Merged(rev_id));
    assert_eq!(disc.count(), 7);
    Ok(())
}

#[test]
fn input_and_candidate_budgets_and_empty_or_blobless_inputs() -> TestResult {
    for (bytes, limit, task) in [
        (b"three".as_slice(), 2, RecoveryTask::EmbeddedDiscovery),
        (b"two".as_slice(), 1, RecoveryTask::RecordDiscovery),
    ] {
        let mut h = Harness::with_policy(|r| r.max_input_bytes_per_item = limit);
        let origin = h.node(bytes)?;
        assert_eq!(
            h.enqueue(origin, task),
            Ok(exhausted(
                RecoveryResource::InputBytesPerItem,
                limit,
                0,
                bytes.len()
            ))
        );
    }

    let mut cnt = Harness::with_policy(|r| r.max_inputs_per_candidate = 1);
    let c1 = cnt.node(b"first")?;
    let c2 = cnt.node(b"second")?;
    assert_eq!(
        cnt.enqueue_nodes(&[c1, c2], RecoveryTask::RecordDiscovery),
        Ok(exhausted(RecoveryResource::InputCount, 1, 0, 2))
    );

    let mut agg = Harness::with_policy(|r| {
        r.max_input_bytes_per_item = 8;
        r.max_total_input_bytes_per_candidate = 5;
    });
    let a1 = agg.node(b"123")?;
    let a2 = agg.node(b"456")?;
    assert_eq!(
        agg.enqueue_nodes(&[a1, a2], RecoveryTask::RecordDiscovery),
        Ok(exhausted(RecoveryResource::TotalInputBytes, 5, 3, 3))
    );

    let mut empty = Harness::new();
    assert_eq!(
        empty.enqueue_nodes(&[], RecoveryTask::RecursiveExpansion),
        Err(RecoveryError::EmptyInputBatch)
    );
    assert_eq!(
        empty.enqueue_many(&[], RecoveryTask::RecordDiscovery),
        Err(RecoveryError::EmptyInputBatch)
    );
    assert_eq!(empty.count(), 0);
    let blobless = empty
        .case
        .add_node("metadata_only", None, Vec::new(), serde_json::json!({}))?;
    assert_eq!(
        empty.enqueue(blobless, RecoveryTask::RecordDiscovery),
        Err(RecoveryError::InputBlobMissing { node_id: blobless })
    );

    let mut cap = Harness::with_policy(|r| r.max_candidates = 1);
    let n1 = cap.node(b"one")?;
    let n2 = cap.node(b"two")?;
    cap.queue(n1, rev())?;
    assert_eq!(
        cap.enqueue(n2, rev()),
        Ok(exhausted(RecoveryResource::CandidateCount, 1, 1, 1))
    );
    Ok(())
}

#[test]
fn roots_and_derived_depth_rules() -> TestResult {
    let mut h = Harness::new();
    let (root, child_node) = h.finished_parent(b"root", b"parent output", b"derived")?;
    assert_eq!(h.depth(root), Some(0));
    let derived = h.queue_derived(root, &[child_node], RecoveryTask::RecordDiscovery)?;
    assert_eq!(h.depth(derived), Some(1));

    let mut bounded = Harness::with_policy(|r| r.max_depth = 0);
    let (b_root, b_child) = bounded.finished_parent(b"root", b"parent output", b"derived")?;
    assert_eq!(
        bounded.enqueue_derived(b_root, &[b_child], RecoveryTask::RecordDiscovery),
        Ok(exhausted(RecoveryResource::RecursionDepth, 0, 0, 1))
    );

    let mut depth_id = Harness::with_policy(|r| r.max_depth = 1);
    let (parent, deep_in) =
        depth_id.finished_parent(b"parent", b"parent output", b"same content")?;
    let root_in = depth_id.node(b"same content")?;
    let child = depth_id.queue_derived(parent, &[deep_in], RecoveryTask::RecordDiscovery)?;
    assert_eq!(depth_id.depth(child), Some(1));
    depth_id.pop_and_finish(child, RecoveryResult::Unsupported)?;

    let shallow = depth_id.queue(root_in, RecoveryTask::RecordDiscovery)?;
    assert_ne!(child, shallow);
    assert_eq!(depth_id.count(), 3);
    assert_eq!(depth_id.depth(shallow), Some(0));
    assert_eq!(depth_id.pop(), Ok(Some(shallow)));
    Ok(())
}

#[test]
fn derived_batches_keep_positions_and_parents() -> TestResult {
    let (mut h, [(p1, c1), (p2, c2)]) =
        two_parent_fixture(policy(), b"first child", b"second child")?;
    let batch = h.queue_many(
        &[(p1, c1), (p2, c2), (p1, c1)],
        RecoveryTask::RecordDiscovery,
    )?;
    assert_eq!(h.origins(batch)?, vec![vec![c1], vec![c2], vec![c1]]);
    assert_eq!(h.candidate(batch)?.parent_ids(), &[p1, p2]);
    assert_eq!(h.depth(batch), Some(1));
    Ok(())
}

#[test]
fn derived_batch_validation_errors_are_atomic() -> TestResult {
    let mut mm = Harness::new();
    let (p1, c1) = mm.finished_parent(b"first parent", b"first receipt", b"first child")?;
    let (root2, in2) =
        mm.finished_parent(b"second root", b"second root receipt", b"second parent")?;
    let rec2 = mm.node(b"second receipt")?;
    let ch2 = mm.node(b"second child")?;
    mm.derived_link(rec2, in2)?;
    mm.derived_link(ch2, rec2)?;
    let p2 = mm.queue_derived(root2, &[in2], RecoveryTask::RecursiveExpansion)?;
    mm.finish_derived(p2, rec2)?;
    let cnt = mm.count();
    assert_eq!(
        mm.enqueue_many(&[(p1, c1), (p2, ch2)], RecoveryTask::RecordDiscovery),
        Err(RecoveryError::ParentDepthMismatch {
            first: 0,
            second: 1
        })
    );
    assert_eq!(mm.count(), cnt);
    assert_eq!(mm.pop(), Ok(None));

    let mut unf = Harness::new();
    let (up1, uc1) = unf.finished_parent(b"p1", b"r1", b"c1")?;
    let up2_in = unf.node(b"p2")?;
    let uc2 = unf.node(b"c2")?;
    let up2 = unf.queue(up2_in, RecoveryTask::RecursiveExpansion)?;
    assert_eq!(
        unf.enqueue_many(&[(up1, uc1), (up2, uc2)], RecoveryTask::RecordDiscovery),
        Err(RecoveryError::ParentNotDerived { id: up2 })
    );
    assert_eq!(unf.count(), 2);
    assert_eq!(unf.pop(), Ok(Some(up2)));

    let mut bf = Harness::with_policy(|r| r.max_inputs_per_candidate = 1);
    let b1_in = bf.node(b"first")?;
    let b1_ch = bf.node(b"first child")?;
    let b2_in = bf.node(b"second")?;
    let b2_ch = bf.node(b"second child")?;
    let bp1 = bf.queue(b1_in, RecoveryTask::RecursiveExpansion)?;
    let bp2 = bf.queue(b2_in, RecoveryTask::RecursiveExpansion)?;
    assert_eq!(
        bf.enqueue_many(&[(bp1, b1_ch), (bp2, b2_ch)], RecoveryTask::RecordDiscovery),
        Ok(exhausted(RecoveryResource::InputCount, 1, 0, 2))
    );
    assert_eq!(bf.count(), 2);
    assert_eq!(bf.pop(), Ok(Some(bp1)));

    let (mut ul, [(u1, u1c), (u2, _)]) = two_parent_fixture(policy(), b"child 1", b"child 2")?;
    let stray = ul.node(b"unlinked child")?;
    assert_eq!(
        ul.enqueue_many(&[(u1, u1c), (u2, stray)], RecoveryTask::RecordDiscovery),
        Err(RecoveryError::UnlinkedDerivedInput {
            parent_candidate_id: u2,
            child_node_id: stray
        })
    );
    assert_eq!(ul.count(), 2);
    assert_eq!(ul.pop(), Ok(None));
    assert_eq!(
        ul.coord.enqueue_derived_many(
            &Case::new(),
            &[(u1, u1c), (u2, stray)],
            RecoveryTask::RecordDiscovery
        ),
        Err(RecoveryError::DifferentCase)
    );
    assert_eq!(ul.count(), 2);
    Ok(())
}

#[test]
fn derived_batch_limits_and_frontier_fail_atomically() -> TestResult {
    type BatchCase<'a> = (
        fn(&mut RecoveryResourcePolicy),
        &'a [u8],
        &'a [u8],
        EnqueueOutcome,
    );
    let cases: [BatchCase<'_>; 5] = [
        (
            |r| r.max_inputs_per_candidate = 1,
            b"a",
            b"b",
            exhausted(RecoveryResource::InputCount, 1, 0, 2),
        ),
        (
            |r| r.max_total_input_bytes_per_candidate = 5,
            b"123",
            b"456",
            exhausted(RecoveryResource::TotalInputBytes, 5, 3, 3),
        ),
        (
            |r| r.max_origins_per_candidate = 1,
            b"a",
            b"b",
            exhausted(RecoveryResource::OriginCount, 1, 0, 2),
        ),
        (
            |r| r.max_depth = 0,
            b"a",
            b"b",
            exhausted(RecoveryResource::RecursionDepth, 0, 0, 1),
        ),
        (
            |r| r.max_candidates = 2,
            b"a",
            b"b",
            exhausted(RecoveryResource::CandidateCount, 2, 2, 1),
        ),
    ];
    for (configure, first, second, expected) in cases {
        let mut resources = policy();
        configure(&mut resources);
        assert_batch_budget(resources, first, second, expected)?;
    }

    let mut resources = policy();
    resources.max_frontier = 1;
    let (mut h, [first, second]) = two_parent_fixture(resources, b"a", b"b")?;
    let pending_node = h.node(b"pending first")?;
    let pending_id = h.queue(pending_node, RecoveryTask::EmbeddedDiscovery)?;
    let count_before = h.count();
    assert_eq!(
        h.enqueue_many(&[first, second], RecoveryTask::RecordDiscovery),
        Ok(exhausted(RecoveryResource::FrontierCount, 1, 1, 1))
    );
    assert_eq!(h.count(), count_before);
    assert_eq!(h.pop(), Ok(Some(pending_id)));
    Ok(())
}

#[test]
fn derived_batch_preserves_clean_cycle_path() -> TestResult {
    let mut h = Harness::new();
    let anc1 = h.node(b"target first")?;
    let anc2 = h.node(b"target second")?;
    let anc_rec = h.node(b"ancestor receipt")?;
    let cyc_in = h.node(b"cyclic parent")?;
    let cyc_rec = h.node(b"cyclic parent receipt")?;
    let clean_rec = h.node(b"clean parent receipt")?;
    let cycle_child = h.node(b"target first")?;
    let clean_child = h.node(b"target second")?;
    for (o, s) in [
        (anc_rec, anc1),
        (anc_rec, anc2),
        (cyc_in, anc_rec),
        (cyc_rec, cyc_in),
        (cycle_child, cyc_rec),
        (clean_child, clean_rec),
    ] {
        h.derived_link(o, s)?;
    }

    let ancestor = h.queue_nodes(&[anc1, anc2], rev())?;
    h.finish_derived(ancestor, anc_rec)?;
    let cyclic_parent = h.queue_derived(ancestor, &[cyc_in], RecoveryTask::RecursiveExpansion)?;
    h.finish_derived(cyclic_parent, cyc_rec)?;

    let (clean_root, clean_in) =
        h.finished_parent(b"clean root", b"clean root receipt", b"clean parent")?;
    h.derived_link(clean_rec, clean_in)?;
    let clean_parent =
        h.queue_derived(clean_root, &[clean_in], RecoveryTask::RecursiveExpansion)?;
    h.finish_derived(clean_parent, clean_rec)?;

    let id = h.queue_many(
        &[(cyclic_parent, cycle_child), (clean_parent, clean_child)],
        rev(),
    )?;
    assert_eq!(h.depth(id), Some(2));
    Ok(())
}

#[test]
fn derived_parent_and_edge_contracts() -> TestResult {
    let mut h = Harness::new();
    let parent_in = h.node(b"parent")?;
    let child_in = h.node(b"child")?;
    h.derived_link(child_in, parent_in)?;
    let parent = h.queue(parent_in, RecoveryTask::RecursiveExpansion)?;
    assert_eq!(
        h.enqueue_derived(parent, &[child_in], RecoveryTask::RecordDiscovery),
        Err(RecoveryError::ParentNotDerived { id: parent })
    );
    h.pop_and_finish(parent, RecoveryResult::Unsupported)?;
    assert_eq!(
        h.enqueue_derived(parent, &[child_in], RecoveryTask::RecordDiscovery),
        Err(RecoveryError::ParentNotDerived { id: parent })
    );

    for wrong_rel in [false, true] {
        let mut c = Harness::new();
        let p_in = c.node(b"parent")?;
        let p_out = c.node(b"parent output")?;
        let c_in = c.node(b"child")?;
        c.derived_link(p_out, p_in)?;
        if wrong_rel {
            edge(
                &mut c.case,
                c_in,
                p_out,
                "same_value",
                EvidenceStatus::Observed,
            )?;
        } else {
            c.derived_link(c_in, p_in)?;
        }
        let pid = c.queue(p_in, RecoveryTask::RecursiveExpansion)?;
        c.finish_derived(pid, p_out)?;
        assert_eq!(
            c.enqueue_derived(pid, &[c_in], RecoveryTask::RecordDiscovery),
            Err(RecoveryError::UnlinkedDerivedInput {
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
    nb.derived_link(output, input)?;
    let id = nb.queue(input, rev())?;
    assert_eq!(nb.pop(), Ok(Some(id)));
    assert_eq!(
        nb.finish(
            id,
            RecoveryResult::Derived {
                evidence_node_id: output
            }
        ),
        Err(RecoveryError::InputBlobMissing { node_id: output })
    );
    Ok(())
}

fn validated_merged_parent(
    resources: RecoveryResourcePolicy,
) -> TestResult<(Harness, RecoveryCandidateId, u64, u64)> {
    let mut h = Harness::with_resources(resources);
    let input = h.node(b"artifact")?;
    let alias = h.node(b"artifact")?;
    let val = h.node(b"validation receipt")?;
    let parent = h.queue(input, RecoveryTask::StructuralValidation)?;
    assert_eq!(
        h.enqueue_nodes(&[alias], RecoveryTask::StructuralValidation)?,
        EnqueueOutcome::Merged(parent)
    );
    h.link(val, input, EvidenceStatus::ConstraintSatisfied)?;
    h.link(val, alias, EvidenceStatus::ConstraintSatisfied)?;
    edge(
        &mut h.case,
        input,
        val,
        "validated_range",
        EvidenceStatus::Observed,
    )?;
    h.finish_val(parent, val)?;
    Ok((h, parent, input, alias))
}

#[test]
fn validated_parent_enqueues_exact_bytes_respects_alias_budget_and_requires_range_link()
-> TestResult {
    let (mut h, parent, input, alias) = validated_merged_parent(policy())?;
    let child = h.queue_validated(parent, &[input], RecoveryTask::RecursiveExpansion)?;
    assert_eq!(h.depth(child), Some(0));
    assert_eq!(h.candidate(child)?.parent_ids(), &[parent]);
    assert_eq!(h.origins(child)?, vec![vec![input, alias]]);
    assert_eq!(h.coord.context_aliases_retained(), 4);

    let mut tight = policy();
    tight.max_context_aliases = 3;
    let (mut th, t_parent, t_in, _) = validated_merged_parent(tight)?;
    assert_eq!(
        th.enqueue_validated(t_parent, &[t_in], RecoveryTask::RecursiveExpansion)?,
        exhausted(RecoveryResource::ContextAliases, 3, 2, 2)
    );

    let mut ul = Harness::new();
    let u_in = ul.node(b"input")?;
    let u_val = ul.node(b"validation receipt")?;
    let unrelated = ul.node(b"unrelated")?;
    ul.link(u_val, u_in, EvidenceStatus::ConstraintSatisfied)?;
    let u_parent = ul.finished_val_root(u_in, u_val)?;
    assert_eq!(
        ul.enqueue_validated(u_parent, &[unrelated], RecoveryTask::RecursiveExpansion),
        Err(RecoveryError::UnlinkedValidatedInput {
            parent_candidate_id: u_parent,
            child_node_id: unrelated
        })
    );
    Ok(())
}

#[test]
fn observed_validation_stage_and_origin_coverage() -> TestResult {
    let mut h = Harness::new();
    let input = h.node(b"candidate")?;
    let val = h.node(b"validated result")?;
    h.link(val, input, EvidenceStatus::ConstraintSatisfied)?;
    let id = h.queue(input, RecoveryTask::StructuralValidation)?;
    assert_eq!(h.pop(), Ok(Some(id)));
    assert_eq!(
        h.finish(
            id,
            RecoveryResult::Derived {
                evidence_node_id: val
            }
        ),
        Err(RecoveryError::InvalidResultStage)
    );
    h.finish(id, RecoveryResult::ObservedValidation { node_id: val })?;
    assert_eq!(
        h.state(id),
        Some(&RecoveryCandidateState::Finished {
            stage: RecoveryStage::StructuralValidation,
            result: RecoveryResult::ObservedValidation { node_id: val },
        })
    );

    let mut ul = Harness::new();
    let ul_in = ul.node(b"candidate")?;
    let ul_val = ul.node(b"unrelated validation")?;
    let ul_cand = ul.queue(ul_in, RecoveryTask::StructuralValidation)?;
    assert_eq!(ul.pop(), Ok(Some(ul_cand)));
    assert_eq!(
        ul.finish(
            ul_cand,
            RecoveryResult::ObservedValidation { node_id: ul_val }
        ),
        Err(RecoveryError::UnlinkedResultEvidence {
            candidate_id: ul_cand,
            evidence_node_id: ul_val,
            origin_node_id: ul_in,
        })
    );
    assert_eq!(
        ul.state(ul_cand),
        Some(&RecoveryCandidateState::Running(
            RecoveryStage::StructuralValidation
        ))
    );

    let mut multi = Harness::new();
    let first = multi.node(b"first input")?;
    let second = multi.node(b"second input")?;
    let first_alias = multi.node(b"first input")?;
    let second_alias = multi.node(b"second input")?;
    let out = multi.node(b"validated output")?;
    multi.link(out, first, EvidenceStatus::ConstraintSatisfied)?;
    let mid = multi.queue_nodes(&[first, second], RecoveryTask::StructuralValidation)?;
    assert_eq!(multi.pop(), Ok(Some(mid)));
    let obs = RecoveryResult::ObservedValidation { node_id: out };
    let unlinked_err = |origin_node_id| {
        Err(RecoveryError::UnlinkedResultEvidence {
            candidate_id: mid,
            evidence_node_id: out,
            origin_node_id,
        })
    };
    assert_eq!(multi.finish(mid, obs.clone()), unlinked_err(second));
    multi.link(out, second, EvidenceStatus::ConstraintSatisfied)?;
    assert_eq!(
        multi.enqueue_nodes(
            &[first_alias, second_alias],
            RecoveryTask::StructuralValidation
        )?,
        EnqueueOutcome::Merged(mid)
    );
    assert_eq!(multi.finish(mid, obs.clone()), unlinked_err(first_alias));
    multi.link(out, first_alias, EvidenceStatus::ConstraintSatisfied)?;
    multi.link(out, second_alias, EvidenceStatus::ConstraintSatisfied)?;
    multi.finish(mid, obs)?;
    Ok(())
}

#[test]
fn hypothesis_and_transform_discovery_contracts() -> TestResult {
    let mut h = Harness::new();
    let input = h.node(b"record candidate")?;
    let hyp = h.node(b"record schema hypothesis")?;
    h.link(hyp, input, EvidenceStatus::Hypothesis)?;
    let id = h.queue(input, RecoveryTask::RecordDiscovery)?;
    h.pop_and_finish(id, RecoveryResult::Hypothesis { node_id: hyp })?;
    assert_eq!(
        h.state(id),
        Some(&RecoveryCandidateState::Finished {
            stage: RecoveryStage::RecordDiscovery,
            result: RecoveryResult::Hypothesis { node_id: hyp },
        })
    );

    let mut td = Harness::new();
    let o1 = td.node(b"same discovery input")?;
    let o2 = td.node(b"same discovery input")?;
    let report = td.node(b"proposal report")?;
    td.link(report, o1, EvidenceStatus::Hypothesis)?;
    let first = td.queue(o1, RecoveryTask::TransformDiscovery)?;
    let second = td.queue(o2, RecoveryTask::TransformDiscovery)?;
    assert_ne!(first, second);
    td.pop_and_finish(first, RecoveryResult::Hypothesis { node_id: report })?;
    assert_eq!(
        td.enqueue_derived(first, &[o1], RecoveryTask::transform(Operation::Reverse {})),
        Err(RecoveryError::ParentNotDerived { id: first })
    );
    Ok(())
}

#[test]
fn result_edges_require_contracts() -> TestResult {
    let cases = [
        (
            true,
            EvidenceStatus::ConstraintSatisfied,
            RecoveryTask::StructuralValidation,
            0_u8,
        ),
        (false, EvidenceStatus::Observed, rev(), 1),
        (
            true,
            EvidenceStatus::Hypothesis,
            RecoveryTask::RecordDiscovery,
            2,
        ),
        (
            false,
            EvidenceStatus::Observed,
            RecoveryTask::RecordDiscovery,
            3,
        ),
    ];
    for (reverse_edge, status, task, kind) in cases {
        let mut h = Harness::new();
        let input = h.node(b"input")?;
        let res_node = h.node(b"result")?;
        let (from, to) = if reverse_edge {
            (input, res_node)
        } else {
            (res_node, input)
        };
        edge(&mut h.case, from, to, "recovery_result", status)?;
        let result = match kind {
            0 => RecoveryResult::ObservedValidation { node_id: res_node },
            1 => RecoveryResult::Derived {
                evidence_node_id: res_node,
            },
            2 => RecoveryResult::Hypothesis { node_id: res_node },
            _ => RecoveryResult::Rejected { node_id: res_node },
        };
        let id = h.queue(input, task)?;
        assert_eq!(h.pop(), Ok(Some(id)));
        assert_eq!(
            h.finish(id, result),
            Err(RecoveryError::UnlinkedResultEvidence {
                candidate_id: id,
                evidence_node_id: res_node,
                origin_node_id: input,
            })
        );
    }
    Ok(())
}

#[test]
fn reversible_cycles_stop_early_and_distinct_tasks_survive() -> TestResult {
    let mut h = Harness::new();
    let (root, first_in) = h.finished_parent_task(b"abc", b"root receipt", b"cba", rev())?;
    let child_rec = h.node(b"child receipt")?;
    let cycle_in = h.node(b"abc")?;
    h.derived_link(child_rec, first_in)?;
    h.derived_link(cycle_in, child_rec)?;
    let rev_child = h.queue_derived(root, &[first_in], rev())?;
    h.finish_derived(rev_child, child_rec)?;

    assert_eq!(
        h.enqueue_derived(rev_child, &[cycle_in], rev()),
        Ok(EnqueueOutcome::CycleSkipped { candidate_id: root })
    );
    assert_eq!(h.coord.lineage_work_charged(), 8);
    assert!(h.coord.remaining_lineage_work() > 0);
    assert_eq!(h.count(), 2);
    assert_eq!(h.candidate(root)?.pending_origin_node_ids(), &[cycle_in]);
    let Some(RecoveryCandidateState::ContextPending {
        result: RecoveryResult::Derived { evidence_node_id },
        ..
    }) = h.state(root).cloned()
    else {
        return Err("expected ContextPending derived state".into());
    };
    h.derived_link(evidence_node_id, cycle_in)?;
    assert_eq!(h.refresh(root), Ok(ContextRegistration::Complete));
    assert_eq!(h.pop(), Ok(None));

    let mut distinct = Harness::new();
    let (parent, ch_in) =
        distinct.finished_parent_task(b"same bytes", b"same bytes", b"same bytes", rev())?;
    let constrained = RecoveryTask::Transform(Recipe {
        steps: vec![Operation::Reverse {}],
        constraints: vec![Constraint::Length { bytes: 9 }],
    });
    let child = distinct.queue_derived(parent, &[ch_in], constrained)?;
    assert_eq!(distinct.depth(child), Some(1));
    Ok(())
}

#[test]
fn validated_same_depth_and_merged_parents_keep_cycle_analysis_topological() -> TestResult {
    let mut same = Harness::new();
    let v_in = same.node(b"same bytes")?;
    let v_rec = same.node(b"validation receipt")?;
    let v_ch = same.node(b"same bytes")?;
    let t_rec = same.node(b"transform receipt")?;
    let cyc = same.node(b"same bytes")?;
    same.val_link(v_rec, v_in, v_ch)?;
    same.derived_link(t_rec, v_in)?;
    same.derived_link(t_rec, v_ch)?;
    same.derived_link(cyc, t_rec)?;
    let v_root = same.finished_val_root(v_in, v_rec)?;
    let same_ch = same.queue_validated(v_root, &[v_ch], rev())?;
    same.finish_derived(same_ch, t_rec)?;
    assert_eq!(
        same.enqueue_derived(same_ch, &[cyc], RecoveryTask::StructuralValidation),
        Ok(EnqueueOutcome::CycleSkipped {
            candidate_id: v_root
        })
    );
    assert_eq!(same.count(), 2);

    let mut m = Harness::new();
    let r1_in = m.node(b"root")?;
    let r1_val = m.node(b"root validation")?;
    let val_in = m.node(b"validated")?;
    let ch_rec = m.node(b"child receipt")?;
    let r2_in = m.node(b"second root")?;
    let r2_val = m.node(b"second root validation")?;
    let ch_out = m.node(b"child output")?;
    let desc_rec = m.node(b"descendant receipt")?;
    let cyc_in = m.node(b"root")?;
    m.val_link(r1_val, r1_in, val_in)?;
    m.val_link(r2_val, r2_in, val_in)?;
    for (o, i) in [
        (ch_rec, val_in),
        (ch_out, ch_rec),
        (desc_rec, ch_out),
        (cyc_in, desc_rec),
    ] {
        m.derived_link(o, i)?;
    }
    let root = m.finished_val_root(r1_in, r1_val)?;
    let child = m.queue_validated(root, &[val_in], rev())?;
    m.finish_derived(child, ch_rec)?;
    let r2 = m.finished_val_root(r2_in, r2_val)?;
    assert_eq!(
        m.enqueue_validated(r2, &[val_in], rev()),
        Ok(EnqueueOutcome::Merged(child))
    );
    let desc = m.queue_derived(child, &[ch_out], RecoveryTask::RecursiveExpansion)?;
    m.finish_derived(desc, desc_rec)?;
    let cycle_child = m.queue_derived(desc, &[cyc_in], RecoveryTask::StructuralValidation)?;
    assert_eq!(m.depth(cycle_child), Some(2));
    Ok(())
}

#[test]
fn cyclic_merged_lineage_keeps_clean_alternate_parent() -> TestResult {
    let mut h = Harness::new();
    let root_in = h.node(b"root")?;
    let root_val = h.node(b"root validation")?;
    let joined_in = h.node(b"joined")?;
    let joined_val = h.node(b"joined validation")?;
    let cycle_in = h.node(b"cycle")?;
    let cycle_val = h.node(b"cycle validation")?;
    let alt_in = h.node(b"alternate root")?;
    let alt_val = h.node(b"alternate validation")?;
    let derived_rec = h.node(b"derived receipt")?;
    let desc_in = h.node(b"descendant")?;
    let desc_rec = h.node(b"descendant receipt")?;
    let repeated_root = h.node(b"root")?;

    h.val_link(root_val, root_in, joined_in)?;
    h.val_link(joined_val, joined_in, cycle_in)?;
    h.val_link(cycle_val, cycle_in, joined_in)?;
    h.val_link(alt_val, alt_in, joined_in)?;
    for (o, i) in [
        (derived_rec, cycle_in),
        (desc_in, derived_rec),
        (desc_rec, desc_in),
        (repeated_root, desc_rec),
    ] {
        h.derived_link(o, i)?;
    }

    let root = h.finished_val_root(root_in, root_val)?;
    let joined = h.queue_validated(root, &[joined_in], RecoveryTask::StructuralValidation)?;
    h.finish_val(joined, joined_val)?;
    let cycle = h.queue_validated(joined, &[cycle_in], RecoveryTask::StructuralValidation)?;
    h.finish_val(cycle, cycle_val)?;
    let alt_root = h.finished_val_root(alt_in, alt_val)?;
    for parent in [cycle, alt_root] {
        assert_eq!(
            h.enqueue_validated(parent, &[joined_in], RecoveryTask::StructuralValidation),
            Ok(EnqueueOutcome::Merged(joined))
        );
    }

    let t_child = h.queue_validated(joined, &[cycle_in], rev())?;
    h.finish_derived(t_child, derived_rec)?;
    let desc = h.queue_derived(t_child, &[desc_in], RecoveryTask::RecursiveExpansion)?;
    h.finish_derived(desc, desc_rec)?;
    let child = h.queue_derived(desc, &[repeated_root], RecoveryTask::StructuralValidation)?;
    assert_eq!(h.depth(child), Some(2));
    Ok(())
}

struct ConvergentLineage {
    h: Harness,
    acyclic_parent: RecoveryCandidateId,
    joined: RecoveryCandidateId,
    cyclic_join_input: u64,
    acyclic_join_input: u64,
    cycle_child: u64,
    alt_parent_in: u64,
    alt_parent_out: u64,
    alt_child: u64,
}

fn convergent_lineage() -> TestResult<ConvergentLineage> {
    let mut h = Harness::new();
    let cyc_in = h.node(b"loop")?;
    let acyc_in = h.node(b"00")?;
    let cyc_out = h.node(b"p")?;
    let acyc_out = h.node(b"p")?;
    let cyclic_join_input = h.node(b"p")?;
    let acyclic_join_input = h.node(b"p")?;
    let joined_out = h.node(b"joined")?;
    let cycle_child = h.node(b"loop")?;
    let alt_parent_in = h.node(b"p")?;
    let alt_parent_out = h.node(b"alternate")?;
    let alt_child = h.node(b"loop")?;
    for (o, i) in [
        (cyc_out, cyc_in),
        (acyc_out, acyc_in),
        (cyclic_join_input, cyc_out),
        (acyclic_join_input, acyc_out),
        (alt_parent_in, acyc_out),
        (joined_out, cyclic_join_input),
        (joined_out, acyclic_join_input),
        (alt_parent_out, alt_parent_in),
        (cycle_child, joined_out),
        (alt_child, alt_parent_out),
    ] {
        h.derived_link(o, i)?;
    }

    let cyc_p = h.queue(cyc_in, rev())?;
    let acyc_p = h.queue(acyc_in, transform(Operation::HexDecode {}))?;
    h.finish_derived(cyc_p, cyc_out)?;
    h.finish_derived(acyc_p, acyc_out)?;
    let joined = h.queue_derived(
        cyc_p,
        &[cyclic_join_input],
        RecoveryTask::RecursiveExpansion,
    )?;
    assert_eq!(
        h.enqueue_derived(
            acyc_p,
            &[acyclic_join_input],
            RecoveryTask::RecursiveExpansion
        )?,
        EnqueueOutcome::Merged(joined)
    );
    h.finish_derived(joined, joined_out)?;
    Ok(ConvergentLineage {
        h,
        acyclic_parent: acyc_p,
        joined,
        cyclic_join_input,
        acyclic_join_input,
        cycle_child,
        alt_parent_in,
        alt_parent_out,
        alt_child,
    })
}

#[test]
fn convergent_lineage_preserves_origins_clean_path_and_same_depth_merges() -> TestResult {
    let mut clean = convergent_lineage()?;
    assert_eq!(
        clean.h.origins(clean.joined)?,
        vec![vec![clean.cyclic_join_input, clean.acyclic_join_input]]
    );
    let child = clean
        .h
        .queue_derived(clean.joined, &[clean.cycle_child], rev())?;
    assert_eq!(clean.h.depth(child), Some(2));

    let mut m = convergent_lineage()?;
    let alt_p = m.h.queue_derived(
        m.acyclic_parent,
        &[m.alt_parent_in],
        transform(Operation::HexDecode {}),
    )?;
    m.h.finish_derived(alt_p, m.alt_parent_out)?;
    let pre = m.h.queue_derived(alt_p, &[m.alt_child], rev())?;
    assert_eq!(
        m.h.enqueue_derived(m.joined, &[m.cycle_child], rev())?,
        EnqueueOutcome::Merged(pre)
    );
    assert_eq!(m.h.origins(pre)?, vec![vec![m.alt_child, m.cycle_child]]);
    Ok(())
}

#[test]
fn late_context_registration_for_derived_and_rejected_results() -> TestResult {
    let mut d = Harness::with_policy(|r| r.max_candidates = 1);
    let d1 = d.node(b"same transform input")?;
    let d2 = d.node(b"same transform input")?;
    let out = d.node(b"transformed output")?;
    d.derived_link(out, d1)?;
    let did = d.queue(d1, rev())?;
    d.finish_derived(did, out)?;
    assert_eq!(
        d.enqueue(d2, rev())?,
        EnqueueOutcome::MergedNeedsContext(did)
    );
    assert_eq!(
        d.refresh(did),
        Ok(ContextRegistration::Pending { origins: 1 })
    );
    d.derived_link(out, d2)?;
    assert_eq!(d.refresh(did), Ok(ContextRegistration::Complete));
    assert_eq!(
        d.state(did),
        Some(&RecoveryCandidateState::Finished {
            stage: RecoveryStage::Transform,
            result: RecoveryResult::Derived {
                evidence_node_id: out
            },
        })
    );

    let mut r = Harness::new();
    let r1 = r.node(b"same parser input")?;
    let r2 = r.node(b"same parser input")?;
    let ev = r.node(b"parser rejection evidence")?;
    r.link(ev, r1, EvidenceStatus::Observed)?;
    let rid = r.queue(r1, rev())?;
    assert_eq!(r.pop(), Ok(Some(rid)));
    let res = RecoveryResult::Rejected { node_id: ev };
    assert_eq!(
        r.finish(rid, res.clone()),
        Err(RecoveryError::UnlinkedResultEvidence {
            candidate_id: rid,
            evidence_node_id: ev,
            origin_node_id: r1
        })
    );
    r.link(ev, r1, EvidenceStatus::ConstraintFailed)?;
    r.finish(rid, res.clone())?;
    assert_eq!(
        r.enqueue(r2, rev())?,
        EnqueueOutcome::MergedNeedsContext(rid)
    );
    r.link(ev, r2, EvidenceStatus::ConstraintFailed)?;
    assert_eq!(r.refresh(rid), Ok(ContextRegistration::Complete));
    assert_eq!(
        r.state(rid),
        Some(&RecoveryCandidateState::Finished {
            stage: RecoveryStage::Transform,
            result: res
        })
    );
    Ok(())
}

#[test]
fn late_context_registration_for_validated_results_requires_contract() -> TestResult {
    let mut h = Harness::new();
    let v1 = h.node(b"same input")?;
    let v2 = h.node(b"same input")?;
    let val = h.node(b"validated output")?;
    h.link(val, v1, EvidenceStatus::ConstraintSatisfied)?;
    let id = h.finished_val_root(v1, val)?;
    assert_eq!(
        h.enqueue(v2, RecoveryTask::StructuralValidation)?,
        EnqueueOutcome::MergedNeedsContext(id)
    );
    assert_eq!(
        h.state(id),
        Some(&RecoveryCandidateState::ContextPending {
            stage: RecoveryStage::StructuralValidation,
            result: RecoveryResult::ObservedValidation { node_id: val },
        })
    );
    assert_eq!(h.candidate(id)?.pending_origin_node_ids(), &[v2]);
    assert_eq!(
        h.refresh(id),
        Ok(ContextRegistration::Pending { origins: 1 })
    );
    edge(
        &mut h.case,
        val,
        v2,
        "same_value",
        EvidenceStatus::ConstraintSatisfied,
    )?;
    assert_eq!(
        h.refresh(id),
        Ok(ContextRegistration::Pending { origins: 1 })
    );
    h.link(val, v2, EvidenceStatus::ConstraintSatisfied)?;
    assert_eq!(h.refresh(id), Ok(ContextRegistration::Complete));
    assert_eq!(
        h.state(id),
        Some(&RecoveryCandidateState::Finished {
            stage: RecoveryStage::StructuralValidation,
            result: RecoveryResult::ObservedValidation { node_id: val },
        })
    );
    Ok(())
}

#[test]
fn failed_terminal_merge_after_case_rollback_is_atomic() -> TestResult {
    let (mut h, [(p1, c1), (p2, c2)]) = two_parent_fixture(policy(), b"same child", b"same child")?;
    let task = RecoveryTask::RecursiveExpansion;
    let child = h.queue_derived(p1, &[c1], task.clone())?;
    assert_eq!(h.pop(), Ok(Some(child)));

    let mut rolled_back = None;
    let rollback = h.case.transaction(|case| -> TestResult {
        let res = node(case, b"child result")?;
        derived_link(case, res, c1)?;
        h.coord.finish(
            case,
            child,
            RecoveryResult::Derived {
                evidence_node_id: res,
            },
        )?;
        rolled_back = Some(res);
        Err("force Case rollback".into())
    });
    assert!(rollback.is_err());
    let rolled_back = rolled_back.ok_or("transaction did not finish the candidate")?;
    assert!(h.case.nodes().iter().all(|n| n.id != rolled_back));

    let before = h.candidate(child)?.clone();
    let count_before = h.count();
    let parents_before = h.coord.parent_links_retained();
    let work_before = h.coord.lineage_work_charged();

    assert_eq!(
        h.enqueue_derived(p2, &[c2], task.clone()),
        Err(RecoveryError::UnknownEvidenceNode {
            node_id: rolled_back
        })
    );
    assert_eq!(h.candidate(child)?, &before);
    assert_eq!(h.count(), count_before);
    assert_eq!(h.coord.parent_links_retained(), parents_before);
    assert_eq!(h.coord.lineage_work_charged(), work_before);
    assert_eq!(h.pop(), Ok(None));

    let restored = h.node(b"child result")?;
    assert_eq!(restored, rolled_back);
    h.derived_link(restored, c1)?;
    h.derived_link(restored, c2)?;
    assert_eq!(
        h.enqueue_derived(p2, &[c2], task)?,
        EnqueueOutcome::Merged(child)
    );
    assert_eq!(h.candidate(child)?.parent_ids(), &[p1, p2]);
    assert_eq!(h.coord.parent_links_retained(), parents_before + 1);
    Ok(())
}

#[test]
fn context_alias_budgets_enforce_boundaries_atomicity_and_sharing() -> TestResult {
    let mut exact = Harness::with_policy(|r| r.max_context_aliases = 3);
    let f = exact.node(b"same input")?;
    let a = exact.node(b"same input")?;
    let id = exact.queue_nodes(&[f, f], RecoveryTask::EmbeddedDiscovery)?;
    assert_eq!(exact.coord.context_aliases_retained(), 2);
    assert_eq!(
        exact.enqueue_nodes(&[a, f], RecoveryTask::EmbeddedDiscovery)?,
        EnqueueOutcome::Merged(id)
    );
    assert_eq!(exact.coord.context_aliases_retained(), 3);
    assert_eq!(exact.origins(id)?, vec![vec![f, a], vec![f]]);
    assert_eq!(
        exact.enqueue_nodes(&[a, f], RecoveryTask::EmbeddedDiscovery)?,
        EnqueueOutcome::Merged(id)
    );
    assert_eq!(exact.coord.context_aliases_retained(), 3);

    let mut at = Harness::with_policy(|r| r.max_context_aliases = 3);
    let a0 = at.node(b"same input")?;
    let a1 = at.node(b"same input")?;
    let a2 = at.node(b"same input")?;
    let aid = at.queue_nodes(&[a0, a0], RecoveryTask::EmbeddedDiscovery)?;
    assert_eq!(
        at.enqueue_nodes(&[a1, a2], RecoveryTask::EmbeddedDiscovery)?,
        exhausted(RecoveryResource::ContextAliases, 3, 2, 2)
    );
    assert_eq!(at.coord.context_aliases_retained(), 2);
    assert_eq!(at.origins(aid)?, vec![vec![a0], vec![a0]]);
    assert_eq!(at.state(aid), Some(&RecoveryCandidateState::Queued));
    assert_eq!(at.pop(), Ok(Some(aid)));

    let mut rep = Harness::with_policy(|r| r.max_context_aliases = 1);
    let r_in = rep.node(b"repeated position")?;
    assert_eq!(
        rep.enqueue_nodes(&[r_in, r_in], RecoveryTask::EmbeddedDiscovery)?,
        exhausted(RecoveryResource::ContextAliases, 1, 0, 2)
    );
    assert_eq!(rep.coord.context_aliases_retained(), 0);
    assert_eq!(rep.count(), 0);

    let mut sh = Harness::with_policy(|r| r.max_context_aliases = 2);
    let s1 = sh.node(b"first input")?;
    let s2 = sh.node(b"second input")?;
    sh.queue(s1, RecoveryTask::EmbeddedDiscovery)?;
    assert_eq!(
        sh.enqueue_nodes(&[s2, s2], RecoveryTask::EmbeddedDiscovery)?,
        exhausted(RecoveryResource::ContextAliases, 2, 1, 2)
    );
    assert_eq!(sh.coord.context_aliases_retained(), 1);
    assert_eq!(sh.count(), 1);
    Ok(())
}

struct TerminalContextFixture {
    h: Harness,
    id: RecoveryCandidateId,
    first_origin: u64,
    val_node: u64,
}

fn terminal_context_fixture(
    max_aliases: usize,
    max_pending: usize,
) -> TestResult<TerminalContextFixture> {
    let mut h = Harness::with_policy(|r| {
        r.max_context_aliases = max_aliases;
        r.max_origins_per_candidate = max_pending + 2;
        r.max_pending_origin_links = max_pending;
    });
    let first_origin = h.node(b"same input")?;
    let val_node = h.node(b"validation")?;
    h.link(val_node, first_origin, EvidenceStatus::ConstraintSatisfied)?;
    let id = h.finished_val_root(first_origin, val_node)?;
    Ok(TerminalContextFixture {
        h,
        id,
        first_origin,
        val_node,
    })
}

fn assert_terminal_context(f: &TerminalContextFixture, late_origins: &[u64]) -> TestResult {
    let terminal = f.h.candidate(f.id)?;
    let [input] = terminal.inputs() else {
        return Err("expected one candidate input".into());
    };
    let retained_late = input
        .origin_node_ids()
        .get(1..)
        .ok_or("initial origin is missing")?;
    assert_eq!(input.origin_node_ids().first(), Some(&f.first_origin));
    assert_eq!(retained_late, late_origins);
    assert_eq!(terminal.pending_origin_node_ids(), late_origins);
    assert_eq!(
        terminal.state(),
        &RecoveryCandidateState::ContextPending {
            stage: RecoveryStage::StructuralValidation,
            result: RecoveryResult::ObservedValidation {
                node_id: f.val_node
            },
        }
    );
    Ok(())
}

#[test]
fn late_terminal_pending_origin_links_are_metered_and_atomic() -> TestResult {
    let mut s = terminal_context_fixture(2, 1)?;
    let later = s.h.node(b"same input")?;
    assert_eq!(
        s.h.enqueue(later, RecoveryTask::StructuralValidation)?,
        EnqueueOutcome::MergedNeedsContext(s.id)
    );
    assert_eq!(s.h.coord.pending_origin_links_retained(), 1);
    assert_eq!(
        s.h.refresh(s.id),
        Ok(ContextRegistration::Pending { origins: 1 })
    );
    assert_eq!(s.h.coord.pending_origin_links_retained(), 1);
    s.h.link(s.val_node, later, EvidenceStatus::ConstraintSatisfied)?;
    assert_eq!(s.h.refresh(s.id), Ok(ContextRegistration::Complete));
    assert_eq!(s.h.coord.pending_origin_links_retained(), 0);

    let mut z = terminal_context_fixture(8, 0)?;
    let z_later = z.h.node(b"same input")?;
    assert_eq!(
        z.h.enqueue(z_later, RecoveryTask::StructuralValidation)?,
        exhausted(RecoveryResource::PendingOriginLinks, 0, 0, 1)
    );
    assert_eq!(z.h.coord.context_aliases_retained(), 1);
    assert_eq!(z.h.coord.pending_origin_links_retained(), 0);
    assert_eq!(z.h.origins(z.id)?, vec![vec![z.first_origin]]);
    assert_eq!(
        z.h.state(z.id),
        Some(&RecoveryCandidateState::Finished {
            stage: RecoveryStage::StructuralValidation,
            result: RecoveryResult::ObservedValidation {
                node_id: z.val_node
            },
        })
    );
    Ok(())
}

#[test]
fn late_terminal_origins_append_linearly_and_respect_pending_link_boundary() -> TestResult {
    const LATE_COUNT: usize = 64;
    let mut f = terminal_context_fixture(LATE_COUNT + 2, LATE_COUNT)?;
    let mut late = Vec::with_capacity(LATE_COUNT);
    for expected in 1..=LATE_COUNT {
        let origin = f.h.node(b"same input")?;
        assert_eq!(
            f.h.enqueue(origin, RecoveryTask::StructuralValidation)?,
            EnqueueOutcome::MergedNeedsContext(f.id)
        );
        late.push(origin);
        assert_eq!(f.h.candidate(f.id)?.pending_origin_node_ids(), late);
        assert_eq!(f.h.coord.pending_origin_links_retained(), expected);
    }
    assert_terminal_context(&f, &late)?;

    let extra = f.h.node(b"same input")?;
    let aliases_before = f.h.coord.context_aliases_retained();
    assert_eq!(
        f.h.enqueue(extra, RecoveryTask::StructuralValidation)?,
        exhausted(
            RecoveryResource::PendingOriginLinks,
            LATE_COUNT,
            LATE_COUNT,
            1
        )
    );
    assert_eq!(f.h.coord.context_aliases_retained(), aliases_before);
    assert_terminal_context(&f, &late)?;

    for origin in &late {
        f.h.link(f.val_node, *origin, EvidenceStatus::ConstraintSatisfied)?;
    }
    assert_eq!(f.h.refresh(f.id), Ok(ContextRegistration::Complete));
    assert_eq!(f.h.coord.pending_origin_links_retained(), 0);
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
    let mid_rec = ex.node(b"middle receipt")?;
    let cyc_in = ex.node(b"same input")?;
    ex.derived_link(mid_rec, mid_in)?;
    ex.derived_link(cyc_in, mid_rec)?;
    let middle = ex.queue_derived(root, &[mid_in], RecoveryTask::RecursiveExpansion)?;
    assert_eq!(ex.coord.lineage_work_charged(), 2);
    assert_eq!(ex.coord.parent_links_retained(), 1);
    ex.finish_derived(middle, mid_rec)?;
    assert_eq!(
        ex.enqueue_derived(middle, &[cyc_in], rev())?,
        EnqueueOutcome::CycleSkipped { candidate_id: root }
    );
    assert_eq!(ex.coord.lineage_work_charged(), 8);
    assert_eq!(ex.coord.remaining_lineage_work(), 0);
    assert_eq!(ex.coord.parent_links_retained(), 1);

    let mut p_res = policy();
    p_res.max_parent_links = 1;
    let (mut ph, [(p1, c1), (p2, c2)]) = two_parent_fixture(p_res, b"same child", b"same child")?;
    let child = ph.queue_derived(p1, &[c1], rev())?;
    let work_before = ph.coord.lineage_work_charged();
    assert_eq!(
        ph.enqueue_derived(p2, &[c2], rev())?,
        exhausted(RecoveryResource::ParentLinks, 1, 1, 1)
    );
    assert_eq!(ph.count(), 3);
    assert_eq!(ph.coord.parent_links_retained(), 1);
    assert_eq!(ph.coord.lineage_work_charged(), work_before);
    assert_eq!(ph.candidate(child)?.parent_ids(), &[p1]);
    assert_eq!(ph.origins(child)?, vec![vec![c1]]);
    assert_eq!(ph.state(child), Some(&RecoveryCandidateState::Queued));
    Ok(())
}

#[test]
fn exact_identity_merge_at_candidate_capacity_does_not_scan_lineage() -> TestResult {
    let mut res = policy();
    res.max_candidates = 3;
    res.max_parent_links = 2;
    res.max_lineage_work = 2;
    let (mut h, [(p1, c1), (p2, c2)]) = two_parent_fixture(res, b"same child", b"same child")?;
    let child = h.queue_derived(p1, &[c1], rev())?;
    assert_eq!(h.coord.lineage_work_charged(), 2);
    assert_eq!(h.count(), 3);
    assert_eq!(
        h.enqueue_derived(p2, &[c2], rev())?,
        EnqueueOutcome::Merged(child)
    );
    assert_eq!(h.coord.lineage_work_charged(), 2);
    assert_eq!(h.coord.parent_links_retained(), 2);
    assert_eq!(h.candidate(child)?.parent_ids(), &[p1, p2]);

    let RecoveryCandidateState::Finished {
        result: RecoveryResult::Derived { evidence_node_id },
        ..
    } = *h.candidate(p2)?.state()
    else {
        return Err("expected a finished derivation parent".into());
    };
    let extra = h.node(b"extra child")?;
    h.derived_link(extra, evidence_node_id)?;
    assert_eq!(
        h.enqueue_derived(p2, &[extra], transform(Operation::ByteAdd { value: 1 }))?,
        exhausted(RecoveryResource::CandidateCount, 3, 3, 1)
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
    let fan_in = h.queue_many(&parents, RecoveryTask::EmbeddedDiscovery)?;
    assert_eq!(h.coord.lineage_work_charged(), 8);
    assert_eq!(h.coord.parent_links_retained(), 4);
    let receipt = h.node(b"fan-in receipt")?;
    for (_, child) in &parents {
        h.derived_link(receipt, *child)?;
    }
    h.finish_derived(fan_in, receipt)?;
    let grandchild = h.node(b"new grandchild")?;
    h.derived_link(grandchild, receipt)?;

    let parent_ids = h.candidate(fan_in)?.parent_ids().to_vec();
    let input_origins = h.origins(fan_in)?;
    let state = h.candidate(fan_in)?.state().clone();
    let count = h.count();

    for _ in 0..2 {
        assert_eq!(
            h.enqueue_derived(fan_in, &[grandchild], RecoveryTask::RecordDiscovery)?,
            exhausted(RecoveryResource::LineageWork, 16, 16, 1)
        );
        assert_eq!(h.coord.lineage_work_charged(), 16);
        assert_eq!(h.count(), count);
        assert_eq!(h.candidate(fan_in)?.parent_ids(), parent_ids);
        assert_eq!(h.origins(fan_in)?, input_origins);
        assert_eq!(h.candidate(fan_in)?.state(), &state);
    }
    assert_eq!(h.pop(), Ok(None));
    Ok(())
}

#[test]
fn origin_limits_enforce_exact_atomic_and_deduplication() -> TestResult {
    let mut ex = Harness::with_policy(|r| r.max_origins_per_candidate = 3);
    let f = ex.node(b"first")?;
    let s = ex.node(b"second")?;
    let fa = ex.node(b"first")?;
    let id = ex.queue_nodes(&[f, s], RecoveryTask::EmbeddedDiscovery)?;
    assert_eq!(
        ex.enqueue_nodes(&[fa, s], RecoveryTask::EmbeddedDiscovery)?,
        EnqueueOutcome::Merged(id)
    );
    assert_eq!(ex.origins(id)?, vec![vec![f, fa], vec![s]]);

    let mut at = Harness::with_policy(|r| r.max_origins_per_candidate = 2);
    let a1 = at.node(b"first")?;
    let a2 = at.node(b"second")?;
    let a1a = at.node(b"first")?;
    let a2a = at.node(b"second")?;
    let aid = at.queue_nodes(&[a1, a2], RecoveryTask::EmbeddedDiscovery)?;
    assert_eq!(
        at.enqueue_nodes(&[a1a, a2a], RecoveryTask::EmbeddedDiscovery)?,
        exhausted(RecoveryResource::OriginCount, 2, 2, 2)
    );
    assert_eq!(at.origins(aid)?, vec![vec![a1], vec![a2]]);

    let mut dedup = Harness::with_policy(|r| r.max_origins_per_candidate = 1);
    let input = dedup.node(b"repeated")?;
    let did = dedup.queue_nodes(&[input, input], RecoveryTask::EmbeddedDiscovery)?;
    assert_eq!(dedup.candidate(did)?.inputs().len(), 2);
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
    assert_eq!(coord.parent_links_retained(), 0);
    assert_eq!(coord.lineage_work_charged(), 0);
    assert_eq!(coord.remaining_lineage_work(), 509);
    assert_eq!(coord.context_aliases_retained(), 0);
    assert_eq!(coord.pending_origin_links_retained(), 0);

    let mut tr = Harness::new();
    let origin = tr.node(b"work")?;
    let tid = tr.queue(origin, rev())?;
    assert_eq!(tr.coord.remaining_work_bytes(), policy().max_work_bytes);
    assert_eq!(tr.pop(), Ok(Some(tid)));
    assert_eq!(tr.coord.charge_work(tid, 7), Ok(BudgetCheck::WithinBudget));
    assert_eq!(tr.coord.remaining_work_bytes(), policy().max_work_bytes - 7);
    assert_eq!(tr.coord.work_bytes_charged(), 7);

    for check_output in [false, true] {
        let mut h = Harness::with_policy(|r| {
            r.max_work_bytes = 1;
            r.max_output_bytes = 1;
        });
        let n = h.node(b"two bytes")?;
        let id = h.queue(n, rev())?;
        assert_eq!(h.pop(), Ok(Some(id)));
        let (actual, res) = if check_output {
            (h.coord.check_output(id, 2), RecoveryResource::OutputBytes)
        } else {
            (h.coord.charge_work(id, 2), RecoveryResource::WorkBytes)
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
        assert!(matches!(
            h.state(id),
            Some(RecoveryCandidateState::Finished {
                result: RecoveryResult::ResourceExhausted { resource, .. },
                ..
            }) if *resource == res
        ));
    }
    Ok(())
}
