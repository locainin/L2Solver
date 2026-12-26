use super::*;

pub(super) const BASE64_HEX_INPUT: &[u8] = b"ZGVhZA==";

pub(super) fn queued_discovery(
    case: &Case,
    input_node: u64,
    policy: &RecoveryExecutionPolicy,
) -> Result<
    (
        RecoveryCoordinator,
        l2_workbench::recovery::RecoveryCandidateId,
    ),
    Box<dyn Error>,
> {
    let mut coordinator = RecoveryCoordinator::new(policy.resources);
    let candidate_id = super::super::queued(coordinator.enqueue(
        case,
        input_node,
        RecoveryTask::TransformDiscovery,
    )?)?;
    assert_eq!(coordinator.pop_next()?, Some(candidate_id));
    Ok((coordinator, candidate_id))
}

pub(super) fn proposal_candidate_id(
    executor: &Executor<'_>,
    recipe: &l2_workbench::derivation::Recipe,
) -> Result<l2_workbench::recovery::RecoveryCandidateId, Box<dyn Error>> {
    executor
        .transform_proposal_receipts
        .keys()
        .copied()
        .find(|candidate_id| {
            executor
                .coordinator
                .candidate(*candidate_id)
                .is_some_and(|candidate| {
                    candidate.task() == &RecoveryTask::Transform(recipe.clone())
                })
        })
        .ok_or_else(|| "transform proposal candidate is missing".into())
}

pub(super) fn proposal_origins(
    executor: &Executor<'_>,
    candidate_id: l2_workbench::recovery::RecoveryCandidateId,
) -> Result<BTreeSet<u64>, Box<dyn Error>> {
    let candidate = executor
        .coordinator
        .candidate(candidate_id)
        .ok_or("transform proposal candidate was not retained")?;
    Ok(candidate
        .inputs()
        .first()
        .ok_or("transform proposal input is missing")?
        .origin_node_ids()
        .iter()
        .copied()
        .collect())
}

pub(super) type ScheduleSignature = (Vec<(String, usize, String, Vec<usize>)>, Vec<Vec<u8>>);

pub(super) fn run_signature() -> Result<ScheduleSignature, Box<dyn Error>> {
    let mut case = Case::new();
    source(&mut case, "http_body", BASE64_HEX_INPUT)?;
    let outcome = execute(&mut case, &automatic_recovery_plan(), &policy())?;
    let schedule = outcome
        .candidates
        .iter()
        .map(|candidate| {
            Ok((
                serde_json::to_string(candidate.task())?,
                candidate.depth(),
                candidate
                    .inputs()
                    .first()
                    .ok_or("candidate input is missing")?
                    .blob_id()
                    .to_owned(),
                candidate
                    .parent_ids()
                    .iter()
                    .map(|parent| parent.index())
                    .collect(),
            ))
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let reports = case
        .nodes()
        .iter()
        .filter(|node| node.kind == "recovery_transform_proposal_report")
        .map(|node| {
            let blob_id = node.blob.as_deref().ok_or("report blob is missing")?;
            case.blobs()
                .iter()
                .find(|blob| blob.id == blob_id)
                .map(|blob| blob.bytes.clone())
                .ok_or_else(|| "report blob bytes are missing".into())
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    Ok((schedule, reports))
}

pub(super) fn transform_for<'a>(
    candidates: &'a [RecoveryCandidate],
    recipe: &l2_workbench::derivation::Recipe,
    input: &[u8],
) -> Result<&'a RecoveryCandidate, Box<dyn Error>> {
    candidates
        .iter()
        .find(|candidate| {
            candidate.task() == &RecoveryTask::Transform(recipe.clone())
                && candidate
                    .inputs()
                    .first()
                    .is_some_and(|entry| entry.blob_id() == blob_id(input))
        })
        .ok_or_else(|| "expected transform candidate is missing".into())
}

pub(super) fn automatic_recovery_plan() -> RecoveryPlan {
    RecoveryPlan {
        discover_transforms: true,
        ..RecoveryPlan::default()
    }
}

pub(super) fn discovery_report_for_input(
    case: &Case,
    candidates: &[RecoveryCandidate],
    input_node: u64,
) -> Result<Value, Box<dyn Error>> {
    let node_id = discovery_report_node_for_input(case, candidates, input_node)?;
    let node = case
        .nodes()
        .iter()
        .find(|node| node.id == node_id)
        .ok_or("proposal report node is missing")?;
    let blob_id = node
        .blob
        .as_deref()
        .ok_or("proposal report blob is missing")?;
    let bytes = &case
        .blobs()
        .iter()
        .find(|blob| blob.id == blob_id)
        .ok_or("proposal report bytes are missing")?
        .bytes;
    Ok(serde_json::from_slice(bytes)?)
}

pub(super) fn discovery_report_node_for_input(
    case: &Case,
    candidates: &[RecoveryCandidate],
    input_node: u64,
) -> Result<u64, Box<dyn Error>> {
    let candidate = candidates
        .iter()
        .find(|candidate| {
            candidate.task() == &RecoveryTask::TransformDiscovery
                && candidate
                    .inputs()
                    .first()
                    .is_some_and(|input| input.origin_node_ids() == [input_node])
        })
        .ok_or("discovery candidate is missing")?;
    let RecoveryCandidateState::Finished {
        stage: RecoveryStage::TransformDiscovery,
        result: RecoveryResult::Hypothesis { node_id },
    } = candidate.state()
    else {
        return Err("discovery candidate did not finish as a hypothesis".into());
    };
    if !case.nodes().iter().any(|node| node.id == *node_id) {
        return Err("proposal report node is missing".into());
    }
    Ok(*node_id)
}

pub(super) fn expected_source_discovery_work(input: &[u8]) -> Result<usize, Box<dyn Error>> {
    let scan_bound =
        l2_workbench::recovery::regions::transform_discovery_scan_work_bound(input.len())
            .ok_or("transform discovery work bound is not representable")?;
    scan_bound
        .checked_add(input.len())
        .ok_or_else(|| "source validation work bound is not representable".into())
}
