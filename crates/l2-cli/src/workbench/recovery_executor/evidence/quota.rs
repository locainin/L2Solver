use super::super::{
    Executor, RecoveryCandidateId, RecoveryExecutionError, RecoveryOmission, RecoveryTask,
};
use l2_workbench::{
    evidence::{
        Case, EvidenceError, MAX_BLOBS, MAX_EDGES, MAX_LIMITATIONS, MAX_NODES,
        MAX_TOTAL_DETAILS_BYTES, MAX_TOTAL_SOURCE_RANGES,
    },
    recovery::{
        RecoveryCandidateState, RecoveryError, RecoveryResource, RecoveryResult,
        classify_case_evidence_quota,
    },
};

#[derive(Clone, Copy, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::workbench::recovery_executor) struct CaseEvidenceStop {
    resource: RecoveryResource,
    limit: usize,
    used: usize,
    requested: usize,
}

impl CaseEvidenceStop {
    fn from_omission(omission: &RecoveryOmission) -> Option<Self> {
        let RecoveryOmission::ResourceExhausted {
            resource,
            limit,
            used,
            requested,
            ..
        } = omission
        else {
            return None;
        };
        is_case_evidence_resource(*resource).then_some(Self {
            resource: *resource,
            limit: *limit,
            used: *used,
            requested: *requested,
        })
    }
}

const fn is_case_evidence_resource(resource: RecoveryResource) -> bool {
    matches!(
        resource,
        RecoveryResource::EvidenceEdges
            | RecoveryResource::EvidenceNodes
            | RecoveryResource::EvidenceBlobs
            | RecoveryResource::EvidenceBlobBytes
            | RecoveryResource::EvidenceTotalDetailsBytes
            | RecoveryResource::EvidenceSourceRanges
            | RecoveryResource::EvidenceLimitations
    )
}

pub(in crate::workbench::recovery_executor) fn case_evidence_quota(
    case: &Case,
    error: &EvidenceError,
) -> Option<(RecoveryResource, usize, usize)> {
    let resource = classify_case_evidence_quota(error)?;
    let limit = match error {
        EvidenceError::QuotaExceeded { maximum, .. }
        | EvidenceError::TotalDetailsTooLarge { maximum, .. } => *maximum,
        _ => return None,
    };
    let used = current_case_usage(case, resource)?;
    Some((resource, limit, used))
}

fn current_case_usage(case: &Case, resource: RecoveryResource) -> Option<usize> {
    let usage = case.resource_usage();
    match resource {
        RecoveryResource::EvidenceBlobs => Some(case.blobs().len()),
        RecoveryResource::EvidenceBlobBytes => Some(usage.blob_bytes),
        RecoveryResource::EvidenceTotalDetailsBytes => Some(usage.details_bytes),
        RecoveryResource::EvidenceSourceRanges => Some(usage.source_ranges),
        RecoveryResource::EvidenceLimitations => Some(case.limitations().len()),
        RecoveryResource::EvidenceNodes => Some(case.nodes().len()),
        RecoveryResource::EvidenceEdges => Some(case.edges().len()),
        _ => None,
    }
}

pub(in crate::workbench::recovery_executor) fn recent_case_evidence_stop(
    omissions: &[RecoveryOmission],
) -> Option<CaseEvidenceStop> {
    omissions.iter().find_map(CaseEvidenceStop::from_omission)
}

pub(in crate::workbench::recovery_executor) fn saturated_case_evidence(
    case: &Case,
    task: &RecoveryTask,
) -> Option<CaseEvidenceStop> {
    // Discovery searches finish before report retention, so let the report write classify a full Case quota
    if matches!(
        task,
        RecoveryTask::FramingDiscovery
            | RecoveryTask::TransformDiscovery
            | RecoveryTask::RecordDiscovery
            | RecoveryTask::RelationalTransformDiscovery
            | RecoveryTask::RelationalTransformDiscoveryIncremental
    ) {
        return None;
    }

    let usage = case.resource_usage();
    let candidates = [
        (
            RecoveryResource::EvidenceNodes,
            MAX_NODES,
            case.nodes().len(),
        ),
        (
            RecoveryResource::EvidenceEdges,
            MAX_EDGES,
            case.edges().len(),
        ),
        (
            RecoveryResource::EvidenceBlobs,
            MAX_BLOBS,
            case.blobs().len(),
        ),
        (
            RecoveryResource::EvidenceTotalDetailsBytes,
            MAX_TOTAL_DETAILS_BYTES,
            usage.details_bytes,
        ),
        (
            RecoveryResource::EvidenceSourceRanges,
            MAX_TOTAL_SOURCE_RANGES,
            usage.source_ranges,
        ),
        (
            RecoveryResource::EvidenceLimitations,
            MAX_LIMITATIONS,
            case.limitations().len(),
        ),
    ];
    for (resource, limit, used) in candidates {
        if used >= limit {
            return Some(CaseEvidenceStop {
                resource,
                limit,
                used,
                requested: 1,
            });
        }
    }
    let limit = case.blob_byte_limit()?;
    (usage.blob_bytes >= limit).then_some(CaseEvidenceStop {
        resource: RecoveryResource::EvidenceBlobBytes,
        limit,
        used: usage.blob_bytes,
        requested: 1,
    })
}

impl Executor<'_> {
    pub(in crate::workbench::recovery_executor) fn stop_candidate_for_case_evidence(
        &mut self,
        candidate_id: RecoveryCandidateId,
        stop: CaseEvidenceStop,
        record_omission: bool,
    ) -> Result<(), RecoveryExecutionError> {
        let candidate = self
            .coordinator
            .candidate(candidate_id)
            .ok_or(RecoveryError::UnknownCandidate { id: candidate_id })?;
        // Follow-up evidence writes can hit the Case quota after the primary task has finished
        let has_committed_result = matches!(
            candidate.state(),
            RecoveryCandidateState::Finished { .. } | RecoveryCandidateState::ContextPending { .. }
        );
        let task = candidate.task().clone();
        let origins = candidate
            .inputs()
            .iter()
            .flat_map(|input| input.origin_node_ids().iter().copied())
            .collect::<Vec<_>>();
        if !has_committed_result {
            self.coordinator.finish(
                self.case,
                candidate_id,
                RecoveryResult::ResourceExhausted {
                    resource: stop.resource,
                    limit: stop.limit,
                    used: stop.used,
                    requested: stop.requested,
                },
            )?;
        }
        if record_omission {
            self.omissions.push(RecoveryOmission::ResourceExhausted {
                task,
                input_node_ids: origins,
                resource: stop.resource,
                limit: stop.limit,
                used: stop.used,
                requested: stop.requested,
            });
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn stop_after_case_evidence_error(
        &mut self,
        candidate_id: RecoveryCandidateId,
        error: RecoveryExecutionError,
    ) -> Result<CaseEvidenceStop, RecoveryExecutionError> {
        let RecoveryExecutionError::Evidence(evidence_error) = error else {
            return Err(error);
        };
        let Some((resource, limit, used)) = case_evidence_quota(self.case, &evidence_error) else {
            return Err(RecoveryExecutionError::Evidence(evidence_error));
        };
        let stop = CaseEvidenceStop {
            resource,
            limit,
            used,
            requested: 1,
        };
        self.stop_candidate_for_case_evidence(candidate_id, stop, true)?;
        Ok(stop)
    }
}
