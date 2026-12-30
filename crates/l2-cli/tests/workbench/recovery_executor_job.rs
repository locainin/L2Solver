use super::tests::{stored_zip_entries, tiny_png};
use super::*;
use crate::arguments::RecoveryProfile;
use l2_workbench::{
    derivation::Operation,
    evidence::Case,
    job::{Counter, Job, Phase, PhaseState},
    recovery::RecoveryTask,
};
use std::error::Error;

#[test]
fn cancelled_job_stops_recovery_before_policy_scans_or_case_mutation() -> Result<(), Box<dyn Error>>
{
    let mut case = Case::new();
    let job = Job::new("cancelled recovery");
    job.request_cancel();

    let error = recover_case_with_job(
        &mut case,
        RecoveryProfile::Fast,
        1024 * 1024,
        Some(&job),
        None,
        None,
        &std::env::temp_dir(),
    )
    .err()
    .ok_or("cancelled recovery unexpectedly completed")?;

    assert!(error.to_string().contains("cancellation was requested"));
    assert_eq!(case.nodes().len(), 0);
    assert_eq!(
        job.snapshot()?
            .phase(Phase::FramingRecordDiscovery)
            .map(|phase| phase.state),
        Some(PhaseState::Pending),
    );
    Ok(())
}

#[test]
fn job_aware_recovery_accepts_profile_and_memory_limits() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let job = Job::new("empty capture");
    let summary = recover_case_with_job(
        &mut case,
        RecoveryProfile::Fast,
        8 * 1024 * 1024,
        Some(&job),
        None,
        None,
        &std::env::temp_dir(),
    )?;

    assert!(summary.case_evidence_collection_complete);
    assert_eq!(case.nodes().len(), 0);
    Ok(())
}

#[test]
fn recovery_forwards_the_shared_budget_to_recursive_expansion() -> Result<(), Box<dyn Error>> {
    // The scheduler can admit the root, but expansion cannot copy its full input
    let archive = stored_zip_entries(&[(b"example.bin", &[0x5a; 8 << 10])])?;
    let mut case = Case::new();
    let root = case.add_bytes_node("http_body", &archive, Vec::new(), serde_json::json!({}))?;
    let budget = l2_workbench::job::MemoryBudget::new(4 << 10);
    let error = recover_case_with_job(
        &mut case,
        RecoveryProfile::Fast,
        8 * 1024 * 1024,
        None,
        Some(&budget),
        None,
        &std::env::temp_dir(),
    )
    .err()
    .ok_or("recursive expansion ignored the shared budget")?;
    assert!(
        matches!(
            error,
            RecoveryExecutionError::Operational {
                stage: RecoveryStage::RecursiveExpansion,
                ..
            }
        ),
        "unexpected failure before archive expansion: {error:?}"
    );
    assert!(matches!(
        crate::memory_error::find(&error),
        Some(l2_workbench::job::MemoryError::Limit { requested, .. })
            if requested == archive.len() as u64
    ));
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    assert!(
        case.nodes()
            .iter()
            .all(|node| node.kind != "archive_member")
    );
    let blob = case
        .node(root)
        .and_then(|node| node.blob.as_deref())
        .and_then(|id| case.blob(id))
        .ok_or("original bytes were lost")?;
    assert_eq!(blob.bytes, archive);
    Ok(())
}

#[test]
fn recovery_job_counts_committed_validated_artifacts_and_archive_members()
-> Result<(), Box<dyn Error>> {
    let (png, archive) = archive_with_duplicate_png_members()?;
    let mut case = Case::new();
    case.add_bytes_node(
        "archive_member",
        &png,
        Vec::new(),
        serde_json::json!({"fixture":"already retained before this run"}),
    )?;
    let archive_node =
        case.add_bytes_node("http_body", &archive, Vec::new(), serde_json::json!({}))?;
    let job = Job::new("archive recovery progress");

    let summary = recover_case_with_job(
        &mut case,
        RecoveryProfile::Fast,
        8 * 1024 * 1024,
        Some(&job),
        None,
        None,
        &std::env::temp_dir(),
    )?;
    let snapshot = job.snapshot()?;
    let validated_artifacts = snapshot
        .counters
        .get(&Counter::ValidatedArtifacts)
        .copied()
        .unwrap_or_default();
    let expanded_members = snapshot
        .counters
        .get(&Counter::ExpandedMembers)
        .copied()
        .unwrap_or_default();
    let retained_members = u64::try_from(
        case.nodes()
            .iter()
            .filter(|node| node.kind == "archive_member")
            .count(),
    )?;
    let committed_members = u64::try_from(
        case.nodes()
            .iter()
            .filter(|node| {
                node.kind == "archive_member"
                    && node
                        .details
                        .get("archive_node")
                        .and_then(serde_json::Value::as_u64)
                        == Some(archive_node)
            })
            .count(),
    )?;

    assert_eq!(summary.validated_artifact_count, 2);
    assert_eq!(retained_members, 3);
    assert_eq!(committed_members, 2);
    assert_eq!(
        validated_artifacts,
        u64::try_from(summary.validated_artifact_count)?
    );
    assert_eq!(expanded_members, committed_members);
    Ok(())
}

fn archive_with_duplicate_png_members() -> Result<(Vec<u8>, Vec<u8>), Box<dyn Error>> {
    let png = tiny_png()?;
    let archive = stored_zip_entries(&[
        (b"first.png", png.as_slice()),
        (b"second.png", png.as_slice()),
    ])?;
    Ok((png, archive))
}

#[test]
fn transform_progress_never_displays_literal_operation_parameters() -> Result<(), Box<dyn Error>> {
    let job = Job::new("redacted transform progress");
    job.start(Phase::AssemblyValidation, None)?;
    let task = RecoveryTask::transform(Operation::XorRepeat {
        key: vec![0xca, 0xfe, 0xba, 0xbe],
        offset: 0,
    });

    JobProgress::new(job.clone()).begin_candidate(&task)?;

    let snapshot = job.snapshot()?;
    assert_eq!(
        snapshot
            .phase(Phase::AssemblyValidation)
            .and_then(|phase| phase.message.as_deref()),
        Some("running transform")
    );
    assert!(!serde_json::to_string(&snapshot)?.contains("202,254,186,190"));
    Ok(())
}
