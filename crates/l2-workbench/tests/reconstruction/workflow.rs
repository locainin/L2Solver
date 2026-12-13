use super::support;
use crate::{TestResult, with_ack};
use l2_workbench::{
    derivation::Constraint,
    hypothesis::{
        CandidateStatus, Family, SearchPlan,
        workflow::{
            FrameSearchOutcome as Outcome, HeldoutCheckStatus as Check,
            RecipeAssessmentStatus as Status, WorkflowError, WorkflowLimits, WorkflowPlan,
            run_reconstructed,
        },
    },
    protocol::{FramingKind, HoldoutBasis},
    reconstruction::{HandshakeStatus, InputSelection, ReconstructionReport, Reconstructor},
};

fn plan() -> WorkflowPlan {
    WorkflowPlan {
        framing_candidates: vec![FramingKind::FixedSize { bytes: 4 }],
        search_plan: SearchPlan {
            families: vec![Family::Hex],
            constraints: vec![Constraint::Prefix {
                bytes: b"h".to_vec(),
            }],
            max_depth: 1,
            max_candidates: 16,
        },
        limits: WorkflowLimits::default(),
    }
}

fn source_id() -> String {
    format!("sha256:{}", l2_workbench::sha256(b"whole source"))
}

fn two_packet_engine() -> TestResult<Reconstructor> {
    let mut rec = Reconstructor::new();
    rec.observe(1, &support::tcp(false, 100, 0x02, b"")?)?;
    rec.observe(2, &support::tcp(false, 101, 0x18, b"6869")?)?;
    Ok(rec)
}

fn selected_sessions(
    count: u32,
    base_src: u16,
    base_dst: u16,
    payload: impl Fn(u32) -> &'static [u8],
) -> TestResult<ReconstructionReport> {
    let mut rec = Reconstructor::new();
    for s in 0..count {
        let first = s * 4 + 1;
        let offset = u16::try_from(s)?;
        let ports = (base_src + offset, base_dst + offset);
        rec.observe_selected(first, &support::tcp_ports(false, ports, 100, 0x02, b"")?)?;
        rec.observe_selected(
            first + 1,
            &support::tcp_ports(false, ports, 101, 0x18, payload(s))?,
        )?;
    }
    Ok(rec.finish()?)
}

#[test]
fn unsupported_frame_marks_partial() -> TestResult {
    let frame = support::tcp(false, 100, 0x02, b"")?;
    let unsupported = l2_capture::CapturedFrame::new(
        frame.bytes().to_vec(),
        frame
            .metadata()
            .clone()
            .with_link_type(l2_capture::LinkType::Unknown(147)),
    )?;
    let mut rec = Reconstructor::new();
    rec.observe_selected(7, &unsupported)?;
    let report = run_reconstructed(&source_id(), &rec.finish()?, &plan())?;
    assert!(report.partial);
    assert_eq!(
        serde_json::to_value(report)?.pointer("/reconstruction/unsupported_frames"),
        Some(&serde_json::json!(1))
    );
    Ok(())
}

#[test]
fn mismatched_bound_source_rejected() -> TestResult {
    let source = source_id();
    let reconstruction = two_packet_engine()?.finish_for_source(&source, 2)?;
    let report = run_reconstructed(&source, &reconstruction, &plan())?;
    assert!(!report.partial && report.source_id == source && report.frames.len() == 1);
    assert!(report.frames.iter().all(|f| f.context.source == source));
    let other = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    assert!(matches!(
        run_reconstructed(other, &reconstruction, &plan()),
        Err(WorkflowError::InvalidPlan(_))
    ));
    Ok(())
}

#[test]
fn bound_source_gap_is_partial() -> TestResult {
    let source = source_id();
    let report = run_reconstructed(
        &source,
        &two_packet_engine()?.finish_for_source(&source, 3)?,
        &plan(),
    )?;
    assert!(report.partial);
    assert_eq!(
        (
            report.reconstruction.first_record,
            report.reconstruction.source_records
        ),
        (1, Some(3))
    );
    Ok(())
}

#[test]
fn unbound_source_is_partial() -> TestResult {
    let report = run_reconstructed(&source_id(), &two_packet_engine()?.finish()?, &plan())?;
    assert!(report.partial && report.reconstruction.source_records.is_none());
    Ok(())
}

#[test]
fn selected_ambiguous_handshake_is_partial() -> TestResult {
    let mut rec = Reconstructor::new();
    let p1 = (40_000, 9_000);
    let p2 = (40_001, 9_001);
    let frames = [
        support::tcp_ports(false, p1, 100, 0x02, b"")?,
        support::tcp_ports(false, p1, 101, 0x18, b"6869")?,
        support::tcp_ports(false, p2, 500, 0x02, b"")?,
        support::tcp_ports(false, p2, 500, 0x02, b"6869")?,
        with_ack(&support::tcp_ports(true, p2, 900, 0x12, b"")?, 501)?,
        with_ack(&support::tcp_ports(true, p2, 900, 0x12, b"")?, 505)?,
    ];
    for (idx, frame) in frames.iter().enumerate() {
        rec.observe_selected(u32::try_from(idx + 1)?, frame)?;
    }
    let reconstruction = rec.finish()?;
    assert_eq!(reconstruction.sessions.len(), 2);
    let session = reconstruction.sessions.get(1).ok_or("missing session")?;
    assert_eq!(
        (session.handshake.status, session.generation_ambiguous),
        (HandshakeStatus::Ambiguous, false)
    );
    let report = run_reconstructed(&source_id(), &reconstruction, &plan())?;
    assert!(report.partial && report.holdout_basis.is_none());
    Ok(())
}

#[test]
fn workflow_reconstructs_held_out_session() -> TestResult {
    let mut rec = Reconstructor::new();
    for (num, ports, seq, flags, body) in [
        (2, (40000, 9000), 100, 0x02, b"".as_slice()),
        (4, (40000, 9000), 103, 0x18, b"69"),
        (8, (40000, 9000), 101, 0x18, b"68"),
        (10, (40001, 9001), 500, 0x02, b""),
        (11, (40001, 9001), 503, 0x18, b"6f"),
        (15, (40001, 9001), 501, 0x18, b"68"),
    ] {
        rec.observe_selected(num, &support::tcp_ports(false, ports, seq, flags, body)?)?;
    }
    let workflow_plan = plan();
    let report = run_reconstructed(&source_id(), &rec.finish()?, &workflow_plan)?;
    assert!(!report.partial);
    assert_eq!(
        (
            report.reconstruction.input_selection,
            report.reconstruction.source_records
        ),
        (Some(InputSelection::SelectedRecords), None)
    );
    assert_eq!(
        (report.source_id.as_str(), &report.framing_candidates),
        (source_id().as_str(), &workflow_plan.framing_candidates)
    );
    assert_eq!(
        report.effective_plan_sha256,
        l2_workbench::sha256(&serde_json::to_vec(&workflow_plan)?)
    );
    assert_eq!(
        (report.frames.len(), report.holdout_basis),
        (2, Some(HoldoutBasis::CompleteSessions))
    );
    assert!(
        report
            .frames
            .iter()
            .all(|f| f.role.is_none() && f.origins.len() == 2 && f.context.source == source_id())
    );
    assert!(report.searches.iter().any(|s| matches!(&s.outcome, Outcome::Completed { report } if report.candidates.iter().any(|c| c.status == CandidateStatus::ConstraintsSatisfied))));
    assert!(report.recipes.iter().any(|r| {
        r.status == Status::ConstraintsSatisfiedOnHeldoutObservations
            && r.heldout_checks.len() == 1
            && r.heldout_checks
                .first()
                .is_some_and(|c| c.constraints_satisfied)
    }));
    assert!(
        report
            .assumptions
            .iter()
            .any(|a| a.contains("not independent corroboration"))
    );
    Ok(())
}

#[test]
fn observed_constraint_over_omitted_heldout() -> TestResult {
    let reconstruction =
        selected_sessions(
            4,
            41_000,
            10_000,
            |s| if s == 2 { b"746f" } else { b"6869" },
        )?;
    let mut workflow_plan = plan();
    workflow_plan.limits.search.max_work_bytes = 18;
    let report = run_reconstructed(&source_id(), &reconstruction, &workflow_plan)?;
    assert!(report.recipes.iter().any(|r| {
        r.status == Status::ContradictedByHeldoutObservation
            && r.heldout_checks
                .iter()
                .any(|c| c.status == Check::ConstraintFailed)
            && r.heldout_checks
                .iter()
                .any(|c| c.status == Check::WorkBudgetExceeded)
    }));
    Ok(())
}

#[test]
fn ambiguous_generations_have_no_holdout() -> TestResult {
    let mut rec = Reconstructor::new();
    for (num, seq, flags, body) in [
        (1, 100, 0x02, b"".as_slice()),
        (3, 101, 0x18, b"6869"),
        (8, 900, 0x02, b""),
        (12, 901, 0x18, b"686f"),
    ] {
        rec.observe_selected(num, &support::tcp(false, seq, flags, body)?)?;
    }
    let report = run_reconstructed(&source_id(), &rec.finish()?, &plan())?;
    assert_eq!((report.frames.len(), report.holdout_basis), (2, None));
    assert!(report.frames.iter().all(|f| f.generation_ambiguous));
    assert!(
        report
            .recipes
            .iter()
            .all(|r| r.status == Status::NoEligibleHeldoutSessions)
    );
    Ok(())
}

#[test]
fn workflow_shares_work_budget_across() -> TestResult {
    let reconstruction = selected_sessions(4, 40_000, 9_000, |_| b"6869")?;
    let mut workflow_plan = plan();
    workflow_plan.limits.search.max_work_bytes = 6;
    let report = run_reconstructed(&source_id(), &reconstruction, &workflow_plan)?;
    assert_eq!((report.work_bytes, report.partial), (6, true));
    assert!(
        report
            .searches
            .iter()
            .any(|s| matches!(s.outcome, Outcome::WorkBudgetExceeded { remaining: 0, .. }))
    );
    assert!(report.recipes.iter().any(|r| {
        r.status == Status::UnresolvedOnBudget
            && r.heldout_checks
                .iter()
                .any(|c| c.status == Check::WorkBudgetExceeded)
    }));
    Ok(())
}

#[test]
fn workflow_result_candidate_heldout_growth() -> TestResult {
    let reconstruction = selected_sessions(8, 42_000, 11_000, |_| b"6869")?;
    let mut workflow_plan = plan();
    workflow_plan.search_plan.families.push(Family::Reverse);
    workflow_plan.limits.max_result_rows = 16;
    let report = run_reconstructed(&source_id(), &reconstruction, &workflow_plan)?;
    assert_eq!(
        (
            report.retained_result_rows,
            report.omitted_searches,
            report.omitted_recipe_assessments,
            report.omitted_heldout_checks
        ),
        (16, 0, 0, 1)
    );
    assert!(report.searches.iter().all(
        |s| matches!(&s.outcome, Outcome::Completed { report } if report.candidates.len() == 3)
    ));
    let recipe = report.recipes.first().ok_or("missing recipe assessment")?;
    assert_eq!(
        (
            report.recipes.len(),
            recipe.heldout_checks.len(),
            recipe.omitted_heldout_checks,
            recipe.status,
            report.partial
        ),
        (1, 3, 1, Status::UnresolvedOnBudget, true)
    );
    Ok(())
}

#[test]
fn workflow_result_plaintext_test_receipts() -> TestResult {
    let reconstruction = selected_sessions(4, 44_000, 13_000, |_| b"6869")?;
    let mut workflow_plan = plan();
    workflow_plan.search_plan.families = vec![Family::KnownPlaintextXor {
        offset: 0,
        bytes: b"66".to_vec(),
        key_lengths: vec![1],
    }];
    workflow_plan.limits.max_result_rows = 3;
    let report = run_reconstructed(&source_id(), &reconstruction, &workflow_plan)?;

    let search_rows: usize = report
        .searches
        .iter()
        .filter_map(|s| match &s.outcome {
            Outcome::Completed { report } => Some(report.candidates.len() + report.key_tests.len()),
            Outcome::InputTooLarge { .. }
            | Outcome::WorkBudgetExceeded { .. }
            | Outcome::ResultBudgetExceeded { .. } => None,
        })
        .sum();
    let assessment_rows: usize = report.recipes.len()
        + report
            .recipes
            .iter()
            .map(|r| r.heldout_checks.len())
            .sum::<usize>();
    assert_eq!(
        (
            report.retained_result_rows,
            search_rows + assessment_rows,
            report.partial
        ),
        (2, 2, true)
    );
    assert!(
        report
            .searches
            .iter()
            .any(|s| matches!(s.outcome, Outcome::ResultBudgetExceeded { .. }))
    );
    assert!(report.searches.iter().any(
        |s| matches!(&s.outcome, Outcome::Completed { report } if !report.key_tests.is_empty())
    ));
    Ok(())
}

#[test]
fn heldout_budget_stays_unresolved() -> TestResult {
    let reconstruction =
        selected_sessions(
            2,
            43_000,
            12_000,
            |s| if s == 0 { b"YWI=" } else { b"YWJj" },
        )?;
    let mut workflow_plan = plan();
    workflow_plan.search_plan.families = vec![Family::Base64];
    workflow_plan.search_plan.constraints = vec![Constraint::Prefix {
        bytes: b"a".to_vec(),
    }];
    workflow_plan.limits.search.max_output_bytes = 2;
    let report = run_reconstructed(&source_id(), &reconstruction, &workflow_plan)?;
    assert!(report.recipes.iter().any(|r| {
        r.status == Status::UnresolvedOnBudget
            && r.heldout_checks
                .iter()
                .any(|c| c.status == Check::ResourceBudgetExceeded)
    }));
    assert!(
        report
            .recipes
            .iter()
            .all(|r| r.status != Status::ContradictedByHeldoutObservation)
    );
    Ok(())
}
