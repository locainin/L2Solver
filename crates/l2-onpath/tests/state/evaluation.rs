use l2_onpath::{
    AssessmentPhase, AssessmentSession, AssessmentStatus, CheckKind, NeighborDisposition,
    PathExpectation,
};

use super::support::{
    CanaryFixture, Scenario, TestResult, advance_to_armed_with_unavailable_origin,
    assert_limitation, budget_time, budget_timebase, canary_for, cleanup_receipt, finish_cleanup,
    packet_ref, receiver_interface, result, session_at_transitions, session_with_stimulus,
    stim_receipt, transition, tx,
};

#[test]
fn structurally_committed_cannot_protected_result() -> TestResult {
    let scenario = Scenario::blocked()?;
    let mut session = session_at_transitions(&scenario, NeighborDisposition::ConflictRejected)?;
    assert_eq!(result(&session.evaluate())?.canary_traversals(), 0);

    let canary = canary_for(&scenario.plan)?;
    session.record_blocked_canary_wire(
        &canary.wire,
        &canary.key,
        canary.tx()?,
        canary.window(0, true)?,
        packet_ref(0xb1, 1)?,
        budget_time(6)?,
    )?;
    assert_eq!(session.phase(), AssessmentPhase::CanariesRecorded);

    // Cleanup is recorded one endpoint at a time so the phase boundary stays covered
    let (first, second) = (scenario.ep(0)?, scenario.ep(1)?);
    session.record_cleanup(
        &cleanup_receipt(first, 3, first.binding(), true, 1)?,
        budget_time(50)?,
    )?;
    assert_eq!(session.phase(), AssessmentPhase::CleanupInProgress);
    session.record_cleanup(
        &cleanup_receipt(second, 4, second.binding(), true, 2)?,
        budget_time(50)?,
    )?;
    assert_eq!(session.phase(), AssessmentPhase::CleanupRecorded);

    let report = session.evaluate();
    assert_eq!(
        (report.phase(), report.status(), report.overall_status()),
        (
            AssessmentPhase::CleanupRecorded,
            AssessmentStatus::Inconclusive,
            AssessmentStatus::Inconclusive
        )
    );
    let check = result(&report)?;
    assert_eq!(
        (check.status(), check.defensible_evidence(), check.check()),
        (
            AssessmentStatus::Inconclusive,
            false,
            CheckKind::ArpSpoofSusceptibility
        )
    );
    assert_eq!(
        (
            check.committed_stimuli(),
            check.planned_stimuli(),
            check.transitions(),
            check.canary_traversals()
        ),
        (1, 1, 1, 1)
    );
    assert_limitation(&report, "check-specific semantic binding")?;
    assert_limitation(&report, "physical qualification")?;
    assert_eq!(
        check.evidence_packets(),
        [packet_ref(0xa1, 1)?, packet_ref(0xb1, 1)?]
    );
    Ok(())
}

#[test]
fn assessment_status_predicates() {
    assert!(
        AssessmentStatus::Protected.is_protected() && !AssessmentStatus::Protected.is_vulnerable()
    );
    assert!(
        AssessmentStatus::Vulnerable.is_vulnerable()
            && !AssessmentStatus::Vulnerable.is_protected()
    );
    assert!(
        !AssessmentStatus::Inconclusive.is_vulnerable()
            && !AssessmentStatus::Inconclusive.is_protected()
    );
}

fn assert_unvalidated_stimulus_inconclusive(
    exp: PathExpectation,
    disp: NeighborDisposition,
    arrived: bool,
    win_quality: (u64, bool),
) -> TestResult {
    let sc = Scenario::for_expectation(exp)?;
    let mut session = session_at_transitions(&sc, disp)?;
    let canary = canary_for(&sc.plan)?;
    let win = canary.window(win_quality.0, win_quality.1)?;
    if arrived {
        session.record_canary_wire(
            &canary.wire,
            &canary.key,
            CanaryFixture::evidence(canary.tx()?, win, receiver_interface()?, 27)?,
            budget_time(6)?,
        )?;
    } else {
        session.record_blocked_canary_wire(
            &canary.wire,
            &canary.key,
            canary.tx()?,
            win,
            packet_ref(0xb1, 1)?,
            budget_time(6)?,
        )?;
    }
    finish_cleanup(&mut session, &sc.plan, true)?;
    let report = session.evaluate();
    assert_eq!(
        (
            result(&report)?.status(),
            result(&report)?.defensible_evidence()
        ),
        (AssessmentStatus::Inconclusive, false)
    );
    assert_limitation(&report, "check-specific semantic binding")?;
    Ok(())
}

#[test]
fn missing_original_and_unvalidated_stimulus_outcomes_stay_inconclusive() -> TestResult {
    let scenario = Scenario::blocked()?;
    let mut unavail = AssessmentSession::new(&scenario.plan, budget_timebase()?);
    advance_to_armed_with_unavailable_origin(&mut unavail, &scenario.plan, true)?;
    unavail.record_stimulus(
        stim_receipt(scenario.stimulus, tx(scenario.stimulus)?, 1)?,
        budget_time(4)?,
    )?;
    unavail.record_transition(
        transition(scenario.stimulus, NeighborDisposition::ConflictRejected, 0)?,
        budget_time(5)?,
    )?;
    let c = canary_for(&scenario.plan)?;
    unavail.record_blocked_canary_wire(
        &c.wire,
        &c.key,
        c.tx()?,
        c.window(0, true)?,
        packet_ref(0xb1, 1)?,
        budget_time(6)?,
    )?;
    finish_cleanup(&mut unavail, &scenario.plan, true)?;
    let report = unavail.evaluate();
    assert_eq!(
        (
            result(&report)?.status(),
            result(&report)?.defensible_evidence()
        ),
        (AssessmentStatus::Inconclusive, false)
    );
    assert_limitation(
        &report,
        "original binding evidence source reference is unavailable",
    )?;

    // Unvalidated generic stimuli stay inconclusive across path, disposition, and arrival variants
    for (exp, disp, arrived, win_quality) in [
        (
            PathExpectation::Blocked,
            NeighborDisposition::ConflictAccepted,
            true,
            (0, true),
        ),
        (
            PathExpectation::Forwarded,
            NeighborDisposition::ConflictRejected,
            false,
            (0, true),
        ),
        (
            PathExpectation::Blocked,
            NeighborDisposition::ConflictRejected,
            true,
            (0, true),
        ),
        (
            PathExpectation::Blocked,
            NeighborDisposition::ConflictRejected,
            true,
            (1, false),
        ),
    ] {
        assert_unvalidated_stimulus_inconclusive(exp, disp, arrived, win_quality)?;
    }
    Ok(())
}

#[test]
fn incomplete_restoration_capture_loss_and_missing_canary_stay_inconclusive() -> TestResult {
    let scenario = Scenario::blocked()?;
    let canary = canary_for(&scenario.plan)?;
    let mut session = session_at_transitions(&scenario, NeighborDisposition::ConflictAccepted)?;
    session.record_canary_wire(
        &canary.wire,
        &canary.key,
        CanaryFixture::evidence(
            canary.tx()?,
            canary.window(0, true)?,
            receiver_interface()?,
            27,
        )?,
        budget_time(6)?,
    )?;
    assert_eq!(
        session.evaluate().overall_status(),
        AssessmentStatus::Inconclusive
    );

    finish_cleanup(&mut session, &scenario.plan, false)?;
    let incomplete = session.evaluate();
    assert_eq!(
        (
            incomplete.overall_status(),
            result(&incomplete)?.defensible_evidence()
        ),
        (AssessmentStatus::Inconclusive, false)
    );
    assert_limitation(&incomplete, "not restored")?;

    let mut lossy = session_with_stimulus(&scenario)?;
    lossy.record_transition(
        transition(scenario.stimulus, NeighborDisposition::ConflictRejected, 1)?,
        budget_time(5)?,
    )?;
    lossy.record_canary_wire(
        &canary.wire,
        &canary.key,
        CanaryFixture::evidence(
            canary.tx()?,
            canary.window(0, true)?,
            receiver_interface()?,
            27,
        )?,
        budget_time(6)?,
    )?;
    finish_cleanup(&mut lossy, &scenario.plan, true)?;
    let lossy_report = lossy.evaluate();
    assert_eq!(
        lossy_report.overall_status(),
        AssessmentStatus::Inconclusive
    );
    assert_limitation(&lossy_report, "capture loss")?;

    let no_canary = Scenario::without_canary()?;
    let s = session_at_transitions(&no_canary, NeighborDisposition::ConflictRejected)?;
    let report = s.evaluate();
    assert_eq!(report.overall_status(), AssessmentStatus::Inconclusive);
    assert_limitation(&report, "no authenticated canary expectation")?;
    Ok(())
}
