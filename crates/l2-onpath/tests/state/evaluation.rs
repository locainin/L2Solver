use l2_onpath::{
    AddressFamily, AssessmentPhase, AssessmentSession, AssessmentStatus, CheckKind,
    NeighborDisposition, NeighborTransitionReceipt, ObservationWindowReceipt, PathExpectation,
};

use super::support::{
    CanaryFixture, RUN, Scenario, TestResult, advance_to_armed_with_unavailable_origin, agent,
    assert_limitation, budget_time, budget_timebase, canary_for, cleanup_receipt,
    endpoint_interface, finish_cleanup, packet_ref, receiver_interface, result,
    session_at_transitions, session_with_stimulus, stim_receipt, transition, tx, window_timing,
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
    assert_eq!(
        (
            AssessmentStatus::Protected.as_str(),
            AssessmentStatus::Vulnerable.as_str(),
            AssessmentStatus::Inconclusive.as_str(),
        ),
        ("protected", "vulnerable", "inconclusive")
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

#[test]
fn multi_check_isolation_missing_stimulus_and_packet_deduplication() -> TestResult {
    let mut scenario = Scenario::blocked()?;
    scenario.plan.add_check(CheckKind::Dai)?;
    let mut session = session_at_transitions(&scenario, NeighborDisposition::ConflictRejected)?;
    let canary = canary_for(&scenario.plan)?;
    // Reuse the stimulus packet reference to verify report packet deduplication
    let shared_pkt = packet_ref(0xa1, 1)?;
    session.record_blocked_canary_wire(
        &canary.wire,
        &canary.key,
        canary.tx()?,
        canary.window(0, true)?,
        shared_pkt,
        budget_time(6)?,
    )?;
    finish_cleanup(&mut session, &scenario.plan, true)?;

    let report = session.evaluate();
    assert_eq!(report.overall_status(), AssessmentStatus::Inconclusive);
    assert_eq!(report.results().len(), 2);

    let arp = report.results().first().ok_or("missing ARP result")?;
    assert_eq!(
        (
            arp.check(),
            arp.committed_stimuli(),
            arp.planned_stimuli(),
            arp.transitions(),
            arp.canary_traversals(),
            arp.evidence_packets(),
        ),
        (
            CheckKind::ArpSpoofSusceptibility,
            1,
            1,
            1,
            1,
            &[shared_pkt][..],
        )
    );
    assert!(
        arp.limitations()
            .iter()
            .any(|text| text.contains("check-specific semantic binding"))
    );
    assert!(
        !arp.limitations()
            .iter()
            .any(|text| text.contains("no planned stimulus"))
    );

    let dai = report.results().get(1).ok_or("missing DAI result")?;
    assert_eq!(
        (
            dai.check(),
            dai.status(),
            dai.defensible_evidence(),
            dai.committed_stimuli(),
            dai.planned_stimuli(),
            dai.transitions(),
            dai.canary_traversals(),
            dai.evidence_packets().is_empty(),
        ),
        (
            CheckKind::Dai,
            AssessmentStatus::Inconclusive,
            false,
            0,
            0,
            0,
            0,
            true,
        )
    );
    assert!(
        dai.limitations()
            .iter()
            .any(|text| text.contains("the selected check has no planned stimulus"))
    );
    Ok(())
}

#[test]
fn cleanup_capture_loss_and_incomplete_transition_window_stay_inconclusive() -> TestResult {
    let scenario = Scenario::blocked()?;
    let canary = canary_for(&scenario.plan)?;

    // Cleanup that restored bindings but reported capture loss remains inconclusive
    let mut lossy_cleanup =
        session_at_transitions(&scenario, NeighborDisposition::ConflictRejected)?;
    lossy_cleanup.record_blocked_canary_wire(
        &canary.wire,
        &canary.key,
        canary.tx()?,
        canary.window(0, true)?,
        packet_ref(0xb1, 1)?,
        budget_time(6)?,
    )?;
    let (first, second) = (scenario.ep(0)?, scenario.ep(1)?);
    lossy_cleanup.record_cleanup(
        &cleanup_receipt(first, 3, first.binding(), true, 1)?.with_capture_loss(1),
        budget_time(50)?,
    )?;
    lossy_cleanup.record_cleanup(
        &cleanup_receipt(second, 4, second.binding(), true, 2)?,
        budget_time(50)?,
    )?;
    let cleanup_report = lossy_cleanup.evaluate();
    assert_eq!(
        cleanup_report.overall_status(),
        AssessmentStatus::Inconclusive
    );
    assert_limitation(&cleanup_report, "capture loss or incomplete observation")?;

    // Zero-loss transition whose window did not complete remains inconclusive
    let mut incomplete_win = session_with_stimulus(&scenario)?;
    let win = ObservationWindowReceipt::new(
        RUN,
        scenario.stimulus.sequence(),
        agent(1)?,
        endpoint_interface(1)?,
        window_timing(scenario.stimulus.sequence(), (10, 21), (11, 15, 17))?,
        0,
        false,
    )?;
    incomplete_win.record_transition(
        NeighborTransitionReceipt::new(
            RUN,
            scenario.stimulus.id(),
            AddressFamily::Ipv4,
            NeighborDisposition::ConflictRejected,
            win,
        )?,
        budget_time(5)?,
    )?;
    incomplete_win.record_blocked_canary_wire(
        &canary.wire,
        &canary.key,
        canary.tx()?,
        canary.window(0, true)?,
        packet_ref(0xb1, 1)?,
        budget_time(6)?,
    )?;
    finish_cleanup(&mut incomplete_win, &scenario.plan, true)?;
    let win_report = incomplete_win.evaluate();
    assert_eq!(win_report.overall_status(), AssessmentStatus::Inconclusive);
    assert_limitation(&win_report, "capture loss or incomplete observation")?;
    Ok(())
}
