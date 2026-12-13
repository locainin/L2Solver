use l2_onpath::{
    AssessmentPhase, AssessmentSession, CleanupReceipt, NeighborDisposition, PrecheckReceipt,
    ReceiptError,
};

use super::support::{
    Scenario, TestResult, advance_to_armed_with_unavailable_origin, assert_limitation,
    assert_receipt_err, budget_time, budget_timebase, canary_for, cleanup_receipt, finish_cleanup,
    packet_ref, result, session_armed, session_at_transitions,
};

#[test]
fn preserves_borrowed_cleanup_evidence() -> TestResult {
    let scenario = Scenario::blocked()?;
    let mut session = session_armed(&scenario.plan)?;
    let ep = scenario.ep(0)?;
    let mut receipt = cleanup_receipt(ep, 3, ep.binding(), true, 1)?;
    let accepted = receipt;

    session.record_cleanup(&receipt, budget_time(50)?)?;
    assert_eq!(session.phase(), AssessmentPhase::CleanupInProgress);
    session.record_cleanup(&receipt, budget_time(51)?)?;
    receipt = receipt.with_capture_loss(1);
    assert_receipt_err(
        session.record_cleanup(&receipt, budget_time(52)?),
        ReceiptError::ConflictingReceipt,
    );

    assert_eq!(
        session
            .evaluate()
            .lifecycle_evidence()
            .cleanup_receipts()
            .collect::<Vec<_>>(),
        [&accepted]
    );
    finish_cleanup(&mut session, &scenario.plan, true)?;
    assert_eq!(session.phase(), AssessmentPhase::CleanupRecorded);
    Ok(())
}

#[test]
fn lifecycle_sources_separate_unavailable_and_missing_receipts() -> TestResult {
    let scenario = Scenario::blocked()?;
    let mut full = session_at_transitions(&scenario, NeighborDisposition::ConflictRejected)?;
    let c = canary_for(&scenario.plan)?;
    full.record_blocked_canary_wire(
        &c.wire,
        &c.key,
        c.tx()?,
        c.window(0, true)?,
        packet_ref(0xb1, 1)?,
        budget_time(6)?,
    )?;
    finish_cleanup(&mut full, &scenario.plan, true)?;
    let report = full.evaluate();
    let ev = report.lifecycle_evidence();
    assert_eq!(
        ev.original_bindings()
            .map(|r| r.evidence_origin().packet())
            .collect::<Vec<_>>(),
        [Some(packet_ref(0x22, 1)?), Some(packet_ref(0x22, 2)?)]
    );
    assert_eq!(
        ev.cleanup_receipts()
            .map(CleanupReceipt::evidence_packet)
            .collect::<Vec<_>>(),
        [packet_ref(0xc1, 1)?, packet_ref(0xc1, 2)?]
    );
    assert_eq!(
        (
            ev.missing_original_bindings().count(),
            ev.missing_cleanup_receipts().count()
        ),
        (0, 0)
    );
    assert_eq!(
        result(&report)?.evidence_packets(),
        [packet_ref(0xa1, 1)?, packet_ref(0xb1, 1)?]
    );

    let mut unavail = AssessmentSession::new(&scenario.plan, budget_timebase()?);
    advance_to_armed_with_unavailable_origin(&mut unavail, &scenario.plan, true)?;
    let u_report = unavail.evaluate();
    let u_ev = u_report.lifecycle_evidence();
    assert_eq!(
        u_ev.original_bindings()
            .map(|r| r.evidence_origin().packet())
            .collect::<Vec<_>>(),
        [None, Some(packet_ref(0x22, 2)?)]
    );
    assert_eq!(
        (
            u_ev.missing_original_bindings().count(),
            u_ev.missing_cleanup_receipts().count()
        ),
        (0, 2)
    );
    assert_limitation(
        &u_report,
        "original binding evidence source reference is unavailable",
    )?;

    let mut pre = AssessmentSession::new(&scenario.plan, budget_timebase()?);
    pre.record_precheck(
        PrecheckReceipt::complete_for_endpoints(
            *scenario.plan.run_id(),
            u16::try_from(scenario.plan.endpoints().len())?,
        )?,
        budget_time(1)?,
    )?;
    let p_report = pre.evaluate();
    let p_ev = p_report.lifecycle_evidence();
    assert_eq!(
        (
            p_ev.original_bindings().len(),
            p_ev.missing_original_bindings().count(),
            p_ev.cleanup_receipts().len(),
            p_ev.missing_cleanup_receipts().count()
        ),
        (0, 2, 0, 2)
    );
    Ok(())
}
