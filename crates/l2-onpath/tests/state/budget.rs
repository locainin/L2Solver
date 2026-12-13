use l2_onpath::{
    ArmReceipt, AssessmentPhase, AssessmentPlan, AssessmentSession, CheckKind, EvidenceOrigin,
    OriginalBindingReceipt, PrecheckReceipt, SessionError, Stimulus,
};
use l2_segmentation::{TxCommitment, TxReceipt};

use super::support::{
    RUN, Scenario, TestResult, budget_time, budget_timebase, cleanup_commitment, cleanup_receipt,
    clock, endpoint, ethernet_frame, result, session_armed, stim_receipt, stimulus_commitment,
    transmit_interface, tx_timing,
};

const LONG_STIMULUS_COUNT: u64 = 255;

fn unique_tx(stimulus: Stimulus) -> TestResult<TxReceipt> {
    let seq = stimulus.sequence();
    let commitment = stimulus_commitment(seq)?;
    let event = seq.checked_add(100).ok_or("event ordinal overflow")?;
    Ok(TxReceipt::new(
        RUN,
        seq,
        transmit_interface()?,
        commitment.frame_hash(),
        tx_timing(seq, seq, event)?,
    )?)
}

#[test]
fn experiment_transmits_cannot_exceed_reserved_cleanup_packets() -> TestResult {
    let (first, second) = (endpoint(1, 10)?, endpoint(2, 20)?);
    let mut plan = AssessmentPlan::for_replay(RUN)?;
    plan.add_endpoint(first)?;
    plan.add_endpoint(second)?;
    plan.add_check(CheckKind::ArpSpoofSusceptibility)?;
    let mut stimuli = Vec::new();
    for seq in 1..=LONG_STIMULUS_COUNT {
        let s = Stimulus::new(
            u16::try_from(seq)?,
            CheckKind::ArpSpoofSusceptibility,
            first.id(),
            seq,
        )?;
        plan.add_stimulus(s)?;
        plan.add_commitment(stimulus_commitment(seq)?)?;
        stimuli.push(s);
    }
    plan.add_cleanup_commitment(first.id(), first.family(), cleanup_commitment(first, 300)?)?;
    plan.add_cleanup_commitment(
        second.id(),
        second.family(),
        cleanup_commitment(second, 301)?,
    )?;

    let mut session = session_armed(&plan)?;
    for s in stimuli.iter().take(254) {
        session.record_stimulus(
            stim_receipt(*s, unique_tx(*s)?, s.sequence())?,
            budget_time(4)?,
        )?;
    }
    let last = *stimuli.get(254).ok_or("missing final stimulus")?;
    assert!(matches!(
        session.record_stimulus(
            stim_receipt(last, unique_tx(last)?, last.sequence())?,
            budget_time(4)?
        ),
        Err(SessionError::ResourceBudgetExceeded {
            packets: 257,
            packet_limit: 256,
            ..
        })
    ));
    let report = session.evaluate();
    let usage = result(&report)?.budget_usage();
    assert_eq!(
        (
            usage.packets_used(),
            usage.cleanup_packets_reserved(),
            session.phase()
        ),
        (254, 2, AssessmentPhase::EndpointsArmed)
    );
    Ok(())
}

#[test]
fn precheck_cleanup_exceeds_byte_budget() -> TestResult {
    let endpoints = [endpoint(1, 10)?, endpoint(2, 20)?, endpoint(3, 30)?];
    let mut plan = AssessmentPlan::for_replay(RUN)?;
    plan.add_check(CheckKind::ArpSpoofSusceptibility)?;
    let frame = ethernet_frame(0x0806, &vec![0; 65_521], 0x70);
    for (idx, ep) in endpoints.into_iter().enumerate() {
        plan.add_endpoint(ep)?;
        let c =
            TxCommitment::from_frame_claim(RUN, u64::try_from(idx + 1)?, ep.interface(), &frame)?;
        plan.add_cleanup_commitment(ep.id(), ep.family(), c)?;
    }

    let mut session = AssessmentSession::new(&plan, budget_timebase()?);
    assert!(matches!(
        session.record_precheck(
            PrecheckReceipt::complete_for_endpoints(RUN, 3)?,
            budget_time(1)?
        ),
        Err(SessionError::ResourceBudgetExceeded {
            packets: 3,
            bytes: 196_605,
            byte_limit: 65_536,
            ..
        })
    ));
    assert_eq!(session.phase(), AssessmentPhase::Created);
    Ok(())
}

#[test]
fn receipt_clock_invariants_do_not_advance_state() -> TestResult {
    let first = endpoint(1, 10)?;
    let mut plan = AssessmentPlan::for_replay(RUN)?;
    plan.add_endpoint(first)?;
    plan.add_check(CheckKind::ArpSpoofSusceptibility)?;
    plan.add_cleanup_commitment(first.id(), first.family(), cleanup_commitment(first, 2)?)?;

    let mut session = AssessmentSession::new(&plan, budget_timebase()?);
    session.record_precheck(
        PrecheckReceipt::complete_for_endpoints(RUN, 1)?,
        budget_time(1)?,
    )?;
    let original = OriginalBindingReceipt::new(
        RUN,
        first.binding(),
        first.interface(),
        EvidenceOrigin::Packet(super::support::packet_ref(0x22, 1)?),
    )?;
    assert!(matches!(
        session.record_original_binding(original, clock(0x78, 2)?),
        Err(SessionError::ReceiptClockDomainMismatch { .. })
    ));
    assert_eq!(session.phase(), AssessmentPhase::Precheck);
    session.record_original_binding(original, budget_time(2)?)?;

    let arm = ArmReceipt::new(RUN, first.id(), first.family(), first.interface())?;
    assert!(matches!(
        session.arm_endpoint(arm, budget_time(1)?),
        Err(SessionError::ReceiptClockMovedBackwards { .. })
    ));
    assert_eq!(session.phase(), AssessmentPhase::OriginalBindingRecorded);
    session.arm_endpoint(arm, budget_time(3)?)?;
    assert_eq!(session.phase(), AssessmentPhase::EndpointsArmed);
    Ok(())
}

#[test]
fn deadline_experiment_reserved_cleanup() -> TestResult {
    let scenario = Scenario::blocked()?;
    let mut session = session_armed(&scenario.plan)?;
    let stim = scenario.stimulus;
    assert!(matches!(
        session.record_stimulus(
            stim_receipt(stim, unique_tx(stim)?, stim.sequence())?,
            budget_time(30_002)?
        ),
        Err(SessionError::DurationBudgetExceeded { .. })
    ));
    assert_eq!(
        (
            session.phase(),
            session
                .budget_usage(CheckKind::ArpSpoofSusceptibility)
                .packets_used()
        ),
        (AssessmentPhase::EndpointsArmed, 0)
    );

    for (idx, ep) in scenario.plan.endpoints().iter().enumerate() {
        session.record_cleanup(
            &cleanup_receipt(
                *ep,
                u64::try_from(idx + 3)?,
                ep.binding(),
                true,
                u64::try_from(idx + 1)?,
            )?,
            budget_time(30_002)?,
        )?;
        if idx == 0 {
            assert!(matches!(
                session.record_stimulus(
                    stim_receipt(stim, unique_tx(stim)?, stim.sequence())?,
                    budget_time(30_003)?
                ),
                Err(SessionError::WrongPhase {
                    phase: AssessmentPhase::CleanupInProgress,
                    ..
                })
            ));
        }
    }
    assert_eq!(session.phase(), AssessmentPhase::CleanupRecorded);
    let report = session.evaluate();
    let usage = result(&report)?.budget_usage();
    assert_eq!(
        (usage.elapsed_millis(), usage.packets_used()),
        (Some(30_001), 0)
    );
    Ok(())
}
