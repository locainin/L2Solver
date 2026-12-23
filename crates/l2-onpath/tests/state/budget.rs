use l2_canary::{AgentKey, Canary, CanaryIdentity, MIN_KEY_LEN, RunId, SessionKey, encode};
use l2_onpath::{
    ArmReceipt, AssessmentPhase, AssessmentPlan, AssessmentSession, AssessmentStatus,
    BudgetTimebase, CanaryExpectation, CheckKind, ClockDomainId, ClockStamp, EvidenceOrigin,
    NeighborDisposition, OriginalBindingReceipt, PathExpectation, PlannedCanaryFrame,
    PrecheckReceipt, SessionError, Stimulus,
};
use l2_segmentation::{TxCommitment, TxReceipt};

use super::support::{
    CanaryFixture, RUN, Scenario, TestResult, advance_to_armed, budget_time, budget_timebase,
    canary_for, cleanup_commitment, cleanup_receipt, clock, endpoint, ethernet_frame, packet_ref,
    result, session_armed, session_at_transitions, stim_receipt, stimulus_commitment, transition,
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

#[test]
fn budget_usage_reports_all_ceilings_bytes_and_pre_start_elapsed() -> TestResult {
    let mut scenario = Scenario::blocked()?;
    scenario
        .plan
        .add_check(CheckKind::DisruptiveCamProtection)?;
    let session = AssessmentSession::new(&scenario.plan, budget_timebase()?);
    let arp_initial = session.budget_usage(CheckKind::ArpSpoofSusceptibility);
    assert_eq!(
        (
            arp_initial.packets_used(),
            arp_initial.bytes_used(),
            arp_initial.cleanup_packets_reserved(),
            arp_initial.cleanup_bytes_reserved(),
            arp_initial.packet_limit(),
            arp_initial.byte_limit(),
            arp_initial.duration_limit_millis(),
            arp_initial.elapsed_millis(),
        ),
        (0, 0, 2, 44, 256, 65_536, 30_000, None)
    );
    let cam_initial = session.budget_usage(CheckKind::DisruptiveCamProtection);
    assert_eq!(
        (
            cam_initial.packet_limit(),
            cam_initial.byte_limit(),
            cam_initial.duration_limit_millis(),
            cam_initial.elapsed_millis(),
        ),
        (512, 131_072, 60_000, None)
    );

    let mut active = session_at_transitions(&scenario, NeighborDisposition::ConflictRejected)?;
    let canary = canary_for(&scenario.plan)?;
    active.record_blocked_canary_wire(
        &canary.wire,
        &canary.key,
        canary.tx()?,
        canary.window(0, true)?,
        packet_ref(0xb1, 1)?,
        budget_time(6)?,
    )?;
    let expected_bytes = scenario
        .plan
        .commitment(1)
        .ok_or("missing stimulus commitment")?
        .frame_length()
        + scenario
            .plan
            .commitment(2)
            .ok_or("missing canary commitment")?
            .frame_length();
    let used = active.budget_usage(CheckKind::ArpSpoofSusceptibility);
    assert_eq!(
        (
            used.packets_used(),
            used.bytes_used(),
            used.cleanup_packets_reserved(),
            used.cleanup_bytes_reserved(),
            used.elapsed_millis(),
        ),
        (2, expected_bytes, 2, 44, Some(5))
    );
    Ok(())
}

fn byte_boundary_plan(
    stimulus_frame_len: usize,
) -> TestResult<(AssessmentPlan, Stimulus, CanaryFixture, TxCommitment)> {
    let (first, second) = (endpoint(1, 10)?, endpoint(2, 20)?);
    let stimulus = Stimulus::new(1, CheckKind::ArpSpoofSusceptibility, first.id(), 1)?;
    let canary = Canary::new(
        CanaryIdentity::new(RunId::from_recorded(RUN)?, first.id(), second.id())?,
        2,
        [3; l2_canary::NONCE_LEN],
    )?;
    let key = SessionKey::derive(
        &AgentKey::new(first.id(), &[9; MIN_KEY_LEN])?,
        &canary.identity(),
    )?;
    let wire = encode(&canary, &key)?.to_vec();
    let canary_frame = ethernet_frame(l2_canary::ETHER_TYPE, &wire, 0x50);
    let planned = PlannedCanaryFrame::from_canary(canary, &key, &canary_frame)?;
    let canary_commit = TxCommitment::from_planned_frame(&planned, transmit_interface()?);

    let payload_len = stimulus_frame_len
        .checked_sub(14)
        .ok_or("stimulus frame shorter than Ethernet header")?;
    let stim_frame = ethernet_frame(0x0800, &vec![0xaa; payload_len], 0x40);
    let stim_commit = TxCommitment::from_frame_claim(RUN, 1, transmit_interface()?, &stim_frame)?;

    let mut plan = AssessmentPlan::for_replay(RUN)?;
    plan.add_endpoint(first)?;
    plan.add_endpoint(second)?;
    plan.add_check(CheckKind::ArpSpoofSusceptibility)?;
    plan.add_stimulus(stimulus)?;
    plan.add_canary(CanaryExpectation::new(canary, PathExpectation::Blocked, 1)?)?;
    plan.add_commitment(stim_commit)?;
    plan.add_commitment(canary_commit)?;
    plan.add_cleanup_commitment(first.id(), first.family(), cleanup_commitment(first, 3)?)?;
    plan.add_cleanup_commitment(second.id(), second.family(), cleanup_commitment(second, 4)?)?;
    Ok((
        plan,
        stimulus,
        CanaryFixture { canary, key, wire },
        stim_commit,
    ))
}

fn stim_tx_for(commitment: TxCommitment) -> TestResult<TxReceipt> {
    Ok(TxReceipt::new(
        RUN,
        1,
        transmit_interface()?,
        commitment.frame_hash(),
        tx_timing(1, 15, 13)?,
    )?)
}

fn canary_frame_len() -> TestResult<usize> {
    Ok(usize::try_from(
        Scenario::blocked()?
            .plan
            .commitment(2)
            .ok_or("missing canary commitment")?
            .frame_length(),
    )?)
}

#[test]
fn experiment_byte_ceiling_exact_fit_and_stimulus_overflow() -> TestResult {
    // Cleanup reserve is 44 bytes (two 22-byte frames); exact fit fills all 65_536 bytes
    let exact_stim_len = 65_536 - 44 - canary_frame_len()?;
    let (exact_plan, stim, canary, stim_commit) = byte_boundary_plan(exact_stim_len)?;
    let mut exact = session_armed(&exact_plan)?;
    exact.record_stimulus(
        stim_receipt(stim, stim_tx_for(stim_commit)?, 1)?,
        budget_time(4)?,
    )?;
    exact.record_transition(
        transition(stim, NeighborDisposition::ConflictRejected, 0)?,
        budget_time(5)?,
    )?;
    exact.record_blocked_canary_wire(
        &canary.wire,
        &canary.key,
        canary.tx()?,
        canary.window(0, true)?,
        packet_ref(0xb1, 1)?,
        budget_time(6)?,
    )?;
    let exact_usage = exact.budget_usage(CheckKind::ArpSpoofSusceptibility);
    assert_eq!(
        (
            exact.phase(),
            exact_usage.packets_used(),
            exact_usage.bytes_used() + u64::try_from(exact_usage.cleanup_bytes_reserved())?,
        ),
        (AssessmentPhase::CanariesRecorded, 2, 65_536)
    );

    // Stimulus alone exceeding byte ceiling by one byte is rejected cleanly
    let (over_stim_plan, stim3, _, stim_commit3) = byte_boundary_plan(65_536 - 44 + 1)?;
    let mut over_stim = session_armed(&over_stim_plan)?;
    assert!(matches!(
        over_stim.record_stimulus(
            stim_receipt(stim3, stim_tx_for(stim_commit3)?, 1)?,
            budget_time(4)?,
        ),
        Err(SessionError::ResourceBudgetExceeded {
            check: CheckKind::ArpSpoofSusceptibility,
            packets: 3,
            bytes: 65_537,
            packet_limit: 256,
            byte_limit: 65_536,
        })
    ));
    let unused = over_stim.budget_usage(CheckKind::ArpSpoofSusceptibility);
    assert_eq!(
        (
            over_stim.phase(),
            unused.packets_used(),
            unused.bytes_used()
        ),
        (AssessmentPhase::EndpointsArmed, 0, 0)
    );
    Ok(())
}

#[test]
fn canary_transmit_cannot_exceed_byte_budget() -> TestResult {
    // One byte beyond the exact fit causes the canary transmit to exceed the byte ceiling
    let over_stim_len = 65_536 - 44 - canary_frame_len()? + 1;
    let (plan, stim, canary, stim_commit) = byte_boundary_plan(over_stim_len)?;
    let mut session = session_armed(&plan)?;
    session.record_stimulus(
        stim_receipt(stim, stim_tx_for(stim_commit)?, 1)?,
        budget_time(4)?,
    )?;
    session.record_transition(
        transition(stim, NeighborDisposition::ConflictRejected, 0)?,
        budget_time(5)?,
    )?;
    assert!(matches!(
        session.record_blocked_canary_wire(
            &canary.wire,
            &canary.key,
            canary.tx()?,
            canary.window(0, true)?,
            packet_ref(0xb1, 1)?,
            budget_time(6)?,
        ),
        Err(SessionError::ResourceBudgetExceeded {
            check: CheckKind::ArpSpoofSusceptibility,
            packets: 4,
            bytes: 65_537,
            packet_limit: 256,
            byte_limit: 65_536,
        })
    ));
    assert_eq!(
        (
            session.phase(),
            session
                .budget_usage(CheckKind::ArpSpoofSusceptibility)
                .packets_used(),
        ),
        (AssessmentPhase::TransitionsRecorded, 1)
    );
    Ok(())
}

fn arm_on_domain(
    session: &mut AssessmentSession,
    plan: &AssessmentPlan,
    domain: ClockDomainId,
) -> TestResult {
    session.record_precheck(
        PrecheckReceipt::complete_for_endpoints(RUN, u16::try_from(plan.endpoints().len())?)?,
        ClockStamp::new(domain, 100)?,
    )?;
    for (idx, ep) in plan.endpoints().iter().enumerate() {
        session.record_original_binding(
            OriginalBindingReceipt::new(
                RUN,
                ep.binding(),
                ep.interface(),
                EvidenceOrigin::Packet(packet_ref(0x22, u64::try_from(idx + 1)?)?),
            )?,
            ClockStamp::new(domain, 110)?,
        )?;
    }
    for ep in plan.endpoints() {
        session.arm_endpoint(
            ArmReceipt::new(RUN, ep.id(), ep.family(), ep.interface())?,
            ClockStamp::new(domain, 120)?,
        )?;
    }
    Ok(())
}

#[test]
fn multi_tick_timebase_and_minimum_duration_ceiling_across_checks() -> TestResult {
    let mut scenario = Scenario::blocked()?;
    scenario
        .plan
        .add_check(CheckKind::DisruptiveCamProtection)?;
    let domain = ClockDomainId::new([0x77; 16])?;
    let mut session = AssessmentSession::new(&scenario.plan, BudgetTimebase::new(domain, 10)?);
    // Precheck at tick 100 anchors the 30_000ms (300_000 tick) minimum check deadline
    arm_on_domain(&mut session, &scenario.plan, domain)?;

    // Exact deadline tick (100 + 300_000) is still permitted
    session.record_stimulus(
        stim_receipt(scenario.stimulus, super::support::tx(scenario.stimulus)?, 1)?,
        ClockStamp::new(domain, 300_100)?,
    )?;
    assert_eq!(
        session
            .budget_usage(CheckKind::ArpSpoofSusceptibility)
            .elapsed_millis(),
        Some(30_000)
    );

    // One tick beyond the minimum check deadline is rejected even though CAM allows 60_000ms
    assert!(matches!(
        session.record_transition(
            transition(scenario.stimulus, NeighborDisposition::ConflictRejected, 0)?,
            ClockStamp::new(domain, 300_101)?,
        ),
        Err(SessionError::DurationBudgetExceeded {
            elapsed_ticks: 300_001,
            limit_ticks: 300_000,
        })
    ));
    assert_eq!(session.phase(), AssessmentPhase::StimuliCommitted);

    // Cleanup bypasses the duration ceiling but still enforces clock domain and monotonicity
    let (first, second) = (scenario.ep(0)?, scenario.ep(1)?);
    let c1 = cleanup_receipt(first, 3, first.binding(), true, 1)?;
    assert!(matches!(
        session.record_cleanup(&c1, clock(0x78, 300_101)?),
        Err(SessionError::ReceiptClockDomainMismatch { .. })
    ));
    assert!(matches!(
        session.record_cleanup(&c1, ClockStamp::new(domain, 300_099)?),
        Err(SessionError::ReceiptClockMovedBackwards {
            previous: 300_100,
            actual: 300_099,
        })
    ));
    session.record_cleanup(&c1, ClockStamp::new(domain, 300_101)?)?;
    assert_eq!(
        session
            .budget_usage(CheckKind::ArpSpoofSusceptibility)
            .elapsed_millis(),
        Some(30_000)
    );
    session.record_cleanup(
        &cleanup_receipt(second, 4, second.binding(), true, 2)?,
        ClockStamp::new(domain, 300_110)?,
    )?;
    assert_eq!(
        (
            session.phase(),
            session
                .budget_usage(CheckKind::ArpSpoofSusceptibility)
                .elapsed_millis(),
        ),
        (AssessmentPhase::CleanupRecorded, Some(30_001))
    );
    Ok(())
}

#[test]
fn zero_check_plan_duration_and_evaluation() -> TestResult {
    let ep = endpoint(1, 10)?;
    let mut plan = AssessmentPlan::for_replay(RUN)?;
    plan.add_endpoint(ep)?;
    plan.add_cleanup_commitment(ep.id(), ep.family(), cleanup_commitment(ep, 3)?)?;

    let mut session = AssessmentSession::new(&plan, budget_timebase()?);
    advance_to_armed(&mut session, &plan)?;
    session.record_cleanup(
        &cleanup_receipt(ep, 3, ep.binding(), true, 1)?,
        budget_time(100_000)?,
    )?;
    let report = session.evaluate();
    assert_eq!(
        (
            session.phase(),
            report.results().is_empty(),
            report.overall_status(),
            report.status(),
        ),
        (
            AssessmentPhase::CleanupRecorded,
            true,
            AssessmentStatus::Inconclusive,
            AssessmentStatus::Inconclusive,
        )
    );
    Ok(())
}
