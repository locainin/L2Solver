use l2_onpath::{
    AddressFamily, ArmReceipt, AssessmentPhase, AssessmentPlan, AssessmentSession,
    AssessmentStatus, CheckKind, CleanupReceipt, EvidenceOrigin, ID_LEN, MacAddress,
    NeighborBinding, NeighborDisposition, OriginalBindingReceipt, PrecheckReceipt, ReceiptError,
    SessionError,
};
use l2_segmentation::TxReceipt;

use super::support::{
    CanaryFixture, RUN, Scenario, TestResult, agent, assert_limitation, assert_receipt_err,
    binding_mac, budget_time, budget_timebase, canary_for, cleanup_receipt, cleanup_tx, endpoint,
    endpoint_interface, packet_ref, receiver_interface, result, session_armed,
    session_at_transitions, session_ready_for_cleanup, session_with_stimulus, stim_receipt,
    transition, tx, tx_timing,
};

#[test]
fn early_receipts_are_rejected() -> TestResult {
    let scenario = Scenario::blocked()?;
    let mut session = AssessmentSession::new(&scenario.plan, budget_timebase()?);
    assert_eq!(session.phase(), AssessmentPhase::Created);
    assert!(
        session
            .record_stimulus(
                stim_receipt(scenario.stimulus, tx(scenario.stimulus)?, 1)?,
                budget_time(4)?
            )
            .is_err()
    );
    assert!(
        session
            .record_original_binding(
                OriginalBindingReceipt::new(
                    RUN,
                    scenario.ep(0)?.binding(),
                    endpoint_interface(1)?,
                    EvidenceOrigin::Unavailable
                )?,
                budget_time(2)?,
            )
            .is_err()
    );

    let report = session.evaluate();
    assert_eq!(report.overall_status(), AssessmentStatus::Inconclusive);
    let check = result(&report)?;
    assert_eq!(
        (
            check.committed_stimuli(),
            check.planned_stimuli(),
            check.transitions()
        ),
        (0, 1, 0)
    );

    let mut empty_plan = AssessmentPlan::for_replay(RUN)?;
    empty_plan.add_check(CheckKind::ArpSpoofSusceptibility)?;
    assert_eq!(
        result(&AssessmentSession::new(&empty_plan, budget_timebase()?).evaluate())?
            .planned_stimuli(),
        0
    );

    for expected in [
        "precheck was not completed cleanly",
        "original bindings are missing",
        "controlled endpoints were not armed",
        "committed bounded stimulus receipts are incomplete",
        "neighbor transition receipts are incomplete",
        "authenticated canary traversal receipts are incomplete",
        "cleanup or restoration receipts are missing",
    ] {
        assert_limitation(&report, expected)?;
    }
    Ok(())
}

fn check_original_binding_and_arm_gates(
    session: &mut AssessmentSession,
    scenario: &Scenario,
) -> TestResult {
    let (first, second) = (scenario.ep(0)?, scenario.ep(1)?);
    let unknown = NeighborBinding::new(
        agent(9)?,
        "192.0.2.9".parse()?,
        MacAddress::new([0x02, 0, 0, 0, 0, 9])?,
    )?;
    for bad_orig in [
        OriginalBindingReceipt::new(
            [9; ID_LEN],
            first.binding(),
            first.interface(),
            EvidenceOrigin::Packet(packet_ref(0x22, 1)?),
        )?,
        OriginalBindingReceipt::new(
            RUN,
            binding_mac(first.binding(), 9)?,
            first.interface(),
            EvidenceOrigin::Packet(packet_ref(0x22, 1)?),
        )?,
        OriginalBindingReceipt::new(
            RUN,
            unknown,
            endpoint_interface(9)?,
            EvidenceOrigin::Packet(packet_ref(0x22, 2)?),
        )?,
    ] {
        assert!(
            session
                .record_original_binding(bad_orig, budget_time(2)?)
                .is_err()
        );
    }

    let first_orig = OriginalBindingReceipt::new(
        RUN,
        first.binding(),
        first.interface(),
        EvidenceOrigin::Packet(packet_ref(0x22, 1)?),
    )?;
    session.record_original_binding(first_orig, budget_time(2)?)?;
    session.record_original_binding(first_orig, budget_time(2)?)?;
    session.record_original_binding(
        OriginalBindingReceipt::new(
            RUN,
            second.binding(),
            second.interface(),
            EvidenceOrigin::Packet(packet_ref(0x22, 2)?),
        )?,
        budget_time(2)?,
    )?;
    assert_eq!(session.phase(), AssessmentPhase::OriginalBindingRecorded);

    assert_receipt_err(
        session.arm_endpoint(
            ArmReceipt::new([9; ID_LEN], first.id(), first.family(), first.interface())?,
            budget_time(3)?,
        ),
        ReceiptError::WrongRun,
    );
    assert_receipt_err(
        session.arm_endpoint(
            ArmReceipt::new(RUN, agent(9)?, AddressFamily::Ipv4, endpoint_interface(9)?)?,
            budget_time(3)?,
        ),
        ReceiptError::UnknownEndpoint {
            endpoint: agent(9)?,
        },
    );
    let first_arm = ArmReceipt::new(RUN, first.id(), first.family(), first.interface())?;
    session.arm_endpoint(first_arm, budget_time(3)?)?;
    // Identical re-arm is idempotent and leaves phase unchanged
    session.arm_endpoint(first_arm, budget_time(3)?)?;
    assert_eq!(session.phase(), AssessmentPhase::OriginalBindingRecorded);
    session.arm_endpoint(
        ArmReceipt::new(RUN, second.id(), second.family(), second.interface())?,
        budget_time(3)?,
    )?;
    assert_eq!(session.phase(), AssessmentPhase::EndpointsArmed);
    Ok(())
}

#[test]
fn precheck_prerequisites_and_planned_gate_receipts() -> TestResult {
    let mut no_cleanup = AssessmentPlan::for_replay(RUN)?;
    no_cleanup.add_endpoint(endpoint(1, 10)?)?;
    no_cleanup.add_check(CheckKind::ArpSpoofSusceptibility)?;
    let mut s_nc = AssessmentSession::new(&no_cleanup, budget_timebase()?);
    assert!(matches!(
        s_nc.record_precheck(
            PrecheckReceipt::complete_for_endpoints(RUN, 1)?,
            budget_time(1)?
        ),
        Err(SessionError::CleanupCommitmentsIncomplete)
    ));
    assert_eq!(s_nc.phase(), AssessmentPhase::Created);

    let scenario = Scenario::blocked()?;
    let mut session = AssessmentSession::new(&scenario.plan, budget_timebase()?);
    assert_eq!(session.plan(), &scenario.plan);
    for bad_precheck in [
        PrecheckReceipt::complete_for_endpoints(RUN, 1)?,
        PrecheckReceipt::new(RUN, 2, 1, true)?,
        PrecheckReceipt::new(RUN, 2, 0, false)?,
    ] {
        assert!(matches!(
            session.record_precheck(bad_precheck, budget_time(1)?),
            Err(SessionError::PrecheckIncomplete)
        ));
        assert_eq!(session.phase(), AssessmentPhase::Created);
    }
    assert_receipt_err(
        session.record_precheck(
            PrecheckReceipt::complete_for_endpoints([9; ID_LEN], 2)?,
            budget_time(1)?,
        ),
        ReceiptError::WrongRun,
    );
    assert_eq!(session.phase(), AssessmentPhase::Created);
    let precheck = PrecheckReceipt::complete_for_endpoints(RUN, 2)?;
    session.record_precheck(precheck, budget_time(1)?)?;
    assert!(matches!(
        session.record_precheck(precheck, budget_time(1)?),
        Err(SessionError::WrongPhase {
            phase: AssessmentPhase::Precheck,
            ..
        })
    ));
    check_original_binding_and_arm_gates(&mut session, &scenario)
}

#[test]
fn original_arm_and_cleanup_interface_mismatches_do_not_mutate() -> TestResult {
    let scenario = Scenario::blocked()?;
    let first = scenario.ep(0)?;
    let wrong_if = endpoint_interface(90)?;
    let mismatch = ReceiptError::EndpointInterfaceMismatch {
        expected: first.interface(),
        actual: wrong_if,
    };

    let mut session = AssessmentSession::new(&scenario.plan, budget_timebase()?);
    session.record_precheck(
        PrecheckReceipt::complete_for_endpoints(RUN, 2)?,
        budget_time(1)?,
    )?;
    assert_receipt_err(
        session.record_original_binding(
            OriginalBindingReceipt::new(
                RUN,
                first.binding(),
                wrong_if,
                EvidenceOrigin::Unavailable,
            )?,
            budget_time(2)?,
        ),
        mismatch,
    );
    assert_eq!(session.phase(), AssessmentPhase::Precheck);
    for ep in scenario.plan.endpoints() {
        session.record_original_binding(
            OriginalBindingReceipt::new(
                RUN,
                ep.binding(),
                ep.interface(),
                EvidenceOrigin::Packet(packet_ref(0x22, 1)?),
            )?,
            budget_time(2)?,
        )?;
    }
    assert_eq!(session.phase(), AssessmentPhase::OriginalBindingRecorded);
    assert_receipt_err(
        session.arm_endpoint(
            ArmReceipt::new(RUN, first.id(), first.family(), wrong_if)?,
            budget_time(3)?,
        ),
        mismatch,
    );
    assert_eq!(session.phase(), AssessmentPhase::OriginalBindingRecorded);
    for ep in scenario.plan.endpoints() {
        session.arm_endpoint(
            ArmReceipt::new(RUN, ep.id(), ep.family(), ep.interface())?,
            budget_time(3)?,
        )?;
    }
    assert_eq!(session.phase(), AssessmentPhase::EndpointsArmed);

    let mut cleanup_session = session_ready_for_cleanup(&scenario)?;
    assert_receipt_err(
        cleanup_session.record_cleanup(
            &CleanupReceipt::new(
                RUN,
                wrong_if,
                first.binding(),
                true,
                cleanup_tx(first, 3)?,
                packet_ref(0xc1, 1)?,
            )?,
            budget_time(50)?,
        ),
        mismatch,
    );
    assert_eq!(cleanup_session.phase(), AssessmentPhase::CanariesRecorded);
    cleanup_session.record_cleanup(
        &cleanup_receipt(first, 3, first.binding(), true, 1)?,
        budget_time(50)?,
    )?;
    assert_eq!(cleanup_session.phase(), AssessmentPhase::CleanupInProgress);
    Ok(())
}

#[test]
fn cleanup_binding_scope_outcome_validated() -> TestResult {
    let scenario = Scenario::blocked()?;
    let (first, second) = (scenario.ep(0)?, scenario.ep(1)?);
    let original = first.binding();
    let changed = binding_mac(original, 0xaa)?;
    let bad_scopes = [
        binding_mac(second.binding(), 0xbb)?,
        NeighborBinding::new(
            first.id(),
            "2001:db8::10".parse()?,
            MacAddress::new([0x02, 0, 0, 0, 0, 0xcc])?,
        )?,
        NeighborBinding::new(
            first.id(),
            "192.0.2.11".parse()?,
            MacAddress::new([0x02, 0, 0, 0, 0, 0xdd])?,
        )?,
    ];

    for (observed, restored) in [(original, false), (changed, true)]
        .into_iter()
        .chain(bad_scopes.into_iter().flat_map(|b| [(b, false), (b, true)]))
    {
        let mut session = session_ready_for_cleanup(&scenario)?;
        assert!(
            session
                .record_cleanup(
                    &cleanup_receipt(first, 3, observed, restored, 1)?,
                    budget_time(50)?
                )
                .is_err()
        );
        assert_eq!(session.phase(), AssessmentPhase::CanariesRecorded);
    }

    for (observed, restored) in [(changed, false), (original, true)] {
        let mut session = session_ready_for_cleanup(&scenario)?;
        session.record_cleanup(
            &cleanup_receipt(first, 3, observed, restored, 1)?,
            budget_time(50)?,
        )?;
        assert_eq!(session.phase(), AssessmentPhase::CleanupInProgress);
    }
    Ok(())
}

#[test]
fn cleanup_rejects_wrong_run_unknown_endpoint_wrong_sequence_and_bad_commitment() -> TestResult {
    let scenario = Scenario::blocked()?;
    let (first, second) = (scenario.ep(0)?, scenario.ep(1)?);
    let mut session = session_ready_for_cleanup(&scenario)?;

    let wrong_run = CleanupReceipt::new(
        [9; ID_LEN],
        first.interface(),
        first.binding(),
        true,
        cleanup_tx(first, 3)?,
        packet_ref(0xc1, 1)?,
    )?;
    assert_receipt_err(
        session.record_cleanup(&wrong_run, budget_time(50)?),
        ReceiptError::WrongRun,
    );

    let unknown_ep = endpoint(9, 90)?;
    let unknown_cleanup = CleanupReceipt::new(
        RUN,
        unknown_ep.interface(),
        unknown_ep.binding(),
        true,
        cleanup_tx(first, 3)?,
        packet_ref(0xc1, 1)?,
    )?;
    assert_receipt_err(
        session.record_cleanup(&unknown_cleanup, budget_time(50)?),
        ReceiptError::UnknownEndpoint {
            endpoint: unknown_ep.id(),
        },
    );

    // Endpoint 1 expects cleanup sequence 3, not endpoint 2's sequence 4
    let wrong_seq = CleanupReceipt::new(
        RUN,
        first.interface(),
        first.binding(),
        true,
        cleanup_tx(second, 4)?,
        packet_ref(0xc1, 1)?,
    )?;
    assert_receipt_err(
        session.record_cleanup(&wrong_seq, budget_time(50)?),
        ReceiptError::WrongSequence {
            expected: 3,
            actual: 4,
        },
    );

    let bad_hash_tx = TxReceipt::new(RUN, 3, first.interface(), [0x55; 32], tx_timing(3, 33, 31)?)?;
    let bad_hash = CleanupReceipt::new(
        RUN,
        first.interface(),
        first.binding(),
        true,
        bad_hash_tx,
        packet_ref(0xc1, 1)?,
    )?;
    assert_receipt_err(
        session.record_cleanup(&bad_hash, budget_time(50)?),
        ReceiptError::CommitmentMismatch { sequence: 3 },
    );
    assert_eq!(session.phase(), AssessmentPhase::CanariesRecorded);
    Ok(())
}

#[track_caller]
fn assert_wrong_phase<T>(result: Result<T, SessionError>, expected: AssessmentPhase) {
    let error = result.err();
    assert!(
        matches!(error, Some(SessionError::WrongPhase { phase, .. }) if phase == expected),
        "expected WrongPhase({expected:?}), got {error:?}"
    );
}

#[test]
fn out_of_order_phase_rejections() -> TestResult {
    let scenario = Scenario::blocked()?;
    let first = scenario.ep(0)?;
    let c1 = cleanup_receipt(first, 3, first.binding(), true, 1)?;
    let canary = canary_for(&scenario.plan)?;
    let mut session = AssessmentSession::new(&scenario.plan, budget_timebase()?);

    // Cleanup is rejected before endpoints are armed
    assert_wrong_phase(
        session.record_cleanup(&c1, budget_time(50)?),
        AssessmentPhase::Created,
    );
    session.record_precheck(
        PrecheckReceipt::complete_for_endpoints(RUN, 2)?,
        budget_time(1)?,
    )?;
    assert_wrong_phase(
        session.arm_endpoint(
            ArmReceipt::new(RUN, first.id(), first.family(), first.interface())?,
            budget_time(2)?,
        ),
        AssessmentPhase::Precheck,
    );
    assert_wrong_phase(
        session.record_cleanup(&c1, budget_time(50)?),
        AssessmentPhase::Precheck,
    );
    for (idx, ep) in scenario.plan.endpoints().iter().enumerate() {
        session.record_original_binding(
            OriginalBindingReceipt::new(
                RUN,
                ep.binding(),
                ep.interface(),
                EvidenceOrigin::Packet(packet_ref(0x22, u64::try_from(idx + 1)?)?),
            )?,
            budget_time(2)?,
        )?;
    }
    assert_wrong_phase(
        session.record_stimulus(
            stim_receipt(scenario.stimulus, tx(scenario.stimulus)?, 1)?,
            budget_time(4)?,
        ),
        AssessmentPhase::OriginalBindingRecorded,
    );
    assert_wrong_phase(
        session.record_cleanup(&c1, budget_time(50)?),
        AssessmentPhase::OriginalBindingRecorded,
    );

    // Transitions require StimuliCommitted, canaries require TransitionsRecorded
    let mut armed = session_armed(&scenario.plan)?;
    assert_wrong_phase(
        armed.record_transition(
            transition(scenario.stimulus, NeighborDisposition::ConflictRejected, 0)?,
            budget_time(5)?,
        ),
        AssessmentPhase::EndpointsArmed,
    );
    let mut committed = session_with_stimulus(&scenario)?;
    assert_wrong_phase(
        committed.record_canary_wire(
            &canary.wire,
            &canary.key,
            CanaryFixture::evidence(
                canary.tx()?,
                canary.window(0, true)?,
                receiver_interface()?,
                27,
            )?,
            budget_time(6)?,
        ),
        AssessmentPhase::StimuliCommitted,
    );
    Ok(())
}

#[test]
fn early_cleanup_cancellation_locks_out_experiment_receipts() -> TestResult {
    let scenario = Scenario::blocked()?;
    let (first, second) = (scenario.ep(0)?, scenario.ep(1)?);
    let c1 = cleanup_receipt(first, 3, first.binding(), true, 1)?;
    let c2 = cleanup_receipt(second, 4, second.binding(), true, 2)?;
    let canary = canary_for(&scenario.plan)?;

    // Early cleanup cancellation from mid-session locks out further experiment receipts
    for mut s in [
        session_armed(&scenario.plan)?,
        session_with_stimulus(&scenario)?,
        session_at_transitions(&scenario, NeighborDisposition::ConflictRejected)?,
    ] {
        s.record_cleanup(&c1, budget_time(50)?)?;
        assert_eq!(s.phase(), AssessmentPhase::CleanupInProgress);
        assert_wrong_phase(
            s.record_transition(
                transition(scenario.stimulus, NeighborDisposition::ConflictRejected, 0)?,
                budget_time(51)?,
            ),
            AssessmentPhase::CleanupInProgress,
        );
        assert_wrong_phase(
            s.record_blocked_canary_wire(
                &canary.wire,
                &canary.key,
                canary.tx()?,
                canary.window(0, true)?,
                packet_ref(0xb1, 1)?,
                budget_time(51)?,
            ),
            AssessmentPhase::CleanupInProgress,
        );
        s.record_cleanup(&c2, budget_time(52)?)?;
        assert_eq!(s.phase(), AssessmentPhase::CleanupRecorded);
        assert_wrong_phase(
            s.record_stimulus(
                stim_receipt(scenario.stimulus, tx(scenario.stimulus)?, 1)?,
                budget_time(53)?,
            ),
            AssessmentPhase::CleanupRecorded,
        );
    }
    Ok(())
}
