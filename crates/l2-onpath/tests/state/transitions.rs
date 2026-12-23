use std::net::Ipv6Addr;

use l2_onpath::{
    AddressFamily, AssessmentPhase, AssessmentPlan, AssessmentSession, CheckKind,
    ControlledEndpoint, ControllerEvent, ID_LEN, MacAddress, NeighborBinding, NeighborDisposition,
    NeighborTransitionReceipt, ObservationWindowReceipt, ObservationWindowTiming, ReceiptError,
    Stimulus, StimulusId,
};

use super::support::{
    RUN, Scenario, TestResult, agent, assert_receipt_err, binding_mac, budget_time,
    cleanup_commitment, clock, endpoint, endpoint_interface, iface, session_armed,
    session_with_stimulus, stim_receipt, stimulus_commitment, transition, tx, window_on,
};

fn transition_receipt(
    stimulus: Stimulus,
    disposition: NeighborDisposition,
    observed: Option<NeighborBinding>,
) -> TestResult<NeighborTransitionReceipt> {
    let win = window_on(
        stimulus.sequence(),
        agent(1)?,
        endpoint_interface(1)?,
        (10, 21),
        (11, 15, 17),
    )?;
    let receipt =
        NeighborTransitionReceipt::new(RUN, stimulus.id(), AddressFamily::Ipv4, disposition, win)?;
    Ok(observed.map_or(receipt, |binding| receipt.with_observed_binding(binding)))
}

#[test]
fn transition_window_coverage_and_interface_checked() -> TestResult {
    let scenario = Scenario::blocked()?;
    let mut session = session_with_stimulus(&scenario)?;
    let late = window_on(
        scenario.stimulus.sequence(),
        agent(1)?,
        endpoint_interface(1)?,
        (16, 21),
        (14, 15, 17),
    )?;
    assert!(
        session
            .record_transition(
                NeighborTransitionReceipt::new(
                    RUN,
                    scenario.stimulus.id(),
                    AddressFamily::Ipv4,
                    NeighborDisposition::ConflictRejected,
                    late
                )?,
                budget_time(5)?,
            )
            .is_err()
    );

    let wrong_win = window_on(
        scenario.stimulus.sequence(),
        agent(1)?,
        iface(99)?,
        (10, 21),
        (11, 15, 17),
    )?;
    assert_receipt_err(
        session.record_transition(
            NeighborTransitionReceipt::new(
                RUN,
                scenario.stimulus.id(),
                AddressFamily::Ipv4,
                NeighborDisposition::ConflictRejected,
                wrong_win,
            )?,
            budget_time(5)?,
        ),
        ReceiptError::ObservationInterfaceMismatch,
    );
    assert_eq!(session.phase(), AssessmentPhase::StimuliCommitted);
    session.record_transition(
        transition(scenario.stimulus, NeighborDisposition::ConflictRejected, 0)?,
        budget_time(5)?,
    )?;
    assert_eq!(session.phase(), AssessmentPhase::TransitionsRecorded);
    Ok(())
}

#[test]
fn transition_boundaries_families_checked() -> TestResult {
    let first = ControlledEndpoint::new(
        NeighborBinding::new(
            agent(1)?,
            "2001:db8::1".parse::<Ipv6Addr>()?.into(),
            MacAddress::new([0x02, 0, 0, 0, 1, 1])?,
        )?,
        endpoint_interface(1)?,
    );
    let second = endpoint(1, 2)?;
    let stimulus = Stimulus::new(1, CheckKind::ArpSpoofSusceptibility, agent(1)?, 1)?;
    let mut plan = AssessmentPlan::for_replay(RUN)?;
    plan.add_endpoint(first)?;
    plan.add_endpoint(second)?;
    plan.add_check(CheckKind::ArpSpoofSusceptibility)?;
    plan.add_stimulus(stimulus)?;
    plan.add_commitment(stimulus_commitment(1)?)?;
    plan.add_cleanup_commitment(first.id(), first.family(), cleanup_commitment(first, 3)?)?;
    plan.add_cleanup_commitment(second.id(), second.family(), cleanup_commitment(second, 4)?)?;

    for (interval, family, expect_ok) in [
        ((15, 21), AddressFamily::Ipv4, true),
        ((10, 15), AddressFamily::Ipv4, true),
        ((10, 21), AddressFamily::Ipv6, false),
    ] {
        let mut session: AssessmentSession = session_armed(&plan)?;
        session.record_stimulus(stim_receipt(stimulus, tx(stimulus)?, 1)?, budget_time(4)?)?;
        let win = window_on(
            stimulus.sequence(),
            agent(1)?,
            endpoint_interface(1)?,
            interval,
            (11, 15, 17),
        )?;
        let res = session.record_transition(
            NeighborTransitionReceipt::new(
                RUN,
                stimulus.id(),
                family,
                NeighborDisposition::ConflictRejected,
                win,
            )?,
            budget_time(5)?,
        );
        assert_eq!(res.is_ok(), expect_ok);
    }
    Ok(())
}

#[test]
fn transition_binding_disposition_session_state() -> TestResult {
    let scenario = Scenario::blocked()?;
    let original = scenario.ep(0)?.binding();
    let mut session = session_with_stimulus(&scenario)?;
    let changed = binding_mac(original, 0xaa)?;

    let invalid_cases = [
        (NeighborDisposition::ConflictAccepted, None),
        (NeighborDisposition::Stable, Some(changed)),
        (NeighborDisposition::UnsolicitedAdvertisementAccepted, None),
        (
            NeighborDisposition::ConflictAccepted,
            Some(NeighborBinding::new(
                agent(2)?,
                original.address(),
                MacAddress::new([0x02, 0, 0, 0, 0, 0xab])?,
            )?),
        ),
        (
            NeighborDisposition::ConflictAccepted,
            Some(NeighborBinding::new(
                original.endpoint(),
                "2001:db8::10".parse()?,
                MacAddress::new([0x02, 0, 0, 0, 0, 0xac])?,
            )?),
        ),
        (
            NeighborDisposition::ConflictAccepted,
            Some(NeighborBinding::new(
                original.endpoint(),
                "192.0.2.99".parse()?,
                MacAddress::new([0x02, 0, 0, 0, 0, 0xad])?,
            )?),
        ),
    ];
    for (disposition, observed) in invalid_cases {
        assert!(
            session
                .record_transition(
                    transition_receipt(scenario.stimulus, disposition, observed)?,
                    budget_time(5)?
                )
                .is_err()
        );
        assert_eq!(session.phase(), AssessmentPhase::StimuliCommitted);
    }

    session.record_transition(
        transition_receipt(
            scenario.stimulus,
            NeighborDisposition::ConflictAccepted,
            Some(changed),
        )?,
        budget_time(5)?,
    )?;
    assert_eq!(session.phase(), AssessmentPhase::TransitionsRecorded);
    Ok(())
}

fn rejected_transition(
    run: [u8; ID_LEN],
    stimulus: StimulusId,
    window: ObservationWindowReceipt,
) -> TestResult<NeighborTransitionReceipt> {
    Ok(NeighborTransitionReceipt::new(
        run,
        stimulus,
        AddressFamily::Ipv4,
        NeighborDisposition::ConflictRejected,
        window,
    )?)
}

#[test]
fn transition_rejects_bad_scope_and_unchanged_binding() -> TestResult {
    let scenario = Scenario::blocked()?;
    let original = scenario.ep(0)?.binding();
    let mut session = session_with_stimulus(&scenario)?;

    let wrong_run = [9; ID_LEN];
    let wrong_run_win = ObservationWindowReceipt::new(
        wrong_run,
        1,
        agent(1)?,
        endpoint_interface(1)?,
        ObservationWindowTiming::new(
            clock(22, 10)?,
            clock(22, 21)?,
            ControllerEvent::new(wrong_run, 1, 11)?,
            ControllerEvent::new(wrong_run, 1, 15)?,
            ControllerEvent::new(wrong_run, 1, 17)?,
        )?,
        0,
        true,
    )?;
    let cases = [
        (
            rejected_transition(wrong_run, scenario.stimulus.id(), wrong_run_win)?,
            ReceiptError::WrongRun,
        ),
        (
            rejected_transition(
                RUN,
                StimulusId::new(99)?,
                window_on(1, agent(1)?, endpoint_interface(1)?, (10, 21), (11, 15, 17))?,
            )?,
            ReceiptError::UnknownStimulus {
                id: StimulusId::new(99)?,
            },
        ),
        (
            rejected_transition(
                RUN,
                scenario.stimulus.id(),
                window_on(2, agent(1)?, endpoint_interface(1)?, (10, 21), (11, 15, 17))?,
            )?,
            ReceiptError::WrongSequence {
                expected: 1,
                actual: 2,
            },
        ),
        (
            rejected_transition(
                RUN,
                scenario.stimulus.id(),
                window_on(1, agent(2)?, endpoint_interface(1)?, (10, 21), (11, 15, 17))?,
            )?,
            ReceiptError::WrongReceiver,
        ),
        // An accepted conflict with an unchanged original binding lacks changed-binding evidence
        (
            transition_receipt(
                scenario.stimulus,
                NeighborDisposition::ConflictAccepted,
                Some(original),
            )?,
            ReceiptError::MissingChangedBinding {
                disposition: NeighborDisposition::ConflictAccepted,
            },
        ),
    ];
    for (receipt, expected) in cases {
        assert_receipt_err(
            session.record_transition(receipt, budget_time(5)?),
            expected,
        );
        assert_eq!(session.phase(), AssessmentPhase::StimuliCommitted);
    }
    Ok(())
}

#[test]
fn transition_idempotency_and_conflict() -> TestResult {
    let scenario = Scenario::blocked()?;
    let mut session = session_with_stimulus(&scenario)?;
    let clean = transition(scenario.stimulus, NeighborDisposition::ConflictRejected, 0)?;
    session.record_transition(clean, budget_time(5)?)?;
    session.record_transition(clean, budget_time(5)?)?;
    assert_receipt_err(
        session.record_transition(
            transition(scenario.stimulus, NeighborDisposition::Stable, 0)?,
            budget_time(5)?,
        ),
        ReceiptError::ConflictingReceipt,
    );
    assert_eq!(session.phase(), AssessmentPhase::TransitionsRecorded);
    Ok(())
}
