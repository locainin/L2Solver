use std::net::Ipv6Addr;

use l2_onpath::{
    AddressFamily, AssessmentPhase, AssessmentPlan, AssessmentSession, CheckKind,
    ControlledEndpoint, MacAddress, NeighborBinding, NeighborDisposition,
    NeighborTransitionReceipt, ReceiptError, Stimulus,
};

use super::support::{
    RUN, Scenario, TestResult, agent, assert_receipt_err, binding_mac, budget_time,
    cleanup_commitment, endpoint, endpoint_interface, iface, session_armed, session_with_stimulus,
    stim_receipt, stimulus_commitment, transition, tx, window_on,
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
