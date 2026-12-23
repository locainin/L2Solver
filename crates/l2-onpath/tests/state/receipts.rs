use l2_onpath::{
    AddressFamily, ArmReceipt, AuthenticatedCanaryReceipt, CanaryArrivalReceipt, CanaryTraversal,
    EvidenceOrigin, ID_LEN, ModelError, NeighborDisposition, NeighborTransitionReceipt,
    OriginalBindingReceipt, PrecheckReceipt, StimulusId, StimulusReceipt,
};
use l2_segmentation::TxReceipt;

use super::support::{
    RUN, Scenario, TestResult, agent, binding_mac, canary, cleanup_receipt, cleanup_tx,
    observed_at, packet_ref, receiver_interface, transmit_interface, tx, tx_timing, window_on,
};

fn check_stimulus_and_transition_receipts(scenario: &Scenario) -> TestResult {
    let binding = scenario.ep(0)?.binding();
    let transmit = tx(scenario.stimulus)?;
    let committed =
        StimulusReceipt::new(RUN, scenario.stimulus.id(), transmit, packet_ref(0x11, 10)?)?;
    assert_eq!(
        (
            committed.run_id(),
            committed.stimulus(),
            committed.tx(),
            committed.sequence(),
            committed.evidence_packet()
        ),
        (
            RUN,
            scenario.stimulus.id(),
            transmit,
            scenario.stimulus.sequence(),
            packet_ref(0x11, 10)?
        )
    );
    let tx2 = TxReceipt::new(
        RUN,
        2,
        transmit_interface()?,
        [6; 32],
        tx_timing(2, 16, 23)?,
    )?;
    assert_eq!(
        StimulusReceipt::new(RUN, StimulusId::new(2)?, tx2, packet_ref(0x11, 11)?)?.sequence(),
        2
    );

    let win = window_on(
        scenario.stimulus.sequence(),
        agent(1)?,
        receiver_interface()?,
        (10, 21),
        (11, 15, 17),
    )?;
    let tr = NeighborTransitionReceipt::new(
        RUN,
        scenario.stimulus.id(),
        AddressFamily::Ipv4,
        NeighborDisposition::ConflictRejected,
        win,
    )?
    .with_observed_binding(binding);
    assert_eq!(
        (
            tr.run_id(),
            tr.stimulus(),
            tr.family(),
            tr.disposition(),
            tr.window(),
            tr.observed_binding()
        ),
        (
            RUN,
            scenario.stimulus.id(),
            AddressFamily::Ipv4,
            NeighborDisposition::ConflictRejected,
            win,
            Some(binding)
        )
    );
    Ok(())
}

#[test]
fn lifecycle_stimulus_and_transition_receipts_preserve_fields() -> TestResult {
    let scenario = Scenario::blocked()?;
    let ep = scenario.ep(0)?;
    let binding = ep.binding();

    assert!(PrecheckReceipt::complete_for_endpoints([0; ID_LEN], 2).is_err());
    let pre = PrecheckReceipt::new(RUN, 2, 3, false)?;
    assert_eq!(
        (
            pre.run_id(),
            pre.endpoint_count(),
            pre.capture_loss(),
            pre.is_complete(),
            pre.is_clean()
        ),
        (RUN, 2, 3, false, false)
    );
    assert!(!PrecheckReceipt::new(RUN, 2, 0, false)?.is_clean());
    let complete = PrecheckReceipt::complete_for_endpoints(RUN, 2)?;
    assert!(complete.is_complete() && complete.is_clean());

    let orig =
        OriginalBindingReceipt::new(RUN, binding, ep.interface(), EvidenceOrigin::Unavailable)?;
    assert_eq!(
        (
            orig.run_id(),
            orig.binding(),
            orig.interface(),
            orig.evidence_origin()
        ),
        (RUN, binding, ep.interface(), EvidenceOrigin::Unavailable)
    );
    let arm = ArmReceipt::new(RUN, binding.endpoint(), binding.family(), ep.interface())?;
    assert_eq!(
        (arm.run_id(), arm.endpoint(), arm.family(), arm.interface()),
        (RUN, binding.endpoint(), binding.family(), ep.interface())
    );

    check_stimulus_and_transition_receipts(&scenario)
}

#[test]
fn canary_and_cleanup_receipts_preserve_fields() -> TestResult {
    let scenario = Scenario::blocked()?;
    let ep = scenario.ep(0)?;
    let binding = ep.binding();

    let c = canary()?;
    let verified = l2_canary::verify(l2_canary::UnverifiedCanary::new(&c.wire), &c.key)?;
    let arrival_win = c.window_at((27, 28))?;
    let arrival = CanaryArrivalReceipt::from_verified(
        verified,
        arrival_win,
        receiver_interface()?,
        observed_at(27)?,
        packet_ref(0x12, 12)?,
    )?;
    let arrived = AuthenticatedCanaryReceipt::from_arrival(arrival, c.tx()?)?;
    assert_eq!(
        (
            arrived.canary(),
            arrived.transmit(),
            arrived.window(),
            arrived.evidence_packet(),
            arrived.traversal()
        ),
        (
            c.canary,
            c.tx()?,
            arrival_win,
            packet_ref(0x12, 12)?,
            CanaryTraversal::Arrived
        )
    );

    let blocked = AuthenticatedCanaryReceipt::from_verified_blocked(
        verified,
        c.tx()?,
        c.window_at((26, 27))?,
        packet_ref(0x13, 13)?,
    )?;
    assert_eq!(blocked.traversal(), CanaryTraversal::NotObserved);

    let observed = binding_mac(binding, 0xaa)?;
    let cleanup = cleanup_receipt(ep, 3, observed, false, 14)?.with_capture_loss(2);
    assert_eq!(
        (
            cleanup.run_id(),
            cleanup.endpoint(),
            cleanup.family(),
            cleanup.interface(),
            cleanup.observed_binding()
        ),
        (
            RUN,
            binding.endpoint(),
            binding.family(),
            ep.interface(),
            observed
        )
    );
    assert_eq!(
        (
            cleanup.restored(),
            cleanup.capture_loss(),
            cleanup.transmit(),
            cleanup.evidence_packet()
        ),
        (false, 2, cleanup_tx(ep, 3)?, packet_ref(0xc1, 14)?)
    );
    Ok(())
}

#[test]
fn stimulus_and_transition_receipts_reject_invalid_runs() -> TestResult {
    let scenario = Scenario::blocked()?;
    let transmit = tx(scenario.stimulus)?;
    let pkt = packet_ref(0x11, 10)?;
    for (run, expected) in [
        ([0; ID_LEN], ModelError::ZeroIdentity),
        ([9; ID_LEN], ModelError::RunMismatch),
    ] {
        assert_eq!(
            StimulusReceipt::new(run, scenario.stimulus.id(), transmit, pkt),
            Err(expected)
        );
    }

    let win = window_on(
        scenario.stimulus.sequence(),
        agent(1)?,
        receiver_interface()?,
        (10, 21),
        (11, 15, 17),
    )?;
    for (run, expected) in [
        ([0; ID_LEN], ModelError::ZeroIdentity),
        ([9; ID_LEN], ModelError::RunMismatch),
    ] {
        assert_eq!(
            NeighborTransitionReceipt::new(
                run,
                scenario.stimulus.id(),
                AddressFamily::Ipv4,
                NeighborDisposition::ConflictRejected,
                win,
            ),
            Err(expected)
        );
    }
    Ok(())
}
