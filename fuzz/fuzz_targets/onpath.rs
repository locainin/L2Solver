#![cfg_attr(not(test), no_main)]

use std::net::{IpAddr, Ipv4Addr};

use l2_canary::{AgentKey, CanaryIdentity, MIN_KEY_LEN, RunId, SessionKey, encode};
use l2_onpath::{
    AddressFamily, ArmReceipt, AssessmentPhase, AssessmentPlan, AssessmentSession,
    AssessmentStatus, BudgetTimebase, Canary, CanaryExpectation, CanaryWireEvidence,
    CleanupReceipt, ClockDomainId, ClockStamp, ControlledEndpoint, ControllerEvent, EvidenceOrigin,
    EvidenceSourceId, InterfaceBindingRequest, MacAddress, NeighborBinding, NeighborDisposition,
    NeighborTransitionReceipt, ObservationWindowReceipt, ObservationWindowTiming,
    OriginalBindingReceipt, PacketReference, PathExpectation, PlannedCanaryFrame, PrecheckReceipt,
    SessionError, Stimulus, StimulusReceipt, TxCommitment, TxTiming,
};
#[cfg(not(test))]
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_BYTES: usize = 4_096;
const MAX_OPERATIONS: usize = 32;
const ID_LEN: usize = l2_onpath::ID_LEN;

// Exercise bounded endpoint validation, receipt scope checks, and lifecycle gates
#[cfg(not(test))]
fuzz_target!(|data: &[u8]| {
    let _ = exercise(data);
});

pub(crate) fn exercise(data: &[u8]) -> AssessmentPhase {
    exercise_with_outcome(data).0
}

pub(crate) fn exercise_with_outcome(data: &[u8]) -> (AssessmentPhase, bool) {
    let length = data.len().min(MAX_INPUT_BYTES);
    let input = data.split_at(length).0;
    let fixture =
        Fixture::from_input(input).unwrap_or_else(|| panic!("valid fixture was rejected"));
    let key = canary_key(fixture.canary).unwrap_or_else(|| panic!("valid canary key was rejected"));
    let wire = encode(&fixture.canary, &key)
        .unwrap_or_else(|error| panic!("valid canary was rejected: {error}"));
    let timebase = budget_timebase().unwrap_or_else(|| panic!("valid timebase was rejected"));
    let packet = packet_reference(input).unwrap_or_else(|| panic!("valid packet was rejected"));

    // Feed a bounded operation stream in arbitrary order to the lifecycle gates
    let mut exploratory = AssessmentSession::new(&fixture.plan, timebase);
    for byte in input.iter().take(MAX_OPERATIONS) {
        let before = exploratory.clone();
        if let Some(result) = exercise_operation(&mut exploratory, &fixture, &key, *byte, input) {
            if result.is_ok() {
                assert!(operation_allowed(before.phase(), *byte % 7));
                assert!(exploratory.phase() >= before.phase());
                let latest = match *byte % 7 {
                    0 => AssessmentPhase::Precheck,
                    1 => AssessmentPhase::OriginalBindingRecorded,
                    2 => AssessmentPhase::EndpointsArmed,
                    3 => AssessmentPhase::StimuliCommitted,
                    4 => AssessmentPhase::TransitionsRecorded,
                    5 => AssessmentPhase::CanariesRecorded,
                    _ => AssessmentPhase::CleanupRecorded,
                };
                assert!(exploratory.phase() <= latest);
            } else {
                assert_eq!(exploratory.evaluate(), before.evaluate());
            }
        }
    }
    assert_eq!(
        exploratory.evaluate().overall_status(),
        AssessmentStatus::Inconclusive
    );
    let arbitrary_wire_accepted =
        exercise_valid_lifecycle(input, &fixture, &key, &wire, timebase, packet);
    (exploratory.phase(), arbitrary_wire_accepted)
}

// Establish a valid prefix, then send arbitrary and canonical canary wires
fn exercise_valid_lifecycle(
    input: &[u8],
    fixture: &Fixture,
    key: &SessionKey,
    wire: &[u8],
    timebase: BudgetTimebase,
    packet: PacketReference,
) -> bool {
    let mut session = AssessmentSession::new(&fixture.plan, timebase);
    advance_to_transitions(&mut session, fixture, packet)
        .unwrap_or_else(|error| panic!("valid lifecycle prefix was rejected: {error}"));
    let transmit =
        canary_tx(fixture).unwrap_or_else(|| panic!("valid canary transmit was rejected"));
    let window =
        canary_window(fixture, 0, true).unwrap_or_else(|| panic!("valid window was rejected"));
    let observed_interface =
        receiver_interface().unwrap_or_else(|| panic!("valid receiver was rejected"));
    let observed_at = canary_observed_at(byte_at(input, 2))
        .unwrap_or_else(|| panic!("valid observation time was rejected"));
    let received_at = budget_stamp(6).unwrap_or_else(|| panic!("valid receipt time was rejected"));
    let before = session.clone();
    // Mutate a canonical wire so the fuzzer can reach both valid and invalid decoding paths
    let mut arbitrary_wire = wire.to_vec();
    for (wire_byte, mutation) in arbitrary_wire.iter_mut().zip(input) {
        *wire_byte ^= *mutation;
    }
    let arbitrary = session.record_canary_wire(
        &arbitrary_wire,
        key,
        CanaryWireEvidence::new(transmit, window, observed_interface, observed_at, packet),
        received_at,
    );
    assert_eq!(arbitrary.is_ok(), arbitrary_wire.as_slice() == wire);
    if arbitrary.is_err() {
        assert_eq!(session.evaluate(), before.evaluate());
        let observed_at =
            canary_observed_at(2).unwrap_or_else(|| panic!("valid observation time was rejected"));
        session
            .record_canary_wire(
                wire,
                key,
                CanaryWireEvidence::new(transmit, window, observed_interface, observed_at, packet),
                received_at,
            )
            .unwrap_or_else(|error| panic!("valid canary receipt was rejected: {error}"));
    }
    assert_eq!(session.phase(), AssessmentPhase::CanariesRecorded);
    let arbitrary_wire_accepted = arbitrary.is_ok();

    finish_cleanup(&mut session, fixture, input, packet);
    arbitrary_wire_accepted
}

fn finish_cleanup(
    session: &mut AssessmentSession,
    fixture: &Fixture,
    input: &[u8],
    packet: PacketReference,
) {
    // Cleanup stays bounded and lets input select restoration and capture quality
    let restored = byte_at(input, 0) & 1 == 0;
    let capture_loss = u64::from(byte_at(input, 1));
    for endpoint in [fixture.source, fixture.destination] {
        let observed = if restored {
            endpoint.binding()
        } else {
            let mut bytes = endpoint.binding().mac().bytes();
            if let Some(last) = bytes.last_mut() {
                *last ^= 1;
            }
            let mac = MacAddress::new(bytes)
                .unwrap_or_else(|error| panic!("valid changed MAC was rejected: {error}"));
            NeighborBinding::new(endpoint.id(), endpoint.binding().address(), mac)
                .unwrap_or_else(|error| panic!("valid changed binding was rejected: {error}"))
        };
        let transmit = cleanup_tx(fixture, endpoint)
            .unwrap_or_else(|| panic!("valid cleanup transmit was rejected"));
        let receipt = CleanupReceipt::new(
            fixture.run_id,
            endpoint.interface(),
            observed,
            restored,
            transmit,
            packet,
        )
        .unwrap_or_else(|error| panic!("valid cleanup receipt was rejected: {error}"));
        let received_at =
            budget_stamp(50).unwrap_or_else(|| panic!("valid receipt time was rejected"));
        session
            .record_cleanup(&receipt.with_capture_loss(capture_loss), received_at)
            .unwrap_or_else(|error| panic!("valid cleanup was rejected: {error}"));
    }
    let report = session.evaluate();
    assert_eq!(report.phase(), AssessmentPhase::CleanupRecorded);
    assert_eq!(report.overall_status(), AssessmentStatus::Inconclusive);
    let cleanup = report.lifecycle_evidence();
    assert_eq!(cleanup.cleanup_receipts().len(), 2);
    assert!(
        cleanup
            .cleanup_receipts()
            .all(|receipt| receipt.restored() == restored
                && receipt.capture_loss() == capture_loss)
    );
}

// Check accepted transitions against the lifecycle contract
fn operation_allowed(phase: AssessmentPhase, operation: u8) -> bool {
    match operation {
        0 => phase == AssessmentPhase::Created,
        1 => matches!(
            phase,
            AssessmentPhase::Precheck | AssessmentPhase::OriginalBindingRecorded
        ),
        2 => matches!(
            phase,
            AssessmentPhase::OriginalBindingRecorded | AssessmentPhase::EndpointsArmed
        ),
        3 => matches!(
            phase,
            AssessmentPhase::EndpointsArmed | AssessmentPhase::StimuliCommitted
        ),
        4 => matches!(
            phase,
            AssessmentPhase::StimuliCommitted | AssessmentPhase::TransitionsRecorded
        ),
        5 => matches!(
            phase,
            AssessmentPhase::TransitionsRecorded | AssessmentPhase::CanariesRecorded
        ),
        _ => phase >= AssessmentPhase::EndpointsArmed,
    }
}

fn exercise_operation(
    session: &mut AssessmentSession,
    fixture: &Fixture,
    key: &SessionKey,
    byte: u8,
    input: &[u8],
) -> Option<Result<(), SessionError>> {
    let timestamp = u64::from(byte).max(1);
    let received_at = budget_stamp(timestamp)?;
    let packet = packet_reference(input)?;
    Some(match byte % 7 {
        0 => {
            let receipt = precheck_receipt(fixture, byte);
            let created = session.phase() == AssessmentPhase::Created;
            let should_reject_dirty = created && byte & 8 != 0;
            let should_accept_clean = created && byte & 8 == 0;
            let result = session.record_precheck(receipt, received_at);
            if should_reject_dirty {
                assert!(matches!(&result, Err(SessionError::PrecheckIncomplete)));
            }
            if should_accept_clean {
                assert!(result.is_ok());
                assert_eq!(session.phase(), AssessmentPhase::Precheck);
            }
            result
        }
        1 => {
            let endpoint = selected_endpoint(fixture, byte);
            let receipt = OriginalBindingReceipt::new(
                fixture.run_id,
                endpoint.binding(),
                endpoint.interface(),
                EvidenceOrigin::Packet(packet),
            )
            .ok()?;
            session.record_original_binding(receipt, received_at)
        }
        2 => {
            let endpoint = selected_endpoint(fixture, byte);
            let receipt = ArmReceipt::new(
                fixture.run_id,
                endpoint.id(),
                endpoint.family(),
                endpoint.interface(),
            )
            .ok()?;
            session.arm_endpoint(receipt, received_at)
        }
        3 => {
            let tx = stimulus_tx(fixture, byte)?;
            let receipt =
                StimulusReceipt::new(fixture.run_id, fixture.stimulus.id(), tx, packet).ok()?;
            session.record_stimulus(receipt, received_at)
        }
        4 => {
            let loss = u64::from(byte);
            let receipt = transition(fixture, loss, byte & 1 != 0)?;
            session.record_transition(receipt, received_at)
        }
        5 => {
            let transmit = canary_tx(fixture)?;
            let window = canary_window(fixture, u64::from(byte), byte & 1 != 0)?;
            let observed_interface = receiver_interface()?;
            let observed_at = canary_observed_at(byte)?;
            session.record_canary_wire(
                input,
                key,
                CanaryWireEvidence::new(transmit, window, observed_interface, observed_at, packet),
                received_at,
            )
        }
        _ => exercise_cleanup(session, fixture, byte, packet, received_at)?,
    })
}

fn precheck_receipt(fixture: &Fixture, byte: u8) -> PrecheckReceipt {
    if byte & 8 == 0 {
        PrecheckReceipt::complete_for_endpoints(fixture.run_id, 2)
            .expect("valid precheck must be accepted")
    } else {
        let (capture_loss, complete) = if byte & 1 == 0 {
            (0, false)
        } else {
            (u64::from(byte), true)
        };
        PrecheckReceipt::new(fixture.run_id, 2, capture_loss, complete)
            .expect("valid dirty precheck must be accepted")
    }
}

#[cfg(test)]
pub(crate) fn precheck_outcome(
    data: &[u8],
    byte: u8,
) -> (PrecheckReceipt, Result<(), SessionError>, AssessmentPhase) {
    let length = data.len().min(MAX_INPUT_BYTES);
    let fixture =
        Fixture::from_input(data.split_at(length).0).expect("valid fixture must be accepted");
    let receipt = precheck_receipt(&fixture, byte);
    let mut session = AssessmentSession::new(
        &fixture.plan,
        budget_timebase().expect("valid timebase must be accepted"),
    );
    let outcome = session.record_precheck(
        receipt,
        budget_stamp(u64::from(byte).max(1)).expect("valid timestamp must be accepted"),
    );
    (receipt, outcome, session.phase())
}

const fn selected_endpoint(fixture: &Fixture, byte: u8) -> ControlledEndpoint {
    if byte & 8 == 0 {
        fixture.source
    } else {
        fixture.destination
    }
}

// Keep restoration and capture-loss claims together for exploratory cleanup
fn exercise_cleanup(
    session: &mut AssessmentSession,
    fixture: &Fixture,
    byte: u8,
    packet: PacketReference,
    received_at: ClockStamp,
) -> Option<Result<(), SessionError>> {
    let restored = byte & 1 != 0;
    let endpoint = selected_endpoint(fixture, byte);
    let observed = if restored {
        Some(endpoint.binding())
    } else {
        MacAddress::new([0x02, 0, 0, 0, 0, 0xee])
            .ok()
            .and_then(|mac| {
                NeighborBinding::new(endpoint.id(), endpoint.binding().address(), mac).ok()
            })
    };
    let observed = observed?;
    let transmit = cleanup_tx(fixture, endpoint)?;
    let receipt = CleanupReceipt::new(
        fixture.run_id,
        endpoint.interface(),
        observed,
        restored,
        transmit,
        packet,
    )
    .ok()?;
    Some(session.record_cleanup(&receipt.with_capture_loss(u64::from(byte)), received_at))
}

fn advance_to_transitions(
    session: &mut AssessmentSession,
    fixture: &Fixture,
    packet: PacketReference,
) -> Result<(), Box<dyn std::error::Error>> {
    let precheck = PrecheckReceipt::complete_for_endpoints(fixture.run_id, 2)?;
    let received_at = budget_stamp(1).ok_or("invalid precheck time")?;
    session.record_precheck(precheck, received_at)?;
    for endpoint in [fixture.source, fixture.destination] {
        let receipt = OriginalBindingReceipt::new(
            fixture.run_id,
            endpoint.binding(),
            endpoint.interface(),
            EvidenceOrigin::Packet(packet),
        )?;
        let received_at = budget_stamp(2).ok_or("invalid original binding time")?;
        session.record_original_binding(receipt, received_at)?;
    }
    for endpoint in [fixture.source, fixture.destination] {
        let receipt = ArmReceipt::new(
            fixture.run_id,
            endpoint.id(),
            endpoint.family(),
            endpoint.interface(),
        )?;
        let received_at = budget_stamp(3).ok_or("invalid arm time")?;
        session.arm_endpoint(receipt, received_at)?;
    }
    let tx = stimulus_tx(fixture, 1).ok_or("invalid stimulus transmit")?;
    let stimulus = StimulusReceipt::new(fixture.run_id, fixture.stimulus.id(), tx, packet)?;
    let received_at = budget_stamp(4).ok_or("invalid stimulus time")?;
    session.record_stimulus(stimulus, received_at)?;
    let receipt = transition(fixture, 0, true).ok_or("invalid transition")?;
    let received_at = budget_stamp(5).ok_or("invalid transition time")?;
    session.record_transition(receipt, received_at)?;
    Ok(())
}

// Keep send claims on one stable interface while observation claims use the receiver binding
fn transmit_interface() -> Option<InterfaceBindingRequest> {
    InterfaceBindingRequest::new(1, 2, 3, 1).ok()
}

fn receiver_interface() -> Option<InterfaceBindingRequest> {
    InterfaceBindingRequest::new(1, 2, 4, 1).ok()
}

// Keep the receiver-local arrival stamp inside the canonical observation interval
fn canary_observed_at(marker: u8) -> Option<ClockStamp> {
    let domain = ClockDomainId::new([22; 16]).ok()?;
    ClockStamp::new(domain, 25 + u64::from(marker % 6)).ok()
}

fn canary_key(canary: Canary) -> Option<SessionKey> {
    let agent_key = AgentKey::new(canary.source_agent_id(), &[0x42; MIN_KEY_LEN]).ok()?;
    SessionKey::derive(&agent_key, &canary.identity()).ok()
}

fn ethernet_frame(ether_type: u16, payload: &[u8], marker: u8) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, marker]);
    frame.extend_from_slice(&[0x02, 0, 0, 0, 1, marker]);
    frame.extend_from_slice(&ether_type.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

// Generic stimulus claims hash the exact valid Ethernet bytes sent by the fixture
fn stimulus_commitment(run_id: [u8; ID_LEN], sequence: u64) -> Option<TxCommitment> {
    let interface = transmit_interface()?;
    let payload = sequence.to_be_bytes();
    let frame = ethernet_frame(0x0800, &payload, 0x44);
    TxCommitment::from_frame_claim(run_id, sequence, interface, &frame).ok()
}

// Canary claims retain the authenticated payload and complete Ethernet frame together
fn canary_commitment(canary: Canary) -> Option<TxCommitment> {
    let key = canary_key(canary)?;
    let payload = encode(&canary, &key).ok()?;
    let frame = ethernet_frame(l2_canary::ETHER_TYPE, &payload, 0x55);
    let planned = PlannedCanaryFrame::from_canary(canary, &key, &frame).ok()?;
    Some(TxCommitment::from_planned_frame(
        &planned,
        transmit_interface()?,
    ))
}

fn cleanup_commitment(
    run_id: [u8; ID_LEN],
    endpoint: ControlledEndpoint,
    sequence: u64,
) -> Option<TxCommitment> {
    let payload = sequence.to_be_bytes();
    let frame = ethernet_frame(0x0806, &payload, 0x66);
    TxCommitment::from_frame_claim(run_id, sequence, endpoint.interface(), &frame).ok()
}

fn cleanup_tx(fixture: &Fixture, endpoint: ControlledEndpoint) -> Option<l2_onpath::TxReceipt> {
    let commitment = fixture
        .plan
        .cleanup_commitment(endpoint.id(), endpoint.family())?;
    let sequence = commitment.sequence();
    let ordinal = sequence * 10 + 3;
    l2_onpath::TxReceipt::new(
        fixture.run_id,
        sequence,
        endpoint.interface(),
        commitment.frame_hash(),
        TxTiming::new(
            ClockStamp::new(ClockDomainId::new([11; 16]).ok()?, sequence + 30).ok()?,
            ControllerEvent::new(fixture.run_id, sequence, ordinal).ok()?,
        ),
    )
    .ok()
}

fn stimulus_tx(fixture: &Fixture, marker: u8) -> Option<l2_onpath::TxReceipt> {
    let committed_at = 15 + u64::from(marker % 4);
    let commitment = fixture.plan.commitment(fixture.stimulus.sequence())?;
    l2_onpath::TxReceipt::new(
        fixture.run_id,
        fixture.stimulus.sequence(),
        commitment.interface(),
        commitment.frame_hash(),
        TxTiming::new(
            ClockStamp::new(ClockDomainId::new([11; 16]).ok()?, committed_at).ok()?,
            ControllerEvent::new(
                fixture.run_id,
                fixture.stimulus.sequence(),
                fixture.stimulus.sequence() * 10 + 3,
            )
            .ok()?,
        ),
    )
    .ok()
}

fn transition(
    fixture: &Fixture,
    capture_loss: u64,
    complete: bool,
) -> Option<NeighborTransitionReceipt> {
    let window = ObservationWindowReceipt::new(
        fixture.run_id,
        fixture.stimulus.sequence(),
        fixture.source.id(),
        fixture.source.interface(),
        ObservationWindowTiming::new(
            ClockStamp::new(ClockDomainId::new([22; 16]).ok()?, 10).ok()?,
            ClockStamp::new(ClockDomainId::new([22; 16]).ok()?, 25).ok()?,
            ControllerEvent::new(
                fixture.run_id,
                fixture.stimulus.sequence(),
                fixture.stimulus.sequence() * 10 + 1,
            )
            .ok()?,
            ControllerEvent::new(
                fixture.run_id,
                fixture.stimulus.sequence(),
                fixture.stimulus.sequence() * 10 + 5,
            )
            .ok()?,
            ControllerEvent::new(
                fixture.run_id,
                fixture.stimulus.sequence(),
                fixture.stimulus.sequence() * 10 + 7,
            )
            .ok()?,
        )
        .ok()?,
        capture_loss,
        complete,
    )
    .ok()?;
    NeighborTransitionReceipt::new(
        fixture.run_id,
        fixture.stimulus.id(),
        AddressFamily::Ipv4,
        if capture_loss == 0 {
            NeighborDisposition::MitmBlocked
        } else {
            NeighborDisposition::Unknown
        },
        window,
    )
    .ok()
}

fn canary_tx(fixture: &Fixture) -> Option<l2_onpath::TxReceipt> {
    let commitment = fixture.plan.commitment(fixture.canary.sequence())?;
    l2_onpath::TxReceipt::new(
        fixture.run_id,
        fixture.canary.sequence(),
        commitment.interface(),
        commitment.frame_hash(),
        TxTiming::new(
            ClockStamp::new(ClockDomainId::new([11; 16]).ok()?, 27).ok()?,
            ControllerEvent::new(
                fixture.run_id,
                fixture.canary.sequence(),
                fixture.canary.sequence() * 10 + 3,
            )
            .ok()?,
        ),
    )
    .ok()
}

fn canary_window(
    fixture: &Fixture,
    capture_loss: u64,
    complete: bool,
) -> Option<ObservationWindowReceipt> {
    ObservationWindowReceipt::new(
        fixture.run_id,
        fixture.canary.sequence(),
        fixture.destination.id(),
        fixture.destination.interface(),
        ObservationWindowTiming::new(
            ClockStamp::new(ClockDomainId::new([22; 16]).ok()?, 25).ok()?,
            ClockStamp::new(ClockDomainId::new([22; 16]).ok()?, 30).ok()?,
            ControllerEvent::new(
                fixture.run_id,
                fixture.canary.sequence(),
                fixture.canary.sequence() * 10 + 1,
            )
            .ok()?,
            ControllerEvent::new(
                fixture.run_id,
                fixture.canary.sequence(),
                fixture.canary.sequence() * 10 + 5,
            )
            .ok()?,
            ControllerEvent::new(
                fixture.run_id,
                fixture.canary.sequence(),
                fixture.canary.sequence() * 10 + 7,
            )
            .ok()?,
        )
        .ok()?,
        capture_loss,
        complete,
    )
    .ok()
}

fn budget_timebase() -> Option<BudgetTimebase> {
    BudgetTimebase::new(ClockDomainId::new([0x77; ID_LEN]).ok()?, 1).ok()
}

fn budget_stamp(ticks: u64) -> Option<ClockStamp> {
    ClockStamp::new(ClockDomainId::new([0x77; ID_LEN]).ok()?, ticks).ok()
}

fn packet_reference(input: &[u8]) -> Option<PacketReference> {
    PacketReference::new(
        EvidenceSourceId::from_bytes([0x91; 32]),
        u64_from(input, 0).max(1),
    )
    .ok()
}

fn byte_at(input: &[u8], offset: usize) -> u8 {
    input.get(offset).copied().unwrap_or_default()
}

struct Fixture {
    run_id: [u8; ID_LEN],
    plan: AssessmentPlan,
    source: ControlledEndpoint,
    destination: ControlledEndpoint,
    stimulus: Stimulus,
    canary: Canary,
}

impl Fixture {
    fn from_input(input: &[u8]) -> Option<Self> {
        let run_id = identity_from(input, 0, 0x11);
        let source_id = identity_from(input, 16, 0x21);
        let mut destination_id = identity_from(input, 32, 0x31);
        if source_id == destination_id
            && let Some(first) = destination_id.first_mut()
        {
            *first ^= 1;
            if *first == 0 {
                *first = 0x31;
            }
        }
        let source_id = l2_onpath::AgentId::new(source_id).ok()?;
        let destination_id = l2_onpath::AgentId::new(destination_id).ok()?;
        let source = ControlledEndpoint::new(
            NeighborBinding::new(
                source_id,
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, byte_at(input, 48).max(1))),
                MacAddress::new(mac_from(input, 54, 0x41)).ok()?,
            )
            .ok()?,
            transmit_interface()?,
        );
        let destination = ControlledEndpoint::new(
            NeighborBinding::new(
                destination_id,
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, byte_at(input, 60).max(1))),
                MacAddress::new(mac_from(input, 66, 0x51)).ok()?,
            )
            .ok()?,
            receiver_interface()?,
        );
        // Keep controller event ordinals bounded and distinct for the valid lifecycle
        let sequence = u64_from(input, 72) % 256 + 1;
        let stimulus =
            Stimulus::new(1, l2_onpath::CheckKind::ArpMitmProof, source.id(), sequence).ok()?;
        let identity = CanaryIdentity::new(
            RunId::from_recorded(run_id).ok()?,
            source.id(),
            destination.id(),
        )
        .ok()?;
        let mut canary_sequence = u64_from(input, 80) % 256 + 1;
        if canary_sequence == sequence {
            canary_sequence += 256;
        }
        let canary =
            l2_canary::Canary::new(identity, canary_sequence, identity_from(input, 88, 0x61))
                .ok()?;
        let mut plan = AssessmentPlan::for_replay(run_id).ok()?;
        plan.add_endpoint(source).ok()?;
        plan.add_endpoint(destination).ok()?;
        plan.add_check(l2_onpath::CheckKind::ArpMitmProof).ok()?;
        plan.add_stimulus(stimulus).ok()?;
        plan.add_canary(CanaryExpectation::new(canary, PathExpectation::Blocked, 1).ok()?)
            .ok()?;
        plan.add_commitment(stimulus_commitment(run_id, stimulus.sequence())?)
            .ok()?;
        plan.add_commitment(canary_commitment(canary)?).ok()?;
        let mut cleanup_sequence = 100_u64;
        for endpoint in [source, destination] {
            while cleanup_sequence == stimulus.sequence() || cleanup_sequence == canary.sequence() {
                cleanup_sequence += 1;
            }
            plan.add_cleanup_commitment(
                endpoint.id(),
                endpoint.family(),
                cleanup_commitment(run_id, endpoint, cleanup_sequence)?,
            )
            .ok()?;
            cleanup_sequence += 1;
        }
        Some(Self {
            run_id,
            plan,
            source,
            destination,
            stimulus,
            canary,
        })
    }
}

fn identity_from<const N: usize>(input: &[u8], offset: usize, marker: u8) -> [u8; N] {
    let mut value = [0_u8; N];
    for (index, slot) in value.iter_mut().enumerate() {
        if let Some(byte) = input.get(offset.saturating_add(index)) {
            *slot = *byte;
        }
    }
    if value.iter().all(|byte| *byte == 0)
        && let Some(first) = value.first_mut()
    {
        *first = marker;
    }
    value
}

fn mac_from(input: &[u8], offset: usize, marker: u8) -> [u8; 6] {
    let mut value = identity_from(input, offset, marker);
    if let Some(first) = value.first_mut() {
        *first = (*first & 0xfe) | 0x02;
    }
    if let Some(last) = value.last_mut()
        && *last == 0
    {
        *last = marker;
    }
    value
}

fn u64_from(input: &[u8], offset: usize) -> u64 {
    let mut bytes = [0_u8; 8];
    for (index, slot) in bytes.iter_mut().enumerate() {
        if let Some(byte) = input.get(offset.saturating_add(index)) {
            *slot = *byte;
        }
    }
    u64::from_be_bytes(bytes)
}
