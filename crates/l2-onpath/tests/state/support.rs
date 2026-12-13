use std::{
    error::Error,
    net::{IpAddr, Ipv4Addr},
};

use l2_canary::{AgentKey, Canary, CanaryIdentity, MIN_KEY_LEN, RunId, SessionKey, encode};
use l2_helper_protocol::ProtocolError;
use l2_onpath::{
    AddressFamily, AgentId, AgentIdError, ArmReceipt, AssessmentPlan, AssessmentReport,
    AssessmentSession, BudgetTimebase, CanaryExpectation, CanaryWireEvidence, CheckKind,
    CheckResult, CleanupReceipt, ClockDomainId, ClockStamp, ControlledEndpoint, ControllerEvent,
    EvidenceOrigin, ID_LEN, InterfaceBindingRequest, MacAddress, NeighborBinding,
    NeighborDisposition, NeighborTransitionReceipt, ObservationWindowReceipt,
    ObservationWindowTiming, OriginalBindingReceipt, PathExpectation, PlannedCanaryFrame,
    PrecheckReceipt, Stimulus, StimulusReceipt, TxTiming,
};
use l2_segmentation::{EvidenceSourceId, PacketReference, TxCommitment, TxReceipt};

pub type TestResult<T = ()> = Result<T, Box<dyn Error>>;

// Only the receipt variant carries a comparable error value
#[track_caller]
pub fn assert_receipt_err<T>(
    result: Result<T, l2_onpath::SessionError>,
    expected: l2_onpath::ReceiptError,
) {
    let error = result.err();
    assert!(
        matches!(&error, Some(l2_onpath::SessionError::Receipt(actual)) if *actual == expected),
        "expected receipt error {expected:?}, got {error:?}"
    );
}

// A fixed replay identity keeps every receipt in a fixture on one evidence run
pub const RUN: [u8; ID_LEN] = [0x11; ID_LEN];

pub const fn iface(ifindex: u32) -> Result<InterfaceBindingRequest, ProtocolError> {
    InterfaceBindingRequest::new(1, 2, ifindex, 1)
}

pub const fn transmit_interface() -> Result<InterfaceBindingRequest, ProtocolError> {
    iface(3)
}

pub const fn receiver_interface() -> Result<InterfaceBindingRequest, ProtocolError> {
    iface(4)
}

pub fn endpoint_interface(value: u8) -> Result<InterfaceBindingRequest, ProtocolError> {
    iface(u32::from(value) + 2)
}

pub fn clock(domain: u8, ticks: u64) -> TestResult<ClockStamp> {
    Ok(ClockStamp::new(ClockDomainId::new([domain; 16])?, ticks)?)
}

pub fn observed_at(ticks: u64) -> TestResult<ClockStamp> {
    clock(22, ticks)
}

pub fn budget_time(ticks: u64) -> TestResult<ClockStamp> {
    clock(0x77, ticks)
}

pub fn budget_timebase() -> TestResult<BudgetTimebase> {
    Ok(BudgetTimebase::new(ClockDomainId::new([0x77; 16])?, 1)?)
}

pub fn packet_ref(source: u8, number: u64) -> TestResult<PacketReference> {
    Ok(PacketReference::new(
        EvidenceSourceId::from_bytes([source; 32]),
        number,
    )?)
}

pub fn ethernet_frame(ether_type: u16, payload: &[u8], marker: u8) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, marker]);
    frame.extend_from_slice(&[0x02, 0, 0, 0, 1, marker]);
    frame.extend_from_slice(&ether_type.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

pub fn stimulus_commitment(sequence: u64) -> TestResult<TxCommitment> {
    let frame = ethernet_frame(0x0800, &sequence.to_be_bytes(), 0x40);
    Ok(TxCommitment::from_frame_claim(
        RUN,
        sequence,
        transmit_interface()?,
        &frame,
    )?)
}

pub fn cleanup_commitment(ep: ControlledEndpoint, sequence: u64) -> TestResult<TxCommitment> {
    let frame = ethernet_frame(0x0806, &sequence.to_be_bytes(), 0x60);
    Ok(TxCommitment::from_frame_claim(
        RUN,
        sequence,
        ep.interface(),
        &frame,
    )?)
}

pub fn cleanup_tx(ep: ControlledEndpoint, sequence: u64) -> TestResult<TxReceipt> {
    let commitment = cleanup_commitment(ep, sequence)?;
    let event = sequence
        .checked_mul(10)
        .and_then(|v| v.checked_add(1))
        .ok_or("ordinal overflow")?;
    let ticks = sequence.checked_add(30).ok_or("tick overflow")?;
    Ok(TxReceipt::new(
        RUN,
        sequence,
        ep.interface(),
        commitment.frame_hash(),
        tx_timing(sequence, ticks, event)?,
    )?)
}

fn canary_key(canary: Canary) -> TestResult<SessionKey> {
    Ok(SessionKey::derive(
        &AgentKey::new(canary.source_agent_id(), &[9; MIN_KEY_LEN])?,
        &canary.identity(),
    )?)
}

fn canary_commitment(canary: Canary) -> TestResult<TxCommitment> {
    let key = canary_key(canary)?;
    let frame = ethernet_frame(l2_canary::ETHER_TYPE, &encode(&canary, &key)?, 0x50);
    let planned = PlannedCanaryFrame::from_canary(canary, &key, &frame)?;
    Ok(TxCommitment::from_planned_frame(
        &planned,
        transmit_interface()?,
    ))
}

pub fn tx_timing(sequence: u64, local_ticks: u64, committed_event: u64) -> TestResult<TxTiming> {
    Ok(TxTiming::new(
        clock(11, local_ticks)?,
        ControllerEvent::new(RUN, sequence, committed_event)?,
    ))
}

pub fn window_timing(
    sequence: u64,
    interval: (u64, u64),
    events: (u64, u64, u64),
) -> TestResult<ObservationWindowTiming> {
    Ok(ObservationWindowTiming::new(
        clock(22, interval.0)?,
        clock(22, interval.1)?,
        ControllerEvent::new(RUN, sequence, events.0)?,
        ControllerEvent::new(RUN, sequence, events.1)?,
        ControllerEvent::new(RUN, sequence, events.2)?,
    )?)
}

pub fn window_on(
    sequence: u64,
    receiver: AgentId,
    binding: InterfaceBindingRequest,
    interval: (u64, u64),
    events: (u64, u64, u64),
) -> TestResult<ObservationWindowReceipt> {
    Ok(ObservationWindowReceipt::new(
        RUN,
        sequence,
        receiver,
        binding,
        window_timing(sequence, interval, events)?,
        0,
        true,
    )?)
}

pub const fn agent(value: u8) -> Result<AgentId, AgentIdError> {
    AgentId::new([value; ID_LEN])
}

pub fn endpoint(value: u8, ip: u8) -> TestResult<ControlledEndpoint> {
    Ok(ControlledEndpoint::new(
        NeighborBinding::new(
            agent(value)?,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, ip)),
            MacAddress::new([0x02, 0, 0, 0, 0, value])?,
        )?,
        endpoint_interface(value)?,
    ))
}

pub fn binding_mac(base: NeighborBinding, last_byte: u8) -> TestResult<NeighborBinding> {
    Ok(NeighborBinding::new(
        base.endpoint(),
        base.address(),
        MacAddress::new([0x02, 0, 0, 0, 0, last_byte])?,
    )?)
}

pub fn stim_receipt(
    stimulus: Stimulus,
    receipt: TxReceipt,
    pkt: u64,
) -> TestResult<StimulusReceipt> {
    Ok(StimulusReceipt::new(
        RUN,
        stimulus.id(),
        receipt,
        packet_ref(0xa1, pkt)?,
    )?)
}

pub fn cleanup_receipt(
    ep: ControlledEndpoint,
    sequence: u64,
    observed: NeighborBinding,
    restored: bool,
    pkt: u64,
) -> TestResult<CleanupReceipt> {
    Ok(CleanupReceipt::new(
        RUN,
        ep.interface(),
        observed,
        restored,
        cleanup_tx(ep, sequence)?,
        packet_ref(0xc1, pkt)?,
    )?)
}

// A scenario owns the plan and its single bounded stimulus together
pub struct Scenario {
    pub plan: AssessmentPlan,
    pub stimulus: Stimulus,
}

impl Scenario {
    pub fn blocked() -> TestResult<Self> {
        Self::for_expectation(PathExpectation::Blocked)
    }

    pub fn for_expectation(expectation: PathExpectation) -> TestResult<Self> {
        Self::build(expectation, true, true)
    }

    pub fn without_commitments() -> TestResult<Self> {
        Self::build(PathExpectation::Blocked, false, false)
    }

    pub fn without_canary_commitment() -> TestResult<Self> {
        Self::build(PathExpectation::Blocked, true, false)
    }

    fn build(
        expectation: PathExpectation,
        add_stimulus_commitment: bool,
        add_canary_commitment: bool,
    ) -> TestResult<Self> {
        let (first, second) = (endpoint(1, 10)?, endpoint(2, 20)?);
        let stimulus = Stimulus::new(1, CheckKind::ArpSpoofSusceptibility, first.id(), 1)?;
        let canary = Canary::new(
            CanaryIdentity::new(RunId::from_recorded(RUN)?, first.id(), second.id())?,
            2,
            [3; l2_canary::NONCE_LEN],
        )?;
        let mut plan = AssessmentPlan::for_replay(RUN)?;
        plan.add_endpoint(first)?;
        plan.add_endpoint(second)?;
        plan.add_check(CheckKind::ArpSpoofSusceptibility)?;
        plan.add_stimulus(stimulus)?;
        plan.add_canary(CanaryExpectation::new(canary, expectation, 1)?)?;
        if add_stimulus_commitment {
            plan.add_commitment(stimulus_commitment(stimulus.sequence())?)?;
        }
        if add_canary_commitment {
            plan.add_commitment(canary_commitment(canary)?)?;
        }
        for (index, item) in plan.endpoints().to_vec().into_iter().enumerate() {
            plan.add_cleanup_commitment(
                item.id(),
                item.family(),
                cleanup_commitment(item, u64::try_from(index + 3)?)?,
            )?;
        }
        Ok(Self { plan, stimulus })
    }

    pub fn without_canary() -> TestResult<Self> {
        let first = endpoint(1, 10)?;
        let stimulus = Stimulus::new(1, CheckKind::ArpSpoofSusceptibility, first.id(), 1)?;
        let mut plan = AssessmentPlan::for_replay(RUN)?;
        plan.add_endpoint(first)?;
        plan.add_check(CheckKind::ArpSpoofSusceptibility)?;
        plan.add_stimulus(stimulus)?;
        plan.add_commitment(stimulus_commitment(stimulus.sequence())?)?;
        plan.add_cleanup_commitment(first.id(), first.family(), cleanup_commitment(first, 2)?)?;
        Ok(Self { plan, stimulus })
    }

    pub fn ep(&self, index: usize) -> TestResult<ControlledEndpoint> {
        self.plan
            .endpoints()
            .get(index)
            .copied()
            .ok_or_else(|| "endpoint".into())
    }
}

pub struct CanaryFixture {
    pub canary: Canary,
    pub key: SessionKey,
    pub wire: Vec<u8>,
}

impl CanaryFixture {
    pub fn tx(&self) -> TestResult<TxReceipt> {
        let commitment = canary_commitment(self.canary)?;
        Ok(TxReceipt::new(
            RUN,
            self.canary.sequence(),
            transmit_interface()?,
            commitment.frame_hash(),
            tx_timing(self.canary.sequence(), 27, 23)?,
        )?)
    }

    pub fn window(&self, loss: u64, complete: bool) -> TestResult<ObservationWindowReceipt> {
        Ok(ObservationWindowReceipt::new(
            RUN,
            self.canary.sequence(),
            agent(2)?,
            receiver_interface()?,
            window_timing(self.canary.sequence(), (25, 30), (21, 25, 27))?,
            loss,
            complete,
        )?)
    }

    pub fn window_at(&self, interval: (u64, u64)) -> TestResult<ObservationWindowReceipt> {
        self.window_at_events(interval, (21, 25, 27))
    }

    pub fn window_at_events(
        &self,
        interval: (u64, u64),
        events: (u64, u64, u64),
    ) -> TestResult<ObservationWindowReceipt> {
        window_on(
            self.canary.sequence(),
            agent(2)?,
            receiver_interface()?,
            interval,
            events,
        )
    }

    pub fn evidence(
        tx: TxReceipt,
        window: ObservationWindowReceipt,
        interface: InterfaceBindingRequest,
        ticks: u64,
    ) -> TestResult<CanaryWireEvidence> {
        Ok(CanaryWireEvidence::new(
            tx,
            window,
            interface,
            observed_at(ticks)?,
            packet_ref(0xb1, 1)?,
        ))
    }
}

pub fn canary_for(plan: &AssessmentPlan) -> TestResult<CanaryFixture> {
    let expected = plan
        .canaries()
        .first()
        .ok_or("scenario has no canary")?
        .canary();
    let key = canary_key(expected)?;
    let wire = encode(&expected, &key)?.to_vec();
    Ok(CanaryFixture {
        canary: expected,
        key,
        wire,
    })
}

pub fn canary() -> TestResult<CanaryFixture> {
    canary_for(&Scenario::blocked()?.plan)
}

pub fn tx(stimulus: Stimulus) -> TestResult<TxReceipt> {
    let commitment = stimulus_commitment(stimulus.sequence())?;
    Ok(TxReceipt::new(
        RUN,
        stimulus.sequence(),
        transmit_interface()?,
        commitment.frame_hash(),
        tx_timing(stimulus.sequence(), 15, 13)?,
    )?)
}

pub fn transition(
    stimulus: Stimulus,
    disposition: NeighborDisposition,
    loss: u64,
) -> TestResult<NeighborTransitionReceipt> {
    let window = ObservationWindowReceipt::new(
        RUN,
        stimulus.sequence(),
        agent(1)?,
        endpoint_interface(1)?,
        window_timing(stimulus.sequence(), (10, 21), (11, 15, 17))?,
        loss,
        loss == 0,
    )?;
    let receipt = NeighborTransitionReceipt::new(
        RUN,
        stimulus.id(),
        AddressFamily::Ipv4,
        disposition,
        window,
    )?;
    if disposition.requires_changed_binding() {
        let changed = NeighborBinding::new(
            agent(1)?,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            MacAddress::new([0x02, 0, 0, 0, 0, 0xaa])?,
        )?;
        Ok(receipt.with_observed_binding(changed))
    } else {
        Ok(receipt)
    }
}

pub fn advance_to_armed(session: &mut AssessmentSession, plan: &AssessmentPlan) -> TestResult {
    advance_to_armed_with_unavailable_origin(session, plan, false)
}

pub fn advance_to_armed_with_unavailable_origin(
    session: &mut AssessmentSession,
    plan: &AssessmentPlan,
    unavailable_origin: bool,
) -> TestResult {
    session.record_precheck(
        PrecheckReceipt::complete_for_endpoints(RUN, u16::try_from(plan.endpoints().len())?)?,
        budget_time(1)?,
    )?;
    for (index, item) in plan.endpoints().iter().enumerate() {
        let origin = if unavailable_origin && index == 0 {
            EvidenceOrigin::Unavailable
        } else {
            EvidenceOrigin::Packet(packet_ref(0x22, u64::try_from(index + 1)?)?)
        };
        session.record_original_binding(
            OriginalBindingReceipt::new(RUN, item.binding(), item.interface(), origin)?,
            budget_time(2)?,
        )?;
    }
    for item in plan.endpoints() {
        session.arm_endpoint(
            ArmReceipt::new(RUN, item.id(), item.family(), item.interface())?,
            budget_time(3)?,
        )?;
    }
    Ok(())
}

pub fn session_armed(plan: &AssessmentPlan) -> TestResult<AssessmentSession> {
    let mut session = AssessmentSession::new(plan, budget_timebase()?);
    advance_to_armed(&mut session, plan)?;
    Ok(session)
}

pub fn session_with_stimulus(scenario: &Scenario) -> TestResult<AssessmentSession> {
    let mut session = session_armed(&scenario.plan)?;
    session.record_stimulus(
        stim_receipt(scenario.stimulus, tx(scenario.stimulus)?, 1)?,
        budget_time(4)?,
    )?;
    Ok(session)
}

pub fn session_at_transitions(
    scenario: &Scenario,
    disposition: NeighborDisposition,
) -> TestResult<AssessmentSession> {
    let mut session = session_with_stimulus(scenario)?;
    session.record_transition(
        transition(scenario.stimulus, disposition, 0)?,
        budget_time(5)?,
    )?;
    Ok(session)
}

pub fn session_ready_for_cleanup(scenario: &Scenario) -> TestResult<AssessmentSession> {
    let mut session = session_at_transitions(scenario, NeighborDisposition::ConflictRejected)?;
    let c = canary_for(&scenario.plan)?;
    session.record_canary_wire(
        &c.wire,
        &c.key,
        CanaryFixture::evidence(c.tx()?, c.window(0, true)?, receiver_interface()?, 27)?,
        budget_time(6)?,
    )?;
    Ok(session)
}

pub fn finish_cleanup(
    session: &mut AssessmentSession,
    plan: &AssessmentPlan,
    restored: bool,
) -> TestResult {
    for (index, item) in plan.endpoints().iter().enumerate() {
        let observed = if restored {
            item.binding()
        } else {
            binding_mac(item.binding(), 0xee)?
        };
        session.record_cleanup(
            &cleanup_receipt(
                *item,
                u64::try_from(index + 3)?,
                observed,
                restored,
                u64::try_from(index + 1)?,
            )?,
            budget_time(50)?,
        )?;
    }
    Ok(())
}

#[track_caller]
pub fn result<'report>(report: &'report AssessmentReport<'_>) -> TestResult<&'report CheckResult> {
    report
        .results()
        .first()
        .ok_or_else(|| "report has no check result".into())
}

#[track_caller]
pub fn assert_limitation(report: &AssessmentReport<'_>, text: &str) -> TestResult {
    assert!(
        result(report)?
            .limitations()
            .iter()
            .any(|item| item.contains(text)),
        "missing limitation containing {text:?}"
    );
    Ok(())
}
