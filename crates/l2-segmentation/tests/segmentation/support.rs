use std::error::Error;

use l2_canary::{AgentKey, Canary, ETHER_TYPE, MIN_KEY_LEN, SessionKey, encode};
use l2_helper_protocol::{InterfaceBindingRequest, ProtocolError};
use l2_segmentation::{
    Agent, AgentId, CaptureQuality, ClockDomainId, ClockStamp, ControllerEvent, DirectedRule,
    EvaluationContext, EvaluationReport, EvaluationStatus, Evaluator, EvidenceSourceId,
    ObservationDisposition, ObservationWindowReceipt, ObservationWindowTiming, PacketReference,
    Plan, PlanInput, PlannedCanaryFrame, Probe, ReceiptError, RuleExpectation, RuleResult,
    SegmentId, TxCommitment, TxReceipt, TxTiming, plan,
};

pub type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub const RUN: [u8; 16] = [0x10; 16];
const KEY_BYTES: [u8; MIN_KEY_LEN] = [0x55; MIN_KEY_LEN];

pub const fn iface(ifindex: u32) -> Result<InterfaceBindingRequest, ProtocolError> {
    InterfaceBindingRequest::new(1, 2, ifindex, 1)
}

pub fn packet_ref(source: u8, packet_number: u64) -> TestResult<PacketReference> {
    Ok(PacketReference::new(
        EvidenceSourceId::from_bytes([source; 32]),
        packet_number,
    )?)
}

pub fn agent_on(byte: u8, segment: u8, ifindex: u32) -> TestResult<Agent> {
    Ok(Agent::new(
        AgentId::new([byte; 16])?,
        SegmentId::new(segment),
        iface(ifindex)?,
    ))
}

pub fn agent(byte: u8, segment: u8) -> TestResult<Agent> {
    agent_on(byte, segment, u32::from(byte))
}

pub fn plan_input(
    run: [u8; 16],
    segments: &[u8],
    agents: &[(u8, u8, u32)],
    rules: &[(u8, u8, RuleExpectation, u8)],
) -> TestResult<PlanInput> {
    let mut input = PlanInput::for_replay(run)?;
    input
        .segments
        .extend(segments.iter().copied().map(SegmentId::new));
    for &(byte, seg, ifindex) in agents {
        input.agents.push(agent_on(byte, seg, ifindex)?);
    }
    input.rules.extend(
        rules
            .iter()
            .map(|&(s, d, exp, n)| DirectedRule::new(SegmentId::new(s), SegmentId::new(d), exp, n)),
    );
    Ok(input)
}

pub fn input_with_rule(expectation: RuleExpectation, attempts: u8) -> TestResult<PlanInput> {
    plan_input(
        RUN,
        &[1, 2],
        &[(1, 1, 1), (2, 2, 2)],
        &[(1, 2, expectation, attempts)],
    )
}

pub fn plan_with_rule(expectation: RuleExpectation, attempts: u8) -> TestResult<Plan> {
    Ok(plan(&input_with_rule(expectation, attempts)?)?)
}

pub const fn healthy() -> EvaluationContext {
    EvaluationContext::new(true, true, CaptureQuality::Complete, false)
}

// A scoped key lets mismatch tests authenticate each altered identity first
pub fn key_for(canary: &Canary) -> TestResult<SessionKey> {
    let agent_key = AgentKey::new(canary.source_agent_id(), &KEY_BYTES)?;
    Ok(SessionKey::derive(&agent_key, &canary.identity())?)
}

pub fn eth_frame(payload: &[u8], marker: u8) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, marker]);
    frame.extend_from_slice(&[0x02, 0, 0, 0, 1, marker]);
    frame.extend_from_slice(&ETHER_TYPE.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

pub fn planned_commitment(
    probe: Probe,
    binding: InterfaceBindingRequest,
    marker: u8,
) -> TestResult<TxCommitment> {
    let canary = probe.canary()?;
    let key = key_for(&canary)?;
    let payload = encode(&canary, &key)?;
    let planned = PlannedCanaryFrame::from_probe(probe, &key, &eth_frame(&payload, marker))?;
    Ok(TxCommitment::from_planned_frame(&planned, binding))
}

pub fn clock(domain: u8, ticks: u64) -> Result<ClockStamp, ReceiptError> {
    ClockStamp::new(ClockDomainId::new([domain; 16])?, ticks)
}

pub fn tx_timing(
    run: [u8; 16],
    sequence: u64,
    domain: u8,
    ticks: u64,
    event: u64,
) -> Result<TxTiming, ReceiptError> {
    Ok(TxTiming::new(
        clock(domain, ticks)?,
        ControllerEvent::new(run, sequence, event)?,
    ))
}

pub fn win_timing(
    run: [u8; 16],
    sequence: u64,
    domain: u8,
    interval: (u64, u64),
    events: [u64; 3],
) -> Result<ObservationWindowTiming, ReceiptError> {
    ObservationWindowTiming::new(
        clock(domain, interval.0)?,
        clock(domain, interval.1)?,
        ControllerEvent::new(run, sequence, events[0])?,
        ControllerEvent::new(run, sequence, events[1])?,
        ControllerEvent::new(run, sequence, events[2])?,
    )
}

pub fn win_receipt(
    run: [u8; 16],
    sequence: u64,
    receiver: AgentId,
    binding: InterfaceBindingRequest,
    timing: ObservationWindowTiming,
    quality: (u64, bool),
) -> Result<ObservationWindowReceipt, ReceiptError> {
    ObservationWindowReceipt::new(
        run, sequence, receiver, binding, timing, quality.0, quality.1,
    )
}

pub fn probe_at(planned: &Plan, index: usize) -> TestResult<Probe> {
    planned
        .probes()
        .get(index)
        .copied()
        .ok_or_else(|| "missing planned probe".into())
}

pub fn first_result(report: &EvaluationReport) -> TestResult<&RuleResult> {
    report
        .results()
        .first()
        .ok_or_else(|| "missing rule result".into())
}

pub fn healthy_status(evaluator: &Evaluator) -> TestResult<EvaluationStatus> {
    Ok(first_result(&evaluator.evaluate(&healthy()))?.status())
}

pub fn record_transmit(
    evaluator: &mut Evaluator,
    canary: &Canary,
    key: &SessionKey,
    payload: &[u8],
) -> TestResult {
    let Some(probe) = evaluator
        .plan()
        .probes()
        .iter()
        .copied()
        .find(|probe| probe.canary().ok().as_ref() == Some(canary))
    else {
        return Ok(());
    };
    let planned = PlannedCanaryFrame::from_probe(probe, key, &eth_frame(payload, 2))?;
    evaluator.record_commitment(TxCommitment::from_planned_frame(
        &planned,
        probe.source_interface(),
    ))?;
    let run = canary.run_id().into_bytes();
    let seq = canary.sequence();
    evaluator.record_tx(TxReceipt::new(
        run,
        seq,
        probe.source_interface(),
        planned.frame_hash(),
        tx_timing(run, seq, 0x33, 150, seq * 10 + 3)?,
    )?)?;
    Ok(())
}

pub fn observation_claim(
    canary: &Canary,
) -> TestResult<(
    ObservationWindowReceipt,
    InterfaceBindingRequest,
    ClockStamp,
)> {
    let run = canary.run_id().into_bytes();
    let seq = canary.sequence();
    let binding = iface(u32::from(canary.destination_agent_id().bytes()[0]))?;
    let timing = win_timing(
        run,
        seq,
        0x44,
        (100, 200),
        [seq * 10 + 1, seq * 10 + 5, seq * 10 + 7],
    )?;
    let window = win_receipt(
        run,
        seq,
        canary.destination_agent_id(),
        binding,
        timing,
        (0, true),
    )?;
    Ok((window, binding, clock(0x44, 150)?))
}

pub fn observe(
    evaluator: &mut Evaluator,
    canary: &Canary,
    evidence_sequence: u64,
) -> TestResult<ObservationDisposition> {
    let key = key_for(canary)?;
    let wire = encode(canary, &key)?;
    record_transmit(evaluator, canary, &key, &wire)?;
    observe_after_transmit(evaluator, canary, &key, &wire, evidence_sequence)
}

pub fn observe_after_transmit(
    evaluator: &mut Evaluator,
    canary: &Canary,
    key: &SessionKey,
    wire: &[u8],
    evidence_sequence: u64,
) -> TestResult<ObservationDisposition> {
    let (window, interface, observed_at) = observation_claim(canary)?;
    Ok(evaluator.observe_wire(
        wire,
        key,
        window,
        interface,
        observed_at,
        packet_ref(0x88, evidence_sequence)?,
    )?)
}
