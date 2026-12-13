use std::{error::Error, net::Ipv4Addr};

use l2_canary::{AgentKey, Canary, CanaryIdentity, MIN_KEY_LEN, RunId, SessionKey, encode};
use l2_helper_protocol::ProtocolError;
use l2_onpath::{
    AgentId, AgentIdError, AssessmentPlan, CanaryExpectation, CheckKind, ControlledEndpoint,
    ID_LEN, InterfaceBindingRequest, MacAddress, NONCE_LEN, NeighborBinding, PathExpectation,
    PlannedCanaryFrame, Stimulus, TxCommitment,
};

pub type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub const RUN: [u8; ID_LEN] = [0x31; ID_LEN];

pub const fn agent(value: u8) -> Result<AgentId, AgentIdError> {
    AgentId::new([value; ID_LEN])
}

pub const fn iface(ifindex: u32) -> Result<InterfaceBindingRequest, ProtocolError> {
    InterfaceBindingRequest::new(1, 2, ifindex, 1)
}

pub fn canary(
    run: u8,
    source: u8,
    destination: u8,
    sequence: u64,
    nonce: u8,
) -> TestResult<Canary> {
    let identity = CanaryIdentity::new(
        RunId::from_recorded([run; ID_LEN])?,
        agent(source)?,
        agent(destination)?,
    )?;
    Ok(Canary::new(identity, sequence, [nonce; NONCE_LEN])?)
}

pub fn endpoint(value: u8, ifindex: u32) -> TestResult<ControlledEndpoint> {
    Ok(ControlledEndpoint::new(
        NeighborBinding::new(
            agent(value)?,
            Ipv4Addr::new(192, 0, 2, value).into(),
            MacAddress::new([0x02, 0, 0, 0, 0, value])?,
        )?,
        iface(ifindex)?,
    ))
}

pub fn frame_commitment(
    run: [u8; ID_LEN],
    sequence: u64,
    marker: u8,
    interface: InterfaceBindingRequest,
) -> TestResult<TxCommitment> {
    let mut frame = Vec::with_capacity(22);
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, marker]);
    frame.extend_from_slice(&[0x02, 0, 0, 0, 1, marker]);
    frame.extend_from_slice(&0x0800_u16.to_be_bytes());
    frame.extend_from_slice(&sequence.to_be_bytes());
    Ok(TxCommitment::from_frame_claim(
        run, sequence, interface, &frame,
    )?)
}

pub fn canary_commitment(
    canary: Canary,
    interface: InterfaceBindingRequest,
) -> TestResult<TxCommitment> {
    let key = SessionKey::derive(
        &AgentKey::new(canary.source_agent_id(), &[0x52; MIN_KEY_LEN])?,
        &canary.identity(),
    )?;
    let payload = encode(&canary, &key)?;
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    frame.extend_from_slice(&l2_canary::ETHER_TYPE.to_be_bytes());
    frame.extend_from_slice(&payload);
    let planned = PlannedCanaryFrame::from_canary(canary, &key, &frame)?;
    Ok(TxCommitment::from_planned_frame(&planned, interface))
}

pub fn base_plan() -> TestResult<AssessmentPlan> {
    let mut plan = AssessmentPlan::for_replay(RUN)?;
    plan.add_endpoint(endpoint(1, 3)?)?;
    plan.add_endpoint(endpoint(2, 4)?)?;
    plan.add_check(CheckKind::ArpSpoofSusceptibility)?;
    plan.add_stimulus(Stimulus::new(
        1,
        CheckKind::ArpSpoofSusceptibility,
        agent(1)?,
        11,
    )?)?;
    plan.add_canary(CanaryExpectation::new(
        canary(0x31, 1, 2, 12, 7)?,
        PathExpectation::Blocked,
        1,
    )?)?;
    Ok(plan)
}
