use std::{
    error::Error,
    net::{IpAddr, Ipv4Addr},
};

use l2_onpath::neighbor::arp::{ArpScope, ValidatedArpAnnouncement};
use l2_onpath::{
    AgentId, AssessmentPlan, CheckKind, ControlledEndpoint, InterfaceBindingRequest, MacAddress,
    NeighborBinding, RunId, Stimulus,
};

pub type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub const FRAME_LENGTH: usize = 42;

pub fn endpoint(
    id: u8,
    address: Ipv4Addr,
    mac: u8,
    interface: u32,
) -> TestResult<ControlledEndpoint> {
    let binding = NeighborBinding::new(
        AgentId::new([id; 16])?,
        address.into(),
        MacAddress::new([0x02, 0, 0, 0, 0, mac])?,
    )?;
    Ok(ControlledEndpoint::new(
        binding,
        InterfaceBindingRequest::new(1, 1, interface, 1)?,
    ))
}

pub fn roles() -> TestResult<(ControlledEndpoint, ControlledEndpoint, ControlledEndpoint)> {
    Ok((
        endpoint(3, Ipv4Addr::new(192, 0, 2, 66), 3, 3)?,
        endpoint(1, Ipv4Addr::new(192, 0, 2, 10), 1, 1)?,
        endpoint(2, Ipv4Addr::new(192, 0, 2, 1), 2, 2)?,
    ))
}

pub fn stimulus(sender: ControlledEndpoint) -> TestResult<Stimulus> {
    Ok(Stimulus::new(
        7,
        CheckKind::ArpSpoofSusceptibility,
        sender.id(),
        17,
    )?)
}

pub fn conflict() -> TestResult<ArpScope> {
    let (sender, observer, subject) = roles()?;
    Ok(ArpScope::new(stimulus(sender)?, sender, observer, subject)?)
}

pub fn control() -> TestResult<ArpScope> {
    let (_, observer, subject) = roles()?;
    Ok(ArpScope::new(
        stimulus(subject)?,
        subject,
        observer,
        subject,
    )?)
}

pub fn run_id() -> TestResult<RunId> {
    Ok(RunId::from_recorded([0x31; 16])?)
}

pub fn announcement(sender: ControlledEndpoint) -> Vec<u8> {
    let mac = sender.binding().mac().bytes();
    let mut frame = Vec::with_capacity(FRAME_LENGTH);
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&mac);
    frame.extend_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
    frame.extend_from_slice(&mac);
    frame.extend_from_slice(&[192, 0, 2, 1]);
    frame.extend_from_slice(&[0; 6]);
    frame.extend_from_slice(&[192, 0, 2, 1]);
    frame
}

pub fn proof(scope: ArpScope) -> TestResult<ValidatedArpAnnouncement> {
    let IpAddr::V4(subject) = scope.subject().binding().address() else {
        return Err("fixture requires IPv4".into());
    };
    let mut frame = announcement(scope.sender());
    overwrite(&mut frame, 28, &subject.octets())?;
    overwrite(&mut frame, 38, &subject.octets())?;
    Ok(ValidatedArpAnnouncement::from_frame(
        run_id()?,
        scope,
        &frame,
    )?)
}

pub fn base_plan(scope: ArpScope) -> TestResult<AssessmentPlan> {
    let mut plan = AssessmentPlan::from_run_id(run_id()?);
    let endpoints: [ControlledEndpoint; 3] = roles()?.into();
    for ep in endpoints {
        plan.add_endpoint(ep)?;
    }
    plan.add_check(CheckKind::ArpSpoofSusceptibility)?;
    plan.add_stimulus(scope.stimulus())?;
    Ok(plan)
}

pub fn overwrite(frame: &mut [u8], start: usize, replacement: &[u8]) -> TestResult {
    let end = start
        .checked_add(replacement.len())
        .ok_or("offset overflow")?;
    frame
        .get_mut(start..end)
        .ok_or("missing fixture bytes")?
        .copy_from_slice(replacement);
    Ok(())
}
