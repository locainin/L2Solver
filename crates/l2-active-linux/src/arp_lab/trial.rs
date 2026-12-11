//! Fixed, bounded I/O for one private ARP trial

#[path = "trial/capture.rs"]
mod capture;
#[path = "trial/io.rs"]
mod io;

use std::{
    fs::File,
    io as stdio,
    net::{Ipv4Addr, SocketAddrV4},
    os::fd::AsFd,
    time::{Duration, Instant},
};

use l2_canary::{
    AgentId, AgentKey, Canary, CanaryIdentity, MIN_KEY_LEN, RunId, SessionKey, UDP_WIRE_LEN,
    UdpMarker, encode_udp, verify_udp,
};
use l2_onpath::{
    CheckKind, ControlledEndpoint, InterfaceBindingRequest, MacAddress, NeighborBinding, Stimulus,
    neighbor::arp::ArpScope,
};
use nix::poll::{PollFd, PollFlags, poll};
use rscap::linux::l2::L2Socket;

use super::{
    evidence::{self, Baseline, CaptureQuality, DeliveredUdp, Evidence, Probe},
    manifest::{ROLE_MACS, RoleIdentity},
    packet::{garp, parse_udp},
    report::{ArpLabCompletion, ArpLabEvidence},
};
use capture::{Budget, PacketSelection};
use io::{Datagram, Namespaces, Sockets, no_loss, receive_frame, receive_udp};

#[cfg(test)]
#[path = "../../tests/arp_lab/trial.rs"]
mod tests;

const SOURCE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 41001);
const DESTINATION: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 41002);
const IPS: [Ipv4Addr; 3] = [*SOURCE.ip(), *DESTINATION.ip(), Ipv4Addr::new(192, 0, 2, 3)];
const BASELINE_WINDOW: Duration = Duration::from_secs(2);
const ANNOUNCEMENT_WINDOW: Duration = Duration::from_secs(1);
const PROBE_WINDOW: Duration = Duration::from_millis(600);
const ARP_SETTLE: Duration = Duration::from_millis(1200);
const RESTORE_WINDOW: Duration = Duration::from_secs(2);
const RESTORE_RESERVE: Duration = Duration::from_secs(4);
const RUN_LIMIT: Duration = Duration::from_secs(12);
const POLL_SLICE: Duration = Duration::from_millis(20);
const MAX_PACKETS: usize = 512;
const MAX_BYTES: usize = 1_048_576;

pub(super) struct TrialResult {
    evidence: ArpLabEvidence,
    restoration: ArpLabCompletion,
    namespace_intact: bool,
}

impl TrialResult {
    pub(super) const fn incomplete() -> Self {
        Self {
            evidence: ArpLabEvidence::Incomplete,
            restoration: ArpLabCompletion::NotStarted,
            namespace_intact: true,
        }
    }

    pub(super) const fn evidence(&self) -> ArpLabEvidence {
        self.evidence
    }

    pub(super) const fn restoration(&self) -> ArpLabCompletion {
        self.restoration
    }

    pub(super) const fn namespace_intact(&self) -> bool {
        self.namespace_intact
    }
}

// The caller must prove private ownership and revalidate these roles around the trial
// Any error requires terminating the supervisor, since namespace restoration may have failed
pub(super) fn run(
    namespaces: [&File; 3],
    roles: [RoleIdentity; 3],
    deadline: Instant,
) -> stdio::Result<TrialResult> {
    let deadline = deadline.min(Instant::now() + RUN_LIMIT);
    let active_deadline = deadline
        .checked_sub(RESTORE_RESERVE)
        .ok_or_else(timed_out)?;
    if Instant::now() >= active_deadline {
        return Err(timed_out());
    }
    let mut namespaces = Namespaces::new(namespaces, &roles)?;
    let result = execute(&mut namespaces, &roles, active_deadline, deadline);
    Ok(result.unwrap_or_else(|_| TrialResult {
        namespace_intact: !namespaces.poisoned(),
        ..TrialResult::incomplete()
    }))
}

fn execute(
    namespaces: &mut Namespaces<'_>,
    roles: &[RoleIdentity; 3],
    active_deadline: Instant,
    deadline: Instant,
) -> stdio::Result<TrialResult> {
    let plan = TrialPlan::new()?;
    let (conflict_scope, control_scope) = scopes(roles)?;
    let conflict = garp(plan.run, conflict_scope)
        .map_err(stdio::Error::other)?
        .0;
    let correction = garp(plan.run, control_scope)
        .map_err(stdio::Error::other)?
        .0;
    let sockets = Sockets::open(namespaces, roles)?;
    let (evidence, conflict_time) = {
        let mut trial = Trial {
            namespaces,
            roles,
            sockets: &sockets,
            plan: &plan,
            scope: conflict_scope,
            announcement: &conflict,
            budget: Budget::new(MAX_PACKETS, MAX_BYTES),
            deadline: active_deadline,
            conflict_time: None,
        };
        let evidence = trial.measure().unwrap_or(ArpLabEvidence::Incomplete);
        (evidence, trial.conflict_time)
    };
    let attempted = conflict_time.is_some();
    if namespaces.poisoned() {
        return Ok(TrialResult {
            evidence: ArpLabEvidence::Incomplete,
            restoration: if attempted {
                ArpLabCompletion::Unconfirmed
            } else {
                ArpLabCompletion::NotStarted
            },
            namespace_intact: false,
        });
    }
    let restoration = if attempted {
        match restore(namespaces, &sockets, &correction, conflict_time, deadline) {
            Ok(true) => ArpLabCompletion::Confirmed,
            Ok(false) | Err(_) => ArpLabCompletion::Unconfirmed,
        }
    } else {
        ArpLabCompletion::NotStarted
    };
    Ok(TrialResult {
        evidence,
        restoration,
        namespace_intact: !namespaces.poisoned(),
    })
}

struct TrialPlan {
    run: RunId,
    key: SessionKey,
    baseline: UdpMarker,
    probe: UdpMarker,
    baseline_wire: [u8; UDP_WIRE_LEN],
    probe_wire: [u8; UDP_WIRE_LEN],
}

impl TrialPlan {
    fn new() -> stdio::Result<Self> {
        let run = RunId::generate().map_err(stdio::Error::other)?;
        let observer = AgentId::new([1; 16]).map_err(stdio::Error::other)?;
        let subject = AgentId::new([2; 16]).map_err(stdio::Error::other)?;
        let identity = CanaryIdentity::new(run, observer, subject).map_err(stdio::Error::other)?;
        // The temporary relationship secret exists only for this one fresh run
        let mut material = [0; MIN_KEY_LEN];
        material[..16].copy_from_slice(RunId::generate().map_err(stdio::Error::other)?.as_bytes());
        material[16..].copy_from_slice(RunId::generate().map_err(stdio::Error::other)?.as_bytes());
        let agent = AgentKey::new(observer, &material).map_err(stdio::Error::other)?;
        material.fill(0);
        let key = SessionKey::derive(&agent, &identity).map_err(stdio::Error::other)?;
        let before_nonce = RunId::generate().map_err(stdio::Error::other)?.into_bytes();
        let after_nonce = RunId::generate().map_err(stdio::Error::other)?.into_bytes();
        if before_nonce == after_nonce {
            return Err(stdio::Error::other("random trial nonces collided"));
        }
        let baseline = UdpMarker::new(
            Canary::new(identity, 1, before_nonce).map_err(stdio::Error::other)?,
            SOURCE,
            DESTINATION,
        );
        let probe = UdpMarker::new(
            Canary::new(identity, 2, after_nonce).map_err(stdio::Error::other)?,
            SOURCE,
            DESTINATION,
        );
        let baseline_wire = encode_udp(&baseline, &key).map_err(stdio::Error::other)?;
        let probe_wire = encode_udp(&probe, &key).map_err(stdio::Error::other)?;
        Ok(Self {
            run,
            key,
            baseline,
            probe,
            baseline_wire,
            probe_wire,
        })
    }
}

fn scopes(roles: &[RoleIdentity; 3]) -> stdio::Result<(ArpScope, ArpScope)> {
    let endpoint = |index: usize| -> stdio::Result<ControlledEndpoint> {
        let role = roles.get(index).ok_or_else(incomplete)?;
        let agent = AgentId::new([u8::try_from(index + 1).map_err(stdio::Error::other)?; 16])
            .map_err(stdio::Error::other)?;
        let bytes = ROLE_MACS.get(index).copied().ok_or_else(incomplete)?;
        let address = IPS.get(index).copied().ok_or_else(incomplete)?;
        let mac = MacAddress::new(bytes).map_err(stdio::Error::other)?;
        let binding =
            NeighborBinding::new(agent, address.into(), mac).map_err(stdio::Error::other)?;
        let interface = InterfaceBindingRequest::new(
            role.namespace.device,
            role.namespace.inode,
            role.interface_index,
            1,
        )
        .map_err(stdio::Error::other)?;
        Ok(ControlledEndpoint::new(binding, interface))
    };
    let observer = endpoint(0)?;
    let subject = endpoint(1)?;
    let conflict = endpoint(2)?;
    let conflict_stimulus = Stimulus::new(1, CheckKind::ArpSpoofSusceptibility, conflict.id(), 1)
        .map_err(stdio::Error::other)?;
    let control_stimulus = Stimulus::new(2, CheckKind::ArpSpoofSusceptibility, subject.id(), 2)
        .map_err(stdio::Error::other)?;
    Ok((
        ArpScope::new(conflict_stimulus, conflict, observer, subject)
            .map_err(stdio::Error::other)?,
        ArpScope::new(control_stimulus, subject, observer, subject).map_err(stdio::Error::other)?,
    ))
}

// One runner owns the phase budget and records whether correction is needed
struct Trial<'a, 'ns> {
    namespaces: &'a mut Namespaces<'ns>,
    roles: &'a [RoleIdentity; 3],
    sockets: &'a Sockets,
    plan: &'a TrialPlan,
    scope: ArpScope,
    announcement: &'a [u8; 60],
    budget: Budget,
    deadline: Instant,
    conflict_time: Option<Instant>,
}

impl Trial<'_, '_> {
    fn measure(&mut self) -> stdio::Result<ArpLabEvidence> {
        let (baseline, before_neighbor) = self.baseline()?;
        let seen = self.announce()?;
        let (subject, conflict) = self.probe()?;
        let after_neighbor = self.namespaces.neighbor()?;
        check_time(self.deadline)?;
        let evidence = Evidence {
            run: self.plan.run,
            scope: self.scope,
            key: &self.plan.key,
            baseline: Some(Baseline {
                expected: self.plan.baseline,
                neighbor: before_neighbor,
                subject: delivered(&baseline),
            }),
            probe: Probe {
                expected: self.plan.probe,
                announcement: seen.packet(),
                neighbor: after_neighbor,
                subject: subject.as_ref().map(delivered),
                conflict: conflict.packet().and_then(parse_udp),
                capture: CaptureQuality::Complete,
            },
        };
        Ok(evidence::decide(&evidence))
    }

    fn baseline(&mut self) -> stdio::Result<(Datagram, [u8; 6])> {
        check_time(self.deadline)?;
        send_udp(&self.sockets.source, &self.plan.baseline_wire)?;
        let end = self.deadline.min(Instant::now() + BASELINE_WINDOW);
        let mut baseline = None;
        while baseline.is_none() {
            check_time(end)?;
            take_udp(&self.sockets.subject, &mut baseline, &mut self.budget)?;
            self.drain()?;
            if baseline.is_none() {
                wait(self.sockets, end)?;
            }
        }
        let baseline = baseline.ok_or_else(timed_out)?;
        let neighbor = self.namespaces.neighbor()?.ok_or_else(incomplete)?;
        if neighbor != ROLE_MACS[1]
            || !matches_delivery(&baseline, self.plan.baseline, &self.plan.key)
        {
            return Err(incomplete());
        }
        // Let the initial neighbor entry settle while rejecting unexpected extra UDP
        let end = self.deadline.min(Instant::now() + ARP_SETTLE);
        while Instant::now() < end {
            let mut extra = None;
            take_udp(&self.sockets.subject, &mut extra, &mut self.budget)?;
            if extra.is_some() {
                return Err(incomplete());
            }
            self.drain()?;
            wait(self.sockets, end)?;
        }
        check_time(self.deadline)?;
        self.no_loss()?;
        Ok((baseline, neighbor))
    }

    fn announce(&mut self) -> stdio::Result<PacketSelection> {
        // Record the attempt first so an uncertain send still gets correction
        self.conflict_time = Some(Instant::now());
        send_frame(&self.sockets.conflict_raw, self.announcement)?;
        let end = self.deadline.min(Instant::now() + ANNOUNCEMENT_WINDOW);
        let mut seen = PacketSelection::default();
        while seen.packet().is_none() {
            check_time(end)?;
            drain_frames(
                &self.sockets.observer_raw,
                self.roles[0].interface_index,
                &mut self.budget,
                |frame| {
                    if frame == self.announcement {
                        seen.record(frame)?;
                    }
                    Ok(())
                },
            )?;
            drain_frames(
                &self.sockets.conflict_raw,
                self.roles[2].interface_index,
                &mut self.budget,
                |_| Ok(()),
            )?;
            if seen.packet().is_none() {
                wait(self.sockets, end)?;
            }
        }
        self.no_loss()?;
        let mut prior = None;
        take_udp(&self.sockets.subject, &mut prior, &mut self.budget)?;
        if prior.is_some() {
            return Err(incomplete());
        }
        drain_frames(
            &self.sockets.conflict_raw,
            self.roles[2].interface_index,
            &mut self.budget,
            |_| Ok(()),
        )?;
        no_loss(&self.sockets.conflict_raw)?;
        Ok(seen)
    }

    fn probe(&mut self) -> stdio::Result<(Option<Datagram>, PacketSelection)> {
        send_udp(&self.sockets.source, &self.plan.probe_wire)?;
        let end = Instant::now() + PROBE_WINDOW;
        if end >= self.deadline {
            return Err(timed_out());
        }
        let mut subject = None;
        let mut conflict = PacketSelection::default();
        while Instant::now() < end {
            collect(
                self.sockets,
                self.roles,
                &mut self.budget,
                self.plan,
                &mut subject,
                &mut conflict,
            )?;
            wait(self.sockets, end)?;
        }
        // Drain before sampling the reset-on-read packet drop counters
        collect(
            self.sockets,
            self.roles,
            &mut self.budget,
            self.plan,
            &mut subject,
            &mut conflict,
        )?;
        self.no_loss()?;
        check_time(self.deadline)?;
        Ok((subject, conflict))
    }

    fn drain(&mut self) -> stdio::Result<()> {
        drain_frames(
            &self.sockets.observer_raw,
            self.roles[0].interface_index,
            &mut self.budget,
            |_| Ok(()),
        )?;
        drain_frames(
            &self.sockets.conflict_raw,
            self.roles[2].interface_index,
            &mut self.budget,
            |_| Ok(()),
        )
    }

    fn no_loss(&mut self) -> stdio::Result<()> {
        no_loss(&self.sockets.observer_raw)?;
        no_loss(&self.sockets.conflict_raw)?;
        no_udp_loss(self.namespaces, &self.sockets.subject)
    }
}

fn collect(
    sockets: &Sockets,
    roles: &[RoleIdentity; 3],
    budget: &mut Budget,
    plan: &TrialPlan,
    subject: &mut Option<Datagram>,
    conflict: &mut PacketSelection,
) -> stdio::Result<()> {
    take_udp(&sockets.subject, subject, budget)?;
    drain_frames(
        &sockets.observer_raw,
        roles[0].interface_index,
        budget,
        |_| Ok(()),
    )?;
    drain_frames(
        &sockets.conflict_raw,
        roles[2].interface_index,
        budget,
        |frame| {
            if let Some(packet) = parse_udp(frame) {
                let route_matches = packet.source == SOURCE && packet.destination == DESTINATION;
                let marker_matches = verify_udp(packet.payload, &plan.key)
                    .is_ok_and(|value| value.into_marker() == plan.probe);
                if route_matches || marker_matches {
                    conflict.record(frame)?;
                }
            }
            Ok(())
        },
    )
}

fn take_udp(
    socket: &std::net::UdpSocket,
    selected: &mut Option<Datagram>,
    budget: &mut Budget,
) -> stdio::Result<()> {
    while let Some(packet) = receive_udp(socket)? {
        budget.charge(packet.payload.len())?;
        if selected.is_some() {
            return Err(incomplete());
        }
        *selected = Some(packet);
    }
    Ok(())
}

fn drain_frames(
    socket: &L2Socket,
    index: u32,
    budget: &mut Budget,
    mut visit: impl FnMut(&[u8]) -> stdio::Result<()>,
) -> stdio::Result<()> {
    while let Some(frame) = receive_frame(socket, index, budget)? {
        visit(&frame)?;
    }
    Ok(())
}

fn no_udp_loss(namespaces: &mut Namespaces<'_>, socket: &std::net::UdpSocket) -> stdio::Result<()> {
    if namespaces.udp_drops(socket)? != 0 {
        return Err(incomplete());
    }
    Ok(())
}

fn delivered(packet: &Datagram) -> DeliveredUdp<'_> {
    DeliveredUdp {
        source: packet.source,
        local: packet.local,
        payload: &packet.payload,
    }
}

fn matches_delivery(packet: &Datagram, marker: UdpMarker, key: &SessionKey) -> bool {
    packet.source == marker.source()
        && packet.local == marker.destination()
        && verify_udp(&packet.payload, key).is_ok_and(|verified| verified.into_marker() == marker)
}

fn send_udp(socket: &std::net::UdpSocket, data: &[u8; UDP_WIRE_LEN]) -> stdio::Result<()> {
    if socket.send_to(data, DESTINATION)? != data.len() {
        return Err(stdio::ErrorKind::WriteZero.into());
    }
    Ok(())
}

fn send_frame(socket: &L2Socket, data: &[u8; 60]) -> stdio::Result<()> {
    if socket.send(data)? != data.len() {
        return Err(stdio::ErrorKind::WriteZero.into());
    }
    Ok(())
}

fn wait(sockets: &Sockets, deadline: Instant) -> stdio::Result<()> {
    let timeout = deadline
        .saturating_duration_since(Instant::now())
        .min(POLL_SLICE);
    if timeout.is_zero() {
        return Ok(());
    }
    let millis = u16::try_from(timeout.as_millis().max(1)).map_err(stdio::Error::other)?;
    let mut descriptors = [
        PollFd::new(sockets.subject.as_fd(), PollFlags::POLLIN),
        PollFd::new(sockets.observer_raw.as_fd(), PollFlags::POLLIN),
        PollFd::new(sockets.conflict_raw.as_fd(), PollFlags::POLLIN),
    ];
    match poll(&mut descriptors, millis) {
        Ok(_) | Err(nix::errno::Errno::EINTR) => {}
        Err(error) => return Err(stdio::Error::from_raw_os_error(error as i32)),
    }
    if descriptors.iter().filter_map(PollFd::revents).any(|flags| {
        flags.intersects(PollFlags::POLLERR | PollFlags::POLLHUP | PollFlags::POLLNVAL)
    }) {
        return Err(stdio::Error::other("ARP lab socket failed"));
    }
    Ok(())
}

fn restore(
    namespaces: &mut Namespaces<'_>,
    sockets: &Sockets,
    correction: &[u8; 60],
    conflict_time: Option<Instant>,
    deadline: Instant,
) -> stdio::Result<bool> {
    // Linux may hold the old binding briefly after accepting an update
    let settle = conflict_time.unwrap_or_else(Instant::now) + ARP_SETTLE;
    while Instant::now() < settle && Instant::now() < deadline {
        let timeout = settle
            .min(deadline)
            .saturating_duration_since(Instant::now())
            .min(POLL_SLICE);
        let millis = u16::try_from(timeout.as_millis().max(1)).map_err(stdio::Error::other)?;
        match poll(&mut [], millis) {
            Ok(_) | Err(nix::errno::Errno::EINTR) => {}
            Err(error) => return Err(stdio::Error::from_raw_os_error(error as i32)),
        }
    }
    send_frame(&sockets.subject_raw, correction)?;
    let end = deadline.min(Instant::now() + RESTORE_WINDOW);
    while Instant::now() < end {
        if namespaces.neighbor()? == Some(ROLE_MACS[1]) {
            return Ok(Instant::now() < end);
        }
        let timeout = end
            .saturating_duration_since(Instant::now())
            .min(POLL_SLICE);
        let millis = u16::try_from(timeout.as_millis().max(1)).map_err(stdio::Error::other)?;
        match poll(&mut [], millis) {
            Ok(_) | Err(nix::errno::Errno::EINTR) => {}
            Err(error) => return Err(stdio::Error::from_raw_os_error(error as i32)),
        }
    }
    Ok(false)
}

fn check_time(deadline: Instant) -> stdio::Result<()> {
    if Instant::now() >= deadline {
        Err(timed_out())
    } else {
        Ok(())
    }
}

fn timed_out() -> stdio::Error {
    stdio::Error::new(stdio::ErrorKind::TimedOut, "ARP lab trial timed out")
}

fn incomplete() -> stdio::Error {
    stdio::Error::new(
        stdio::ErrorKind::InvalidData,
        "ARP lab evidence was incomplete",
    )
}
