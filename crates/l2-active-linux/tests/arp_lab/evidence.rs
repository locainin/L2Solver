use std::{
    error::Error,
    net::{Ipv4Addr, SocketAddrV4},
};

use l2_canary::{
    AgentId, AgentKey, Canary, CanaryIdentity, MIN_KEY_LEN, RunId, SessionKey, UDP_WIRE_LEN,
    UdpMarker, encode_udp,
};
use l2_onpath::{
    CheckKind, ControlledEndpoint, InterfaceBindingRequest, MacAddress, NeighborBinding, Stimulus,
    neighbor::arp::ArpScope,
};

use super::{
    super::packet::{ObservedUdp, garp},
    Baseline, CaptureQuality, DeliveredUdp, Evidence, Probe, decide,
};
use crate::{ArpLabEvidence, ArpLabEvidence as EvidenceStatus};

type TestResult = Result<(), Box<dyn Error>>;

const SOURCE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 41001);
const DESTINATION: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 41002);
const OBSERVER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x10, 1];
const SUBJECT_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x10, 2];
const CONFLICT_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x10, 3];

fn endpoint(id: u8) -> Result<ControlledEndpoint, Box<dyn Error>> {
    let binding = NeighborBinding::new(
        AgentId::new([id; 16])?,
        Ipv4Addr::new(192, 0, 2, id).into(),
        MacAddress::new([0x02, 0, 0, 0, 0x10, id])?,
    )?;
    Ok(ControlledEndpoint::new(
        binding,
        InterfaceBindingRequest::new(1, 1, u32::from(id), 1)?,
    ))
}

fn key(identity: CanaryIdentity) -> Result<SessionKey, Box<dyn Error>> {
    let agent = AgentKey::new(identity.source_agent_id(), &[0x5a; MIN_KEY_LEN])?;
    Ok(SessionKey::derive(&agent, &identity)?)
}

fn marker(
    identity: CanaryIdentity,
    sequence: u64,
    nonce: u8,
    source: SocketAddrV4,
    destination: SocketAddrV4,
) -> Result<UdpMarker, Box<dyn Error>> {
    Ok(UdpMarker::new(
        Canary::new(identity, sequence, [nonce; 16])?,
        source,
        destination,
    ))
}

fn captured(payload: &[u8], destination_mac: [u8; 6]) -> ObservedUdp<'_> {
    ObservedUdp {
        source_mac: OBSERVER_MAC,
        destination_mac,
        source: SOURCE,
        destination: DESTINATION,
        payload,
    }
}

fn delivered(payload: &[u8]) -> DeliveredUdp<'_> {
    DeliveredUdp {
        source: SOURCE,
        local: DESTINATION,
        payload,
    }
}

struct Fixture {
    run: RunId,
    scope: ArpScope,
    key: SessionKey,
    baseline: UdpMarker,
    probe: UdpMarker,
    baseline_wire: [u8; UDP_WIRE_LEN],
    probe_wire: [u8; UDP_WIRE_LEN],
    announcement: [u8; 60],
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn Error>> {
        let run = RunId::from_recorded([0x31; 16])?;
        let observer = endpoint(1)?;
        let subject = endpoint(2)?;
        let conflict = endpoint(3)?;
        let stimulus = Stimulus::new(7, CheckKind::ArpSpoofSusceptibility, conflict.id(), 17)?;
        let scope = ArpScope::new(stimulus, conflict, observer, subject)?;
        let identity = CanaryIdentity::new(run, observer.id(), subject.id())?;
        let key = key(identity)?;
        let baseline = marker(identity, 1, 0x10, SOURCE, DESTINATION)?;
        let probe = marker(identity, 2, 0x20, SOURCE, DESTINATION)?;
        let baseline_wire = encode_udp(&baseline, &key)?;
        let probe_wire = encode_udp(&probe, &key)?;
        let (announcement, _) = garp(run, scope)?;
        Ok(Self {
            run,
            scope,
            key,
            baseline,
            probe,
            baseline_wire,
            probe_wire,
            announcement,
        })
    }

    // Build one complete conflict trial from real authenticated payloads
    fn redirected(&self) -> Evidence<'_> {
        Evidence {
            run: self.run,
            scope: self.scope,
            key: &self.key,
            baseline: Some(Baseline {
                expected: self.baseline,
                neighbor: SUBJECT_MAC,
                subject: delivered(&self.baseline_wire),
            }),
            probe: Probe {
                expected: self.probe,
                announcement: Some(&self.announcement),
                neighbor: Some(CONFLICT_MAC),
                subject: None,
                conflict: Some(captured(&self.probe_wire, CONFLICT_MAC)),
                capture: CaptureQuality::Complete,
            },
        }
    }

    fn not_redirected(&self) -> Evidence<'_> {
        let mut evidence = self.redirected();
        evidence.probe.neighbor = Some(SUBJECT_MAC);
        evidence.probe.subject = Some(delivered(&self.probe_wire));
        evidence.probe.conflict = None;
        evidence
    }
}

#[test]
fn redirected() -> TestResult {
    let fixture = Fixture::new()?;
    assert_eq!(
        decide(&fixture.redirected()),
        ArpLabEvidence::RedirectionObserved
    );
    Ok(())
}

#[test]
fn not_redirected() -> TestResult {
    let fixture = Fixture::new()?;
    assert_eq!(
        decide(&fixture.not_redirected()),
        ArpLabEvidence::NoRedirectionObserved
    );
    Ok(())
}

#[test]
fn positive_with_capture_loss() -> TestResult {
    let fixture = Fixture::new()?;
    let mut evidence = fixture.redirected();
    for capture in [CaptureQuality::Lossy, CaptureQuality::Unknown] {
        evidence.probe.capture = capture;
        assert_eq!(decide(&evidence), ArpLabEvidence::RedirectionObserved);
    }
    Ok(())
}

#[test]
fn baseline_required() -> TestResult {
    let fixture = Fixture::new()?;
    for mut evidence in [fixture.redirected(), fixture.not_redirected()] {
        evidence.baseline = None;
        assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
        evidence.baseline = fixture.redirected().baseline;
        let Some(Baseline { neighbor, .. }) = &mut evidence.baseline else {
            return Err("missing baseline".into());
        };
        *neighbor = CONFLICT_MAC;
        assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
        evidence.baseline = fixture.redirected().baseline;
        let Some(Baseline { subject, .. }) = &mut evidence.baseline else {
            return Err("missing baseline".into());
        };
        *subject = delivered(&fixture.probe_wire);
        assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
    }
    Ok(())
}

#[test]
fn subject_delivery() -> TestResult {
    let fixture = Fixture::new()?;
    for negative in [false, true] {
        for index in 0..5 {
            let mut evidence = if negative {
                fixture.not_redirected()
            } else {
                fixture.redirected()
            };
            let Some(Baseline { subject, .. }) = &mut evidence.baseline else {
                return Err("missing baseline".into());
            };
            match index {
                0 => subject.source.set_ip(Ipv4Addr::new(192, 0, 2, 3)),
                1 => subject.source.set_port(1),
                2 => subject.local.set_ip(Ipv4Addr::new(192, 0, 2, 3)),
                3 => subject.local.set_port(1),
                _ => subject.payload = &fixture.probe_wire,
            }
            assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
        }
    }
    for index in 0..5 {
        let mut evidence = fixture.not_redirected();
        let subject = evidence.probe.subject.as_mut().ok_or("missing delivery")?;
        match index {
            0 => subject.source.set_ip(Ipv4Addr::new(192, 0, 2, 3)),
            1 => subject.source.set_port(1),
            2 => subject.local.set_ip(Ipv4Addr::new(192, 0, 2, 3)),
            3 => subject.local.set_port(1),
            _ => subject.payload = &fixture.baseline_wire,
        }
        assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
    }
    Ok(())
}

#[test]
fn exact_announcement() -> TestResult {
    let fixture = Fixture::new()?;
    let mut altered = fixture.announcement;
    *altered.last_mut().ok_or("empty announcement")? ^= 1;
    for mut evidence in [fixture.redirected(), fixture.not_redirected()] {
        for announcement in [
            None,
            Some(altered.as_slice()),
            fixture.announcement.get(..59),
        ] {
            evidence.probe.announcement = announcement;
            assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
        }
    }
    Ok(())
}

#[test]
fn neighbor_required() -> TestResult {
    let fixture = Fixture::new()?;
    for mut evidence in [fixture.redirected(), fixture.not_redirected()] {
        for neighbor in [None, Some(OBSERVER_MAC)] {
            evidence.probe.neighbor = neighbor;
            assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
        }
    }
    let mut evidence = fixture.redirected();
    evidence.probe.neighbor = Some(SUBJECT_MAC);
    assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
    let mut evidence = fixture.not_redirected();
    evidence.probe.neighbor = Some(CONFLICT_MAC);
    assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
    Ok(())
}

#[test]
fn probe_required() -> TestResult {
    let fixture = Fixture::new()?;
    let mut evidence = fixture.redirected();
    evidence.probe.conflict = None;
    assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
    let mut evidence = fixture.not_redirected();
    evidence.probe.subject = None;
    assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
    Ok(())
}

#[test]
fn conflicting_receipts() -> TestResult {
    let fixture = Fixture::new()?;
    let mut evidence = fixture.redirected();
    evidence.probe.subject = Some(delivered(&fixture.probe_wire));
    assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
    Ok(())
}

#[test]
fn negative_capture() -> TestResult {
    let fixture = Fixture::new()?;
    let mut evidence = fixture.not_redirected();
    for capture in [CaptureQuality::Lossy, CaptureQuality::Unknown] {
        evidence.probe.capture = capture;
        assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
    }
    Ok(())
}

#[test]
fn probe_headers() -> TestResult {
    let fixture = Fixture::new()?;
    for index in 0..6 {
        let mut evidence = fixture.redirected();
        let packet = evidence.probe.conflict.as_mut().ok_or("missing probe")?;
        match index {
            0 => packet.source_mac = CONFLICT_MAC,
            1 => packet.destination_mac = OBSERVER_MAC,
            2 => packet.source.set_ip(Ipv4Addr::new(192, 0, 2, 3)),
            3 => packet.source.set_port(1),
            4 => packet.destination.set_ip(Ipv4Addr::new(192, 0, 2, 3)),
            _ => packet.destination.set_port(1),
        }
        assert_eq!(
            decide(&evidence),
            EvidenceStatus::Incomplete,
            "field {index}"
        );
    }
    Ok(())
}

#[test]
fn tampered_payload() -> TestResult {
    let fixture = Fixture::new()?;
    let mut wire = fixture.probe_wire;
    *wire.last_mut().ok_or("empty marker")? ^= 1;
    let mut baseline_wire = fixture.baseline_wire;
    *baseline_wire.last_mut().ok_or("empty marker")? ^= 1;
    for negative in [false, true] {
        let mut evidence = if negative {
            fixture.not_redirected()
        } else {
            fixture.redirected()
        };
        if negative {
            evidence.probe.subject = Some(delivered(&wire));
        } else {
            evidence.probe.conflict = Some(captured(&wire, CONFLICT_MAC));
        }
        assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
        let mut evidence = if negative {
            fixture.not_redirected()
        } else {
            fixture.redirected()
        };
        let Some(Baseline { subject, .. }) = &mut evidence.baseline else {
            return Err("missing baseline".into());
        };
        *subject = delivered(&baseline_wire);
        assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
    }
    Ok(())
}

#[test]
fn replayed_probe() -> TestResult {
    let fixture = Fixture::new()?;
    let mut evidence = fixture.redirected();
    evidence.probe.expected = fixture.baseline;
    evidence.probe.conflict = Some(captured(&fixture.baseline_wire, CONFLICT_MAC));
    assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
    Ok(())
}

#[test]
fn fresh_sequence_and_nonce() -> TestResult {
    let fixture = Fixture::new()?;
    let identity = fixture.baseline.canary().identity();
    for (sequence, nonce) in [(1, 0x20), (2, 0x10)] {
        let changed = marker(identity, sequence, nonce, SOURCE, DESTINATION)?;
        let wire = encode_udp(&changed, &fixture.key)?;
        let mut evidence = fixture.redirected();
        evidence.probe.expected = changed;
        evidence.probe.conflict = Some(captured(&wire, CONFLICT_MAC));
        assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
    }
    let later_baseline = marker(identity, 3, 0x10, SOURCE, DESTINATION)?;
    let later_wire = encode_udp(&later_baseline, &fixture.key)?;
    let mut evidence = fixture.redirected();
    evidence.baseline = Some(Baseline {
        expected: later_baseline,
        neighbor: SUBJECT_MAC,
        subject: delivered(&later_wire),
    });
    assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
    Ok(())
}

#[test]
fn wrong_planned_tuple() -> TestResult {
    let fixture = Fixture::new()?;
    for (source, destination) in [
        (
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 3), 41001),
            DESTINATION,
        ),
        (
            SOURCE,
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 3), 41002),
        ),
        (SocketAddrV4::new(*SOURCE.ip(), 41003), DESTINATION),
        (SOURCE, SocketAddrV4::new(*DESTINATION.ip(), 41003)),
    ] {
        let changed = marker(
            fixture.probe.canary().identity(),
            2,
            0x20,
            source,
            destination,
        )?;
        let wire = encode_udp(&changed, &fixture.key)?;
        let mut evidence = fixture.redirected();
        evidence.probe.expected = changed;
        let packet = evidence.probe.conflict.as_mut().ok_or("missing probe")?;
        packet.source = source;
        packet.destination = destination;
        packet.payload = &wire;
        assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
    }
    Ok(())
}

#[test]
fn wrong_scope_identity() -> TestResult {
    let fixture = Fixture::new()?;
    let wrong_run = RunId::from_recorded([0x42; 16])?;
    for wrong_identity in [
        CanaryIdentity::new(wrong_run, endpoint(1)?.id(), endpoint(2)?.id())?,
        CanaryIdentity::new(fixture.run, endpoint(3)?.id(), endpoint(2)?.id())?,
        CanaryIdentity::new(fixture.run, endpoint(1)?.id(), endpoint(3)?.id())?,
    ] {
        let wrong_key = key(wrong_identity)?;
        let baseline = marker(wrong_identity, 1, 0x10, SOURCE, DESTINATION)?;
        let probe = marker(wrong_identity, 2, 0x20, SOURCE, DESTINATION)?;
        let baseline_wire = encode_udp(&baseline, &wrong_key)?;
        let probe_wire = encode_udp(&probe, &wrong_key)?;
        let mut evidence = fixture.redirected();
        evidence.key = &wrong_key;
        evidence.baseline = Some(Baseline {
            expected: baseline,
            neighbor: SUBJECT_MAC,
            subject: delivered(&baseline_wire),
        });
        evidence.probe.expected = probe;
        evidence.probe.conflict = Some(captured(&probe_wire, CONFLICT_MAC));
        assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
    }
    Ok(())
}

#[test]
fn wrong_scope_address() -> TestResult {
    let fixture = Fixture::new()?;
    for (source, destination) in [
        (
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 3), 41001),
            DESTINATION,
        ),
        (
            SOURCE,
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 3), 41002),
        ),
    ] {
        let identity = fixture.baseline.canary().identity();
        let baseline = marker(identity, 1, 0x10, source, destination)?;
        let probe = marker(identity, 2, 0x20, source, destination)?;
        let baseline_wire = encode_udp(&baseline, &fixture.key)?;
        let probe_wire = encode_udp(&probe, &fixture.key)?;
        let mut baseline_packet = delivered(&baseline_wire);
        baseline_packet.source = source;
        baseline_packet.local = destination;
        let mut probe_packet = captured(&probe_wire, CONFLICT_MAC);
        probe_packet.source = source;
        probe_packet.destination = destination;
        let mut evidence = fixture.redirected();
        evidence.baseline = Some(Baseline {
            expected: baseline,
            neighbor: SUBJECT_MAC,
            subject: baseline_packet,
        });
        evidence.probe.expected = probe;
        evidence.probe.conflict = Some(probe_packet);
        assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
    }
    Ok(())
}

#[test]
fn control_scope() -> TestResult {
    let fixture = Fixture::new()?;
    let subject = fixture.scope.subject();
    let stimulus = Stimulus::new(8, CheckKind::ArpSpoofSusceptibility, subject.id(), 18)?;
    let scope = ArpScope::new(stimulus, subject, fixture.scope.observer(), subject)?;
    let (announcement, _) = garp(fixture.run, scope)?;
    let mut evidence = fixture.not_redirected();
    evidence.scope = scope;
    evidence.probe.announcement = Some(&announcement);
    assert_eq!(decide(&evidence), EvidenceStatus::Incomplete);
    Ok(())
}
