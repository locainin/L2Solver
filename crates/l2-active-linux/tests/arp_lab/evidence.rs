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
const OTHER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);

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
    Ok(SessionKey::derive(
        &AgentKey::new(identity.source_agent_id(), &[0x5a; MIN_KEY_LEN])?,
        &identity,
    )?)
}

fn marker(
    identity: CanaryIdentity,
    seq: u64,
    nonce: u8,
    src: SocketAddrV4,
    dst: SocketAddrV4,
) -> Result<UdpMarker, Box<dyn Error>> {
    Ok(UdpMarker::new(
        Canary::new(identity, seq, [nonce; 16])?,
        src,
        dst,
    ))
}

const fn captured(payload: &[u8], destination_mac: [u8; 6]) -> ObservedUdp<'_> {
    ObservedUdp {
        source_mac: OBSERVER_MAC,
        destination_mac,
        source: SOURCE,
        destination: DESTINATION,
        payload,
    }
}

const fn delivered(payload: &[u8]) -> DeliveredUdp<'_> {
    DeliveredUdp {
        source: SOURCE,
        local: DESTINATION,
        payload,
    }
}

fn assert_incomplete(evidence: &Evidence<'_>) {
    assert_eq!(decide(evidence), EvidenceStatus::Incomplete);
}

fn tamper_delivery<'a>(subject: &mut DeliveredUdp<'a>, index: usize, wrong_payload: &'a [u8]) {
    match index {
        0 => subject.source.set_ip(OTHER_IP),
        1 => subject.source.set_port(1),
        2 => subject.local.set_ip(OTHER_IP),
        3 => subject.local.set_port(1),
        _ => subject.payload = wrong_payload,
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
        let (observer, subject, conflict) = (endpoint(1)?, endpoint(2)?, endpoint(3)?);
        let stimulus = Stimulus::new(7, CheckKind::ArpSpoofSusceptibility, conflict.id(), 17)?;
        let scope = ArpScope::new(stimulus, conflict, observer, subject)?;
        let identity = CanaryIdentity::new(run, observer.id(), subject.id())?;
        let key = key(identity)?;
        let baseline = marker(identity, 1, 0x10, SOURCE, DESTINATION)?;
        let probe = marker(identity, 2, 0x20, SOURCE, DESTINATION)?;
        let (baseline_wire, probe_wire) = (encode_udp(&baseline, &key)?, encode_udp(&probe, &key)?);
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

    fn pair(&self) -> [Evidence<'_>; 2] {
        [self.redirected(), self.not_redirected()]
    }
}

#[test]
fn redirected() -> TestResult {
    assert_eq!(
        decide(&Fixture::new()?.redirected()),
        ArpLabEvidence::RedirectionObserved
    );
    Ok(())
}

#[test]
fn not_redirected() -> TestResult {
    assert_eq!(
        decide(&Fixture::new()?.not_redirected()),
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
    for mut evidence in fixture.pair() {
        evidence.baseline = None;
        assert_incomplete(&evidence);
        evidence.baseline = fixture.redirected().baseline;
        evidence
            .baseline
            .as_mut()
            .ok_or("missing baseline")?
            .neighbor = CONFLICT_MAC;
        assert_incomplete(&evidence);
        evidence.baseline = fixture.redirected().baseline;
        evidence
            .baseline
            .as_mut()
            .ok_or("missing baseline")?
            .subject = delivered(&fixture.probe_wire);
        assert_incomplete(&evidence);
    }
    Ok(())
}

#[test]
fn subject_delivery() -> TestResult {
    let fixture = Fixture::new()?;
    for index in 0..5 {
        for mut evidence in fixture.pair() {
            tamper_delivery(
                &mut evidence
                    .baseline
                    .as_mut()
                    .ok_or("missing baseline")?
                    .subject,
                index,
                &fixture.probe_wire,
            );
            assert_incomplete(&evidence);
        }
        let mut evidence = fixture.not_redirected();
        tamper_delivery(
            evidence.probe.subject.as_mut().ok_or("missing delivery")?,
            index,
            &fixture.baseline_wire,
        );
        assert_incomplete(&evidence);
    }
    Ok(())
}

#[test]
fn exact_announcement() -> TestResult {
    let fixture = Fixture::new()?;
    let mut altered = fixture.announcement;
    *altered.last_mut().ok_or("empty announcement")? ^= 1;
    for mut evidence in fixture.pair() {
        for announcement in [
            None,
            Some(altered.as_slice()),
            fixture.announcement.get(..59),
        ] {
            evidence.probe.announcement = announcement;
            assert_incomplete(&evidence);
        }
    }
    Ok(())
}

#[test]
fn neighbor_required() -> TestResult {
    let fixture = Fixture::new()?;
    for mut evidence in fixture.pair() {
        for neighbor in [None, Some(OBSERVER_MAC)] {
            evidence.probe.neighbor = neighbor;
            assert_incomplete(&evidence);
        }
    }
    for (mut evidence, wrong) in [
        (fixture.redirected(), SUBJECT_MAC),
        (fixture.not_redirected(), CONFLICT_MAC),
    ] {
        evidence.probe.neighbor = Some(wrong);
        assert_incomplete(&evidence);
    }
    Ok(())
}

#[test]
fn probe_required() -> TestResult {
    let fixture = Fixture::new()?;
    let mut pos = fixture.redirected();
    pos.probe.conflict = None;
    assert_incomplete(&pos);
    let mut neg = fixture.not_redirected();
    neg.probe.subject = None;
    assert_incomplete(&neg);
    Ok(())
}

#[test]
fn conflicting_receipts() -> TestResult {
    let fixture = Fixture::new()?;
    let mut evidence = fixture.redirected();
    evidence.probe.subject = Some(delivered(&fixture.probe_wire));
    assert_incomplete(&evidence);
    Ok(())
}

#[test]
fn negative_capture() -> TestResult {
    let fixture = Fixture::new()?;
    let mut evidence = fixture.not_redirected();
    for capture in [CaptureQuality::Lossy, CaptureQuality::Unknown] {
        evidence.probe.capture = capture;
        assert_incomplete(&evidence);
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
            2 => packet.source.set_ip(OTHER_IP),
            3 => packet.source.set_port(1),
            4 => packet.destination.set_ip(OTHER_IP),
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
    let (mut wire, mut baseline_wire) = (fixture.probe_wire, fixture.baseline_wire);
    *wire.last_mut().ok_or("empty marker")? ^= 1;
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
        assert_incomplete(&evidence);
        let mut evidence = if negative {
            fixture.not_redirected()
        } else {
            fixture.redirected()
        };
        evidence
            .baseline
            .as_mut()
            .ok_or("missing baseline")?
            .subject = delivered(&baseline_wire);
        assert_incomplete(&evidence);
    }
    Ok(())
}

#[test]
fn replayed_probe() -> TestResult {
    let fixture = Fixture::new()?;
    let mut evidence = fixture.redirected();
    evidence.probe.expected = fixture.baseline;
    evidence.probe.conflict = Some(captured(&fixture.baseline_wire, CONFLICT_MAC));
    assert_incomplete(&evidence);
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
        assert_incomplete(&evidence);
    }
    let later = marker(identity, 3, 0x10, SOURCE, DESTINATION)?;
    let later_wire = encode_udp(&later, &fixture.key)?;
    let mut evidence = fixture.redirected();
    evidence.baseline = Some(Baseline {
        expected: later,
        neighbor: SUBJECT_MAC,
        subject: delivered(&later_wire),
    });
    assert_incomplete(&evidence);
    Ok(())
}

#[test]
fn wrong_planned_tuple() -> TestResult {
    let fixture = Fixture::new()?;
    for (source, destination) in [
        (SocketAddrV4::new(OTHER_IP, 41001), DESTINATION),
        (SOURCE, SocketAddrV4::new(OTHER_IP, 41002)),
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
        (packet.source, packet.destination, packet.payload) = (source, destination, &wire);
        assert_incomplete(&evidence);
    }
    Ok(())
}

fn check_rekeyed(
    fixture: &Fixture,
    id: CanaryIdentity,
    key: &SessionKey,
    src: SocketAddrV4,
    dst: SocketAddrV4,
) -> TestResult {
    let (base, probe) = (
        marker(id, 1, 0x10, src, dst)?,
        marker(id, 2, 0x20, src, dst)?,
    );
    let (base_wire, probe_wire) = (encode_udp(&base, key)?, encode_udp(&probe, key)?);
    let mut evidence = fixture.redirected();
    evidence.key = key;
    evidence.baseline = Some(Baseline {
        expected: base,
        neighbor: SUBJECT_MAC,
        subject: DeliveredUdp {
            source: src,
            local: dst,
            payload: &base_wire,
        },
    });
    evidence.probe.expected = probe;
    evidence.probe.conflict = Some(ObservedUdp {
        source_mac: OBSERVER_MAC,
        destination_mac: CONFLICT_MAC,
        source: src,
        destination: dst,
        payload: &probe_wire,
    });
    assert_incomplete(&evidence);
    Ok(())
}

#[test]
fn wrong_scope_identity() -> TestResult {
    let fixture = Fixture::new()?;
    let wrong_run = RunId::from_recorded([0x42; 16])?;
    for id in [
        CanaryIdentity::new(wrong_run, endpoint(1)?.id(), endpoint(2)?.id())?,
        CanaryIdentity::new(fixture.run, endpoint(3)?.id(), endpoint(2)?.id())?,
        CanaryIdentity::new(fixture.run, endpoint(1)?.id(), endpoint(3)?.id())?,
    ] {
        check_rekeyed(&fixture, id, &key(id)?, SOURCE, DESTINATION)?;
    }
    Ok(())
}

#[test]
fn wrong_scope_address() -> TestResult {
    let fixture = Fixture::new()?;
    let id = fixture.baseline.canary().identity();
    for (src, dst) in [
        (SocketAddrV4::new(OTHER_IP, 41001), DESTINATION),
        (SOURCE, SocketAddrV4::new(OTHER_IP, 41002)),
    ] {
        check_rekeyed(&fixture, id, &fixture.key, src, dst)?;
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
    assert_incomplete(&evidence);
    Ok(())
}
