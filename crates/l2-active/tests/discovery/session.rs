use std::{error::Error, sync::atomic::AtomicBool, time::Instant};

use l2_active::discovery::{
    DiscoveryDisposition, DiscoveryMonitor, DiscoveryProtocol, DiscoveryReport, DiscoveryStatus,
};
use l2_active::{ActiveLink, Limits, ReceiveEvent, RunSummary, StopReason};

use crate::fixture::{CDP, DEVICE, PORT, event, limits, lldp};
use crate::listen_invariants::ListenHarness;
use crate::support::{Link, identity};

#[test]
fn observes_actual_lldp_and_cdp_claims_without_any_send() -> Result<(), Box<dyn Error>> {
    let bytes = lldp(120, 0x0e)?;
    let mut link = Link::new(vec![event(bytes.clone())?, event(CDP.to_vec())?], Some(0))?;
    let report =
        DiscoveryMonitor::new(limits(10, 4096)?).run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), DiscoveryStatus::Observed);
    assert!(!report.summary().send_attempted());
    assert_eq!(report.summary().sent_packets(), 0);
    assert_eq!(link.sent, [] as [std::vec::Vec<u8>; 0]);
    assert_eq!(report.summary().received_packets(), 2);
    assert_eq!(report.summary().capture_loss(), Some(0));
    assert_eq!(report.summary().capture_backlog(), Some(false));
    let lldp = report
        .observations()
        .first()
        .ok_or("missing LLDP observation")?;
    assert_eq!(lldp.protocol(), DiscoveryProtocol::Lldp);
    assert_eq!(lldp.disposition(), DiscoveryDisposition::Advertisement);
    assert_eq!(lldp.hold_seconds(), Some(120));
    let id = lldp.identity().ok_or("missing LLDP identity")?;
    assert_eq!((id.device(), id.port()), (DEVICE, PORT));
    assert_eq!(lldp.frame().bytes(), bytes);
    assert_eq!(lldp.frame().metadata().linux_interface(), Some(identity()?));
    let cdp = report
        .observations()
        .get(1)
        .ok_or("missing CDP observation")?;
    assert_eq!(cdp.protocol(), DiscoveryProtocol::Cdp);
    assert_eq!(
        cdp.identity()
            .map(l2_active::discovery::DiscoveryIdentity::device),
        Some(b"switch-a".as_slice())
    );
    assert_eq!(
        cdp.identity()
            .map(l2_active::discovery::DiscoveryIdentity::port),
        Some(b"Gi1/0/1".as_slice())
    );
    assert_eq!(cdp.frame().bytes(), CDP);
    Ok(())
}

#[test]
fn records_shutdown_and_all_three_lldp_multicast_scopes() -> Result<(), Box<dyn Error>> {
    let mut events = Vec::new();
    for scope in [0, 3, 14] {
        events.push(event(lldp(120, scope)?)?);
    }
    events.push(event(lldp(0, 14)?)?);
    let mut link = Link::new(events, Some(0))?;
    let report =
        DiscoveryMonitor::new(limits(10, 4096)?).run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), DiscoveryStatus::Observed);
    assert_eq!(report.observations().len(), 4);
    let shutdown = report.observations().last().ok_or("missing shutdown")?;
    assert_eq!(shutdown.disposition(), DiscoveryDisposition::Withdrawal);
    assert_eq!(shutdown.hold_seconds(), Some(0));
    assert_eq!(
        shutdown
            .identity()
            .map(l2_active::discovery::DiscoveryIdentity::device),
        Some(DEVICE)
    );
    Ok(())
}

#[test]
fn retains_malformed_evidence() -> Result<(), Box<dyn Error>> {
    let mut invalid_cdp = CDP.to_vec();
    *invalid_cdp.last_mut().ok_or("missing final byte")? ^= 1;
    let mut invalid_length = CDP.to_vec();
    *invalid_length.get_mut(13).ok_or("missing CDP length")? += 1;
    let mut other_destination = invalid_length.clone();
    *other_destination.first_mut().ok_or("missing destination")? = 2;
    let mut other_snap = invalid_length.clone();
    *other_snap.get_mut(14).ok_or("missing SNAP header")? ^= 1;
    let mut invalid_lldp = lldp(120, 14)?;
    invalid_lldp.pop();
    let mut link = Link::new(
        vec![
            event(invalid_cdp.clone())?,
            event(invalid_length.clone())?,
            event(other_destination)?,
            event(other_snap)?,
            event(invalid_lldp.clone())?,
            event(CDP.to_vec())?,
        ],
        Some(0),
    )?;
    let report =
        DiscoveryMonitor::new(limits(10, 4096)?).run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), DiscoveryStatus::Malformed);
    assert_eq!(report.observations().len(), 4);
    assert_eq!(report.unmatched_packets(), 2);
    for (item, bytes) in
        report
            .observations()
            .iter()
            .zip([invalid_cdp, invalid_length, invalid_lldp])
    {
        assert_eq!(item.disposition(), DiscoveryDisposition::Malformed);
        assert_eq!(item.identity(), None);
        assert_eq!(item.hold_seconds(), None);
        assert_eq!(item.frame().bytes(), bytes);
    }
    let valid = report
        .observations()
        .last()
        .ok_or("missing valid CDP observation")?;
    assert_eq!(valid.disposition(), DiscoveryDisposition::Advertisement);
    assert_eq!(valid.frame().bytes(), CDP);
    Ok(())
}

#[test]
fn reports_unsupported_cdp_version() -> Result<(), Box<dyn Error>> {
    // The payload is the independently checked CDPv3 codec fixture
    let wire = [
        1, 0, 0x0c, 0xcc, 0xcc, 0xcc, 2, 0, 0, 0, 0, 1, 0, 0x17, 0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20,
        0, 3, 0x78, 0x98, 0x92, 0, 1, 0, 6, b'd', b'e', 0, 3, 0, 5, 0x81,
    ];
    let mut link = Link::new(vec![event(wire.to_vec())?], Some(0))?;
    let report =
        DiscoveryMonitor::new(limits(10, 4096)?).run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), DiscoveryStatus::Inconclusive);
    let observation = report
        .observations()
        .first()
        .ok_or("missing unsupported CDP observation")?;
    assert_eq!(observation.protocol(), DiscoveryProtocol::Cdp);
    assert_eq!(observation.disposition(), DiscoveryDisposition::Unsupported);
    assert_eq!(observation.unsupported_version(), Some(3));
    assert_eq!(observation.frame().bytes(), wire);
    Ok(())
}

struct DiscoveryHarness;

impl ListenHarness for DiscoveryHarness {
    type Report = DiscoveryReport;
    fn run(
        &self,
        limits: Limits,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<Self::Report, Box<dyn Error>> {
        Ok(DiscoveryMonitor::new(limits).run(link, cancelled)?)
    }
    fn run_until(
        &self,
        limits: Limits,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<Self::Report, Box<dyn Error>> {
        Ok(DiscoveryMonitor::new(limits).run_until(link, cancelled, deadline)?)
    }
    fn summary(report: &Self::Report) -> &RunSummary {
        report.summary()
    }
    fn observations(report: &Self::Report) -> usize {
        report.observations().len()
    }
    fn is_observed(report: &Self::Report) -> bool {
        report.status() == DiscoveryStatus::Observed
    }
    fn is_inconclusive(report: &Self::Report) -> bool {
        report.status() == DiscoveryStatus::Inconclusive
    }
    fn sample_frame(&self, _index: u8) -> Result<Vec<u8>, Box<dyn Error>> {
        lldp(120, 14)
    }
}

#[test]
fn shared_listen_invariants_hold() -> Result<(), Box<dyn Error>> {
    crate::listen_invariants::verify(&DiscoveryHarness)
}

#[test]
fn lldp_parser_limit_is_reported_as_inconclusive_not_malformed() -> Result<(), Box<dyn Error>> {
    let mut bytes = lldp(120, 14)?;
    bytes.truncate(bytes.len() - 2);
    for _ in 0..126 {
        bytes.extend_from_slice(&[0xfe, 0]);
    }
    bytes.extend_from_slice(&[0, 0]);
    let mut link = Link::new(vec![event(bytes.clone())?], Some(0))?;
    let report =
        DiscoveryMonitor::new(limits(10, 4096)?).run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), DiscoveryStatus::Inconclusive);
    let observation = report
        .observations()
        .first()
        .ok_or("missing limited frame")?;
    assert_eq!(
        observation.disposition(),
        DiscoveryDisposition::LimitExceeded
    );
    assert_eq!(observation.frame().bytes(), bytes);
    assert_eq!(observation.identity(), None);
    Ok(())
}

#[test]
fn identity_assessment_uses_source_and_scope_and_preserves_conflicting_claims()
-> Result<(), Box<dyn Error>> {
    use l2_active::discovery::IdentityAssessment;
    const SOURCE: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const SCOPE: [u8; 6] = [1, 0x80, 0xc2, 0, 0, 14];
    let expected = lldp(120, 14)?;
    let mut conflict = expected.clone();
    let pos = conflict
        .windows(7)
        .position(|value| value == b"Gi1/0/1")
        .ok_or("missing port")?;
    *conflict.get_mut(pos).ok_or("missing port byte")? = b'T';
    let mut other_sender = conflict.clone();
    *other_sender.get_mut(11).ok_or("missing source")? = 2;
    let mut other_scope = conflict.clone();
    *other_scope.get_mut(5).ok_or("missing scope")? = 3;
    let monitor = DiscoveryMonitor::new(limits(10, 4096)?);
    let mut link = Link::new(
        vec![
            event(expected.clone())?,
            event(other_sender)?,
            event(other_scope)?,
        ],
        Some(0),
    )?;
    let report = monitor.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(
        report.assess_identity(DiscoveryProtocol::Lldp, SOURCE, SCOPE, DEVICE, PORT),
        IdentityAssessment::Matched
    );
    assert_eq!(
        report.assess_identity(DiscoveryProtocol::Cdp, SOURCE, SCOPE, DEVICE, PORT),
        IdentityAssessment::Inconclusive
    );
    let mut link = Link::new(
        vec![
            event(expected)?,
            event(conflict)?,
            ReceiveEvent::InterfaceDown,
        ],
        Some(3),
    )?;
    let report = monitor.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(
        report.assess_identity(DiscoveryProtocol::Lldp, SOURCE, SCOPE, DEVICE, PORT),
        IdentityAssessment::UnexpectedIdentity
    );
    assert_eq!(report.summary().stop_reason(), StopReason::InterfaceDown);
    assert_eq!(report.summary().capture_loss(), Some(3));
    Ok(())
}

#[test]
fn cdp_zero_hold_is_retained_as_a_withdrawal_with_identity() -> Result<(), Box<dyn Error>> {
    let wire = [
        1, 0, 0x0c, 0xcc, 0xcc, 0xcc, 2, 0, 0, 0, 0, 1, 0, 0x23, 0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20,
        0, 2, 0, 0xe7, 0x36, 0, 1, 0, 0x0c, b's', b'w', b'i', b't', b'c', b'h', b'-', b'a', 0, 3,
        0, 0x0b, b'G', b'i', b'1', b'/', b'0', b'/', b'1',
    ];
    let mut link = Link::new(vec![event(wire.to_vec())?], Some(0))?;
    let report =
        DiscoveryMonitor::new(limits(10, 4096)?).run(&mut link, &AtomicBool::new(false))?;
    let observation = report
        .observations()
        .first()
        .ok_or("missing CDP withdrawal")?;
    assert_eq!(observation.protocol(), DiscoveryProtocol::Cdp);
    assert_eq!(observation.disposition(), DiscoveryDisposition::Withdrawal);
    assert_eq!(observation.hold_seconds(), Some(0));
    assert_eq!(
        observation
            .identity()
            .map(l2_active::discovery::DiscoveryIdentity::device),
        Some(b"switch-a".as_slice())
    );
    assert_eq!(observation.frame().bytes(), wire);
    assert_eq!(
        report.assess_identity(
            DiscoveryProtocol::Cdp,
            [2, 0, 0, 0, 0, 1],
            [1, 0, 0x0c, 0xcc, 0xcc, 0xcc],
            b"switch-a",
            b"Gi1/0/1",
        ),
        l2_active::discovery::IdentityAssessment::Matched
    );
    Ok(())
}
