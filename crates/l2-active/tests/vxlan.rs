//! Exact wire and bounded-session regressions for authenticated VXLAN assessments

#[path = "support/mod.rs"]
mod support;

use std::{error::Error, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits, ReceiveEvent,
    vxlan::{
        VXLAN_MAX_VNI, VXLAN_UDP_PORT, VxlanAuthenticatedStep, VxlanCanaryStep, VxlanEndpoint,
        VxlanOutcome, VxlanProbe,
    },
};
use l2_canary::{AgentId, AgentKey, Canary, CanaryIdentity, RunId, SessionKey, UnverifiedCanary};
use l2_onpath::MacAddress;
use smoltcp::wire::{IpAddress, Ipv4Packet, UdpPacket};

struct Fixture {
    identity: CanaryIdentity,
    key: SessionKey,
    source_a: VxlanEndpoint,
    source_b: VxlanEndpoint,
    remote: VxlanEndpoint,
    inner_src: MacAddress,
    inner_dst: MacAddress,
    limits: Limits,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn Error>> {
        let source = AgentId::new([0x22; 16])?;
        let identity = CanaryIdentity::new(
            RunId::from_recorded([0x11; 16])?,
            source,
            AgentId::new([0x33; 16])?,
        )?;
        Ok(Self {
            key: SessionKey::derive(&AgentKey::new(source, &[0x44; 32])?, &identity)?,
            identity,
            source_a: VxlanEndpoint::new(
                MacAddress::new([2, 0, 0, 0, 0, 1])?,
                [192, 0, 2, 10].into(),
            )?,
            source_b: VxlanEndpoint::new(
                MacAddress::new([2, 0, 0, 0, 0, 3])?,
                [192, 0, 2, 11].into(),
            )?,
            remote: VxlanEndpoint::new(
                MacAddress::new([2, 0, 0, 0, 0, 2])?,
                [192, 0, 2, 20].into(),
            )?,
            inner_src: MacAddress::new([2, 0, 0, 0, 1, 1])?,
            inner_dst: MacAddress::new([2, 0, 0, 0, 1, 2])?,
            limits: Limits::new(Duration::from_secs(1), 32, 65_536)?,
        })
    }

    fn single(
        &self,
        src: VxlanEndpoint,
        dst: VxlanEndpoint,
        vni: u32,
        canary: &Canary,
    ) -> Result<VxlanProbe, Box<dyn Error>> {
        Ok(VxlanProbe::new_single(
            src,
            dst,
            vni,
            self.inner_src,
            self.inner_dst,
            canary,
            &self.key,
            self.limits,
        )?)
    }

    fn reply(
        &self,
        dst: VxlanEndpoint,
        vni: u32,
        canary: &Canary,
    ) -> Result<ReceiveEvent, Box<dyn Error>> {
        let probe = VxlanProbe::new_single(
            self.remote,
            dst,
            vni,
            self.inner_dst,
            self.inner_src,
            canary,
            &self.key,
            self.limits,
        )?;
        let bytes = probe.frame().to_vec();
        let len = u32::try_from(bytes.len())?;
        Ok(ReceiveEvent::Frame(support::captured(
            bytes,
            Some(support::identity()?),
            len,
        )?))
    }
}

#[test]
fn single_probe_wire_encoding_and_validation() -> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    let canary = Canary::new(f.identity, 7, [0x55; 16])?;
    let probe = f.single(f.source_a, f.remote, 0x12_3456, &canary)?;

    let outer = l2_core::decode(probe.frame())?;
    assert_eq!(outer.source, f.source_a.mac().bytes());
    assert_eq!(outer.destination, f.remote.mac().bytes());
    assert_eq!(outer.field, l2_core::FrameField::EtherType(0x0800));
    let ip = Ipv4Packet::new_checked(outer.payload)?;
    assert_eq!(
        (ip.src_addr(), ip.dst_addr(), ip.hop_limit()),
        (f.source_a.ip(), f.remote.ip(), 64)
    );
    assert!(ip.verify_checksum());
    let udp = UdpPacket::new_checked(ip.payload())?;
    assert_eq!(udp.dst_port(), VXLAN_UDP_PORT);
    assert_ne!(udp.checksum(), 0);
    assert!(udp.verify_checksum(
        &IpAddress::Ipv4(f.source_a.ip()),
        &IpAddress::Ipv4(f.remote.ip())
    ));
    assert_eq!(
        udp.payload().get(..8),
        Some([0x08, 0, 0, 0, 0x12, 0x34, 0x56, 0].as_slice())
    );
    let inner = l2_core::decode(udp.payload().get(8..).ok_or("missing VXLAN inner frame")?)?;
    assert_eq!(
        (inner.source, inner.destination),
        (f.inner_src.bytes(), f.inner_dst.bytes())
    );
    assert_eq!(
        inner.field,
        l2_core::FrameField::EtherType(l2_canary::ETHER_TYPE)
    );
    assert_eq!(
        l2_canary::verify_for(UnverifiedCanary::new(inner.payload), &f.key, &f.identity)?
            .sequence(),
        7
    );
    assert_eq!(probe.frames(), [probe.frame()]);

    for vni in [0, VXLAN_MAX_VNI + 1] {
        assert!(f.single(f.source_a, f.remote, vni, &canary).is_err());
    }
    assert!(f.single(f.source_a, f.source_a, 37, &canary).is_err());
    Ok(())
}

#[test]
fn mobility_validation_and_authenticated_step_reconstruction() -> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    let c1 = Canary::new(f.identity, 1, [0x55; 16])?;
    let c2 = Canary::new(f.identity, 2, [0x66; 16])?;
    let valid_steps = [
        VxlanCanaryStep::new(f.source_a, c1),
        VxlanCanaryStep::new(f.source_b, c2),
    ];
    for (steps, interval_ms) in [
        (&[VxlanCanaryStep::new(f.source_a, c1)][..], 20),
        (
            &[
                VxlanCanaryStep::new(f.source_a, c1),
                VxlanCanaryStep::new(f.source_a, c2),
            ][..],
            20,
        ),
        (
            &[
                VxlanCanaryStep::new(f.source_a, c1),
                VxlanCanaryStep::new(f.source_b, Canary::new(f.identity, 3, [0x67; 16])?),
            ][..],
            20,
        ),
        (&valid_steps[..], 1),
    ] {
        assert!(
            VxlanProbe::new_mobility(
                steps,
                f.remote,
                37,
                f.inner_src,
                f.inner_dst,
                &f.key,
                Duration::from_millis(interval_ms),
                f.limits,
            )
            .is_err()
        );
    }

    let mobility = VxlanProbe::new_mobility(
        &valid_steps,
        f.remote,
        7000,
        f.inner_src,
        f.inner_dst,
        &f.key,
        Duration::from_millis(20),
        f.limits,
    )?;
    let steps: Vec<VxlanAuthenticatedStep> = mobility.authenticated_steps().collect();
    let rebuilt = VxlanProbe::from_authenticated_steps(
        &steps,
        f.remote,
        7000,
        f.inner_src,
        f.inner_dst,
        Duration::from_millis(20),
        f.limits,
    )?;
    assert_eq!(rebuilt.frames(), mobility.frames());
    assert_eq!(rebuilt.canary_identity(), f.identity);
    assert_eq!(rebuilt.interval(), Duration::from_millis(20));

    let single = f.single(f.source_a, f.remote, 7000, &c1)?;
    let single_steps: Vec<VxlanAuthenticatedStep> = single.authenticated_steps().collect();
    let rebuilt_single = VxlanProbe::from_authenticated_steps(
        &single_steps,
        f.remote,
        7000,
        f.inner_src,
        f.inner_dst,
        Duration::ZERO,
        f.limits,
    )?;
    assert_eq!(rebuilt_single.frame(), single.frame());
    Ok(())
}

#[test]
fn single_and_mobility_runs_correlate_returns_without_claiming_delivery()
-> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    let c9 = Canary::new(f.identity, 9, [0x77; 16])?;
    let c10 = Canary::new(f.identity, 10, [0x78; 16])?;
    let single = f.single(f.source_a, f.remote, 5000, &c9)?;
    let mut link = support::Link::new(
        vec![
            f.reply(f.source_a, 5000, &c10)?,
            f.reply(f.source_a, 5000, &c9)?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = single.run(&mut link, &f.key, &AtomicBool::new(false))?;
    assert_eq!(link.sent, single.frames());
    assert_eq!(report.outcome(), VxlanOutcome::AuthenticatedInjectionReturn);
    let obs = report.observations().first().ok_or("missing observation")?;
    assert_eq!(
        (
            obs.outer_source(),
            obs.originating_vtep(),
            obs.inner_source(),
            obs.sequence()
        ),
        (f.remote, f.source_a, f.inner_dst, 9)
    );
    assert_eq!(report.invalid_canary_frames(), 1);
    assert!(!report.proves_control_plane_change());
    assert!(report.limitation().contains("do not prove BGP EVPN"));

    let c11 = Canary::new(f.identity, 11, [0x99; 16])?;
    let mobility = VxlanProbe::new_mobility(
        &[
            VxlanCanaryStep::new(f.source_a, c10),
            VxlanCanaryStep::new(f.source_b, c11),
        ],
        f.remote,
        7000,
        f.inner_src,
        f.inner_dst,
        &f.key,
        Duration::from_millis(20),
        f.limits,
    )?;
    let mut mob_link = support::Link::new(
        vec![
            f.reply(f.source_a, 7000, &c10)?,
            f.reply(f.source_b, 7000, &c11)?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let mob_report = mobility.run(&mut mob_link, &f.key, &AtomicBool::new(false))?;
    assert_eq!(mob_link.sent, mobility.frames());
    assert_eq!(mob_report.summary().sent_packets(), 2);
    assert_eq!(
        mob_report.outcome(),
        VxlanOutcome::AuthenticatedMobilitySequence
    );
    assert_eq!(mob_report.observations().len(), 2);
    assert!(!mob_report.proves_control_plane_change());
    Ok(())
}
