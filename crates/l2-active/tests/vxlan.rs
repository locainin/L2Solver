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

fn fresh_nonce(tag: u64) -> [u8; l2_canary::NONCE_LEN] {
    use std::{collections::hash_map::RandomState, hash::BuildHasher};
    let state = RandomState::new();
    let hi = state.hash_one(tag);
    let lo = state.hash_one(tag ^ u64::MAX);
    ((u128::from(hi) << 64) | u128::from(lo)).to_be_bytes()
}

#[test]
fn validation_rejects_bad_endpoints_inner_loops_and_duplicate_vteps() -> Result<(), Box<dyn Error>>
{
    use l2_active::vxlan::VxlanProbeError;
    use std::net::Ipv4Addr;

    let f = Fixture::new()?;
    let c1 = Canary::new(f.identity, 1, fresh_nonce(1))?;
    let c2 = Canary::new(f.identity, 2, fresh_nonce(2))?;

    for bad_ip in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::BROADCAST,
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(224, 0, 0, 1),
    ] {
        assert!(matches!(
            VxlanEndpoint::new(f.source_a.mac(), bad_ip),
            Err(VxlanProbeError::InvalidEndpoint)
        ));
    }

    assert!(matches!(
        VxlanProbe::new_single(
            f.source_a,
            f.remote,
            100,
            f.inner_src,
            f.inner_src,
            &c1,
            &f.key,
            f.limits,
        ),
        Err(VxlanProbeError::InvalidInnerIdentity)
    ));

    let same_mac = VxlanEndpoint::new(f.source_a.mac(), Ipv4Addr::new(192, 0, 2, 99))?;
    let same_ip = VxlanEndpoint::new(MacAddress::new([2, 0, 0, 0, 0, 99])?, f.source_a.ip())?;
    for alias in [same_mac, same_ip] {
        assert!(matches!(
            VxlanProbe::new_single(
                f.source_a,
                alias,
                100,
                f.inner_src,
                f.inner_dst,
                &c1,
                &f.key,
                f.limits,
            ),
            Err(VxlanProbeError::EndpointLoop)
        ));
        assert!(matches!(
            VxlanProbe::new_mobility(
                &[
                    VxlanCanaryStep::new(f.source_a, c1),
                    VxlanCanaryStep::new(alias, c2),
                ],
                f.remote,
                100,
                f.inner_src,
                f.inner_dst,
                &f.key,
                Duration::from_millis(20),
                f.limits,
            ),
            Err(VxlanProbeError::DuplicateVtep)
        ));
    }
    Ok(())
}

#[test]
fn validation_rejects_mismatched_identity_schedules_and_invalid_payloads()
-> Result<(), Box<dyn Error>> {
    use l2_active::vxlan::VxlanProbeError;

    let f = Fixture::new()?;
    let c1 = Canary::new(f.identity, 1, fresh_nonce(3))?;
    let c2 = Canary::new(f.identity, 2, fresh_nonce(4))?;
    let other_id = CanaryIdentity::new(
        RunId::from_recorded([0x99; 16])?,
        AgentId::new([0x22; 16])?,
        AgentId::new([0x33; 16])?,
    )?;
    let other_canary = Canary::new(other_id, 2, fresh_nonce(5))?;

    assert!(matches!(
        VxlanProbe::new_mobility(
            &[
                VxlanCanaryStep::new(f.source_a, c1),
                VxlanCanaryStep::new(f.source_b, other_canary),
            ],
            f.remote,
            100,
            f.inner_src,
            f.inner_dst,
            &f.key,
            Duration::from_millis(20),
            f.limits,
        ),
        Err(VxlanProbeError::InvalidSequence)
    ));
    assert!(matches!(
        VxlanProbe::new_mobility(
            &[
                VxlanCanaryStep::new(f.source_a, c1),
                VxlanCanaryStep::new(f.source_b, c2),
            ],
            f.remote,
            100,
            f.inner_src,
            f.inner_dst,
            &f.key,
            Duration::from_secs(1),
            f.limits,
        ),
        Err(VxlanProbeError::ScheduleExceedsTimeout)
    ));
    assert!(matches!(
        VxlanProbe::from_authenticated_steps(
            &[],
            f.remote,
            100,
            f.inner_src,
            f.inner_dst,
            Duration::ZERO,
            f.limits,
        ),
        Err(VxlanProbeError::InvalidStepCount)
    ));
    let single_step: Vec<VxlanAuthenticatedStep> = f
        .single(f.source_a, f.remote, 100, &c1)?
        .authenticated_steps()
        .collect();
    assert!(matches!(
        VxlanProbe::from_authenticated_steps(
            &single_step,
            f.remote,
            100,
            f.inner_src,
            f.inner_dst,
            Duration::from_millis(10),
            f.limits,
        ),
        Err(VxlanProbeError::InvalidInterval)
    ));
    assert!(matches!(
        VxlanAuthenticatedStep::new(f.source_a, [0; l2_canary::WIRE_LEN]),
        Err(VxlanProbeError::InvalidPayload)
    ));
    let first_step = single_step.first().ok_or("missing authenticated step")?;
    assert!(!format!("{first_step:?}").contains("payload"));
    Ok(())
}

#[test]
fn probe_error_display_and_source_cover_all_variants() {
    use l2_active::vxlan::VxlanProbeError;

    for (error, needle) in [
        (VxlanProbeError::InvalidEndpoint, "unicast"),
        (VxlanProbeError::EndpointLoop, "distinct"),
        (VxlanProbeError::InvalidVni, "VNI"),
        (VxlanProbeError::InvalidInnerIdentity, "MAC"),
        (VxlanProbeError::InvalidStepCount, "steps"),
        (VxlanProbeError::DuplicateVtep, "distinct"),
        (VxlanProbeError::InvalidSequence, "consecutive"),
        (VxlanProbeError::InvalidPayload, "structurally"),
        (VxlanProbeError::InvalidInterval, "interval"),
        (VxlanProbeError::ScheduleExceedsTimeout, "timeout"),
        (VxlanProbeError::Length, "length"),
    ] {
        assert!(error.to_string().contains(needle));
        assert!(error.source().is_none());
    }
}

fn mutated_vxlan_replies(
    f: &Fixture,
    valid_reply: &[u8],
    c1: &Canary,
) -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
    let mut zero_csum = valid_reply.to_vec();
    zero_csum
        .get_mut(40..42)
        .ok_or("udp checksum")?
        .copy_from_slice(&[0, 0]);

    let mut bad_rsv = valid_reply.to_vec();
    *bad_rsv.get_mut(43).ok_or("vxlan reserved")? = 1;
    recompute_ipv4_udp(&mut bad_rsv)?;

    let mut bad_flags = valid_reply.to_vec();
    *bad_flags.get_mut(42).ok_or("vxlan flags")? = 0;
    recompute_ipv4_udp(&mut bad_flags)?;

    let mut fragmented = valid_reply.to_vec();
    *fragmented.get_mut(20).ok_or("ip flags")? |= 0x20;
    recompute_ipv4_udp(&mut fragmented)?;

    let wrong_vni = VxlanProbe::new_single(
        f.remote,
        f.source_a,
        7001,
        f.inner_dst,
        f.inner_src,
        c1,
        &f.key,
        f.limits,
    )?
    .frame()
    .to_vec();

    let mut bad_hmac = valid_reply.to_vec();
    *bad_hmac.last_mut().ok_or("last byte")? ^= 0xff;
    recompute_ipv4_udp(&mut bad_hmac)?;

    let mut different_nonce = c1.nonce();
    if let Some(first) = different_nonce.first_mut() {
        *first ^= 0xff;
    }
    let wrong_nonce = VxlanProbe::new_single(
        f.remote,
        f.source_a,
        7000,
        f.inner_dst,
        f.inner_src,
        &Canary::new(f.identity, 1, different_nonce)?,
        &f.key,
        f.limits,
    )?
    .frame()
    .to_vec();

    Ok(vec![
        zero_csum,
        bad_rsv,
        bad_flags,
        fragmented,
        wrong_vni,
        bad_hmac,
        wrong_nonce,
    ])
}

#[test]
fn decode_envelope_rejects_malformed_envelopes_and_deduplicates_returns()
-> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    let c1 = Canary::new(f.identity, 1, fresh_nonce(6))?;
    let c2 = Canary::new(f.identity, 2, fresh_nonce(7))?;
    let mobility = VxlanProbe::new_mobility(
        &[
            VxlanCanaryStep::new(f.source_a, c1),
            VxlanCanaryStep::new(f.source_b, c2),
        ],
        f.remote,
        7000,
        f.inner_src,
        f.inner_dst,
        &f.key,
        Duration::from_millis(20),
        f.limits,
    )?;

    let valid_reply = VxlanProbe::new_single(
        f.remote,
        f.source_a,
        7000,
        f.inner_dst,
        f.inner_src,
        &c1,
        &f.key,
        f.limits,
    )?
    .frame()
    .to_vec();

    let mut events = Vec::new();
    for frame in mutated_vxlan_replies(&f, &valid_reply, &c1)? {
        let len = u32::try_from(frame.len())?;
        events.push(ReceiveEvent::Frame(support::captured(
            frame,
            Some(support::identity()?),
            len,
        )?));
    }
    let valid_len = u32::try_from(valid_reply.len())?;
    events.push(ReceiveEvent::Frame(support::captured(
        valid_reply.clone(),
        Some(support::identity()?),
        valid_len,
    )?));
    events.push(ReceiveEvent::Frame(support::captured(
        valid_reply,
        Some(support::identity()?),
        valid_len,
    )?));
    events.push(ReceiveEvent::TimedOut);

    let mut link = support::Link::new(events, Some(0))?;
    let report = mobility.run(&mut link, &f.key, &AtomicBool::new(false))?;
    assert_eq!(report.observations().len(), 1);
    assert_eq!(report.outcome(), VxlanOutcome::AuthenticatedInjectionReturn);
    assert_eq!(report.unmatched_packets(), 5);
    assert_eq!(report.invalid_canary_frames(), 2);

    let mut empty_link = support::Link::new(vec![ReceiveEvent::TimedOut], Some(0))?;
    let empty_report = mobility.run(&mut empty_link, &f.key, &AtomicBool::new(false))?;
    assert_eq!(empty_report.outcome(), VxlanOutcome::Inconclusive);
    Ok(())
}

fn recompute_ipv4_udp(frame: &mut [u8]) -> Result<(), Box<dyn Error>> {
    let ip_slice = frame.get_mut(14..).ok_or("missing IPv4")?;
    let mut ip = Ipv4Packet::new_checked(ip_slice)?;
    let src = IpAddress::Ipv4(ip.src_addr());
    let dst = IpAddress::Ipv4(ip.dst_addr());
    let mut udp = UdpPacket::new_checked(ip.payload_mut())?;
    udp.fill_checksum(&src, &dst);
    ip.fill_checksum();
    Ok(())
}
