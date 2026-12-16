//! Exact wire and bounded-session regressions for authenticated VXLAN assessments

#[path = "support/mod.rs"]
mod support;

use std::{error::Error, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits, ReceiveEvent,
    vxlan::{
        VXLAN_MAX_VNI, VXLAN_UDP_PORT, VxlanCanaryStep, VxlanEndpoint, VxlanOutcome, VxlanProbe,
    },
};
use l2_canary::{AgentId, AgentKey, Canary, CanaryIdentity, RunId, SessionKey, UnverifiedCanary};
use l2_onpath::MacAddress;
use smoltcp::wire::{IpAddress, Ipv4Packet, UdpPacket};

fn endpoint(mac: [u8; 6], ip: [u8; 4]) -> Result<VxlanEndpoint, Box<dyn Error>> {
    Ok(VxlanEndpoint::new(MacAddress::new(mac)?, ip.into())?)
}

fn scope() -> Result<(CanaryIdentity, SessionKey), Box<dyn Error>> {
    let source = AgentId::new([0x22; 16])?;
    let identity = CanaryIdentity::new(
        RunId::from_recorded([0x11; 16])?,
        source,
        AgentId::new([0x33; 16])?,
    )?;
    let key = SessionKey::derive(&AgentKey::new(source, &[0x44; 32])?, &identity)?;
    Ok((identity, key))
}

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_secs(1), 32, 65_536)?)
}

fn captured(bytes: Vec<u8>) -> Result<ReceiveEvent, Box<dyn Error>> {
    let original_len = u32::try_from(bytes.len())?;
    Ok(ReceiveEvent::Frame(support::captured(
        bytes,
        Some(support::identity()?),
        original_len,
    )?))
}

#[test]
fn single_probe_encodes_exact_vxlan_and_authenticated_inner_frame() -> Result<(), Box<dyn Error>> {
    let (identity, key) = scope()?;
    let canary = Canary::new(identity, 7, [0x55; 16])?;
    let source = endpoint([2, 0, 0, 0, 0, 1], [192, 0, 2, 10])?;
    let destination = endpoint([2, 0, 0, 0, 0, 2], [192, 0, 2, 20])?;
    let inner_source = MacAddress::new([2, 0, 0, 0, 1, 1])?;
    let inner_destination = MacAddress::new([2, 0, 0, 0, 1, 2])?;
    let probe = VxlanProbe::new_single(
        source,
        destination,
        0x12_3456,
        inner_source,
        inner_destination,
        &canary,
        &key,
        limits()?,
    )?;

    let outer = l2_core::decode(probe.frame())?;
    assert_eq!(outer.source, source.mac().bytes());
    assert_eq!(outer.destination, destination.mac().bytes());
    assert_eq!(outer.field, l2_core::FrameField::EtherType(0x0800));
    let ip = Ipv4Packet::new_checked(outer.payload)?;
    assert_eq!(ip.src_addr(), source.ip());
    assert_eq!(ip.dst_addr(), destination.ip());
    assert_eq!(ip.hop_limit(), 64);
    assert!(ip.verify_checksum());
    let udp = UdpPacket::new_checked(ip.payload())?;
    assert_eq!(udp.dst_port(), VXLAN_UDP_PORT);
    assert_ne!(udp.checksum(), 0);
    assert!(udp.verify_checksum(
        &IpAddress::Ipv4(source.ip()),
        &IpAddress::Ipv4(destination.ip())
    ));
    let vxlan = udp.payload();
    assert_eq!(vxlan.get(..4), Some([0x08, 0, 0, 0].as_slice()));
    assert_eq!(vxlan.get(4..8), Some([0x12, 0x34, 0x56, 0].as_slice()));
    let inner = l2_core::decode(vxlan.get(8..).ok_or("missing VXLAN inner frame")?)?;
    assert_eq!(inner.source, inner_source.bytes());
    assert_eq!(inner.destination, inner_destination.bytes());
    assert_eq!(
        inner.field,
        l2_core::FrameField::EtherType(l2_canary::ETHER_TYPE)
    );
    let verified = l2_canary::verify_for(UnverifiedCanary::new(inner.payload), &key, &identity)?;
    assert_eq!(verified.sequence(), 7);
    assert_eq!(probe.frames(), [probe.frame()]);
    Ok(())
}

#[test]
fn probe_rejects_invalid_vni_and_endpoint_loop() -> Result<(), Box<dyn Error>> {
    let (identity, key) = scope()?;
    let source = endpoint([2, 0, 0, 0, 0, 1], [192, 0, 2, 10])?;
    let destination = endpoint([2, 0, 0, 0, 0, 2], [192, 0, 2, 20])?;
    let inner_source = MacAddress::new([2, 0, 0, 0, 1, 1])?;
    let inner_destination = MacAddress::new([2, 0, 0, 0, 1, 2])?;
    let canary = Canary::new(identity, 1, [0x55; 16])?;
    for vni in [0, VXLAN_MAX_VNI + 1] {
        assert!(
            VxlanProbe::new_single(
                source,
                destination,
                vni,
                inner_source,
                inner_destination,
                &canary,
                &key,
                limits()?,
            )
            .is_err()
        );
    }
    assert!(
        VxlanProbe::new_single(
            source,
            source,
            37,
            inner_source,
            inner_destination,
            &canary,
            &key,
            limits()?,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn mobility_rejects_bad_count_vtep_sequence_and_interval() -> Result<(), Box<dyn Error>> {
    let (identity, key) = scope()?;
    let source = endpoint([2, 0, 0, 0, 0, 1], [192, 0, 2, 10])?;
    let source_b = endpoint([2, 0, 0, 0, 0, 3], [192, 0, 2, 11])?;
    let destination = endpoint([2, 0, 0, 0, 0, 2], [192, 0, 2, 20])?;
    let inner_source = MacAddress::new([2, 0, 0, 0, 1, 1])?;
    let inner_destination = MacAddress::new([2, 0, 0, 0, 1, 2])?;
    let canary = Canary::new(identity, 1, [0x55; 16])?;
    let one_step = [VxlanCanaryStep::new(source, canary)];
    assert!(
        VxlanProbe::new_mobility(
            &one_step,
            destination,
            37,
            inner_source,
            inner_destination,
            &key,
            Duration::from_millis(20),
            limits()?,
        )
        .is_err()
    );
    let repeated_source = [
        VxlanCanaryStep::new(source, canary),
        VxlanCanaryStep::new(source, Canary::new(identity, 2, [0x66; 16])?),
    ];
    assert!(
        VxlanProbe::new_mobility(
            &repeated_source,
            destination,
            37,
            inner_source,
            inner_destination,
            &key,
            Duration::from_millis(20),
            limits()?,
        )
        .is_err()
    );
    let skipped_sequence = [
        VxlanCanaryStep::new(source, canary),
        VxlanCanaryStep::new(
            source_b,
            Canary::new(identity, canary.sequence() + 2, [0x67; 16])?,
        ),
    ];
    assert!(
        VxlanProbe::new_mobility(
            &skipped_sequence,
            destination,
            37,
            inner_source,
            inner_destination,
            &key,
            Duration::from_millis(20),
            limits()?,
        )
        .is_err()
    );
    let valid_sequence = [
        VxlanCanaryStep::new(source, canary),
        VxlanCanaryStep::new(source_b, Canary::new(identity, 2, [0x68; 16])?),
    ];
    assert!(
        VxlanProbe::new_mobility(
            &valid_sequence,
            destination,
            37,
            inner_source,
            inner_destination,
            &key,
            Duration::from_millis(1),
            limits()?,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn authenticated_return_is_correlated_without_claiming_delivery() -> Result<(), Box<dyn Error>> {
    let (identity, key) = scope()?;
    let local = endpoint([2, 0, 0, 0, 0, 1], [192, 0, 2, 10])?;
    let remote = endpoint([2, 0, 0, 0, 0, 2], [192, 0, 2, 20])?;
    let local_inner = MacAddress::new([2, 0, 0, 0, 1, 1])?;
    let remote_inner = MacAddress::new([2, 0, 0, 0, 1, 2])?;
    let canary = Canary::new(identity, 9, [0x77; 16])?;
    let probe = VxlanProbe::new_single(
        local,
        remote,
        5000,
        local_inner,
        remote_inner,
        &canary,
        &key,
        limits()?,
    )?;
    let response = VxlanProbe::new_single(
        remote,
        local,
        5000,
        remote_inner,
        local_inner,
        &canary,
        &key,
        limits()?,
    )?;
    let wrong_canary = Canary::new(identity, 10, [0x78; 16])?;
    let wrong_response = VxlanProbe::new_single(
        remote,
        local,
        5000,
        remote_inner,
        local_inner,
        &wrong_canary,
        &key,
        limits()?,
    )?;
    let mut link = support::Link::new(
        vec![
            captured(wrong_response.frame().to_vec())?,
            captured(response.frame().to_vec())?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = probe.run(&mut link, &key, &AtomicBool::new(false))?;
    assert_eq!(link.sent, probe.frames());
    assert_eq!(report.outcome(), VxlanOutcome::AuthenticatedInjectionReturn);
    let observation = report.observations().first().ok_or("missing observation")?;
    assert_eq!(observation.outer_source(), remote);
    assert_eq!(observation.originating_vtep(), local);
    assert_eq!(observation.inner_source(), remote_inner);
    assert_eq!(observation.sequence(), 9);
    assert_eq!(report.invalid_canary_frames(), 1);
    assert!(!report.proves_control_plane_change());
    assert!(report.limitation().contains("do not prove BGP EVPN"));
    Ok(())
}

#[test]
fn returned_steps_classify_bounded_mac_mobility_sequence() -> Result<(), Box<dyn Error>> {
    let (identity, key) = scope()?;
    let source_a = endpoint([2, 0, 0, 0, 0, 1], [192, 0, 2, 10])?;
    let source_b = endpoint([2, 0, 0, 0, 0, 3], [192, 0, 2, 11])?;
    let remote = endpoint([2, 0, 0, 0, 0, 2], [192, 0, 2, 20])?;
    let mobile_mac = MacAddress::new([2, 0, 0, 0, 1, 1])?;
    let remote_inner = MacAddress::new([2, 0, 0, 0, 1, 2])?;
    let canary_a = Canary::new(identity, 10, [0x88; 16])?;
    let canary_b = Canary::new(identity, 11, [0x99; 16])?;
    let steps = [
        VxlanCanaryStep::new(source_a, canary_a),
        VxlanCanaryStep::new(source_b, canary_b),
    ];
    let probe = VxlanProbe::new_mobility(
        &steps,
        remote,
        7000,
        mobile_mac,
        remote_inner,
        &key,
        Duration::from_millis(20),
        limits()?,
    )?;
    let response_a = VxlanProbe::new_single(
        remote,
        source_a,
        7000,
        remote_inner,
        mobile_mac,
        &canary_a,
        &key,
        limits()?,
    )?;
    let response_b = VxlanProbe::new_single(
        remote,
        source_b,
        7000,
        remote_inner,
        mobile_mac,
        &canary_b,
        &key,
        limits()?,
    )?;
    let mut link = support::Link::new(
        vec![
            captured(response_a.frame().to_vec())?,
            captured(response_b.frame().to_vec())?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = probe.run(&mut link, &key, &AtomicBool::new(false))?;
    assert_eq!(link.sent, probe.frames());
    assert_eq!(report.summary().sent_packets(), 2);
    assert_eq!(
        report.outcome(),
        VxlanOutcome::AuthenticatedMobilitySequence
    );
    assert_eq!(report.observations().len(), 2);
    assert!(!report.proves_control_plane_change());
    Ok(())
}
