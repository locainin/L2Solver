//! Focused regression tests for verified protocol, safety, and wire-encoding fixes

use std::{
    error::Error,
    net::{Ipv4Addr, Ipv6Addr},
    num::{NonZeroU8, NonZeroU16, NonZeroU32},
    sync::atomic::AtomicBool,
    time::Duration,
};

use l2_active::{
    NeighborOverrideAssessment, NeighborOverrideError, ReceiveEvent, StopReason,
    canary::{CanaryMonitor, CanaryTx},
    dhcp::{
        DhcpRogueServerOutcome, DhcpRogueServerProbe, DhcpServerFinalResponse, DhcpServerLease,
        DhcpServerScope,
    },
    dhcpv6::{Dhcpv6Probe, Dhcpv6Status},
    dot1q::{TaggedArpAssessment, TaggedArpPlanError},
    first_hop::vrrp::VrrpV3Probe,
    lacp::{LacpParticipant, LacpProbe, LacpState},
    mka::MkaPostureProbe,
    mpls::{MplsIcmpEchoProbe, MplsProbeError, MplsProbeLabels, MplsTcpSynProbe, MplsUdpProbe},
    router::{RaGuardAssessment, RaGuardPlanError},
    switching::vtp::{
        VtpAddVlanTransactionProbe, VtpDatabaseAcquisitionMonitor, VtpDatabaseSnapshot,
        VtpDeleteMode, VtpDeleteVlanProbe, VtpEthernetVlan, VtpProbeError, VtpVersion,
    },
    udld::{UdldFlags, UdldIdentity, UdldOpcode, UdldProbe},
    vxlan::{VxlanEndpoint, VxlanOutcome, VxlanProbe},
};
use l2_canary::{AgentId, AgentKey, Canary, CanaryIdentity, RunId, SessionKey};
use l2_capture::VlanAuxData;
use l2_codecs::dot1x::{EAPOL_PACKET_MKA, EapolFrame, EapolHeader, encode_eapol};
use l2_core::{EthernetFrame, FrameField, TPID_8021Q};
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv6Packet, Ipv6Repr, UdpPacket, UdpRepr},
};

use crate::support::{self, Link, captured_with_vlan, event, limits_ms, mac};

fn test_canary() -> Result<(Canary, SessionKey), Box<dyn Error>> {
    let run_id = RunId::from_recorded([0x11; 16])?;
    let source = AgentId::new([0x22; 16])?;
    let identity = CanaryIdentity::new(run_id, source, AgentId::new([0x33; 16])?)?;
    let agent_key = AgentKey::new(source, &[0x55; 32])?;
    let key = SessionKey::derive(&agent_key, &identity)?;
    Ok((Canary::new(identity, 1, [0x44; 16])?, key))
}

#[test]
fn dhcpv6_rejects_zero_udp_checksum_and_udp_length_mismatch() -> Result<(), Box<dyn Error>> {
    let client_mac = mac(1)?;
    let client_ip: Ipv6Addr = "fe80::1".parse()?;
    let server_mac = mac(2)?;
    let server_ip: Ipv6Addr = "fe80::2".parse()?;
    let xid = [0x12, 0x34, 0x56];
    let probe = Dhcpv6Probe::new(
        client_mac,
        client_ip,
        xid,
        None,
        limits_ms(200, 16, 16_384)?,
    )?;

    // Build a valid DHCPv6 Advertise body matching client DUID-LL and XID
    let mut body = vec![2, xid[0], xid[1], xid[2]];
    body.extend_from_slice(&[0, 1, 0, 10, 0, 3, 0, 1]);
    body.extend_from_slice(&client_mac.bytes());
    body.extend_from_slice(&[0, 2, 0, 4, 1, 2, 3, 4]);

    let build = |extra_ip_bytes: usize, zero_checksum: bool| -> Result<Vec<u8>, Box<dyn Error>> {
        let udp_len = 8 + body.len();
        let ip_payload_len = udp_len + extra_ip_bytes;
        let mut ip_buf = vec![0_u8; 40 + ip_payload_len];
        let mut ipv6 = Ipv6Packet::new_unchecked(&mut ip_buf[..]);
        Ipv6Repr {
            src_addr: server_ip,
            dst_addr: client_ip,
            next_header: IpProtocol::Udp,
            payload_len: ip_payload_len,
            hop_limit: 64,
        }
        .emit(&mut ipv6);
        let mut udp =
            UdpPacket::new_unchecked(ipv6.payload_mut().get_mut(..udp_len).ok_or("udp slice")?);
        UdpRepr {
            src_port: 547,
            dst_port: 546,
        }
        .emit(
            &mut udp,
            &IpAddress::Ipv6(server_ip),
            &IpAddress::Ipv6(client_ip),
            body.len(),
            |dst| dst.copy_from_slice(&body),
            &ChecksumCapabilities::default(),
        );
        if zero_checksum {
            udp.set_checksum(0);
        }
        let eth = EthernetFrame {
            destination: client_mac.bytes(),
            source: server_mac.bytes(),
            vlan_tags: l2_core::VlanTags::new(),
            field: FrameField::EtherType(0x86dd),
            payload: &ip_buf,
            padding: &[],
        };
        let mut frame = vec![0_u8; l2_core::encoded_len(&eth)?];
        l2_core::encode(&eth, &mut frame)?;
        Ok(frame)
    };

    let zero_csum = build(0, true)?;
    let trailing_ip = build(4, false)?;
    let valid = build(0, false)?;

    let mut link = Link::new(
        vec![
            event(&zero_csum)?,
            event(&trailing_ip)?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let rejected = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(rejected.status(), Dhcpv6Status::NoOffer);
    assert_eq!(rejected.unmatched_packets(), 2);

    let mut ok_link = Link::new(vec![event(&valid)?, ReceiveEvent::TimedOut], Some(0))?;
    let accepted = probe.run(&mut ok_link, &AtomicBool::new(false))?;
    assert_eq!(accepted.status(), Dhcpv6Status::Observed);
    assert_eq!(accepted.observations().len(), 1);
    Ok(())
}

#[test]
fn canary_monitor_handles_linux_rx_vlan_offload_metadata() -> Result<(), Box<dyn Error>> {
    let (canary, key) = test_canary()?;
    let lim = limits_ms(200, 16, 16_384)?;
    let src = mac(1)?;
    let dst = mac(2)?;
    let untagged = CanaryTx::new(src, dst.bytes(), &canary, &key, lim)?;
    let single_inline_20 = CanaryTx::new_single_tagged(src, dst.bytes(), 20, &canary, &key, lim)?;
    let single_inline_10 = CanaryTx::new_single_tagged(src, dst.bytes(), 10, &canary, &key, lim)?;
    let double_inline = CanaryTx::new_double_tagged(src, dst.bytes(), 10, 20, &canary, &key, lim)?;
    let aux_10 = Some(VlanAuxData {
        tpid: TPID_8021Q,
        tci: 10,
    });
    let aux_20 = Some(VlanAuxData {
        tpid: TPID_8021Q,
        tci: 20,
    });
    let id = Some(support::identity()?);

    let ev = |bytes: &[u8], aux: Option<VlanAuxData>| -> Result<ReceiveEvent, Box<dyn Error>> {
        Ok(ReceiveEvent::Frame(captured_with_vlan(
            bytes.to_vec(),
            id,
            u32::try_from(bytes.len())?,
            aux,
        )?))
    };

    let run_mon = |mon: &CanaryMonitor,
                   items: &[(&[u8], Option<VlanAuxData>)]|
     -> Result<(bool, u32), Box<dyn Error>> {
        let mut events = Vec::with_capacity(items.len() + 1);
        for &(wire, aux) in items {
            events.push(ev(wire, aux)?);
        }
        events.push(ReceiveEvent::TimedOut);
        let mut link = Link::new(events, Some(0))?;
        let rep = mon.collect_until(
            &mut link,
            &key,
            &AtomicBool::new(false),
            std::time::Instant::now() + Duration::from_secs(1),
        )?;
        Ok((rep.arrived(), rep.unmatched_packets()))
    };

    // DoubleTagged { outer: 10, inner: 20 }:
    // (aux=10, []) is single outer-tagged; (aux=10, [10, 20]) is 3-tag -> both rejected
    let double_mon = CanaryMonitor::new_double_tagged(dst, &canary, 10, 20, lim)?;
    assert_eq!(
        run_mon(
            &double_mon,
            &[(untagged.frame(), aux_10), (double_inline.frame(), aux_10)],
        )?,
        (false, 2)
    );
    // (aux=10, [20]) and (aux=20, []) are valid RX VLAN offload forms under DoubleTagged { 10, 20 }
    for pair in [
        (single_inline_20.frame(), aux_10),
        (untagged.frame(), aux_20),
    ] {
        assert_eq!(run_mon(&double_mon, &[pair])?, (true, 0));
    }

    // SingleTagged { vlan: 10 }: (aux=10, [10]) is double-tagged -> rejected; (aux=10, []) -> accepted
    let single_mon = CanaryMonitor::new_single_tagged(dst, &canary, 10, lim)?;
    assert_eq!(
        run_mon(&single_mon, &[(single_inline_10.frame(), aux_10)])?,
        (false, 1)
    );
    assert_eq!(
        run_mon(&single_mon, &[(untagged.frame(), aux_10)])?,
        (true, 0)
    );
    Ok(())
}

#[test]
fn lacp_accepts_defaulted_zero_partner_and_trailing_vendor_tlv() -> Result<(), Box<dyn Error>> {
    let state = LacpState::new(true, false, true, false, false, false, true, false);
    let actor = LacpParticipant::new(0x8000, mac(1)?, 7, 0x8000, 1, state)?;
    let partner = LacpParticipant::new(0x8000, mac(2)?, 8, 0x8000, 2, state)?;
    let lim = limits_ms(300, 16, 16_384)?;
    let local = LacpProbe::new(
        mac(1)?,
        actor,
        partner,
        0,
        NonZeroU8::MIN,
        Duration::from_millis(100),
        lim,
    )?;
    let peer = LacpProbe::new(
        mac(2)?,
        partner,
        actor,
        0,
        NonZeroU8::MIN,
        Duration::from_millis(100),
        lim,
    )?;

    // Build an initial/Defaulted switch LACPDU: all-zero Partner TLV body + vendor TLV before Terminator
    let mut defaulted = peer.frame().to_vec();
    defaulted.get_mut(38..56).ok_or("partner body")?.fill(0);
    // Vendor TLV (type 0xfe, length 8) at payload offset 58 -> frame offset 72, followed by Terminator [0, 0]
    defaulted
        .get_mut(72..82)
        .ok_or("vendor tlv")?
        .copy_from_slice(&[0xfe, 8, 1, 2, 3, 4, 5, 6, 0, 0]);

    // Malformed trailing vendor TLV (len=1) and multicast partner MAC must be rejected
    let mut bad_vendor = defaulted.clone();
    *bad_vendor.get_mut(73).ok_or("vendor len")? = 1;
    let mut mcast_partner = defaulted.clone();
    *mcast_partner.get_mut(40).ok_or("partner mac")? = 0x01;

    let mut link = Link::new(
        vec![
            event(&defaulted)?,
            event(&bad_vendor)?,
            event(&mcast_partner)?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = local.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.observations().len(), 1);
    assert_eq!(report.unmatched_packets(), 2);
    let claim = report
        .observations()
        .first()
        .ok_or("missing LACP claim")?
        .claim();
    assert!(claim.partner().system().is_unspecified());
    assert_eq!(claim.partner().system().bytes(), [0; 6]);
    assert_eq!(claim.partner().port(), 0);
    Ok(())
}

#[test]
fn udld_odd_length_checksum_matches_cisco_cdp_rule_when_last_byte_ge_0x80()
-> Result<(), Box<dyn Error>> {
    let lim = limits_ms(300, 16, 16_384)?;
    let local_id = UdldIdentity::new(b"SW1", b"Gi0/1")?;
    let peer_id = UdldIdentity::new(b"SW2", b"Gi0/2")?;

    // Sequence 0x0000_00ff ensures the trailing odd byte is 0xff >= 0x80
    let peer = UdldProbe::new(
        mac(2)?,
        UdldOpcode::Echo,
        UdldFlags::new(true, false),
        peer_id,
        b"PEER",
        Some(local_id.clone()),
        NonZeroU8::new(15).ok_or("interval")?,
        None,
        NonZeroU32::new(0x0000_00ff).ok_or("seq")?,
        NonZeroU8::MIN,
        Duration::from_millis(100),
        lim,
    )?;
    let decoded = l2_core::decode(peer.frame())?;
    let pdu = decoded.payload.get(8..).ok_or("missing UDLD PDU")?;
    assert_eq!(pdu.len() % 2, 1, "UDLD PDU must be odd-length");
    assert_eq!(pdu.last().copied(), Some(0xff));
    assert!(l2_codecs::checksum::verify_cdp_checksum(pdu));

    let local = UdldProbe::new(
        mac(1)?,
        UdldOpcode::Probe,
        UdldFlags::new(true, false),
        local_id,
        b"LOCAL",
        None,
        NonZeroU8::new(15).ok_or("interval")?,
        None,
        NonZeroU32::new(0x80).ok_or("seq")?,
        NonZeroU8::MIN,
        Duration::from_millis(100),
        lim,
    )?;
    let mut link = Link::new(vec![event(peer.frame())?, ReceiveEvent::TimedOut], Some(0))?;
    let report = local.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.observations().len(), 1);
    Ok(())
}

#[test]
fn mpls_short_frames_pad_to_60_bytes() -> Result<(), Box<dyn Error>> {
    let lim = limits_ms(200, 16, 16_384)?;
    let (src_ip, dst_ip) = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2));
    let port = NonZeroU16::new(1234).ok_or("port")?;

    let icmp1 = MplsIcmpEchoProbe::new(
        mac(1)?,
        mac(2)?,
        MplsProbeLabels::Single(100),
        src_ip,
        dst_ip,
        1,
        1,
        lim,
    )?;
    let icmp2 = MplsIcmpEchoProbe::new(
        mac(1)?,
        mac(2)?,
        MplsProbeLabels::Double {
            outer: 100,
            inner: 200,
        },
        src_ip,
        dst_ip,
        1,
        1,
        lim,
    )?;
    let tcp1 = MplsTcpSynProbe::new(
        mac(1)?,
        mac(2)?,
        MplsProbeLabels::Single(100),
        src_ip,
        dst_ip,
        port,
        port,
        42,
        lim,
    )?;

    assert_eq!(icmp1.frame().len(), 60);
    assert_eq!(icmp2.frame().len(), 60);
    assert_eq!(tcp1.frame().len(), 60);

    let ip_icmp1 = Ipv4Packet::new_checked(icmp1.frame().get(18..46).ok_or("ip1")?)?;
    assert_eq!(ip_icmp1.total_len(), 28);
    assert!(ip_icmp1.verify_checksum());
    let ip_tcp1 = Ipv4Packet::new_checked(tcp1.frame().get(18..58).ok_or("tcp1")?)?;
    assert_eq!(ip_tcp1.total_len(), 40);
    assert!(ip_tcp1.verify_checksum());
    Ok(())
}

#[test]
fn mpls_probes_reject_same_source_and_destination_mac() -> Result<(), Box<dyn Error>> {
    let lim = limits_ms(200, 16, 16_384)?;
    let (src_ip, dst_ip) = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2));
    let port = NonZeroU16::new(1234).ok_or("port")?;
    let (canary, key) = test_canary()?;
    assert!(matches!(
        MplsIcmpEchoProbe::new(
            mac(1)?,
            mac(1)?,
            MplsProbeLabels::Single(100),
            src_ip,
            dst_ip,
            1,
            1,
            lim
        ),
        Err(MplsProbeError::InvalidAddress)
    ));
    assert!(matches!(
        MplsTcpSynProbe::new(
            mac(1)?,
            mac(1)?,
            MplsProbeLabels::Single(100),
            src_ip,
            dst_ip,
            port,
            port,
            1,
            lim
        ),
        Err(MplsProbeError::InvalidAddress)
    ));
    assert!(matches!(
        MplsUdpProbe::new(
            mac(1)?,
            mac(1)?,
            MplsProbeLabels::Single(100),
            src_ip,
            dst_ip,
            port,
            port,
            &canary,
            &key,
            lim
        ),
        Err(MplsProbeError::InvalidAddress)
    ));
    Ok(())
}

#[test]
fn vtp_acquisition_superseding_zero_follower_summary_and_delete_constraints()
-> Result<(), Box<dyn Error>> {
    let lim = limits_ms(300, 16, 16_384)?;
    let peer = mac(2)?;
    let updater = Ipv4Addr::new(192, 0, 2, 10);

    let make_summary = |followers: u8, revision: u32| -> Result<Vec<u8>, Box<dyn Error>> {
        let mut vtp = vec![2, 1, followers, 3];
        vtp.extend_from_slice(b"LAB");
        vtp.resize(36, 0);
        vtp.extend_from_slice(&revision.to_be_bytes());
        vtp.extend_from_slice(&updater.octets());
        vtp.extend_from_slice(&[0; 28]);
        let mut payload = vec![0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0x03];
        payload.extend_from_slice(&vtp);
        let eth = EthernetFrame {
            destination: [1, 0, 0x0c, 0xcc, 0xcc, 0xcc],
            source: peer.bytes(),
            vlan_tags: l2_core::VlanTags::new(),
            field: FrameField::Length(u16::try_from(payload.len())?),
            payload: &payload,
            padding: &[],
        };
        let mut wire = vec![0_u8; l2_core::encoded_len(&eth)?];
        l2_core::encode(&eth, &mut wire)?;
        Ok(wire)
    };

    let monitor = VtpDatabaseAcquisitionMonitor::new(peer, b"LAB", lim)?;
    let mut link = Link::new(
        vec![
            event(&make_summary(1, 5)?)?,
            event(&make_summary(0, 6)?)?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = monitor.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.rejected_messages(), 0);
    assert_eq!(
        report
            .request()
            .map(l2_active::switching::vtp::VtpDatabaseRequestScope::revision),
        Some(6)
    );

    // Deleting the sole VLAN must be rejected instead of emitting an empty Subset
    let sole = [VtpEthernetVlan::new(10, b"ONLY")?];
    assert!(matches!(
        VtpDeleteVlanProbe::new(
            mac(1)?,
            b"LAB",
            2,
            updater,
            &sole,
            VtpDeleteMode::One(10),
            lim
        ),
        Err(VtpProbeError::InvalidDatabase)
    ));

    // Unsorted snapshot insertion still produces canonically sorted advertised VLANs
    let unsorted = VtpDatabaseSnapshot::from_fields(
        peer,
        VtpVersion::Two,
        b"LAB",
        5,
        &[
            VtpEthernetVlan::new(30, b"THIRTY")?,
            VtpEthernetVlan::new(10, b"TEN")?,
        ],
    )?;
    let added = VtpAddVlanTransactionProbe::from_snapshot(
        mac(1)?,
        updater,
        &unsorted,
        VtpEthernetVlan::new(20, b"TWENTY")?,
        lim,
    )?;
    let ids: Vec<u16> = added
        .advertised_vlans()
        .iter()
        .map(VtpEthernetVlan::id)
        .collect();
    assert_eq!(ids, [10, 20, 30]);
    Ok(())
}

#[test]
fn cleanup_assessments_reject_exact_boundary_timeout() -> Result<(), Box<dyn Error>> {
    let boundary_125 = limits_ms(125, 16, 16_384)?;
    let ok_126 = limits_ms(126, 16, 16_384)?;
    let boundary_225 = limits_ms(225, 16, 16_384)?;
    let ok_226 = limits_ms(226, 16, 16_384)?;

    assert_eq!(
        TaggedArpAssessment::new(
            mac(1)?,
            mac(2)?,
            mac(3)?,
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 2),
            10,
            boundary_125,
        )
        .err(),
        Some(TaggedArpPlanError::ScheduleExceedsTimeout)
    );
    assert!(
        TaggedArpAssessment::new(
            mac(1)?,
            mac(2)?,
            mac(3)?,
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 2),
            10,
            ok_126,
        )
        .is_ok()
    );

    assert!(matches!(
        NeighborOverrideAssessment::new(
            mac(1)?,
            "2001:db8::1".parse()?,
            64,
            "2001:db8::2".parse()?,
            mac(2)?,
            mac(3)?,
            boundary_125,
        ),
        Err(NeighborOverrideError::ScheduleExceedsTimeout)
    ));
    assert!(
        NeighborOverrideAssessment::new(
            mac(1)?,
            "2001:db8::1".parse()?,
            64,
            "2001:db8::2".parse()?,
            mac(2)?,
            mac(3)?,
            ok_126,
        )
        .is_ok()
    );

    assert!(matches!(
        RaGuardAssessment::new(
            mac(1)?,
            "fe80::1".parse()?,
            "2001:db8::".parse()?,
            64,
            Duration::from_secs(30),
            Duration::from_secs(60),
            Duration::from_secs(30),
            boundary_225,
        ),
        Err(RaGuardPlanError::ScheduleExceedsTimeout)
    ));
    assert!(
        RaGuardAssessment::new(
            mac(1)?,
            "fe80::1".parse()?,
            "2001:db8::".parse()?,
            64,
            Duration::from_secs(30),
            Duration::from_secs(60),
            Duration::from_secs(30),
            ok_226,
        )
        .is_ok()
    );
    Ok(())
}

#[test]
fn mka_preserves_type_bit7_and_supports_32_byte_icv_indicator() -> Result<(), Box<dyn Error>> {
    let wrap = |body: &[u8]| -> Result<Vec<u8>, Box<dyn Error>> {
        let mut eapol = vec![0_u8; 4 + body.len()];
        encode_eapol(
            &EapolFrame {
                header: EapolHeader {
                    version: 3,
                    packet_type: EAPOL_PACKET_MKA,
                    body_length: u16::try_from(body.len())?,
                },
                body,
            },
            &mut eapol,
        )?;
        let eth = EthernetFrame {
            destination: [1, 0x80, 0xc2, 0, 0, 3],
            source: mac(2)?.bytes(),
            vlan_tags: l2_core::VlanTags::new(),
            field: FrameField::EtherType(0x888e),
            payload: &eapol,
            padding: &[],
        };
        let mut wire = vec![0_u8; l2_core::encoded_len(&eth)?];
        l2_core::encode(&eth, &mut wire)?;
        Ok(wire)
    };

    // Parameter set type 0x83 (bit 7 set) must not be misclassified as SAK Use (3)
    // Followed by ICV Indicator (255) carrying a 32-byte ICV
    let mut body = vec![3, 16, 0x20, 28];
    body.resize(32, 0);
    body.extend_from_slice(&[0x83, 0, 0, 8]);
    body.extend_from_slice(&[0xaa; 8]);
    body.extend_from_slice(&[255, 0, 0, 32]);
    body.extend_from_slice(&[0xbb; 32]);

    // Malformed ICV Indicator (unsupported 24-byte ICV length) must be rejected
    let mut bad_icv = vec![3, 16, 0x20, 28];
    bad_icv.resize(32, 0);
    bad_icv.extend_from_slice(&[255, 0, 0, 24]);
    bad_icv.extend_from_slice(&[0xcc; 24]);

    let probe = MkaPostureProbe::new(mac(1)?, limits_ms(200, 16, 16_384)?)?;
    let mut link = Link::new(
        vec![
            event(&wrap(&body)?)?,
            event(&wrap(&bad_icv)?)?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.observations().len(), 1);
    assert_eq!(report.malformed_candidates(), 1);
    let posture = report
        .observations()
        .first()
        .ok_or("missing posture")?
        .posture();
    assert!(!posture.key_use_present());
    assert!(!posture.distributed_sak_present());
    Ok(())
}

#[test]
fn vxlan_and_vrrp_reject_bad_ipv4_version_flags_and_udp_len() -> Result<(), Box<dyn Error>> {
    let lim = limits_ms(300, 16, 16_384)?;
    let (canary, key) = test_canary()?;
    let src_ep = VxlanEndpoint::new(mac(1)?, Ipv4Addr::new(192, 0, 2, 10))?;
    let dst_ep = VxlanEndpoint::new(mac(2)?, Ipv4Addr::new(192, 0, 2, 20))?;
    let vxlan = VxlanProbe::new_single(src_ep, dst_ep, 5000, mac(3)?, mac(4)?, &canary, &key, lim)?;
    let reply_probe =
        VxlanProbe::new_single(dst_ep, src_ep, 5000, mac(4)?, mac(3)?, &canary, &key, lim)?;
    let base_reply = reply_probe.frame().to_vec();

    let mut bad_ver = base_reply.clone();
    *bad_ver.get_mut(14).ok_or("ver")? = 0x65;
    Ipv4Packet::new_checked(bad_ver.get_mut(14..).ok_or("ip")?)?.fill_checksum();
    let mut bad_flag = base_reply.clone();
    *bad_flag.get_mut(20).ok_or("flags")? |= 0x80;
    Ipv4Packet::new_checked(bad_flag.get_mut(14..).ok_or("ip")?)?.fill_checksum();
    let mut bad_udp_len = base_reply;
    bad_udp_len.extend_from_slice(&[0; 4]);
    let new_ip_len = u16::try_from(bad_udp_len.len() - 14)?;
    bad_udp_len
        .get_mut(16..18)
        .ok_or("total_len")?
        .copy_from_slice(&new_ip_len.to_be_bytes());
    Ipv4Packet::new_checked(bad_udp_len.get_mut(14..).ok_or("ip")?)?.fill_checksum();

    let mut vxlan_link = Link::new(
        vec![
            event(&bad_ver)?,
            event(&bad_flag)?,
            event(&bad_udp_len)?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let vxlan_rep = vxlan.run(&mut vxlan_link, &key, &AtomicBool::new(false))?;
    assert_eq!(vxlan_rep.outcome(), VxlanOutcome::Inconclusive);
    assert_eq!(vxlan_rep.unmatched_packets(), 3);

    // VRRP active probe peer_v4: reject version != 4, fragmented IPv4, and reserved IPv4 flag
    let vrid = NonZeroU8::new(7).ok_or("vrid")?;
    let adver = NonZeroU16::new(100).ok_or("adver")?;
    let local_vrrp = VrrpV3Probe::ipv4(
        Ipv4Addr::new(192, 0, 2, 1),
        vrid,
        120,
        adver,
        &[Ipv4Addr::new(192, 0, 2, 254)],
        NonZeroU8::MIN,
        Duration::from_millis(50),
        lim,
    )?;
    let peer_vrrp = VrrpV3Probe::ipv4(
        Ipv4Addr::new(192, 0, 2, 2),
        vrid,
        100,
        adver,
        &[Ipv4Addr::new(192, 0, 2, 254)],
        NonZeroU8::MIN,
        Duration::from_millis(50),
        lim,
    )?;
    let base_vrrp = peer_vrrp.frame().to_vec();
    let mut vrrp_bad_ver = base_vrrp.clone();
    *vrrp_bad_ver.get_mut(14).ok_or("ver")? = 0x65;
    Ipv4Packet::new_checked(vrrp_bad_ver.get_mut(14..).ok_or("ip")?)?.fill_checksum();
    let mut vrrp_frag = base_vrrp.clone();
    *vrrp_frag.get_mut(20).ok_or("frag")? |= 0x20;
    Ipv4Packet::new_checked(vrrp_frag.get_mut(14..).ok_or("ip")?)?.fill_checksum();
    let mut vrrp_rsv = base_vrrp.clone();
    *vrrp_rsv.get_mut(20).ok_or("rsv")? |= 0x80;
    Ipv4Packet::new_checked(vrrp_rsv.get_mut(14..).ok_or("ip")?)?.fill_checksum();

    let mut vrrp_link = Link::new(
        vec![
            event(&vrrp_bad_ver)?,
            event(&vrrp_frag)?,
            event(&vrrp_rsv)?,
            event(&base_vrrp)?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let vrrp_rep = local_vrrp.run(&mut vrrp_link, &AtomicBool::new(false))?;
    assert_eq!(vrrp_rep.peer_advertisements(), 1);
    Ok(())
}

#[test]
fn dhcp_rogue_server_stops_when_offer_pre_send_accounting_unavailable() -> Result<(), Box<dyn Error>>
{
    let lim = limits_ms(300, 16, 16_384)?;
    let xid = NonZeroU32::new(0x1122_3344).ok_or("xid")?;
    let client_mac = mac(2)?;
    let server_mac = mac(1)?;
    let scope = DhcpServerScope::new(server_mac, Ipv4Addr::new(192, 0, 2, 1), client_mac, xid)?;
    let lease = DhcpServerLease::new(
        Ipv4Addr::new(192, 0, 2, 50),
        Ipv4Addr::new(255, 255, 255, 0),
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 53),
        60,
        30,
        "lab.test",
    )?;
    let probe = DhcpRogueServerProbe::new(scope, lease, DhcpServerFinalResponse::Ack, lim)?;
    let discover = l2_active::dhcp::DhcpProbe::new(client_mac, xid, None, lim)?;
    let mut link = Link::new(
        vec![event(discover.frame())?, ReceiveEvent::TimedOut],
        Some(0),
    )?;
    link.pre_send = None;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.outcome(), DhcpRogueServerOutcome::NoRequest);
    assert_eq!(
        report.request().map(l2_active::RunSummary::stop_reason),
        Some(StopReason::AccountingUnavailable)
    );
    Ok(())
}
