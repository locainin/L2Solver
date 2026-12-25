//! VTP, cleanup-timeout, MKA, VXLAN/VRRP, and DHCP server regression tests

use std::{
    error::Error,
    net::Ipv4Addr,
    num::{NonZeroU8, NonZeroU16, NonZeroU32},
    sync::atomic::AtomicBool,
    time::Duration,
};

use l2_active::{
    NeighborOverrideAssessment, NeighborOverrideError, ReceiveEvent, StopReason,
    dhcp::{
        DhcpRogueServerOutcome, DhcpRogueServerProbe, DhcpServerFinalResponse, DhcpServerLease,
        DhcpServerScope,
    },
    dot1q::{TaggedArpAssessment, TaggedArpPlanError},
    first_hop::vrrp::VrrpV3Probe,
    mka::MkaPostureProbe,
    router::{RaGuardAssessment, RaGuardPlanError},
    switching::vtp::{
        VtpAddVlanTransactionProbe, VtpDatabaseAcquisitionMonitor, VtpDatabaseSnapshot,
        VtpDeleteMode, VtpDeleteVlanProbe, VtpEthernetVlan, VtpProbeError, VtpVersion,
    },
    vxlan::{VxlanEndpoint, VxlanOutcome, VxlanProbe},
};
use l2_codecs::dot1x::{EAPOL_PACKET_MKA, EapolFrame, EapolHeader, encode_eapol};
use l2_core::{EthernetFrame, FrameField};
use smoltcp::wire::Ipv4Packet;

use super::wire::test_canary;
use crate::support::{Link, event, limits_ms, mac};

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
