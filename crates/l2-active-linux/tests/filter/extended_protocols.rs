use std::{net::Ipv4Addr, num::NonZeroU32, time::Duration};

use l2_active::{
    dot1x::{EapolKeyMonitor, EapolKeyRelayDirection},
    switching::vtp::{VtpDatabaseRequestProbe, VtpVersion},
};

use super::{
    LOCAL_MAC, PAE_GROUP_MAC, PEER_MAC, TestResult, ack, assert_admits, assert_rejects,
    bounded_program, eapol_key_payload, eth_frame, mac, replaced_byte, replaced_slice,
    test_canary_and_key, test_limits, toggled_byte,
};
use crate::intent::Intent;

#[test]
fn pppoe_and_glbp_filters_enforce_discovery_and_first_hop_scopes() -> TestResult {
    let local = mac(LOCAL_MAC)?;
    let pppoe = l2_active::pppoe::PppoeDiscoveryProbe::new(
        local,
        b"audit-service",
        [0x5a; 16],
        None,
        test_limits(1, 32, 65_536)?,
    )?;
    let pppoe_program = bounded_program(&Intent::pppoe_discovery(&pppoe)?)?;
    let pppoe_frame = |destination: [u8; 6], code: u8, session: u16| {
        let [s_hi, s_lo] = session.to_be_bytes();
        eth_frame(
            destination,
            PEER_MAC,
            0x8863,
            &[0x11, code, s_hi, s_lo, 0, 0],
            0,
        )
    };
    assert_admits(&pppoe_program, &pppoe_frame(LOCAL_MAC, 0x07, 0))?;
    assert_admits(&pppoe_program, &pppoe_frame([0xff; 6], 0x07, 0))?;
    assert_rejects(&pppoe_program, &pppoe_frame(LOCAL_MAC, 0x09, 0))?;
    assert_rejects(&pppoe_program, &pppoe_frame(LOCAL_MAC, 0x07, 1))?;
    assert_rejects(&pppoe_program, &pppoe_frame([2, 0, 0, 0, 0, 3], 0x07, 0))?;

    let glbp_monitor =
        l2_active::first_hop::glbp::GlbpMonitor::new(Some(17), test_limits(1, 16, 4096)?);
    let glbp_program = bounded_program(&Intent::glbp_monitor(local, &glbp_monitor))?;
    let glbp_frame = |version: u8, group: u16, flags_frag: u16| {
        let [f_hi, f_lo] = flags_frag.to_be_bytes();
        let [p_hi, p_lo] = 3222_u16.to_be_bytes();
        let [g_hi, g_lo] = group.to_be_bytes();
        let payload = [
            0x45, 0, 0, 60, 0, 0, f_hi, f_lo, 64, 17, 0, 0, 192, 0, 2, 2, 224, 0, 0, 102, p_hi,
            p_lo, p_hi, p_lo, 0, 40, 0, 0, version, 0, g_hi, g_lo,
        ];
        eth_frame(
            [1, 0, 0x5e, 0, 0, 0x66],
            [2, 0, 0, 0, 0, 9],
            0x0800,
            &payload,
            74,
        )
    };
    assert_admits(&glbp_program, &glbp_frame(1, 17, 0))?;
    assert_rejects(&glbp_program, &glbp_frame(1, 18, 0))?;
    assert_rejects(&glbp_program, &glbp_frame(2, 17, 0))?;
    assert_rejects(&glbp_program, &glbp_frame(1, 17, 0x2000))?;
    Ok(())
}

#[test]
fn dhcp_load_filter_and_memberships_admit_virtual_client_unicast_replies() -> TestResult {
    let limits = test_limits(1, 64, 65_536)?;
    let seed = NonZeroU32::new(0x1122_3344).ok_or("zero seed")?;
    let dhcp_offer = |destination: [u8; 6]| {
        let payload = [
            0x45, 0, 0, 46, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0, 67, 0, 68,
        ];
        eth_frame(destination, [2, 0, 0, 9, 0, 1], 0x0800, &payload, 60)
    };
    for local_bytes in [LOCAL_MAC, [0, 0x11, 0x22, 0x33, 0x44, 0x55]] {
        let probe =
            l2_active::dhcp::DhcpDiscoverLoadProbe::new(mac(local_bytes)?, seed, 16, limits)?;
        let intent = Intent::dhcp_discover_load(&probe, ack()?)?;
        assert_eq!(intent.membership(), crate::intent::MembershipPlan::Unicast);
        assert_eq!(intent.unicast_memberships().len(), 16);
        let program = bounded_program(&intent)?;
        assert_admits(&program, &dhcp_offer([0xff; 6]))?;
        assert_admits(&program, &dhcp_offer(local_bytes))?;
        for client in probe.clients() {
            assert_admits(&program, &dhcp_offer(client.source_mac().bytes()))?;
        }
        // Unrelated same-prefix host outside the 16 generated virtual clients must be rejected
        let mut outsider = probe
            .clients()
            .first()
            .ok_or("missing virtual client")?
            .source_mac()
            .bytes();
        if let Some(last) = outsider.last_mut() {
            *last = last.wrapping_add(40);
        }
        assert_rejects(&program, &dhcp_offer(outsider))?;
    }
    Ok(())
}

#[test]
fn vrrp_v6_filter_rules() -> TestResult {
    use std::num::{NonZeroU8, NonZeroU16};

    let limits = test_limits(1, 32, 65_536)?;
    let local = mac(LOCAL_MAC)?;
    let vrrp6 = l2_active::first_hop::vrrp::VrrpV3Probe::ipv6(
        "fe80::1".parse()?,
        NonZeroU8::new(42).ok_or("zero")?,
        110,
        NonZeroU16::new(100).ok_or("zero")?,
        &["2001:db8::1".parse()?],
        NonZeroU8::new(2).ok_or("zero")?,
        Duration::from_millis(100),
        limits,
    )?;
    let program = bounded_program(&Intent::vrrp_v3(&vrrp6, local, ack()?)?)?;
    assert_admits(&program, vrrp6.frame())?;
    assert_rejects(&program, &replaced_byte(vrrp6.frame(), 21, 254)?)?;
    assert_rejects(&program, &replaced_byte(vrrp6.frame(), 54, 0x21)?)?;
    assert_rejects(&program, &replaced_byte(vrrp6.frame(), 55, 43)?)?;
    assert_rejects(&program, &toggled_byte(vrrp6.frame(), 5)?)?;
    assert_rejects(&program, &toggled_byte(vrrp6.frame(), 53)?)?;
    Ok(())
}

#[test]
fn link_control_filters() -> TestResult {
    use std::num::NonZeroU8;

    let limits = test_limits(1, 32, 65_536)?;
    let (local, peer) = (mac(LOCAL_MAC)?, mac(PEER_MAC)?);
    let two = NonZeroU8::new(2).ok_or("zero")?;

    let state =
        l2_active::lacp::LacpState::new(true, true, true, false, false, false, false, false);
    let lacp = l2_active::lacp::LacpProbe::new(
        local,
        l2_active::lacp::LacpParticipant::new(0x8000, local, 7, 0x8000, 1, state)?,
        l2_active::lacp::LacpParticipant::new(0x7000, peer, 8, 0x7000, 2, state)?,
        9,
        two,
        Duration::from_millis(100),
        limits,
    )?;
    let lacp_program = bounded_program(&Intent::lacp(&lacp, ack()?)?)?;
    assert_admits(&lacp_program, lacp.frame())?;
    assert_rejects(&lacp_program, &toggled_byte(lacp.frame(), 5)?)?;
    assert_rejects(&lacp_program, &replaced_byte(lacp.frame(), 14, 2)?)?;

    let pagp = l2_active::pagp::PagpProbe::new(
        local,
        l2_active::pagp::PagpFlags::new(false, false, true),
        l2_active::pagp::PagpParticipant::new(
            local,
            l2_active::pagp::PagpLearnCapability::SourceBased,
            0x80,
            1,
            1,
            2,
        )?,
        None,
        0,
        two,
        Duration::from_millis(100),
        limits,
    )?;
    let pagp_program = bounded_program(&Intent::pagp(&pagp, ack()?)?)?;
    assert_admits(&pagp_program, pagp.frame())?;
    assert_rejects(&pagp_program, &toggled_byte(pagp.frame(), 21)?)?;
    assert_rejects(
        &pagp_program,
        &replaced_slice(pagp.frame(), 12, &1501_u16.to_be_bytes())?,
    )?;

    let udld = l2_active::udld::UdldProbe::new(
        local,
        l2_active::udld::UdldOpcode::Probe,
        l2_active::udld::UdldFlags::new(true, false),
        l2_active::udld::UdldIdentity::new(b"DEV", b"Gi0/1")?,
        b"S1",
        None,
        NonZeroU8::new(7).ok_or("zero")?,
        None,
        NonZeroU32::new(1).ok_or("zero")?,
        two,
        Duration::from_millis(100),
        limits,
    )?;
    let udld_program = bounded_program(&Intent::udld(&udld, ack()?)?)?;
    let udld_frame = udld.frames().first().ok_or("missing UDLD frame")?;
    assert_admits(&udld_program, udld_frame)?;
    assert_rejects(&udld_program, pagp.frame())?;
    assert_rejects(&udld_program, &toggled_byte(udld_frame, 5)?)?;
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
fn vxlan_mobility_filter() -> TestResult {
    let limits = test_limits(1, 32, 65_536)?;
    let (local, peer, second) = (mac(LOCAL_MAC)?, mac(PEER_MAC)?, mac([2, 0, 0, 0, 0, 3])?);
    let (canary_a, key) = test_canary_and_key()?;
    let canary_b = l2_canary::Canary::new(canary_a.identity(), 2, fresh_nonce(2))?;

    let src_a = l2_active::vxlan::VxlanEndpoint::new(local, Ipv4Addr::new(192, 0, 2, 10))?;
    let src_b = l2_active::vxlan::VxlanEndpoint::new(second, Ipv4Addr::new(192, 0, 2, 11))?;
    let remote = l2_active::vxlan::VxlanEndpoint::new(peer, Ipv4Addr::new(192, 0, 2, 20))?;
    let (in_local, in_remote) = (mac([2, 0, 0, 0, 1, 1])?, mac([2, 0, 0, 0, 1, 2])?);
    let mob = l2_active::vxlan::VxlanProbe::new_mobility(
        &[
            l2_active::vxlan::VxlanCanaryStep::new(src_a, canary_a),
            l2_active::vxlan::VxlanCanaryStep::new(src_b, canary_b),
        ],
        remote,
        7000,
        in_local,
        in_remote,
        &key,
        Duration::from_millis(20),
        limits,
    )?;
    let program = bounded_program(&Intent::vxlan(&mob, ack()?)?)?;
    for dst in [src_a, src_b] {
        let reply = l2_active::vxlan::VxlanProbe::new_single(
            remote, dst, 7000, in_remote, in_local, &canary_a, &key, limits,
        )?;
        assert_admits(&program, reply.frame())?;
        assert_rejects(
            &program,
            &replaced_slice(reply.frame(), 0, &[0x01, 0, 0x5e, 0, 0, 1])?,
        )?;
    }
    let wrong_ip = l2_active::vxlan::VxlanProbe::new_single(
        remote,
        l2_active::vxlan::VxlanEndpoint::new(second, Ipv4Addr::new(192, 0, 2, 99))?,
        7000,
        in_remote,
        in_local,
        &canary_a,
        &key,
        limits,
    )?;
    assert_rejects(&program, wrong_ip.frame())
}

#[test]
fn extended_protocol_filters() -> TestResult {
    let limits = test_limits(1, 32, 65_536)?;
    let (local, peer) = (mac(LOCAL_MAC)?, mac(PEER_MAC)?);

    // VTP database response filter handles every domain-length remainder mod 4 (0, 1, 2, 3)
    for domain in [b"ABCD".as_slice(), b"A", b"AB", b"ABC"] {
        let req = VtpDatabaseRequestProbe::from_fields(
            local,
            peer,
            VtpVersion::One,
            domain,
            1,
            1,
            limits,
        )?;
        let program = bounded_program(&Intent::vtp_database_request(&req, ack()?)?)?;
        let mut frame = eth_frame(
            [1, 0, 0x0c, 0xcc, 0xcc, 0xcc],
            PEER_MAC,
            46,
            &[0xaa, 0xaa, 0x03, 0, 0, 0x0c, 0x20, 0x03, 1, 1, 0],
            64,
        );
        *frame.get_mut(25).ok_or("dlen")? = u8::try_from(domain.len())?;
        frame
            .get_mut(26..26 + domain.len())
            .ok_or("domain")?
            .copy_from_slice(domain);
        assert_admits(&program, &frame)?;
        assert_rejects(&program, &replaced_byte(&frame, 23, 3)?)?;
        assert_rejects(&program, &toggled_byte(&frame, 26 + domain.len() - 1)?)?;
    }

    let glbp_any = l2_active::first_hop::glbp::GlbpMonitor::new(None, limits);
    let glbp_prog = bounded_program(&Intent::glbp_monitor(local, &glbp_any))?;
    let glbp_pkt = eth_frame(
        [1, 0, 0x5e, 0, 0, 0x66],
        PEER_MAC,
        0x0800,
        &[
            0x45, 0, 0, 40, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 2, 224, 0, 0, 102, 0x0c, 0x96,
            0x0c, 0x96, 0, 20, 0, 0, 1, 0, 0, 99,
        ],
        60,
    );
    assert_admits(&glbp_prog, &glbp_pkt)?;

    let eapol_mon = EapolKeyMonitor::new(
        local,
        peer,
        EapolKeyRelayDirection::SupplicantToAuthenticator,
        limits,
    )?;
    let eapol_prog = bounded_program(&Intent::eapol_key_monitor(
        mac([2, 0, 0, 0, 0, 9])?,
        &eapol_mon,
    ))?;
    let pae_frame = eth_frame(
        PAE_GROUP_MAC,
        PEER_MAC,
        0x888e,
        &eapol_key_payload(false)?,
        0,
    );
    assert_admits(&eapol_prog, &pae_frame)?;
    assert_rejects(&eapol_prog, pae_frame.get(..112).ok_or("short")?)?;

    let ra_guard = l2_active::router::RaGuardAssessment::new(
        local,
        "fe80::1".parse()?,
        "2001:db8::".parse()?,
        64,
        Duration::from_secs(30),
        Duration::from_secs(60),
        Duration::from_secs(30),
        limits,
    )?;
    let ra_prog = bounded_program(&Intent::ra_guard(&ra_guard, ack()?)?)?;
    assert_rejects(&ra_prog, &glbp_pkt)
}
