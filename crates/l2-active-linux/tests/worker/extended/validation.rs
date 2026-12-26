use std::{
    net::Ipv4Addr,
    num::{NonZeroU8, NonZeroU32},
    time::{Duration, Instant},
};

use l2_active::discovery::{
    CdpProfile, CdpRefreshProbe, DcbxApplication, DcbxApplicationSelector, DcbxEts, DcbxPfc,
    DcbxProbe, DcbxProfile, DcbxTsa, LldpMedApplication, LldpMedProbe, LldpMedProfile,
};
use l2_core::MacAddress;

use super::round_trip::assert_round_trip;
use crate::{
    client::write_open_kind,
    intent::Intent,
    test_fixtures::{TestResult, ack, canary_context, eapol_key, fresh_nonce, limits, mac},
    wire::{Reader, Writer},
};

#[test]
fn extended_worker_rejects_missing_ack_mismatched_vxlan_mac_and_bad_glbp_group() -> TestResult {
    let (source, lim) = (mac(1)?, limits(2)?);
    let deadline =
        crate::deadline::encode_deadline(Instant::now() + Duration::from_secs(1), lim.timeout())?;

    let mut no_ack = Writer::new(0);
    no_ack.u8(0);
    let bytes = no_ack.finish();
    let mut reader = Reader::new(bytes.get(1..).ok_or("prefix")?);
    let err = super::super::decode_open_intent(&mut reader, 60, 0, source)
        .err()
        .ok_or("expected missing ack rejection")?;
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

    let mut bad_glbp = Writer::new(0);
    bad_glbp.bool(true);
    bad_glbp.u16(1024);
    bad_glbp.u32(1000);
    bad_glbp.u32(16);
    bad_glbp.u64(4096);
    bad_glbp.u64(deadline);
    let bytes = bad_glbp.finish();
    let mut reader = Reader::new(bytes.get(1..).ok_or("prefix")?);
    assert!(super::super::decode_open_intent(&mut reader, 55, 0, source).is_err());

    let (_, canary, key) = canary_context(1, fresh_nonce(5))?;
    let vxlan = l2_active::vxlan::VxlanProbe::new_single(
        l2_active::vxlan::VxlanEndpoint::new(source, Ipv4Addr::new(192, 0, 2, 10))?,
        l2_active::vxlan::VxlanEndpoint::new(mac(2)?, Ipv4Addr::new(192, 0, 2, 20))?,
        42,
        MacAddress::new([2, 0, 0, 1, 0, 1])?,
        MacAddress::new([2, 0, 0, 1, 0, 2])?,
        &canary,
        &key,
        lim,
    )?;
    let intent = Intent::vxlan(&vxlan, ack()?)?;
    let mut writer = Writer::new(0);
    write_open_kind(&mut writer, intent.kind())?;
    writer.u32(u32::try_from(lim.timeout().as_millis())?);
    writer.u32(lim.max_received_packets());
    writer.u64(lim.max_received_bytes());
    writer.u64(deadline);
    let bytes = writer.finish();
    let mut reader = Reader::new(bytes.get(1..).ok_or("prefix")?);
    assert!(super::super::decode_open_intent(&mut reader, 44, 0, mac(9)?).is_err());
    Ok(())
}

#[test]
fn worker_discovery_dhcpv6() -> TestResult {
    use l2_active::dhcpv6::{Dhcpv6ClientTransaction, Dhcpv6ServerMessage, Dhcpv6ShieldAssessment};

    let (source, peer, consent) = (mac(1)?, mac(2)?, ack()?);
    let lim = limits(12)?;

    let reply = Dhcpv6ShieldAssessment::new(
        Dhcpv6ServerMessage::Reply,
        Dhcpv6ClientTransaction::new([4, 5, 6], &[0, 3, 0, 1, 2, 0, 0, 0, 0, 2], 9)?,
        source,
        "fe80::10".parse()?,
        &[0, 3, 0, 1, 2, 0, 0, 0, 0, 1],
        peer,
        "fe80::20".parse()?,
        "2001:db8::20".parse()?,
        Duration::from_secs(60),
        Duration::from_secs(120),
        lim,
    )?;
    assert_round_trip(39, &Intent::dhcpv6_shield(&reply, consent)?, source, lim, 1)?;

    let cdp = CdpRefreshProbe::new(
        source,
        CdpProfile::new(b"sw", b"Eth0")?.with_hold_seconds(3),
        2,
        lim,
    )?;
    let med = LldpMedProbe::new(
        source,
        LldpMedProfile::new(b"Eth0", 4, LldpMedApplication::Voice, true, 37, 5, 46)?,
        2,
        lim,
    )?;
    let dcbx = DcbxProbe::new(
        source,
        DcbxProfile::new(
            b"Eth0",
            4,
            DcbxEts::new(
                false,
                true,
                8,
                [0; 8],
                [100, 0, 0, 0, 0, 0, 0, 0],
                [DcbxTsa::Strict; 8],
            )?,
            DcbxPfc::new(false, false, 8, 0)?,
            vec![
                DcbxApplication::new(3, DcbxApplicationSelector::UdpOrDccp, 4791)?,
                DcbxApplication::new(4, DcbxApplicationSelector::AnyTransportPort, 860)?,
            ],
        )?,
        2,
        lim,
    )?;
    assert_round_trip(50, &Intent::cdp_refresh(&cdp, consent)?, source, lim, 2)?;
    assert_round_trip(51, &Intent::lldp_med(&med, consent)?, source, lim, 2)?;
    assert_round_trip(52, &Intent::dcbx(&dcbx, consent)?, source, lim, 2)?;
    Ok(())
}

#[test]
fn worker_hsrp_variants() -> TestResult {
    use l2_active::first_hop::hsrp::{
        HsrpAdvertisementProbe, HsrpAdvertisementProfile, HsrpOpcode, HsrpState,
    };

    let (source, consent, lim) = (mac(1)?, ack()?, limits(12)?);
    let two = NonZeroU8::new(2).ok_or("zero")?;
    for (opcode, state) in [
        (HsrpOpcode::Coup, HsrpState::Speak),
        (HsrpOpcode::Resign, HsrpState::Active),
        (HsrpOpcode::Hello, HsrpState::Standby),
        (HsrpOpcode::Hello, HsrpState::Active),
    ] {
        let profile = HsrpAdvertisementProfile::new(
            Ipv4Addr::new(192, 0, 2, 1),
            7,
            1,
            3,
            120,
            opcode,
            state,
            *b"audit\0\0\0",
        )?;
        let hsrp = HsrpAdvertisementProbe::new(
            source,
            Ipv4Addr::new(192, 0, 2, 10),
            profile,
            two,
            Duration::from_millis(100),
            lim,
        )?;
        assert_round_trip(
            53,
            &Intent::hsrp_advertisement(&hsrp, source, consent)?,
            source,
            lim,
            2,
        )?;
    }
    Ok(())
}

#[test]
fn worker_control_access() -> TestResult {
    use l2_active::{
        dot1x::{EapolKeyMonitor, EapolKeyRelayDirection, EapolKeyRelayProbe},
        first_hop::glbp::{GlbpGatewayState, GlbpMonitor, GlbpProbe, GlbpProfile},
        pagp::{PagpFlags, PagpLearnCapability, PagpParticipant, PagpProbe},
        switching::vtp::{VtpDatabaseRequestProbe, VtpVersion},
        udld::{UdldFlags, UdldIdentity, UdldOpcode, UdldProbe},
    };

    let (source, peer, iface, consent) = (mac(1)?, mac(2)?, mac(9)?, ack()?);
    let lim = limits(12)?;
    let two = NonZeroU8::new(2).ok_or("zero")?;

    let glbp_any = GlbpMonitor::new(None, lim);
    let glbp_active = GlbpProbe::new(
        source,
        Ipv4Addr::new(192, 0, 2, 10),
        GlbpProfile::new(
            17,
            Ipv4Addr::new(192, 0, 2, 1),
            GlbpGatewayState::Active,
            120,
            100,
            300,
            600,
            1_200,
        )?,
        two,
        lim,
    )?;
    let pagp_no_partner = PagpProbe::new(
        source,
        PagpFlags::new(true, true, false),
        PagpParticipant::new(source, PagpLearnCapability::Arbitrary, 0x80, 1, 1, 2)?,
        None,
        0,
        two,
        Duration::from_millis(100),
        lim,
    )?;
    let udld_echo = UdldProbe::new(
        source,
        UdldOpcode::Echo,
        UdldFlags::new(false, true),
        UdldIdentity::new(b"DEV", b"Gi0/1")?,
        b"S1",
        None,
        NonZeroU8::new(7).ok_or("zero")?,
        None,
        NonZeroU32::new(1).ok_or("zero")?,
        two,
        Duration::from_millis(100),
        lim,
    )?;
    let s2a = EapolKeyRelayDirection::SupplicantToAuthenticator;
    let key_mon = EapolKeyMonitor::new(source, peer, s2a, lim)?;
    let key_relay =
        EapolKeyRelayProbe::from_eapol(source, peer, s2a, &eapol_key(2, 9, false)?, lim)?;
    let vtp1 =
        VtpDatabaseRequestProbe::from_fields(source, peer, VtpVersion::One, b"LAB", 1, 1, lim)?;

    for (tag, intent, src) in [
        (55, Intent::glbp_monitor(source, &glbp_any), source),
        (56, Intent::glbp_probe(&glbp_active, consent)?, source),
        (58, Intent::pagp(&pagp_no_partner, consent)?, source),
        (59, Intent::udld(&udld_echo, consent)?, source),
        (61, Intent::eapol_key_monitor(iface, &key_mon), iface),
        (
            62,
            Intent::eapol_key_relay(iface, &key_relay, consent)?,
            iface,
        ),
        (64, Intent::vtp_database_request(&vtp1, consent)?, source),
    ] {
        assert_round_trip(tag, &intent, src, lim, intent.max_sends())?;
    }
    Ok(())
}

fn assert_extended_invalid(source: MacAddress, tag: u8, payload: &[u8]) {
    let mut reader = Reader::new(payload);
    assert_eq!(
        crate::intent::decode_extended_open(tag, &mut reader, source)
            .err()
            .map(|error| error.kind()),
        Some(std::io::ErrorKind::InvalidData),
        "tag {tag} payload {payload:02x?}"
    );
}

#[test]
fn worker_invalid_tags() -> TestResult {
    let source = mac(1)?;
    for tag in [0, 37, 65, 255] {
        assert_extended_invalid(source, tag, &[]);
    }
    for (tag, payload) in [
        (60, [2_u8].as_slice()),
        (39, &[1, 99]),
        (42, &[1, 2, 0, 0, 0, 0, 2, 2]),
        (46, &[1, 2]),
        (51, &[1, 4, b'E', b't', b'h', b'0', 0, 4, 9]),
        (54, &[1, 5]),
        (58, &[1, 0x08]),
        (59, &[1, 3]),
        (59, &[1, 1, 0x04]),
        (61, &[2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 3, 2]),
        (64, &[1, 2, 0, 0, 0, 0, 2, 3]),
    ] {
        assert_extended_invalid(source, tag, payload);
    }

    for bad_count in [0_u8, l2_active::vxlan::VXLAN_MAX_MOBILITY_STEPS + 1] {
        let mut w = Writer::new(0);
        w.u8(1);
        w.bytes(&[2, 0, 0, 0, 0, 2]);
        w.ipv4(Ipv4Addr::new(192, 0, 2, 20));
        w.u32(7000);
        w.bytes(&[2, 0, 0, 0, 1, 1]);
        w.bytes(&[2, 0, 0, 0, 1, 2]);
        w.u64(20);
        w.u8(bad_count);
        assert_extended_invalid(source, 44, w.finish().get(1..).ok_or("prefix")?);
    }
    Ok(())
}

#[test]
fn worker_invalid_nested_enums() -> TestResult {
    let source = mac(1)?;

    let mut bad_alt = Writer::new(0);
    bad_alt.u8(1);
    bad_alt.bytes(&[2, 0, 0, 0, 0, 2]);
    bad_alt.u32(0);
    assert_extended_invalid(source, 47, bad_alt.finish().get(1..).ok_or("prefix")?);

    for (opcode, state) in [(9_u8, 0_u8), (0, 3)] {
        let mut w = Writer::new(0);
        w.u8(1);
        w.bool(false);
        w.ipv4(Ipv4Addr::new(192, 0, 2, 10));
        w.ipv4(Ipv4Addr::new(192, 0, 2, 1));
        w.bytes(&[7, 1, 3, 120, opcode, state]);
        assert_extended_invalid(source, 53, w.finish().get(1..).ok_or("prefix")?);
    }
    // Syntactically valid HSRP states (Initial, Learn, Listen) fail profile transition validation
    for state in [0_u8, 1, 2] {
        let mut w = Writer::new(0);
        w.u8(1);
        w.bool(false);
        w.ipv4(Ipv4Addr::new(192, 0, 2, 10));
        w.ipv4(Ipv4Addr::new(192, 0, 2, 1));
        w.bytes(&[7, 1, 3, 120, 0, state]);
        w.bytes(b"audit\0\0\0");
        let bytes = w.finish();
        let mut reader = Reader::new(bytes.get(1..).ok_or("prefix")?);
        assert_eq!(
            crate::intent::decode_extended_open(53, &mut reader, source)
                .err()
                .map(|error| error.kind()),
            Some(std::io::ErrorKind::InvalidInput)
        );
    }

    let mut bad_glbp = Writer::new(0);
    bad_glbp.u8(1);
    bad_glbp.ipv4(Ipv4Addr::new(192, 0, 2, 10));
    bad_glbp.u16(17);
    bad_glbp.ipv4(Ipv4Addr::new(192, 0, 2, 1));
    bad_glbp.u8(16);
    assert_extended_invalid(source, 56, bad_glbp.finish().get(1..).ok_or("prefix")?);

    let mut bad_pagp = Writer::new(0);
    bad_pagp.bytes(&[1, 0, 2, 0, 0, 0, 0, 1, 3]);
    assert_extended_invalid(source, 58, bad_pagp.finish().get(1..).ok_or("prefix")?);

    let mut bad_tsa = Writer::new(0);
    bad_tsa.u8(1);
    bad_tsa.u8_bytes(b"Eth0")?;
    bad_tsa.u16(4);
    bad_tsa.bytes(&[1, 0, 8]);
    bad_tsa.bytes(&[0; 8]);
    bad_tsa.bytes(&[100, 0, 0, 0, 0, 0, 0, 0]);
    bad_tsa.u8(3);
    assert_extended_invalid(source, 52, bad_tsa.finish().get(1..).ok_or("prefix")?);

    let mut bad_sel = Writer::new(0);
    bad_sel.u8(1);
    bad_sel.u8_bytes(b"Eth0")?;
    bad_sel.u16(4);
    bad_sel.bytes(&[1, 0, 8]);
    bad_sel.bytes(&[0; 8]);
    bad_sel.bytes(&[100, 0, 0, 0, 0, 0, 0, 0]);
    bad_sel.bytes(&[0; 8]);
    bad_sel.bytes(&[0, 0, 8, 0, 1, 3, 5]);
    assert_extended_invalid(source, 52, bad_sel.finish().get(1..).ok_or("prefix")?);
    Ok(())
}
