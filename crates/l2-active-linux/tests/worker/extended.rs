use std::{
    net::{Ipv4Addr, Ipv6Addr},
    num::{NonZeroU8, NonZeroU16, NonZeroU32},
    time::{Duration, Instant},
};

use l2_active::{
    Limits,
    discovery::{
        CdpProfile, CdpRefreshProbe, DcbxApplication, DcbxApplicationSelector, DcbxEts, DcbxPfc,
        DcbxProbe, DcbxProfile, DcbxTsa, LldpMedApplication, LldpMedProbe, LldpMedProfile,
    },
    mka::MkaPostureProbe,
    pppoe::PppoeDiscoveryProbe,
};
use l2_canary::{AgentId, AgentKey, Canary, CanaryIdentity, RunId, SessionKey};
use l2_onpath::MacAddress;

use crate::{
    client::write_open_kind,
    intent::{ExtendedIntentKind, Intent, IntentKind},
    wire::{Reader, Writer},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn mac(last: u8) -> Result<MacAddress, Box<dyn std::error::Error>> {
    Ok(MacAddress::new([2, 0, 0, 0, 0, last])?)
}

fn ack() -> Result<crate::ActiveAssessmentAcknowledgement, Box<dyn std::error::Error>> {
    Ok(crate::ActiveAssessmentAcknowledgement::new(true, true)?)
}

fn limits(secs: u64) -> Result<Limits, Box<dyn std::error::Error>> {
    Ok(Limits::new(Duration::from_secs(secs), 32, 65_536)?)
}

fn canary_context(
    seq: u64,
    nonce: [u8; 16],
) -> Result<(CanaryIdentity, Canary, SessionKey), Box<dyn std::error::Error>> {
    let source_agent = AgentId::new([0x22; 16])?;
    let identity = CanaryIdentity::new(
        RunId::from_recorded([0x11; 16])?,
        source_agent,
        AgentId::new([0x33; 16])?,
    )?;
    let canary = Canary::new(identity, seq, nonce)?;
    let key = SessionKey::derive(&AgentKey::new(source_agent, &[0x55; 32])?, &identity)?;
    Ok((identity, canary, key))
}

fn eapol_key(
    version: u8,
    replay: u64,
    acknowledgement: bool,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut body = vec![0_u8; 95];
    *body.first_mut().ok_or("missing descriptor type")? = 2;
    let info = 2 | (1 << 3) | if acknowledgement { 1 << 7 } else { 1 << 8 };
    body.get_mut(1..3)
        .ok_or("missing key-information field")?
        .copy_from_slice(&u16::to_be_bytes(info));
    body.get_mut(3..5)
        .ok_or("missing key-length field")?
        .copy_from_slice(&16_u16.to_be_bytes());
    body.get_mut(5..13)
        .ok_or("missing replay-counter field")?
        .copy_from_slice(&replay.to_be_bytes());
    body.get_mut(13..45)
        .ok_or("missing nonce field")?
        .fill(0x11);
    let mut output = Vec::with_capacity(99);
    output.extend_from_slice(&[version, 3]);
    output.extend_from_slice(&u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

fn dcbx_profile() -> Result<DcbxProfile, Box<dyn std::error::Error>> {
    Ok(DcbxProfile::new(
        b"Audit0",
        4,
        DcbxEts::new(
            true,
            false,
            8,
            [0, 1, 2, 3, 4, 5, 6, 7],
            [25, 25, 25, 25, 0, 0, 0, 0],
            [
                DcbxTsa::Strict,
                DcbxTsa::EnhancedTransmissionSelection,
                DcbxTsa::CreditBasedShaper,
                DcbxTsa::VendorSpecific,
                DcbxTsa::Strict,
                DcbxTsa::Strict,
                DcbxTsa::Strict,
                DcbxTsa::Strict,
            ],
        )?,
        DcbxPfc::new(true, true, 8, 0x0c)?,
        vec![
            DcbxApplication::new(3, DcbxApplicationSelector::EtherType, 0x8906)?,
            DcbxApplication::new(4, DcbxApplicationSelector::TcpOrSctp, 3260)?,
        ],
    )?)
}

fn assert_round_trip(
    tag: u8,
    intent: &Intent,
    source: MacAddress,
    limits: Limits,
    expected_frames: u8,
) -> Result<Intent, Box<dyn std::error::Error>> {
    let encoded_deadline = crate::deadline::encode_deadline(
        Instant::now() + Duration::from_secs(1),
        limits.timeout(),
    )?;
    let mut writer = Writer::new(0);
    write_open_kind(&mut writer, intent.kind())?;
    writer.u32(u32::try_from(limits.timeout().as_millis())?);
    writer.u32(limits.max_received_packets());
    writer.u64(limits.max_received_bytes());
    writer.u64(encoded_deadline);
    let bytes = writer.finish();
    let mut reader = Reader::new(bytes.get(1..).ok_or("missing test prefix")?);
    let (reconstructed, _) = super::decode_open_intent(&mut reader, tag, 0, source)?;
    reader.finish()?;
    assert_eq!(reconstructed.tag(), tag);
    assert_eq!(reconstructed.max_sends(), expected_frames);
    for attempt in 0..intent.max_sends() {
        assert_eq!(
            reconstructed.expected_frame(attempt),
            intent.expected_frame(attempt)
        );
    }
    Ok(reconstructed)
}

#[test]
fn access_and_switching_extended_intents_round_trip() -> TestResult {
    use l2_active::dot1x::{EapolKeyMonitor, EapolKeyRelayDirection, EapolKeyRelayProbe};
    use l2_active::switching::vtp::{VtpDatabaseRequestProbe, VtpVersion};

    let lim = limits(2)?;
    let (source, peer, iface) = (mac(1)?, mac(2)?, mac(9)?);
    let consent = ack()?;
    let pppoe = PppoeDiscoveryProbe::new(source, b"audit-service", [0x5a; 16], None, lim)?;
    let mka = MkaPostureProbe::new(source, lim)?;
    let dir = EapolKeyRelayDirection::AuthenticatorToSupplicant;
    let key_mon = EapolKeyMonitor::new(source, peer, dir, lim)?;
    let key_relay =
        EapolKeyRelayProbe::from_eapol(source, peer, dir, &eapol_key(2, 7, true)?, lim)?;
    let vtp = VtpDatabaseRequestProbe::from_fields(
        source,
        peer,
        VtpVersion::Two,
        b"PRIVATE-DOMAIN",
        0x0102_0304,
        1,
        lim,
    )?;
    let load = l2_active::stp::StpLoadProbe::new(
        source,
        l2_active::stp::StpLoadKind::TopologyChange,
        5,
        lim,
    )?;
    let alt = l2_active::stp::StpAlternateProbe::new(
        source,
        peer,
        NonZeroU32::new(20_000).ok_or("zero cost")?,
        NonZeroU16::new(7).ok_or("zero port")?,
        lim,
    )?;
    let mstp = l2_active::stp::MstpProbe::new(
        source,
        peer,
        mac(3)?,
        b"AUDIT-REGION",
        9,
        [0x5a; 16],
        19,
        7,
        NonZeroU16::new(4).ok_or("zero port")?,
        NonZeroU8::new(20).ok_or("zero hops")?,
        NonZeroU8::new(3).ok_or("zero sends")?,
        lim,
    )?;
    let pvst = l2_active::stp::PvstProbe::new(source, peer, &[10, 20, 30], lim)?;

    for (tag, intent, src) in [
        (63, Intent::pppoe_discovery(&pppoe)?, source),
        (60, Intent::mka_posture(&mka, consent)?, source),
        (61, Intent::eapol_key_monitor(iface, &key_mon), iface),
        (
            62,
            Intent::eapol_key_relay(iface, &key_relay, consent)?,
            iface,
        ),
        (64, Intent::vtp_database_request(&vtp, consent)?, source),
        (46, Intent::stp_load(&load, consent)?, source),
        (47, Intent::stp_alternate(&alt, consent)?, source),
        (48, Intent::mstp(&mstp, consent)?, source),
        (49, Intent::pvst(&pvst, consent)?, source),
    ] {
        assert_round_trip(tag, &intent, src, lim, intent.max_sends())?;
    }
    Ok(())
}

fn assert_discovery_round_trips(
    source: MacAddress,
    lim: Limits,
    consent: crate::ActiveAssessmentAcknowledgement,
) -> TestResult {
    let cdp = CdpRefreshProbe::new(
        source,
        CdpProfile::new(b"audit-switch", b"Ethernet0")?
            .with_version(1)?
            .with_hold_seconds(3)
            .with_capabilities(0x11)
            .with_address(Ipv4Addr::new(192, 0, 2, 10))
            .with_software(b"L2Solver")?
            .with_platform(b"audit")?,
        2,
        lim,
    )?;
    let med = LldpMedProbe::new(
        source,
        LldpMedProfile::new(
            b"Audit0",
            4,
            LldpMedApplication::VoiceSignaling,
            true,
            37,
            5,
            46,
        )?,
        2,
        lim,
    )?;
    let dcbx = DcbxProbe::new(source, dcbx_profile()?, 2, lim)?;

    for (tag, intent) in [
        (50, Intent::cdp_refresh(&cdp, consent)?),
        (51, Intent::lldp_med(&med, consent)?),
        (52, Intent::dcbx(&dcbx, consent)?),
    ] {
        assert_round_trip(tag, &intent, source, lim, intent.max_sends())?;
    }
    Ok(())
}

fn assert_link_control_round_trips(
    source: MacAddress,
    peer: MacAddress,
    lim: Limits,
    consent: crate::ActiveAssessmentAcknowledgement,
) -> TestResult {
    let state =
        l2_active::lacp::LacpState::new(true, true, true, false, false, false, false, false);
    let lacp = l2_active::lacp::LacpProbe::new(
        source,
        l2_active::lacp::LacpParticipant::new(0x8000, source, 7, 0x8000, 1, state)?,
        l2_active::lacp::LacpParticipant::new(0x7000, peer, 8, 0x7000, 2, state)?,
        9,
        NonZeroU8::new(2).ok_or("zero sends")?,
        Duration::from_millis(100),
        lim,
    )?;
    let pagp = l2_active::pagp::PagpProbe::new(
        source,
        l2_active::pagp::PagpFlags::new(false, false, true),
        l2_active::pagp::PagpParticipant::new(
            source,
            l2_active::pagp::PagpLearnCapability::SourceBased,
            0x80,
            1,
            0x1122_3344,
            101,
        )?,
        Some(l2_active::pagp::PagpParticipant::new(
            peer,
            l2_active::pagp::PagpLearnCapability::Arbitrary,
            0x70,
            2,
            0x5566_7788,
            102,
        )?),
        1,
        NonZeroU8::new(2).ok_or("zero sends")?,
        Duration::from_millis(100),
        lim,
    )?;
    let udld = l2_active::udld::UdldProbe::new(
        source,
        l2_active::udld::UdldOpcode::Probe,
        l2_active::udld::UdldFlags::new(true, false),
        l2_active::udld::UdldIdentity::new(b"LOCAL-DEVICE", b"Gi0/1")?,
        b"S1",
        Some(l2_active::udld::UdldIdentity::new(
            b"PEER-DEVICE",
            b"Gi0/2",
        )?),
        NonZeroU8::new(7).ok_or("zero message interval")?,
        Some(NonZeroU8::new(5).ok_or("zero timeout")?),
        NonZeroU32::new(11).ok_or("zero sequence")?,
        NonZeroU8::new(3).ok_or("zero sends")?,
        Duration::from_millis(100),
        lim,
    )?;

    for (tag, intent) in [
        (57, Intent::lacp(&lacp, consent)?),
        (58, Intent::pagp(&pagp, consent)?),
        (59, Intent::udld(&udld, consent)?),
    ] {
        assert_round_trip(tag, &intent, source, lim, intent.max_sends())?;
    }
    Ok(())
}

#[test]
fn discovery_and_link_control_extended_intents_round_trip() -> TestResult {
    let lim = limits(12)?;
    let (source, peer, consent) = (mac(1)?, mac(2)?, ack()?);
    assert_discovery_round_trips(source, lim, consent)?;
    assert_link_control_round_trips(source, peer, lim, consent)?;
    Ok(())
}

fn assert_hsrp_and_glbp_round_trips(
    source_mac: MacAddress,
    two: NonZeroU8,
    lim: Limits,
    consent: crate::ActiveAssessmentAcknowledgement,
) -> TestResult {
    use l2_active::first_hop::{
        glbp::{GlbpGatewayState, GlbpMonitor, GlbpProbe, GlbpProfile},
        hsrp::{HsrpAdvertisementProbe, HsrpAdvertisementProfile, HsrpOpcode, HsrpState},
    };

    let hsrp_profile = HsrpAdvertisementProfile::new(
        Ipv4Addr::new(192, 0, 2, 1),
        7,
        1,
        3,
        120,
        HsrpOpcode::Hello,
        HsrpState::Speak,
        *b"audit\0\0\0",
    )?;
    let hsrp = HsrpAdvertisementProbe::new(
        source_mac,
        Ipv4Addr::new(192, 0, 2, 10),
        hsrp_profile,
        two,
        Duration::from_millis(100),
        lim,
    )?;
    let hsrp_virtual = HsrpAdvertisementProbe::new(
        MacAddress::new([0, 0, 0x0c, 0x07, 0xac, 7])?,
        Ipv4Addr::new(192, 0, 2, 10),
        hsrp_profile,
        two,
        Duration::from_millis(100),
        lim,
    )?;
    let glbp = GlbpProbe::new(
        source_mac,
        Ipv4Addr::new(192, 0, 2, 10),
        GlbpProfile::new(
            17,
            Ipv4Addr::new(192, 0, 2, 1),
            GlbpGatewayState::Speak,
            120,
            100,
            300,
            600,
            1_200,
        )?,
        two,
        lim,
    )?;
    let monitor = GlbpMonitor::new(Some(17), lim);

    for (tag, intent, expected) in [
        (
            53,
            Intent::hsrp_advertisement(&hsrp, source_mac, consent)?,
            2,
        ),
        (
            53,
            Intent::hsrp_advertisement(&hsrp_virtual, source_mac, consent)?,
            2,
        ),
        (55, Intent::glbp_monitor(source_mac, &monitor), 1),
        (56, Intent::glbp_probe(&glbp, consent)?, 2),
    ] {
        assert_round_trip(tag, &intent, source_mac, lim, expected)?;
    }
    Ok(())
}

fn assert_vrrp_round_trips(
    source_mac: MacAddress,
    two: NonZeroU8,
    lim: Limits,
    consent: crate::ActiveAssessmentAcknowledgement,
) -> TestResult {
    use l2_active::first_hop::vrrp::VrrpV3Probe;

    let vrrp4 = VrrpV3Probe::ipv4(
        Ipv4Addr::new(192, 0, 2, 10),
        NonZeroU8::new(11).ok_or("zero VRID")?,
        110,
        NonZeroU16::new(100).ok_or("zero interval")?,
        &[Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)],
        two,
        Duration::from_millis(100),
        lim,
    )?;
    let vrrp6 = VrrpV3Probe::ipv6(
        "fe80::10".parse::<Ipv6Addr>()?,
        NonZeroU8::new(12).ok_or("zero VRID")?,
        111,
        NonZeroU16::new(100).ok_or("zero interval")?,
        &["2001:db8::1".parse()?, "2001:db8::2".parse()?],
        two,
        Duration::from_millis(100),
        lim,
    )?;

    for intent in [
        Intent::vrrp_v3(&vrrp4, source_mac, consent)?,
        Intent::vrrp_v3(&vrrp6, source_mac, consent)?,
    ] {
        assert_round_trip(54, &intent, source_mac, lim, 2)?;
    }
    Ok(())
}

#[test]
fn first_hop_extended_intents_round_trip() -> TestResult {
    let (lim, source_mac, consent) = (limits(2)?, mac(1)?, ack()?);
    let two = NonZeroU8::new(2).ok_or("zero sends")?;
    assert_hsrp_and_glbp_round_trips(source_mac, two, lim, consent)?;
    assert_vrrp_round_trips(source_mac, two, lim, consent)?;
    Ok(())
}

fn assert_state_assessments_round_trip(
    source: MacAddress,
    peer: MacAddress,
    owner: MacAddress,
    lim: Limits,
    consent: crate::ActiveAssessmentAcknowledgement,
) -> TestResult {
    let guard = l2_active::router::RaGuardAssessment::new(
        source,
        "fe80::10".parse()?,
        "2001:db8:100::".parse()?,
        64,
        Duration::from_secs(30),
        Duration::from_secs(60),
        Duration::from_secs(30),
        lim,
    )?;
    let shield = l2_active::dhcpv6::Dhcpv6ShieldAssessment::new(
        l2_active::dhcpv6::Dhcpv6ServerMessage::Advertise,
        l2_active::dhcpv6::Dhcpv6ClientTransaction::new(
            [1, 2, 3],
            &[0, 3, 0, 1, 2, 0, 0, 0, 0, 2],
            0x1020_3040,
        )?,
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
    let neighbor = l2_active::NeighborOverrideAssessment::new(
        peer,
        "2001:db8::20".parse()?,
        64,
        "2001:db8::30".parse()?,
        source,
        owner,
        lim,
    )?;
    let tagged = l2_active::dot1q::TaggedArpAssessment::new(
        source,
        owner,
        peer,
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 20),
        37,
        lim,
    )?;

    for (tag, intent, expected) in [
        (38, Intent::ra_guard(&guard, consent)?, 3),
        (39, Intent::dhcpv6_shield(&shield, consent)?, 1),
        (40, Intent::neighbor_override(&neighbor, consent)?, 2),
        (41, Intent::tagged_arp(&tagged, consent)?, 2),
    ] {
        assert_round_trip(tag, &intent, source, lim, expected)?;
    }
    Ok(())
}

fn assert_qinq_and_isl_round_trip(
    source: MacAddress,
    peer: MacAddress,
    lim: Limits,
    consent: crate::ActiveAssessmentAcknowledgement,
) -> TestResult {
    let (identity, canary_a, key) = canary_context(7, [0x44; 16])?;
    let stack = l2_active::dot1q::QinQStack::new(
        l2_active::dot1q::QinQTag::new(l2_active::dot1q::QinQTpid::Service, 100, 5, true)?,
        l2_active::dot1q::QinQTag::new(l2_active::dot1q::QinQTpid::Customer, 37, 3, false)?,
    );
    let qinq_probe = l2_active::dot1q::ProviderQinQProbe::new(
        source,
        peer.bytes(),
        stack,
        &canary_a,
        &key,
        lim,
    )?;
    let qinq_mon = l2_active::dot1q::ProviderQinQMonitor::new(peer, &canary_a, stack, lim);
    let isl = l2_active::isl::IslCanaryProbe::new(
        source,
        peer,
        37,
        2,
        NonZeroU16::new(9).ok_or("zero port")?,
        &canary_a,
        &key,
        lim,
    )?;

    assert_round_trip(
        42,
        &Intent::provider_qinq_probe(&qinq_probe, consent)?,
        source,
        lim,
        1,
    )?;
    assert_round_trip(45, &Intent::isl_canary(&isl, consent)?, source, lim, 1)?;
    let qinq_rebuilt =
        assert_round_trip(43, &Intent::provider_qinq_monitor(&qinq_mon), peer, lim, 1)?;
    assert!(matches!(
        qinq_rebuilt.kind(),
        IntentKind::Extended(ExtendedIntentKind::ProviderQinQMonitor {
            stack: rebuilt_stack,
            canary_identity,
            sequence: 7,
            nonce,
        }) if *rebuilt_stack == stack && *canary_identity == identity && *nonce == [0x44; 16]
    ));
    Ok(())
}

fn assert_vxlan_round_trip(
    source: MacAddress,
    peer: MacAddress,
    owner: MacAddress,
    lim: Limits,
    consent: crate::ActiveAssessmentAcknowledgement,
) -> TestResult {
    let (identity, canary_a, key) = canary_context(7, [0x44; 16])?;
    let canary_b = Canary::new(identity, 8, [0x45; 16])?;
    let src_ep = l2_active::vxlan::VxlanEndpoint::new(source, Ipv4Addr::new(192, 0, 2, 10))?;
    let src_b = l2_active::vxlan::VxlanEndpoint::new(owner, Ipv4Addr::new(192, 0, 2, 11))?;
    let dst_ep = l2_active::vxlan::VxlanEndpoint::new(peer, Ipv4Addr::new(192, 0, 2, 20))?;
    let (in_src, in_dst) = (
        MacAddress::new([2, 0, 0, 0, 1, 1])?,
        MacAddress::new([2, 0, 0, 0, 1, 2])?,
    );
    let vxlan_single = l2_active::vxlan::VxlanProbe::new_single(
        src_ep, dst_ep, 7000, in_src, in_dst, &canary_a, &key, lim,
    )?;
    let vxlan_mob = l2_active::vxlan::VxlanProbe::new_mobility(
        &[
            l2_active::vxlan::VxlanCanaryStep::new(src_ep, canary_a),
            l2_active::vxlan::VxlanCanaryStep::new(src_b, canary_b),
        ],
        dst_ep,
        7000,
        in_src,
        in_dst,
        &key,
        Duration::from_millis(20),
        lim,
    )?;

    assert_round_trip(44, &Intent::vxlan(&vxlan_single, consent)?, source, lim, 1)?;
    let reconstructed =
        assert_round_trip(44, &Intent::vxlan(&vxlan_mob, consent)?, source, lim, 2)?;
    assert_eq!(reconstructed.minimum_send_interval(), vxlan_mob.interval());
    Ok(())
}

#[test]
fn state_and_encapsulation_extended_intents_round_trip() -> TestResult {
    let (lim, source, peer, owner, consent) = (limits(2)?, mac(1)?, mac(2)?, mac(3)?, ack()?);
    assert_state_assessments_round_trip(source, peer, owner, lim, consent)?;
    assert_qinq_and_isl_round_trip(source, peer, lim, consent)?;
    assert_vxlan_round_trip(source, peer, owner, lim, consent)?;
    Ok(())
}

#[test]
fn extended_worker_rejects_missing_ack_mismatched_vxlan_mac_and_bad_glbp_group() -> TestResult {
    let (source, lim) = (mac(1)?, limits(2)?);
    let deadline =
        crate::deadline::encode_deadline(Instant::now() + Duration::from_secs(1), lim.timeout())?;

    let mut no_ack = Writer::new(0);
    no_ack.u8(0);
    let bytes = no_ack.finish();
    let mut reader = Reader::new(bytes.get(1..).ok_or("prefix")?);
    let err = super::decode_open_intent(&mut reader, 60, 0, source)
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
    assert!(super::decode_open_intent(&mut reader, 55, 0, source).is_err());

    let (_, canary, key) = canary_context(1, [5; 16])?;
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
    assert!(super::decode_open_intent(&mut reader, 44, 0, mac(9)?).is_err());
    Ok(())
}

#[test]
fn extended_worker_round_trips_secondary_discovery_and_dhcpv6_variants() -> TestResult {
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
fn extended_worker_round_trips_all_hsrp_opcodes_and_states() -> TestResult {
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
fn extended_worker_round_trips_secondary_control_and_access_variants() -> TestResult {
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
fn extended_worker_rejects_unknown_tags_and_invalid_discriminants() -> TestResult {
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
fn extended_worker_rejects_invalid_nested_enums_and_zero_fields() -> TestResult {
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
