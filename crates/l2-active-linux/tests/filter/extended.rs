use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

use l2_active::{
    dot1q::{ProviderQinQProbe, QinQStack, QinQTag, QinQTpid},
    dot1x::{
        Dot1xRelayProbe, EapolKeyMonitor, EapolKeyRelayDirection, EapolKeyRelayProbe,
        RelayDestination,
    },
    switching::vtp::{
        VtpAddVlanTransactionProbe, VtpDatabaseRequestProbe, VtpEthernetVlan, VtpVersion,
    },
};
use rscap::{
    Interface,
    linux::{addr::L2Protocol, l2::L2Socket},
};

use super::{
    LOCAL_MAC, PAE_GROUP_MAC, PEER_MAC, TestResult, ack, assert_admits, assert_rejects,
    bounded_program, eapol_key_payload, eth_frame, filter, intents, mac, provider_qinq_program,
    qinq_canary_frame, replaced_byte, replaced_slice, test_canary_and_key, test_limits,
    toggled_byte,
};
use crate::{
    child_mode,
    intent::{Intent, ListenKind},
};

const PARENT_TEST: &str =
    "filter::tests::extended::fixed_filters_accept_scoped_candidates_and_reject_unrelated_payloads";

#[test]
fn fixed_filters_accept_scoped_candidates_and_reject_unrelated_payloads() -> TestResult {
    if child_mode::selected(PARENT_TEST)? {
        return owned_namespace_child_checks_each_filter();
    }
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/filter/namespace.py");
    let output = Command::new("python3")
        .arg(fixture)
        .arg("--")
        .arg(std::env::current_exe()?)
        .env(child_mode::ENV, PARENT_TEST)
        .args(["--exact", PARENT_TEST, "--nocapture"])
        .output()?;
    assert!(
        output.status.success(),
        "filter fixture failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("filters_checked=true cleanup_confirmed=true")
    );
    Ok(())
}

fn owned_namespace_child_checks_each_filter() -> TestResult {
    child_mode::assert_owned()?;
    let interface = std::env::var("L2_TEST_FILTER_INTERFACE")?;
    let directory =
        std::env::var_os("L2_TEST_FILTER_DIRECTORY").ok_or("missing fixture directory")?;
    let directory = Path::new(&directory);
    let cases = intents()?;
    for (index, intent) in cases.iter().enumerate() {
        let socket = L2Socket::new()?;
        socket.set_nonblocking(true)?;
        filter::attach(&socket, intent)?;
        let mut replacement = rscap::filter::PacketFilter::accept_all();
        assert_eq!(
            socket
                .set_filter(&mut replacement)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );
        let all = u16::try_from(nix::libc::ETH_P_ALL)?.to_be();
        socket.bind(Interface::new(&interface)?, L2Protocol::Other(all))?;
        std::fs::write(directory.join(format!("ready-{index}")), b"ready")?;
        let count: usize =
            std::fs::read_to_string(directory.join(format!("count-{index}")))?.parse()?;
        let expected = (0..count)
            .map(|item| std::fs::read(directory.join(format!("expected-{index}-{item}"))))
            .collect::<Result<Vec<_>, _>>()?;
        let mut seen = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut bytes = [0; 2048];
        while Instant::now() < deadline && seen.len() < count {
            match socket.recv(&mut bytes) {
                Ok(length) => seen.push(
                    bytes
                        .get(..length)
                        .ok_or("invalid captured length")?
                        .to_vec(),
                ),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => std::thread::yield_now(),
                Err(error) => return Err(error.into()),
            }
        }
        assert_eq!(seen, expected, "unexpected admitted packets for {index}");
        // A late unrelated packet must not be available after the expected pair
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(
            socket.recv(&mut bytes).err().map(|error| error.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        drop(socket);
        std::fs::write(directory.join(format!("observed-{index}")), b"observed")?;
    }
    Ok(())
}

#[test]
fn all_fixed_and_extended_profiles_produce_bounded_forward_only_programs() -> TestResult {
    for intent in intents()? {
        bounded_program(&intent)?;
    }

    let limits = test_limits(3, 256, 65_536)?;
    let local = mac(LOCAL_MAC)?;
    let link_local = "fe80::1".parse::<Ipv6Addr>()?;
    let router = l2_active::router::RouterProbe::new(local, link_local, None, limits)?;
    let dhcpv6 = l2_active::dhcpv6::Dhcpv6Probe::new(local, link_local, [1, 2, 3], None, limits)?;
    let canary_tx = l2_active::canary::CanaryTx::from_payload(
        local,
        l2_active::canary::BROADCAST_MAC,
        [0xab; l2_canary::WIRE_LEN],
        limits,
    )?;
    let relay = Dot1xRelayProbe::from_eap_transparent(
        mac(PEER_MAC)?,
        RelayDestination::PaeGroup,
        2,
        &[1, 7, 0, 5, 1],
        limits,
    )?;
    let extended = [
        Intent::router_solicit(&router)?,
        Intent::dhcpv6(&dhcpv6)?,
        Intent::listen(local, limits, ListenKind::Canary),
        Intent::listen(local, limits, ListenKind::CanarySingleTagged { vlan: 37 }),
        Intent::listen(
            local,
            limits,
            ListenKind::CanaryDoubleTagged {
                outer_vlan: 10,
                inner_vlan: 20,
            },
        ),
        Intent::canary_tx(&canary_tx)?,
        Intent::dot1x_relay_on(&relay, local)?,
    ];
    for intent in extended {
        bounded_program(&intent)?;
    }
    Ok(())
}

#[test]
fn mka_and_dot1x_relay_filters_enforce_eapol_destinations_and_types() -> TestResult {
    let local = mac(LOCAL_MAC)?;
    let mka_probe = l2_active::mka::MkaPostureProbe::new(local, test_limits(1, 32, 65_536)?)?;
    let mka_program = bounded_program(&Intent::mka_posture(&mka_probe, ack()?)?)?;
    let mka_frame = |destination: [u8; 6], packet_type: u8| {
        eth_frame(destination, PEER_MAC, 0x888e, &[3, packet_type, 0, 0], 0)
    };
    assert_admits(&mka_program, &mka_frame(LOCAL_MAC, 5))?;
    assert_admits(&mka_program, &mka_frame(PAE_GROUP_MAC, 5))?;
    assert_rejects(&mka_program, &mka_frame(LOCAL_MAC, 0))?;
    assert_rejects(&mka_program, &mka_frame([2, 0, 0, 0, 0, 3], 5))?;

    let relay_limits = test_limits(1, 16, 4096)?;
    let eapol_frame = |destination: [u8; 6], eapol_type: u8| {
        eth_frame(
            destination,
            [2, 0, 0, 9, 0, 9],
            0x888e,
            &[2, eapol_type, 0, 5, 1, 7, 0, 5, 1],
            0,
        )
    };
    for peer_bytes in [PEER_MAC, [2, 0, 0, 1, 0, 2]] {
        let probe = Dot1xRelayProbe::from_eap_transparent(
            mac(peer_bytes)?,
            RelayDestination::PaeGroup,
            2,
            &[1, 7, 0, 5, 1],
            relay_limits,
        )?;
        let program = bounded_program(&Intent::dot1x_relay_on(&probe, local)?)?;
        assert_admits(&program, &eapol_frame(PAE_GROUP_MAC, 0))?;
        assert_admits(&program, &eapol_frame(LOCAL_MAC, 0))?;
        assert_admits(&program, &eapol_frame(peer_bytes, 0))?;
        assert_rejects(&program, &eapol_frame([2, 0, 0, 0, 0, 3], 0))?;
        assert_rejects(&program, &eapol_frame([2, 0, 0, 1, 0, 3], 0))?;
        assert_rejects(&program, &eapol_frame(peer_bytes, 1))?;
    }
    Ok(())
}

#[test]
fn eapol_key_filters_pin_peer_roles_packet_type_and_next_direction() -> TestResult {
    let limits = test_limits(1, 32, 65_536)?;
    let interface = mac([2, 0, 0, 0, 0, 9])?;
    let authenticator = mac(LOCAL_MAC)?;
    let supplicant = mac(PEER_MAC)?;
    let auth_probe = EapolKeyRelayProbe::from_eapol(
        authenticator,
        supplicant,
        EapolKeyRelayDirection::AuthenticatorToSupplicant,
        &eapol_key_payload(true)?,
        limits,
    )?;
    let supp_probe = EapolKeyRelayProbe::from_eapol(
        authenticator,
        supplicant,
        EapolKeyRelayDirection::SupplicantToAuthenticator,
        &eapol_key_payload(false)?,
        limits,
    )?;
    let monitor = EapolKeyMonitor::new(
        authenticator,
        supplicant,
        EapolKeyRelayDirection::AuthenticatorToSupplicant,
        limits,
    )?;
    let monitor_program = bounded_program(&Intent::eapol_key_monitor(interface, &monitor))?;
    assert_admits(&monitor_program, auth_probe.frame())?;
    assert_rejects(&monitor_program, supp_probe.frame())?;

    let relay_program = bounded_program(&Intent::eapol_key_relay(interface, &auth_probe, ack()?)?)?;
    assert_admits(&relay_program, supp_probe.frame())?;
    assert_rejects(&relay_program, auth_probe.frame())?;
    assert_rejects(&relay_program, &replaced_byte(supp_probe.frame(), 15, 0)?)?;
    Ok(())
}

#[test]
fn switching_filters_pin_vtp_database_and_cisco_pvst_profiles() -> TestResult {
    let limits = test_limits(1, 32, 65_536)?;
    let local = mac(LOCAL_MAC)?;
    let peer = mac(PEER_MAC)?;
    let request = VtpDatabaseRequestProbe::from_fields(
        local,
        peer,
        VtpVersion::Two,
        b"PRIVATE-DOMAIN",
        7,
        1,
        limits,
    )?;
    let response = VtpAddVlanTransactionProbe::from_learned_database(
        peer,
        b"PRIVATE-DOMAIN",
        7,
        Ipv4Addr::new(192, 0, 2, 7),
        &[VtpEthernetVlan::new(1, b"default")?],
        VtpEthernetVlan::new(37, b"AUDIT")?,
        limits,
    )?;
    let vtp_program = bounded_program(&Intent::vtp_database_request(&request, ack()?)?)?;
    for frame in response.frames() {
        assert_admits(&vtp_program, frame)?;
    }
    let response_frame = response
        .frames()
        .first()
        .ok_or("missing VTP response frame")?;
    assert_rejects(&vtp_program, &toggled_byte(response_frame, 11)?)?;
    assert_rejects(&vtp_program, &replaced_byte(response_frame, 22, 1)?)?;
    assert_rejects(&vtp_program, &toggled_byte(response_frame, 26)?)?;

    let pvst_probe = l2_active::stp::PvstProbe::new(local, peer, &[37], limits)?;
    let pvst_program = bounded_program(&Intent::pvst(&pvst_probe, ack()?)?)?;
    let pvst_frame = pvst_probe.frames().first().ok_or("missing PVST frame")?;
    assert_admits(&pvst_program, pvst_frame)?;
    assert_rejects(&pvst_program, &toggled_byte(pvst_frame, 5)?)?;
    assert_rejects(&pvst_program, &toggled_byte(pvst_frame, 21)?)?;
    Ok(())
}

#[test]
fn provider_qinq_monitor_filter_enforces_scope_and_same_tpid_popping() -> TestResult {
    let source = mac(LOCAL_MAC)?;
    let receiver = mac(PEER_MAC)?;
    let (canary, key) = test_canary_and_key()?;
    let scoped_limits = test_limits(1, 32, 65_536)?;
    let scoped_stack = QinQStack::new(
        QinQTag::new(QinQTpid::Service, 100, 5, true)?,
        QinQTag::new(QinQTpid::Customer, 37, 3, false)?,
    );
    let probe = ProviderQinQProbe::new(
        source,
        receiver.bytes(),
        scoped_stack,
        &canary,
        &key,
        scoped_limits,
    )?;
    let scoped_program = provider_qinq_program(receiver, &canary, scoped_stack, scoped_limits)?;
    assert_admits(&scoped_program, probe.frame())?;
    assert_rejects(&scoped_program, &toggled_byte(probe.frame(), 15)?)?;
    assert_rejects(&scoped_program, &toggled_byte(probe.frame(), 5)?)?;

    let pop_limits = test_limits(1, 16, 4096)?;
    for tpid in [QinQTpid::Customer, QinQTpid::Service] {
        let stack = QinQStack::new(
            QinQTag::new(tpid, 100, 0, false)?,
            QinQTag::new(tpid, 200, 0, false)?,
        );
        let program = provider_qinq_program(receiver, &canary, stack, pop_limits)?;
        let double_tagged = qinq_canary_frame(
            receiver.bytes(),
            LOCAL_MAC,
            &[(tpid.wire(), 100), (tpid.wire(), 200)],
        );
        let single_tagged = qinq_canary_frame(receiver.bytes(), LOCAL_MAC, &[(tpid.wire(), 200)]);
        assert_admits(&program, &double_tagged)?;
        assert_admits(&program, &single_tagged)?;
        assert_rejects(
            &program,
            &replaced_slice(&double_tagged, 18, &201_u16.to_be_bytes())?,
        )?;
    }
    Ok(())
}

#[test]
fn vxlan_filter_admits_only_exact_reverse_vtep_vni_and_inner_destination() -> TestResult {
    let limits = test_limits(1, 32, 65_536)?;
    let local =
        l2_active::vxlan::VxlanEndpoint::new(mac(LOCAL_MAC)?, Ipv4Addr::new(192, 0, 2, 10))?;
    let remote =
        l2_active::vxlan::VxlanEndpoint::new(mac(PEER_MAC)?, Ipv4Addr::new(192, 0, 2, 20))?;
    let inner_local = mac([2, 0, 0, 0, 1, 1])?;
    let inner_remote = mac([2, 0, 0, 0, 1, 2])?;
    let (canary, key) = test_canary_and_key()?;
    let probe = l2_active::vxlan::VxlanProbe::new_single(
        local,
        remote,
        7000,
        inner_local,
        inner_remote,
        &canary,
        &key,
        limits,
    )?;
    let response = l2_active::vxlan::VxlanProbe::new_single(
        remote,
        local,
        7000,
        inner_remote,
        inner_local,
        &canary,
        &key,
        limits,
    )?;
    let program = bounded_program(&Intent::vxlan(&probe, ack()?)?)?;
    assert_admits(&program, response.frame())?;
    assert_rejects(&program, &toggled_byte(response.frame(), 47)?)?;
    assert_rejects(&program, &toggled_byte(response.frame(), 11)?)?;
    assert_rejects(&program, &toggled_byte(response.frame(), 55)?)?;
    assert_rejects(&program, &replaced_slice(response.frame(), 0, &[0xff; 6])?)?;
    Ok(())
}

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
