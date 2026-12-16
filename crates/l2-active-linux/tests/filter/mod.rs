use std::{
    error::Error,
    io,
    net::{Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

use l2_active::Limits;
use l2_onpath::MacAddress;
use rscap::{
    Interface,
    linux::{addr::L2Protocol, l2::L2Socket},
};

use crate::intent::{Intent, ListenKind};

fn intents() -> Result<[Intent; 6], Box<dyn Error>> {
    let limits = Limits::new(Duration::from_secs(3), 256, 65_536)?;
    let mac = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let transaction = NonZeroU32::new(0x1234_5678).ok_or("zero transaction")?;
    let arp = l2_active::ArpProbe::new(
        mac,
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 2),
        None,
        limits,
    )?;
    let dhcp = l2_active::dhcp::DhcpProbe::new(mac, transaction, None, limits)?;
    let ndp = l2_active::NdpProbe::new(
        mac,
        "fe80::1".parse::<Ipv6Addr>()?,
        64,
        "fe80::2".parse::<Ipv6Addr>()?,
        None,
        limits,
    )?;
    let dot1x = l2_active::dot1x::Dot1xProbe::new(mac, limits)?;
    Ok([
        Intent::arp(&arp)?,
        Intent::dhcp(&dhcp)?,
        Intent::ndp(&ndp)?,
        Intent::dot1x(&dot1x)?,
        Intent::listen(mac, limits, ListenKind::Discovery),
        Intent::listen(mac, limits, ListenKind::Stp),
    ])
}

use crate::child_mode;

const PARENT_TEST: &str =
    "filter::tests::fixed_filters_accept_scoped_candidates_and_reject_unrelated_payloads";

#[test]
fn fixed_filters_accept_scoped_candidates_and_reject_unrelated_payloads()
-> Result<(), Box<dyn Error>> {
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

fn owned_namespace_child_checks_each_filter() -> Result<(), Box<dyn Error>> {
    child_mode::assert_owned()?;
    let interface = std::env::var("L2_TEST_FILTER_INTERFACE")?;
    let directory =
        std::env::var_os("L2_TEST_FILTER_DIRECTORY").ok_or("missing fixture directory")?;
    let directory = Path::new(&directory);
    let cases = intents()?;
    for (index, intent) in cases.iter().enumerate() {
        let socket = L2Socket::new()?;
        socket.set_nonblocking(true)?;
        super::attach(&socket, intent)?;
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
fn each_fixed_profile_produces_a_bounded_forward_only_program() -> Result<(), Box<dyn Error>> {
    for intent in intents()? {
        let instructions = super::instructions(&intent)?;
        assert_ne!(instructions.len(), 0);
        assert!(instructions.len() <= super::MAX_INSTRUCTIONS);
    }
    Ok(())
}

#[test]
fn router_dhcpv6_and_canary_profiles_produce_bounded_programs() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_secs(3), 256, 65_536)?;
    let mac = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let link_local = "fe80::1".parse::<Ipv6Addr>()?;
    let router = l2_active::router::RouterProbe::new(mac, link_local, None, limits)?;
    let dhcpv6 = l2_active::dhcpv6::Dhcpv6Probe::new(mac, link_local, [1, 2, 3], None, limits)?;
    let canary_tx = l2_active::canary::CanaryTx::from_payload(
        mac,
        l2_active::canary::BROADCAST_MAC,
        [0xab; l2_canary::WIRE_LEN],
        limits,
    )?;
    let relay_peer = MacAddress::new([2, 0, 0, 0, 0, 2])?;
    let relay = l2_active::dot1x::Dot1xRelayProbe::from_eap_transparent(
        relay_peer,
        l2_active::dot1x::RelayDestination::PaeGroup,
        2,
        &[1, 7, 0, 5, 1],
        limits,
    )?;
    let extended = [
        Intent::router_solicit(&router)?,
        Intent::dhcpv6(&dhcpv6)?,
        Intent::listen(mac, limits, ListenKind::Canary),
        Intent::listen(mac, limits, ListenKind::CanarySingleTagged { vlan: 37 }),
        Intent::listen(
            mac,
            limits,
            ListenKind::CanaryDoubleTagged {
                outer_vlan: 10,
                inner_vlan: 20,
            },
        ),
        Intent::canary_tx(&canary_tx)?,
        Intent::dot1x_relay_on(&relay, mac)?,
    ];
    for intent in extended {
        let instructions = super::instructions(&intent)?;
        assert_ne!(instructions.len(), 0);
        assert!(instructions.len() <= super::MAX_INSTRUCTIONS);
    }
    Ok(())
}

fn eval_cbpf(program: &[rscap::filter::BpfInstruction], frame: &[u8]) -> Result<u32, &'static str> {
    let mut pc = 0_usize;
    let mut acc = 0_u32;
    let mut index = 0_u32;
    while let Some(insn) = program.get(pc) {
        pc += 1;
        match insn.code {
            super::LOAD_WORD => {
                acc = match insn.k {
                    super::VLAN_TAG_PRESENT | super::PACKET_TYPE => 0,
                    offset => {
                        let start = usize::try_from(offset).map_err(|_| "offset")?;
                        let bytes: [u8; 4] = frame
                            .get(start..start + 4)
                            .ok_or("oob word")?
                            .try_into()
                            .map_err(|_| "word")?;
                        u32::from_be_bytes(bytes)
                    }
                };
            }
            super::LOAD_HALF => {
                let start = usize::try_from(insn.k).map_err(|_| "offset")?;
                let bytes: [u8; 2] = frame
                    .get(start..start + 2)
                    .ok_or("oob half")?
                    .try_into()
                    .map_err(|_| "half")?;
                acc = u32::from(u16::from_be_bytes(bytes));
            }
            super::LOAD_BYTE => {
                let start = usize::try_from(insn.k).map_err(|_| "offset")?;
                acc = u32::from(*frame.get(start).ok_or("oob byte")?);
            }
            super::LOAD_HALF_INDEXED => {
                let start = usize::try_from(insn.k + index).map_err(|_| "offset")?;
                let bytes: [u8; 2] = frame
                    .get(start..start + 2)
                    .ok_or("oob indexed half")?
                    .try_into()
                    .map_err(|_| "indexed half")?;
                acc = u32::from(u16::from_be_bytes(bytes));
            }
            super::LOAD_HEADER_LENGTH => {
                let start = usize::try_from(insn.k).map_err(|_| "offset")?;
                index = u32::from((*frame.get(start).ok_or("oob ihl")? & 0x0f) * 4);
            }
            super::SUBTRACT_INDEX => acc = acc.wrapping_sub(index),
            super::AND => acc &= insn.k,
            super::EQUAL => pc += usize::from(if acc == insn.k { insn.jt } else { insn.jf }),
            super::GREATER => pc += usize::from(if acc > insn.k { insn.jt } else { insn.jf }),
            super::GREATER_EQUAL => {
                pc += usize::from(if acc >= insn.k { insn.jt } else { insn.jf });
            }
            super::GREATER_EQUAL_INDEX => {
                pc += usize::from(if acc >= index { insn.jt } else { insn.jf });
            }
            super::ANY_BITS => {
                pc += usize::from(if acc & insn.k != 0 { insn.jt } else { insn.jf });
            }
            super::JUMP => pc += usize::try_from(insn.k).map_err(|_| "jump")?,
            super::RETURN => return Ok(insn.k),
            _ => return Err("unsupported bpf opcode"),
        }
    }
    Err("program did not terminate")
}

#[test]
fn dot1x_relay_filter_accepts_same_and_distinct_oui_transparent_peers() -> Result<(), Box<dyn Error>>
{
    let limits = Limits::new(Duration::from_secs(1), 16, 4096)?;
    let local = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    for peer_bytes in [[2, 0, 0, 0, 0, 2], [2, 0, 0, 1, 0, 2]] {
        let peer = MacAddress::new(peer_bytes)?;
        let probe = l2_active::dot1x::Dot1xRelayProbe::from_eap_transparent(
            peer,
            l2_active::dot1x::RelayDestination::PaeGroup,
            2,
            &[1, 7, 0, 5, 1],
            limits,
        )?;
        let program = super::instructions(&Intent::dot1x_relay_on(&probe, local)?)?;
        let eapol_frame = |destination: [u8; 6], eapol_type: u8| -> Vec<u8> {
            let mut frame = Vec::with_capacity(20);
            frame.extend_from_slice(&destination);
            frame.extend_from_slice(&[2, 0, 0, 9, 0, 9]);
            frame.extend_from_slice(&0x888e_u16.to_be_bytes());
            frame.extend_from_slice(&[2, eapol_type, 0, 5, 1, 7, 0, 5, 1]);
            frame
        };
        assert_ne!(
            eval_cbpf(&program, &eapol_frame([1, 0x80, 0xc2, 0, 0, 3], 0))?,
            0
        );
        assert_ne!(eval_cbpf(&program, &eapol_frame(local.bytes(), 0))?, 0);
        assert_ne!(eval_cbpf(&program, &eapol_frame(peer_bytes, 0))?, 0);
        assert_eq!(eval_cbpf(&program, &eapol_frame([2, 0, 0, 0, 0, 3], 0))?, 0);
        assert_eq!(eval_cbpf(&program, &eapol_frame([2, 0, 0, 1, 0, 3], 0))?, 0);
        assert_eq!(eval_cbpf(&program, &eapol_frame(peer_bytes, 1))?, 0);
    }
    Ok(())
}

#[test]
fn dhcp_load_filter_and_memberships_admit_virtual_client_unicast_replies()
-> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_secs(1), 64, 65_536)?;
    let seed = std::num::NonZeroU32::new(0x1122_3344).ok_or("zero seed")?;
    for local_bytes in [[2, 0, 0, 0, 0, 1], [0, 0x11, 0x22, 0x33, 0x44, 0x55]] {
        let local = MacAddress::new(local_bytes)?;
        let probe = l2_active::dhcp::DhcpDiscoverLoadProbe::new(local, seed, 16, limits)?;
        let intent = Intent::dhcp_discover_load(
            &probe,
            crate::ActiveAssessmentAcknowledgement::new(true, true)?,
        )?;
        assert_eq!(intent.membership(), crate::intent::MembershipPlan::Unicast);
        assert_eq!(intent.unicast_memberships().len(), 16);
        let program = super::instructions(&intent)?;
        assert!(program.len() <= super::MAX_INSTRUCTIONS);

        let dhcp_offer = |destination: [u8; 6]| -> Vec<u8> {
            let mut frame = Vec::with_capacity(60);
            frame.extend_from_slice(&destination);
            frame.extend_from_slice(&[2, 0, 0, 9, 0, 1]);
            frame.extend_from_slice(&0x0800_u16.to_be_bytes());
            frame.extend_from_slice(&[0x45, 0, 0, 46, 0, 0, 0, 0, 64, 17, 0, 0]);
            frame.extend_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
            frame.extend_from_slice(&67_u16.to_be_bytes());
            frame.extend_from_slice(&68_u16.to_be_bytes());
            frame.resize(60, 0);
            frame
        };

        assert_ne!(eval_cbpf(&program, &dhcp_offer([0xff; 6]))?, 0);
        assert_ne!(eval_cbpf(&program, &dhcp_offer(local_bytes))?, 0);
        for client in probe.clients() {
            assert_ne!(
                eval_cbpf(&program, &dhcp_offer(client.source_mac().bytes()))?,
                0
            );
        }
        // Unrelated same-prefix host outside the 16 generated virtual clients must be rejected
        let mut unrelated = probe
            .clients()
            .first()
            .ok_or("missing virtual client")?
            .source_mac()
            .bytes();
        unrelated[5] = unrelated[5].wrapping_add(40);
        assert_eq!(eval_cbpf(&program, &dhcp_offer(unrelated))?, 0);
    }
    Ok(())
}
