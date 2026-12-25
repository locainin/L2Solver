use crate::{
    InterfaceSelector, discover,
    wire::{self, Writer},
};
use std::{io, sync::atomic::AtomicBool};

fn open_request(bytes: &[u8]) -> io::Result<(super::DirectLink, std::time::Instant)> {
    super::open_request(bytes, &AtomicBool::new(false))
}

fn prefix(kind: u8, profile: u16) -> io::Result<Writer> {
    let selector = InterfaceSelector::new("lo")?;
    let info = discover(&selector)?;
    let mut writer = Writer::new(wire::OPEN);
    writer.u8(wire::VERSION);
    writer.u8(kind);
    writer.u8(2);
    writer.bytes(b"lo");
    wire::write_identity(&mut writer, info.identity());
    wire::write_vlan(&mut writer, None);
    writer.bytes(&[2, 0, 0, 0, 0, 1]);
    writer.u16(profile);
    Ok(writer)
}

#[test]
fn open_rejects_a_vlan_snapshot_that_differs_from_the_selected_interface() -> io::Result<()> {
    let selector = InterfaceSelector::new("lo")?;
    let info = discover(&selector)?;
    let identity = info.identity();
    let parent = l2_capture::LinuxInterfaceIdentity::new(
        identity.namespace_device(),
        identity.namespace_inode(),
        identity.interface_device(),
        identity.interface_inode(),
        identity
            .ifindex()
            .checked_add(1)
            .ok_or_else(|| io::Error::other("ifindex overflow"))?,
    )
    .map_err(io::Error::other)?;
    let mut writer = Writer::new(wire::OPEN);
    writer.u8(wire::VERSION);
    writer.u8(4);
    writer.u8(2);
    writer.bytes(b"lo");
    wire::write_identity(&mut writer, identity);
    wire::write_vlan(
        &mut writer,
        Some(crate::VlanInfo {
            id: 37,
            protocol: crate::VlanProtocol::Ieee8021Q,
            parent,
            reorders_headers: true,
        }),
    );
    writer.bytes(&[2, 0, 0, 0, 0, 1]);
    writer.u16(0);
    writer.u32(1000);
    writer.u32(10);
    writer.u64(4096);
    writer.u64(crate::deadline::encode_deadline(
        std::time::Instant::now() + std::time::Duration::from_secs(1),
        std::time::Duration::from_secs(1),
    )?);
    let error = open_request(&writer.finish())
        .err()
        .ok_or_else(|| io::Error::other("different VLAN scope was admitted"))?;
    assert!(
        matches!(error.get_ref(), Some(source) if source.is::<crate::VlanScopeChanged>()),
        "{error:?}"
    );
    Ok(())
}

#[test]
fn zero_dhcp_transaction_is_rejected_before_opening_a_socket() -> io::Result<()> {
    let mut writer = prefix(2, 0)?;
    writer.u32(0);
    assert_eq!(
        open_request(&writer.finish())
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    Ok(())
}

#[test]
fn unknown_open_intent_is_rejected_before_opening_a_socket() -> io::Result<()> {
    let writer = prefix(255, 0)?;
    assert_eq!(
        open_request(&writer.finish())
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    Ok(())
}

#[test]
fn mpls_probe_rejects_a_truncated_typed_record_before_socket_admission() -> io::Result<()> {
    let mut writer = prefix(27, 0)?;
    writer.bytes(&[2, 0, 0, 0, 0, 2]);
    writer.u8(1);
    assert_eq!(
        open_request(&writer.finish())
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    Ok(())
}

#[test]
fn worker_rejects_incompatible_versions_before_socket_admission() {
    for version in [9, 17, 18, 19, 20, 21, 22, 23, 28] {
        let mut writer = Writer::new(wire::OPEN);
        writer.u8(version);
        assert_eq!(
            open_request(&writer.finish())
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidData),
            "version {version}"
        );
    }
}

#[test]
fn dot1x_worker_rejects_missing_dedicated_interface_acknowledgement() -> io::Result<()> {
    let mut writer = prefix(6, 0)?;
    writer.u8(0);
    assert_eq!(
        open_request(&writer.finish())
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );
    Ok(())
}

#[test]
fn dot1x_relay_rejects_missing_ack_and_truncated_eap_before_socket_admission() -> io::Result<()> {
    let mut missing_ack = prefix(29, 0)?;
    missing_ack.bytes(&[2, 0, 0, 0, 0, 2]);
    missing_ack.u8(0);
    missing_ack.u8(2);
    missing_ack.u16(5);
    missing_ack.bytes(&[1, 7, 0, 5, 1]);
    missing_ack.u8(0);
    missing_ack.u8(0);
    assert_eq!(
        open_request(&missing_ack.finish())
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );

    let mut truncated = prefix(29, 0)?;
    truncated.bytes(&[2, 0, 0, 0, 0, 2]);
    truncated.u8(0);
    truncated.u8(2);
    truncated.u16(5);
    truncated.bytes(&[1, 7]);
    assert_eq!(
        open_request(&truncated.finish())
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    Ok(())
}

#[test]
fn cdp_load_worker_rejects_missing_active_acknowledgement() -> io::Result<()> {
    let mut writer = prefix(26, 0)?;
    writer.u8(5);
    writer.bytes(b"audit");
    writer.u8(5);
    writer.bytes(b"Test0");
    writer.u8(4);
    writer.u8(0);
    assert_eq!(
        open_request(&writer.finish())
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );
    Ok(())
}

#[test]
fn cdp_load_worker_rejects_truncated_identity_fields() -> io::Result<()> {
    let mut writer = prefix(26, 0)?;
    writer.u8(5);
    writer.bytes(b"aud");
    assert_eq!(
        open_request(&writer.finish())
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    Ok(())
}

#[test]
fn active_workers_reject_missing_disruption_acknowledgement()
-> Result<(), Box<dyn std::error::Error>> {
    use std::time::{Duration, Instant};

    let selector = InterfaceSelector::new("lo")?;
    let info = discover(&selector)?;
    let deadline = crate::deadline::encode_deadline(
        Instant::now() + Duration::from_secs(1),
        Duration::from_secs(1),
    )?;
    for (intent, ack_from_end) in ack_required_intents()? {
        let mut record = crate::client::open_record(&selector, &info, &intent, deadline)?;
        let ack_index = record
            .len()
            .checked_sub(ack_from_end)
            .ok_or("record shorter than ack offset")?;
        let slot = record.get_mut(ack_index).ok_or("missing ack slot")?;
        assert_eq!(*slot, 1, "expected ack byte=1 for tag {}", intent.tag());
        *slot = 0;
        assert_eq!(
            open_request(&record).err().map(|error| error.kind()),
            Some(io::ErrorKind::PermissionDenied),
            "tag {} admitted without ack",
            intent.tag()
        );
    }
    Ok(())
}

fn ack_required_intents() -> Result<[(crate::intent::Intent, usize); 10], Box<dyn std::error::Error>>
{
    use crate::intent::Intent;
    use l2_active::{
        Limits,
        canary::{BROADCAST_MAC, CanaryTx},
        dhcp::{
            DhcpDiscoverLoadProbe, DhcpReleaseProbe, DhcpRogueServerProbe, DhcpServerFinalResponse,
            DhcpServerLease, DhcpServerScope,
        },
        discovery::CdpAdvertiseProbe,
        first_hop::hsrp::HsrpActiveProbe,
        stp::{StpGuardProbe, StpTcnProbe},
        switching::{dtp::DtpProbe, vtp::VtpAddVlanProbe},
    };
    use std::{net::Ipv4Addr, num::NonZeroU32, time::Duration};

    let (mac, peer) = (crate::test_fixtures::mac(1)?, crate::test_fixtures::mac(2)?);
    let lim = Limits::new(Duration::from_secs(1), 10, 4_096)?;
    let xid = NonZeroU32::new(0x1234_5678).ok_or("zero xid")?;
    let ack = crate::test_fixtures::ack()?;
    let (ip1, ip2) = (Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(192, 0, 2, 1));
    let lease = DhcpServerLease::new(
        Ipv4Addr::new(192, 0, 2, 50),
        Ipv4Addr::new(255, 255, 255, 0),
        ip2,
        Ipv4Addr::new(192, 0, 2, 53),
        3_600,
        1_800,
        "assessment.test",
    )?;
    let canary = CanaryTx::from_double_tagged_payload(
        mac,
        BROADCAST_MAC,
        10,
        20,
        [0; l2_canary::WIRE_LEN],
        lim,
    )?;
    let dtp = DtpProbe::new(mac, b"LAB", Duration::from_millis(100), lim)?;
    let cdp = CdpAdvertiseProbe::new(mac, b"switch", b"Test0", lim)?;
    let hsrp = HsrpActiveProbe::new(mac, ip1, ip2, 7, *b"cisco\0\0\0", lim)?;
    let release = DhcpReleaseProbe::new(mac, ip1, peer, ip2, xid, lim)?;
    let vtp = VtpAddVlanProbe::new(mac, b"LAB", 7, 37, b"AUDIT", lim)?;
    let load = DhcpDiscoverLoadProbe::new(mac, xid, 2, lim)?;
    let rogue = DhcpRogueServerProbe::new(
        DhcpServerScope::new(mac, ip2, peer, xid)?,
        lease,
        DhcpServerFinalResponse::Ack,
        lim,
    )?;
    // Pair each validly encoded Intent with the byte offset from the end holding its ack byte
    Ok([
        (Intent::canary_tx(&canary)?, 29),
        (Intent::dtp_probe(&dtp)?, 25),
        (Intent::stp_guard_probe(&StpGuardProbe::new(mac, lim)?)?, 25),
        (Intent::cdp_advertise_probe(&cdp)?, 25),
        (Intent::hsrp_active_probe(&hsrp)?, 25),
        (Intent::dhcp_release(&release)?, 25),
        (Intent::stp_tcn_probe(&StpTcnProbe::new(mac, lim)?)?, 25),
        (Intent::vtp_add_vlan_probe(&vtp)?, 25),
        (Intent::dhcp_discover_load(&load, ack)?, 25),
        (Intent::dhcp_rogue_server(&rogue, ack)?, 25),
    ])
}

#[test]
fn worker_rejects_invalid_profile_selections_before_opening_a_socket() -> io::Result<()> {
    for (kind, profile) in [(1, 1), (7, 256), (8, 257)] {
        let mut writer = prefix(kind, profile)?;
        if kind == 1 {
            writer.bytes(&[192, 0, 2, 1, 192, 0, 2, 2]);
        }
        writer.u32(1000);
        writer.u32(10);
        writer.u64(4096);
        writer.u64(crate::deadline::encode_deadline(
            std::time::Instant::now() + std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
        )?);
        assert_eq!(
            open_request(&writer.finish())
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidData),
            "kind {kind} profile {profile}"
        );
    }
    Ok(())
}

#[test]
fn worker_parses_the_full_valid_first_hop_selector_range() -> io::Result<()> {
    for (kind, profile) in [(7, 0), (7, 255), (8, 0), (8, 1), (8, 256)] {
        let mut writer = prefix(kind, profile)?;
        writer.u32(1000);
        writer.u32(10);
        writer.u64(4096);
        writer.u64(crate::deadline::encode_deadline(
            std::time::Instant::now() + std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
        )?);
        // A valid record reaches Ethernet admission, where loopback is rejected
        assert_eq!(
            open_request(&writer.finish())
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::Unsupported),
            "kind {kind} profile {profile}"
        );
    }
    Ok(())
}

#[test]
fn open_request_honors_cancellation_during_admission() -> io::Result<()> {
    let mut writer = prefix(4, 0)?;
    writer.u32(1000);
    writer.u32(10);
    writer.u64(4096);
    writer.u64(crate::deadline::encode_deadline(
        std::time::Instant::now() + std::time::Duration::from_secs(1),
        std::time::Duration::from_secs(1),
    )?);
    let cancelled = AtomicBool::new(true);
    assert_eq!(
        super::open_request(&writer.finish(), &cancelled)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::Interrupted)
    );
    Ok(())
}

#[test]
fn cancellation_monitor_observes_control_pipe_signal() -> Result<(), Box<dyn std::error::Error>> {
    use nix::{fcntl::OFlag, unistd::pipe2};
    use std::sync::{Arc, atomic::Ordering};

    let (read_end, write_end) = pipe2(OFlag::O_CLOEXEC | OFlag::O_NONBLOCK)?;
    let cancelled = Arc::new(AtomicBool::new(false));
    super::start_cancellation_monitor(read_end, Arc::clone(&cancelled))?;
    assert!(!cancelled.load(Ordering::Acquire));
    let _written = nix::unistd::write(&write_end, b"c")?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    while !cancelled.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(cancelled.load(Ordering::Acquire));
    Ok(())
}
