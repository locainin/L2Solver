use super::open_request;
use crate::{
    InterfaceSelector, discover,
    wire::{self, Writer},
};
use std::io;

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
fn active_workers_reject_missing_disruption_acknowledgement() -> io::Result<()> {
    let mut double_tag = prefix(17, 0)?;
    double_tag.bytes(&[0xff; 6]);
    double_tag.bytes(&[0; l2_canary::WIRE_LEN]);
    double_tag.u8(0);
    assert_ack_rejected(double_tag)?;

    let mut dtp = prefix(18, 0)?;
    dtp.u8(3);
    dtp.bytes(b"LAB");
    dtp.u16(100);
    dtp.u8(0);
    assert_ack_rejected(dtp)?;

    let mut stp = prefix(19, 0)?;
    stp.u8(0);
    assert_ack_rejected(stp)?;

    let mut cdp = prefix(20, 0)?;
    cdp.u8(6);
    cdp.bytes(b"switch");
    cdp.u8(5);
    cdp.bytes(b"Test0");
    cdp.u8(0);
    assert_ack_rejected(cdp)?;

    let mut hsrp = prefix(22, 8)?;
    hsrp.bytes(&[192, 0, 2, 10]);
    hsrp.bytes(&[192, 0, 2, 1]);
    hsrp.u8(7);
    hsrp.bytes(b"cisco\0\0\0");
    hsrp.u8(0);
    assert_ack_rejected(hsrp)?;

    let mut release = prefix(23, 0)?;
    release.bytes(&[192, 0, 2, 10]);
    release.bytes(&[2, 0, 0, 0, 0, 2]);
    release.bytes(&[192, 0, 2, 1]);
    release.u32(1);
    release.u8(0);
    assert_ack_rejected(release)?;

    let mut tcn = prefix(24, 0)?;
    tcn.u8(0);
    assert_ack_rejected(tcn)?;

    let mut vtp = prefix(25, 0)?;
    vtp.u8(3);
    vtp.bytes(b"LAB");
    vtp.u32(7);
    vtp.u16(37);
    vtp.u8(5);
    vtp.bytes(b"AUDIT");
    vtp.u8(0);
    assert_ack_rejected(vtp)?;

    let mut dhcp_load = prefix(36, 0)?;
    dhcp_load.u32(0x1234_5678);
    dhcp_load.u8(2);
    dhcp_load.u8(0);
    assert_ack_rejected(dhcp_load)?;

    let mut dhcp_server = prefix(37, 0)?;
    dhcp_server.bytes(&[2, 0, 0, 0, 0, 1]);
    dhcp_server.bytes(&[192, 0, 2, 1]);
    dhcp_server.bytes(&[2, 0, 0, 0, 0, 2]);
    dhcp_server.u32(0x1234_5678);
    dhcp_server.bytes(&[192, 0, 2, 50]);
    dhcp_server.bytes(&[255, 255, 255, 0]);
    dhcp_server.bytes(&[192, 0, 2, 1]);
    dhcp_server.bytes(&[192, 0, 2, 53]);
    dhcp_server.u32(3_600);
    dhcp_server.u32(1_800);
    dhcp_server.u8(15);
    dhcp_server.bytes(b"assessment.test");
    dhcp_server.u8(1);
    dhcp_server.u8(0);
    assert_ack_rejected(dhcp_server)
}

fn assert_ack_rejected(mut writer: Writer) -> io::Result<()> {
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
        Some(io::ErrorKind::PermissionDenied)
    );
    Ok(())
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
