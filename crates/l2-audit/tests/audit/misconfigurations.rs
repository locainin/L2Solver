//! End-to-end passive survey tests for concrete Layer-2 misconfiguration exposures

use std::error::Error;

use l2_audit::{Policy, Severity, Survey};
use l2_capture::{CaptureMetadata, CapturedFrame, Direction, FcsStatus, InterfaceId};
use l2_core::{EthernetFrame, FrameField, VlanTag};

fn write_at(buf: &mut [u8], offset: usize, src: &[u8]) -> Result<(), Box<dyn Error>> {
    buf.get_mut(offset..offset + src.len())
        .ok_or("buffer slice out of range")?
        .copy_from_slice(src);
    Ok(())
}

fn frame_to_captured(bytes: Vec<u8>) -> Result<CapturedFrame, Box<dyn Error>> {
    let original_len = u32::try_from(bytes.len())?;
    let meta = CaptureMetadata::new(
        InterfaceId {
            section: 0,
            index: 0,
        },
        original_len,
        None,
        None,
        Direction::Inbound,
        None,
        FcsStatus::Absent,
    );
    Ok(CapturedFrame::new(bytes, meta)?)
}

fn encode_eth(
    dst: [u8; 6],
    src: [u8; 6],
    vlans: &[VlanTag],
    field: FrameField,
    payload: &[u8],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let frame = EthernetFrame {
        destination: dst,
        source: src,
        vlan_tags: l2_core::VlanTags::try_from_slice(vlans)?,
        field,
        payload,
        padding: &[],
    };
    let mut buf = vec![0_u8; 14 + vlans.len() * 4 + payload.len()];
    l2_core::encode(&frame, &mut buf)?;
    Ok(buf)
}

fn ipv4_udp_packet(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    udp_payload: &[u8],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let udp_len = u16::try_from(8 + udp_payload.len())?;
    let total_len = u16::try_from(20 + 8 + udp_payload.len())?;
    let mut buf = vec![0_u8; usize::from(total_len)];
    write_at(&mut buf, 0, &[0x45])?;
    write_at(&mut buf, 2, &total_len.to_be_bytes())?;
    write_at(&mut buf, 8, &[1, 17])?;
    write_at(&mut buf, 12, &src_ip)?;
    write_at(&mut buf, 16, &dst_ip)?;
    let header = buf.get(..20).ok_or("missing IPv4 header")?;
    let csum = internet_checksum(header);
    write_at(&mut buf, 10, &csum.to_be_bytes())?;
    write_at(&mut buf, 20, &src_port.to_be_bytes())?;
    write_at(&mut buf, 22, &dst_port.to_be_bytes())?;
    write_at(&mut buf, 24, &udp_len.to_be_bytes())?;
    write_at(&mut buf, 28, udp_payload)?;
    Ok(buf)
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0_u32;
    let (chunks, rem) = data.as_chunks::<2>();
    for &[hi, lo] in chunks {
        sum += u32::from(u16::from_be_bytes([hi, lo]));
    }
    if let [last] = rem {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(u16::try_from(sum).unwrap_or(0))
}

fn cisco_snap(protocol_id: u16, body: &[u8]) -> Vec<u8> {
    let mut payload = vec![0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c];
    payload.extend_from_slice(&protocol_id.to_be_bytes());
    payload.extend_from_slice(body);
    payload
}

#[test]
fn detects_hsrp_default_and_plaintext_auth() -> Result<(), Box<dyn Error>> {
    let mut survey = Survey::new();

    // HSRPv1 with default "cisco\0\0\0" auth
    let mut hsrp_default = [0_u8; 20];
    write_at(&mut hsrp_default, 0, &[0, 0, 16, 3, 10, 100, 1, 0])?;
    write_at(&mut hsrp_default, 8, b"cisco\0\0\0")?;
    write_at(&mut hsrp_default, 16, &[10, 0, 0, 1])?;

    // HSRPv1 with custom plaintext auth
    let mut hsrp_plain = hsrp_default;
    write_at(&mut hsrp_plain, 8, b"secret12")?;

    for (src_last, body) in [(0x01, &hsrp_default), (0x02, &hsrp_plain)] {
        let ip = ipv4_udp_packet([10, 0, 0, src_last], [224, 0, 0, 2], 1985, 1985, body)?;
        let eth = encode_eth(
            [0x01, 0x00, 0x5e, 0x00, 0x00, 0x02],
            [0x00, 0x11, 0x22, 0x33, 0x44, src_last],
            &[],
            FrameField::EtherType(0x0800),
            &ip,
        )?;
        survey.observe(&frame_to_captured(eth)?)?;
    }

    let report = survey.finish(&Policy::default())?;
    assert!(
        report
            .exposures
            .iter()
            .any(|e| e.check_id == "HSRP-AUTH-001" && e.severity == Severity::High)
    );
    assert!(
        report
            .exposures
            .iter()
            .any(|e| e.check_id == "HSRP-AUTH-002" && e.severity == Severity::Medium)
    );
    for exposure in report
        .exposures
        .iter()
        .filter(|e| e.check_id.starts_with("HSRP-AUTH-"))
    {
        let guidance = exposure.limitations.join(" ");
        assert!(
            guidance.contains("platform")
                && guidance.contains("policy")
                && guidance.contains("trusted router interfaces"),
            "{guidance}"
        );
    }
    Ok(())
}

#[test]
fn hsrp_v1_md5_extension_does_not_emit_auth_exposures() -> Result<(), Box<dyn Error>> {
    let mut survey = Survey::new();

    // Base 20-byte HSRPv1 header (with zero legacy auth) + 28-byte MD5 auth extension (type=4, len=26, algo=1)
    let mut hsrp_md5 = vec![0_u8; 48];
    write_at(&mut hsrp_md5, 0, &[0, 0, 16, 3, 10, 100, 1, 0])?;
    write_at(&mut hsrp_md5, 16, &[10, 0, 0, 1])?;
    write_at(&mut hsrp_md5, 20, &[4, 26, 1, 0, 0, 0, 10, 0, 0, 3])?;

    let ip = ipv4_udp_packet([10, 0, 0, 3], [224, 0, 0, 2], 1985, 1985, &hsrp_md5)?;
    let eth = encode_eth(
        [0x01, 0x00, 0x5e, 0x00, 0x00, 0x02],
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x03],
        &[],
        FrameField::EtherType(0x0800),
        &ip,
    )?;
    survey.observe(&frame_to_captured(eth)?)?;

    let report = survey.finish(&Policy::default())?;
    assert!(
        !report
            .exposures
            .iter()
            .any(|e| e.check_id == "HSRP-AUTH-001" || e.check_id == "HSRP-AUTH-002"),
        "MD5-protected HSRPv1 must not emit plaintext/unauthenticated auth exposures: {:?}",
        report.exposures
    );
    Ok(())
}

#[test]
fn detects_vrrp_unauthenticated_and_simple_text() -> Result<(), Box<dyn Error>> {
    let mut survey = Survey::new();
    for (src_last, auth_type) in [(0x10_u8, 0_u8), (0x11_u8, 1_u8)] {
        let mut vrrp = vec![0_u8; 20];
        write_at(&mut vrrp, 0, &[0x21, 1, 100, 1, auth_type, 1])?;
        write_at(&mut vrrp, 8, &[10, 0, 0, 1])?;
        let csum = internet_checksum(&vrrp);
        write_at(&mut vrrp, 6, &csum.to_be_bytes())?;

        let total_len = u16::try_from(20 + vrrp.len())?;
        let mut ip = vec![0_u8; usize::from(total_len)];
        write_at(&mut ip, 0, &[0x45])?;
        write_at(&mut ip, 2, &total_len.to_be_bytes())?;
        write_at(&mut ip, 8, &[255, 112])?;
        write_at(&mut ip, 12, &[10, 0, 0, src_last])?;
        write_at(&mut ip, 16, &[224, 0, 0, 18])?;
        let ip_hdr = ip.get(..20).ok_or("missing IPv4 header")?;
        let ip_csum = internet_checksum(ip_hdr);
        write_at(&mut ip, 10, &ip_csum.to_be_bytes())?;
        write_at(&mut ip, 20, &vrrp)?;

        let eth = encode_eth(
            [0x01, 0x00, 0x5e, 0x00, 0x00, 0x12],
            [0x00, 0x00, 0x5e, 0x00, 0x01, src_last],
            &[],
            FrameField::EtherType(0x0800),
            &ip,
        )?;
        survey.observe(&frame_to_captured(eth)?)?;
    }

    let report = survey.finish(&Policy::default())?;
    assert!(
        report
            .exposures
            .iter()
            .any(|e| e.check_id == "VRRP-AUTH-001")
    );
    assert!(
        report
            .exposures
            .iter()
            .any(|e| e.check_id == "VRRP-AUTH-002")
    );
    Ok(())
}

#[test]
fn detects_dtp_negotiable_vtp_legacy_and_double_vlan() -> Result<(), Box<dyn Error>> {
    let mut survey = Survey::new();

    // 1. DTP dynamic desirable (status = 0x03)
    let dtp_snap = cisco_snap(0x2004, &[0x01, 0x00, 0x02, 0x00, 0x05, 0x03]);
    let dtp_eth = encode_eth(
        [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc],
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        &[],
        FrameField::Length(u16::try_from(dtp_snap.len())?),
        &dtp_snap,
    )?;
    survey.observe(&frame_to_captured(dtp_eth)?)?;

    // 2. VTP v2 Summary (72 bytes)
    let mut vtp_body = vec![0_u8; 72];
    write_at(&mut vtp_body, 0, &[2, 1, 0, 4])?;
    write_at(&mut vtp_body, 4, b"corp")?;
    write_at(&mut vtp_body, 36, &42_u32.to_be_bytes())?;
    write_at(&mut vtp_body, 40, &[10, 1, 1, 1])?;
    let vtp_snap = cisco_snap(0x2003, &vtp_body);
    let vtp_eth = encode_eth(
        [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc],
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x66],
        &[],
        FrameField::Length(u16::try_from(vtp_snap.len())?),
        &vtp_snap,
    )?;
    survey.observe(&frame_to_captured(vtp_eth)?)?;

    // 3. Double-tagged 802.1Q Ethernet frame
    let double_vlan = encode_eth(
        [0xff; 6],
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        &[
            VlanTag {
                tpid: 0x8100,
                tci: 10,
            },
            VlanTag {
                tpid: 0x8100,
                tci: 20,
            },
        ],
        FrameField::EtherType(0x0800),
        &[0_u8; 20],
    )?;
    survey.observe(&frame_to_captured(double_vlan)?)?;

    let report = survey.finish(&Policy::default())?;
    let ids: Vec<&str> = report
        .exposures
        .iter()
        .map(|e| e.check_id.as_str())
        .collect();
    assert!(
        ids.contains(&"DTP-NEGOTIABLE-001"),
        "missing DTP-NEGOTIABLE-001 in {ids:?}"
    );
    assert!(
        ids.contains(&"VTP-LEGACY-001"),
        "missing VTP-LEGACY-001 in {ids:?}"
    );
    assert!(
        ids.contains(&"VLAN-DOUBLE-TAG-001"),
        "missing VLAN-DOUBLE-TAG-001 in {ids:?}"
    );
    Ok(())
}

#[test]
fn detects_stp_priority_zero_and_cdp_disclosure() -> Result<(), Box<dyn Error>> {
    let mut survey = Survey::new();

    // 1. STP Configuration BPDU with root priority 0
    let mut stp_payload = vec![0_u8; 38];
    write_at(&mut stp_payload, 0, &[0x42, 0x42, 0x03])?;
    write_at(&mut stp_payload, 10, &[0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee])?;
    write_at(
        &mut stp_payload,
        20,
        &[0x80, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
    )?;
    write_at(&mut stp_payload, 28, &[0x80, 0x01])?;
    write_at(&mut stp_payload, 32, &(20_u16 << 8).to_be_bytes())?;
    write_at(&mut stp_payload, 34, &(2_u16 << 8).to_be_bytes())?;
    write_at(&mut stp_payload, 36, &(15_u16 << 8).to_be_bytes())?;
    let stp_eth = encode_eth(
        [0x01, 0x80, 0xc2, 0x00, 0x00, 0x00],
        [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
        &[],
        FrameField::Length(u16::try_from(stp_payload.len())?),
        &stp_payload,
    )?;
    survey.observe(&frame_to_captured(stp_eth)?)?;

    // 2. CDP frame exposing Device ID, Port ID, and Software Version (TLV 5)
    let mut cdp_body = vec![2, 180, 0, 0];
    cdp_body.extend_from_slice(&1_u16.to_be_bytes());
    cdp_body.extend_from_slice(&11_u16.to_be_bytes());
    cdp_body.extend_from_slice(b"sw-core");
    cdp_body.extend_from_slice(&3_u16.to_be_bytes());
    cdp_body.extend_from_slice(&9_u16.to_be_bytes());
    cdp_body.extend_from_slice(b"Gi0/1");
    cdp_body.extend_from_slice(&5_u16.to_be_bytes());
    cdp_body.extend_from_slice(&12_u16.to_be_bytes());
    cdp_body.extend_from_slice(b"IOS 15.2");
    let cdp_csum = internet_checksum(&cdp_body);
    write_at(&mut cdp_body, 2, &cdp_csum.to_be_bytes())?;
    let cdp_snap = cisco_snap(0x2000, &cdp_body);
    let cdp_eth = encode_eth(
        [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc],
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x77],
        &[],
        FrameField::Length(u16::try_from(cdp_snap.len())?),
        &cdp_snap,
    )?;
    survey.observe(&frame_to_captured(cdp_eth)?)?;

    let report = survey.finish(&Policy::default())?;
    let ids: Vec<&str> = report
        .exposures
        .iter()
        .map(|e| e.check_id.as_str())
        .collect();
    assert!(
        ids.contains(&"STP-ROOT-PRIO-001"),
        "missing STP-ROOT-PRIO-001 in {ids:?}"
    );
    assert!(
        ids.contains(&"CDP-DISCLOSURE-001"),
        "missing CDP-DISCLOSURE-001 in {ids:?}"
    );
    Ok(())
}

#[test]
fn misconfiguration_capacity_distinguishes_exact_duplicate_and_overflow()
-> Result<(), Box<dyn Error>> {
    let double_vlan = |inner: u16| -> Result<CapturedFrame, Box<dyn Error>> {
        let eth = encode_eth(
            [0xff; 6],
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x01],
            &[
                VlanTag {
                    tpid: 0x8100,
                    tci: 100,
                },
                VlanTag {
                    tpid: 0x8100,
                    tci: inner,
                },
            ],
            FrameField::EtherType(0x88b5),
            &[0_u8; 46],
        )?;
        frame_to_captured(eth)
    };

    // Exact capacity (64 distinct stacks) plus a duplicate at capacity remains complete
    let mut exact = Survey::new();
    for inner in 1..=64_u16 {
        exact.observe(&double_vlan(inner)?)?;
    }
    exact.observe(&double_vlan(1)?)?;
    let exact_report = exact.finish(&Policy::default())?;
    assert_eq!(
        exact_report
            .interfaces
            .first()
            .map(|iface| iface.misconfigurations.len()),
        Some(64)
    );
    assert!(
        !exact_report
            .resource_limits
            .is_reached(l2_audit::ResourceLimit::Misconfigurations)
    );
    assert!(exact_report.collection_complete());

    // Overflow (65th distinct stack) retains 64 and marks collection incomplete
    let mut overflow = Survey::new();
    for inner in 1..=65_u16 {
        overflow.observe(&double_vlan(inner)?)?;
    }
    let overflow_report = overflow.finish(&Policy::default())?;
    assert_eq!(
        overflow_report
            .interfaces
            .first()
            .map(|iface| iface.misconfigurations.len()),
        Some(64)
    );
    assert!(
        overflow_report
            .resource_limits
            .is_reached(l2_audit::ResourceLimit::Misconfigurations)
    );
    assert!(!overflow_report.collection_complete());
    Ok(())
}
