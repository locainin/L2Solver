mod lldp_fixture;

use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use l2_codecs::checksum::{
    VrrpChecksumScope, verify_cdp_checksum, verify_vrrp_v2_checksum, verify_vrrp_v3_checksum,
};
use l2_codecs::dot1x::{
    EAPOL_HEADER_LEN, EAPOL_PACKET_EAP, EAPOL_PACKET_LOGOFF, EAPOL_PACKET_START, EapolEncodeError,
    EapolError, EapolFrame, EapolHeader, decode_eapol, eapol_encoded_len, encode_eapol,
};
use l2_codecs::isl::{
    ISL_HEADER_LEN, ISL_PREFIX_ALTERNATE, ISL_PREFIX_STANDARD, IslEncodeError, IslError, IslHeader,
    decode_isl_header, encode_isl_header, has_isl_prefix,
};
use l2_codecs::mpls::{
    MPLS_DEFAULT_MAX_DEPTH, MplsEncodeError, MplsError, MplsLabel, decode_mpls_stack,
    encode_mpls_stack, mpls_stack_encoded_len,
};
use l2_codecs::switching::{
    DtpEncodeError, DtpError, DtpFrame, VtpEncodeError, VtpError, VtpFrame, VtpKind, VtpVlanRecord,
    decode_dtp, decode_vtp, dtp_encoded_len, encode_dtp, encode_vtp, vtp_encoded_len,
};
use l2_codecs::{
    BridgeId, CdpEncodeError, CdpError, CdpLimits, EncodeError, FirstHopEncodeError, FirstHopError,
    HSRP_V1_LEN, HSRP_V2_LEN, HsrpV1Frame, HsrpV2Frame, IpFamily, PortId, PortRole, StpBpduType,
    StpEncodeError, StpLlcHeader, StpTimers, StpVersion, Validity, VrrpFrame, cdp_encoded_len,
    decode_cdp, decode_hsrp_v1, decode_hsrp_v1_frame, decode_hsrp_v2, decode_hsrp_v2_frame,
    decode_lldp, decode_stp, decode_vrrp_frame, encode_cdp, encode_hsrp_v1, encode_hsrp_v2,
    encode_lldp, encode_stp, encode_vrrp, lldp_encoded_len, stp_encoded_len, vrrp_encoded_len,
};

use lldp_fixture::{CHASSIS, PORT, TTL, lldp};

#[path = "../../../tests/fixtures/cdp.rs"]
mod cdp_fixture;

#[test]
fn lldp_decode_mutate_encode_redecode() -> Result<(), Box<dyn Error>> {
    let raw = lldp(&[CHASSIS, PORT, TTL, (5, b"edge-sw-1")]);
    let mut frame = decode_lldp(&raw)?;
    assert_eq!(frame.ttl_seconds(), Some(120));

    let new_ttl = 300_u16.to_be_bytes();
    frame.set_tlv(3, &new_ttl);
    frame.set_tlv(5, b"core-sw-2");
    frame.set_tlv(6, b"lab switch");
    frame.set_padding(&[0xaa, 0xbb]);

    let len = lldp_encoded_len(&frame)?;
    let mut short = vec![0x5a; len - 1];
    assert_eq!(
        encode_lldp(&frame, &mut short),
        Err(EncodeError::BufferTooShort {
            needed: len,
            available: len - 1,
        })
    );
    assert!(short.iter().all(|&b| b == 0x5a));

    let mut out = vec![0; len];
    assert_eq!(encode_lldp(&frame, &mut out)?, len);
    let redecoded = decode_lldp(&out)?;
    assert_eq!(redecoded.validity, Validity::Valid);
    assert_eq!(redecoded.ttl_seconds(), Some(300));
    assert_eq!(
        redecoded.find_tlv(5).map(|tlv| tlv.value),
        Some(b"core-sw-2".as_slice())
    );
    assert_eq!(
        redecoded.find_tlv(6).map(|tlv| tlv.value),
        Some(b"lab switch".as_slice())
    );
    assert_eq!(redecoded.padding, &[0xaa, 0xbb]);

    // Removing a mandatory TLV marks the frame semantically invalid
    assert_eq!(frame.remove_tlv(3), 1);
    assert_eq!(frame.validity, Validity::Invalid);
    assert_eq!(
        encode_lldp(&frame, &mut out),
        Err(EncodeError::InvalidSemantic)
    );
    Ok(())
}

#[test]
fn cdp_decode_mutate_rechecksum_redecode() -> Result<(), Box<dyn Error>> {
    let limits = CdpLimits::new(64, 255);
    let mut frame = decode_cdp(cdp_fixture::GOLDEN, limits)?;

    // Mutate to an odd-length packet ending in 0x80 to exercise the CDP signed-octet checksum rule
    frame.set_version(1);
    frame.set_hold_seconds(45);
    frame.set_device(b"sw");
    frame.set_port(&[0x80]);
    frame.set_capabilities(None);

    let len = cdp_encoded_len(&frame)?;
    assert_eq!(len % 2, 1);
    let mut short = vec![0x77; len - 1];
    assert_eq!(
        encode_cdp(&frame, &mut short),
        Err(CdpEncodeError::BufferTooShort {
            needed: len,
            available: len - 1,
        })
    );
    assert!(short.iter().all(|&b| b == 0x77));

    let mut out = vec![0; len];
    assert_eq!(encode_cdp(&frame, &mut out)?, len);
    assert!(verify_cdp_checksum(&out));
    let redecoded = decode_cdp(&out, limits)?;
    assert_eq!(redecoded.version, 1);
    assert_eq!(redecoded.hold_seconds, 45);
    assert_eq!(redecoded.device.value, b"sw");
    assert_eq!(redecoded.port.value, &[0x80]);
    assert_eq!(redecoded.capabilities_raw, None);

    // Enable capabilities and re-encode, then corrupt one byte to trigger checksum failure
    frame.set_version(2);
    frame.set_capabilities(Some(0x0000_0029));
    let len_caps = cdp_encoded_len(&frame)?;
    let mut out_caps = vec![0; len_caps];
    encode_cdp(&frame, &mut out_caps)?;
    let with_caps = decode_cdp(&out_caps, limits)?;
    assert_eq!(with_caps.capabilities_raw, Some(0x0000_0029));
    assert_eq!(with_caps.tlv_count, 3);
    *out_caps.last_mut().ok_or("missing last byte")? ^= 1;
    assert_eq!(
        decode_cdp(&out_caps, limits),
        Err(CdpError::InvalidChecksum)
    );

    // Negative encoding checks
    frame.set_version(3);
    assert_eq!(
        cdp_encoded_len(&frame),
        Err(CdpEncodeError::UnsupportedVersion { version: 3 })
    );
    frame.set_version(2);
    frame.set_device(&[]);
    assert_eq!(
        cdp_encoded_len(&frame),
        Err(CdpEncodeError::EmptyIdentity { kind: 1 })
    );
    Ok(())
}

#[test]
fn stp_config_tcn_and_rstp_decode_mutate_encode_redecode() -> Result<(), Box<dyn Error>> {
    // RSTP BPDU with LLC header
    let mut raw_rstp = vec![0x42, 0x42, 0x03, 0, 0, 2, 2, 0x3c];
    raw_rstp.extend_from_slice(&[0x80, 0x01, 0, 1, 2, 3, 4, 5]);
    raw_rstp.extend_from_slice(&20_000_u32.to_be_bytes());
    raw_rstp.extend_from_slice(&[0x90, 0x01, 0, 1, 2, 3, 4, 6]);
    raw_rstp.extend_from_slice(&0x8001_u16.to_be_bytes());
    raw_rstp.extend_from_slice(&[0x01, 0x00, 0x14, 0x00, 0x02, 0x00, 0x0f, 0x00, 0x00]);

    let mut frame = decode_stp(&raw_rstp)?;
    let mut flags = frame.flags;
    flags.set_topology_change(true);
    flags.set_proposal(true);
    flags.set_port_role(PortRole::Root);
    flags.set_agreement(true);
    frame.set_flags(flags);
    frame.set_root(BridgeId::from_wire(
        0x1002,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
    ));
    frame.set_cost(4_000);
    frame.set_port(PortId::from_parts(4, 24));
    frame.set_timers(StpTimers {
        message_age: 256,
        max_age: 5120,
        hello_time: 512,
        forward_delay: 3840,
    });
    frame.set_padding(&[0, 0]);

    let len = stp_encoded_len(&frame)?;
    let mut short = vec![0xee; len - 1];
    assert_eq!(
        encode_stp(&frame, &mut short),
        Err(StpEncodeError::BufferTooShort {
            needed: len,
            available: len - 1,
        })
    );
    assert!(short.iter().all(|&b| b == 0xee));

    let mut out = vec![0; len];
    assert_eq!(encode_stp(&frame, &mut out)?, len);
    let redecoded = decode_stp(&out)?;
    assert_eq!(redecoded.version, StpVersion::Rstp);
    assert_eq!(redecoded.bpdu_type, StpBpduType::Rapid);
    assert_eq!(redecoded.llc, Some(StpLlcHeader::STANDARD));
    assert_eq!(redecoded.cost, Some(4_000));
    assert_eq!(redecoded.port, Some(PortId::from_parts(4, 24)));
    assert!(redecoded.flags.topology_change());
    assert!(redecoded.flags.proposal());
    assert!(redecoded.flags.agreement());
    assert_eq!(redecoded.flags.port_role(), PortRole::Root);
    assert_eq!(redecoded.padding, &[0, 0]);
    Ok(())
}

#[test]
fn stp_config_and_tcn_decode_mutate_encode_redecode() -> Result<(), Box<dyn Error>> {
    // TCN BPDU round-trip with LLC added via mutation
    let mut tcn = decode_stp(&[0, 0, 0, 0x80])?;
    tcn.set_llc(Some(StpLlcHeader::STANDARD));
    let mut tcn_buf = [0; 7];
    assert_eq!(encode_stp(&tcn, &mut tcn_buf)?, 7);
    let redecoded_tcn = decode_stp(&tcn_buf)?;
    assert_eq!(redecoded_tcn.bpdu_type, StpBpduType::TopologyChange);
    assert_eq!(redecoded_tcn.llc, Some(StpLlcHeader::STANDARD));

    // Config BPDU round-trip without LLC and negative checks
    let mut raw_cfg = vec![0, 0, 0, 0, 0x01];
    raw_cfg.extend_from_slice(&[0x80, 0x01, 0, 1, 2, 3, 4, 5]);
    raw_cfg.extend_from_slice(&10_000_u32.to_be_bytes());
    raw_cfg.extend_from_slice(&[0x90, 0x01, 0, 1, 2, 3, 4, 6]);
    raw_cfg.extend_from_slice(&0x8001_u16.to_be_bytes());
    raw_cfg.extend_from_slice(&[0x01, 0x00, 0x14, 0x00, 0x02, 0x00, 0x0f, 0x00]);
    let mut cfg = decode_stp(&raw_cfg)?;
    cfg.set_cost(19);
    let mut cfg_buf = [0; 35];
    assert_eq!(encode_stp(&cfg, &mut cfg_buf)?, 35);
    let redecoded_cfg = decode_stp(&cfg_buf)?;
    assert_eq!(redecoded_cfg.bpdu_type, StpBpduType::Configuration);
    assert_eq!(redecoded_cfg.cost, Some(19));

    cfg.root = None;
    assert_eq!(
        stp_encoded_len(&cfg),
        Err(StpEncodeError::MissingConfigurationFields)
    );
    cfg.set_llc(Some(StpLlcHeader {
        dsap: 0x42,
        ssap: 0x00,
        control: 0x03,
    }));
    assert!(matches!(
        stp_encoded_len(&cfg),
        Err(StpEncodeError::InvalidLlc { .. })
    ));
    Ok(())
}

#[test]
fn first_hop_hsrp_v1_and_v2_decode_mutate_encode_redecode() -> Result<(), Box<dyn Error>> {
    let mut v1 = HsrpV1Frame {
        opcode: 0,
        state: 16,
        hello_time: 3,
        hold_time: 10,
        priority: 110,
        group: 12,
        virtual_ip: Ipv4Addr::new(192, 0, 2, 1),
    };
    let mut v1_buf = [0; HSRP_V1_LEN];
    assert_eq!(encode_hsrp_v1(&v1, &mut v1_buf)?, HSRP_V1_LEN);
    let mut decoded_v1 = decode_hsrp_v1_frame(&v1_buf)?;
    assert_eq!(decoded_v1, v1);

    decoded_v1.set_opcode(1);
    decoded_v1.set_state(8);
    decoded_v1.set_timers(1, 3);
    decoded_v1.set_priority(200);
    decoded_v1.set_group(99);
    decoded_v1.set_virtual_ip(Ipv4Addr::new(198, 51, 100, 1));
    assert_eq!(encode_hsrp_v1(&decoded_v1, &mut v1_buf)?, HSRP_V1_LEN);
    assert_eq!(decode_hsrp_v1_frame(&v1_buf)?, decoded_v1);
    assert_eq!(decode_hsrp_v1(&v1_buf)?.group, 99);

    v1.set_state(7);
    assert_eq!(
        encode_hsrp_v1(&v1, &mut v1_buf),
        Err(FirstHopEncodeError::InvalidField)
    );
    assert_eq!(
        encode_hsrp_v1(&decoded_v1, &mut [0; HSRP_V1_LEN - 1]),
        Err(FirstHopEncodeError::BufferTooShort {
            needed: HSRP_V1_LEN,
            available: HSRP_V1_LEN - 1,
        })
    );

    // HSRPv2 IPv4 -> mutate to IPv6 -> re-encode -> re-decode
    let mut v2 = HsrpV2Frame {
        opcode: 0,
        state: 6,
        family: IpFamily::V4,
        group: 1024,
        identifier: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        priority: 100,
        hello_ms: 3_000,
        hold_ms: 10_000,
        virtual_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)),
    };
    let mut v2_buf = [0; HSRP_V2_LEN];
    assert_eq!(encode_hsrp_v2(&v2, &mut v2_buf)?, HSRP_V2_LEN);
    let mut decoded_v2 = decode_hsrp_v2_frame(&v2_buf)?;
    assert_eq!(decoded_v2, v2);

    decoded_v2.set_group(4095);
    decoded_v2.set_priority(250);
    decoded_v2.set_timers_ms(1_000, 3_000);
    decoded_v2.set_virtual_ip(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)));
    assert_eq!(encode_hsrp_v2(&decoded_v2, &mut v2_buf)?, HSRP_V2_LEN);
    assert_eq!(decode_hsrp_v2_frame(&v2_buf)?, decoded_v2);
    assert_eq!(decode_hsrp_v2(&v2_buf)?.family, IpFamily::V6);

    v2.group = 4096;
    assert_eq!(
        encode_hsrp_v2(&v2, &mut v2_buf),
        Err(FirstHopEncodeError::InvalidField)
    );
    v2.group = 1;
    v2.family = IpFamily::V6;
    assert_eq!(
        encode_hsrp_v2(&v2, &mut v2_buf),
        Err(FirstHopEncodeError::FamilyMismatch)
    );
    Ok(())
}

#[test]
fn first_hop_vrrp_v2_decode_mutate_rechecksum_redecode() -> Result<(), Box<dyn Error>> {
    // VRRPv2 IPv4
    let v2 = VrrpFrame {
        version: 2,
        virtual_router_id: 10,
        priority: 100,
        max_adver_int: 1,
        addresses: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))],
    };
    let v2_len = vrrp_encoded_len(&v2, VrrpChecksumScope::Ipv4)?;
    let mut v2_buf = vec![0; v2_len];
    assert_eq!(
        encode_vrrp(&v2, VrrpChecksumScope::Ipv4, &mut v2_buf)?,
        v2_len
    );
    assert!(verify_vrrp_v2_checksum(&v2_buf));
    let mut decoded_v2 = decode_vrrp_frame(&v2_buf, IpFamily::V4)?;
    assert_eq!(decoded_v2, v2);

    // Mutate priority and add second address
    decoded_v2.set_priority(200);
    decoded_v2.add_address(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)));
    let v2_len2 = vrrp_encoded_len(&decoded_v2, VrrpChecksumScope::Ipv4)?;
    let mut v2_buf2 = vec![0; v2_len2];
    encode_vrrp(&decoded_v2, VrrpChecksumScope::Ipv4, &mut v2_buf2)?;
    assert!(verify_vrrp_v2_checksum(&v2_buf2));
    assert_eq!(decode_vrrp_frame(&v2_buf2, IpFamily::V4)?, decoded_v2);
    Ok(())
}

#[test]
fn first_hop_vrrp_v3_decode_mutate_rechecksum_redecode() -> Result<(), Box<dyn Error>> {
    // VRRPv3 IPv4 (RFC 9568 no pseudo-header) & IPv6 (RFC 9568 pseudo-header)
    let mut v3_v4 = VrrpFrame {
        version: 3,
        virtual_router_id: 42,
        priority: 110,
        max_adver_int: 100,
        addresses: vec![
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 254)),
        ],
    };
    let len_v4 = vrrp_encoded_len(&v3_v4, VrrpChecksumScope::Ipv4)?;
    let mut buf_v4 = vec![0; len_v4];
    encode_vrrp(&v3_v4, VrrpChecksumScope::Ipv4, &mut buf_v4)?;
    assert!(verify_vrrp_v3_checksum(&buf_v4, VrrpChecksumScope::Ipv4));
    assert_eq!(decode_vrrp_frame(&buf_v4, IpFamily::V4)?, v3_v4);
    assert!(v3_v4.remove_address(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 254))));
    v3_v4.set_max_adver_int(250);
    let len_v4_shrunk = vrrp_encoded_len(&v3_v4, VrrpChecksumScope::Ipv4)?;
    let mut buf_v4_shrunk = vec![0; len_v4_shrunk];
    encode_vrrp(&v3_v4, VrrpChecksumScope::Ipv4, &mut buf_v4_shrunk)?;
    assert!(verify_vrrp_v3_checksum(
        &buf_v4_shrunk,
        VrrpChecksumScope::Ipv4
    ));
    assert_eq!(decode_vrrp_frame(&buf_v4_shrunk, IpFamily::V4)?, v3_v4);

    let v6_scope = VrrpChecksumScope::Ipv6 {
        src: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
        dst: Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x12),
    };
    let v3_v6 = VrrpFrame {
        version: 3,
        virtual_router_id: 7,
        priority: 150,
        max_adver_int: 500,
        addresses: vec![IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 254))],
    };
    let len_v6 = vrrp_encoded_len(&v3_v6, v6_scope)?;
    let mut buf_v6 = vec![0; len_v6];
    encode_vrrp(&v3_v6, v6_scope, &mut buf_v6)?;
    assert!(verify_vrrp_v3_checksum(&buf_v6, v6_scope));
    assert_eq!(decode_vrrp_frame(&buf_v6, IpFamily::V6)?, v3_v6);

    // Negative cases: empty addresses, out-of-range interval, truncated decode
    let empty = VrrpFrame {
        version: 3,
        virtual_router_id: 1,
        priority: 100,
        max_adver_int: 100,
        addresses: Vec::new(),
    };
    assert_eq!(
        vrrp_encoded_len(&empty, VrrpChecksumScope::Ipv4),
        Err(FirstHopEncodeError::InvalidAddressCount { count: 0 })
    );
    assert_eq!(
        decode_vrrp_frame(
            buf_v6.get(..len_v6 - 1).ok_or("missing slice")?,
            IpFamily::V6
        ),
        Err(FirstHopError::Truncated)
    );
    Ok(())
}

#[test]
fn dtp_decode_mutate_encode_redecode() -> Result<(), Box<dyn Error>> {
    let initial = DtpFrame {
        version: 1,
        domain: Some(b"corp\0".to_vec()),
        status: Some(0x81),
        trunk_type: Some(0xa5),
        sender_id: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
    };
    let len = dtp_encoded_len(&initial)?;
    let mut buf = vec![0; len];
    assert_eq!(encode_dtp(&initial, &mut buf)?, len);
    let mut decoded = decode_dtp(&buf)?;
    assert_eq!(decoded, initial);

    decoded.set_domain(Some(b"branch\0".to_vec()));
    decoded.set_status(Some(0x04));
    decoded.set_trunk_type(Some(0x22));
    decoded.set_sender_id(None);
    let len2 = dtp_encoded_len(&decoded)?;
    let mut short = vec![0x99; len2 - 1];
    assert_eq!(
        encode_dtp(&decoded, &mut short),
        Err(DtpEncodeError::BufferTooShort {
            needed: len2,
            available: len2 - 1,
        })
    );
    assert!(short.iter().all(|&b| b == 0x99));

    let mut buf2 = vec![0; len2];
    encode_dtp(&decoded, &mut buf2)?;
    assert_eq!(decode_dtp(&buf2)?, decoded);

    // Negative decode & encode cases
    assert_eq!(decode_dtp(&[2]), Err(DtpError::UnsupportedVersion(2)));
    assert_eq!(decode_dtp(&[1]), Err(DtpError::Malformed));
    let mut empty = decoded;
    empty.set_domain(None);
    empty.set_status(None);
    empty.set_trunk_type(None);
    assert_eq!(dtp_encoded_len(&empty), Err(DtpEncodeError::EmptyFrame));
    empty.set_domain(Some(vec![b'a'; 34]));
    assert_eq!(
        dtp_encoded_len(&empty),
        Err(DtpEncodeError::InvalidDomainLength {
            length: 34,
            max: 33
        })
    );
    Ok(())
}

#[test]
fn vtp_summary_subset_and_request_decode_mutate_encode_redecode() -> Result<(), Box<dyn Error>> {
    // Summary round-trip
    let summary = VtpFrame {
        version: 2,
        domain: b"campus".to_vec(),
        kind: VtpKind::Summary {
            revision: 12,
            followers: 2,
            updater: Ipv4Addr::new(192, 0, 2, 10),
            timestamp: *b"261213045000",
            md5_digest: [0x11; 16],
        },
    };
    let mut summary_buf = vec![0; vtp_encoded_len(&summary)?];
    encode_vtp(&summary, &mut summary_buf)?;
    let mut decoded_summary = decode_vtp(&summary_buf)?;
    assert_eq!(decoded_summary, summary);
    assert!(decoded_summary.set_revision(13));
    decoded_summary.set_domain(b"datacenter".to_vec());
    encode_vtp(&decoded_summary, &mut summary_buf)?;
    assert_eq!(decode_vtp(&summary_buf)?, decoded_summary);

    // Subset round-trip with 4-byte name alignment padding
    let subset = VtpFrame {
        version: 1,
        domain: b"lab".to_vec(),
        kind: VtpKind::Subset {
            revision: 5,
            sequence: 1,
            vlans: vec![VtpVlanRecord {
                id: 100,
                status: 0,
                vlan_type: 1,
                mtu: 1500,
                said: 100_100,
                name: b"users".to_vec(),
            }],
        },
    };
    let mut subset_buf = vec![0; vtp_encoded_len(&subset)?];
    encode_vtp(&subset, &mut subset_buf)?;
    let mut decoded_subset = decode_vtp(&subset_buf)?;
    assert_eq!(decoded_subset, subset);
    let mut vlan2 = VtpVlanRecord {
        id: 200,
        status: 0,
        vlan_type: 1,
        mtu: 1500,
        said: 100_200,
        name: b"mgmt".to_vec(),
    };
    vlan2.set_name(b"management".to_vec());
    vlan2.set_mtu(9000);
    vlan2.set_status(1);
    assert!(decoded_subset.add_vlan(vlan2));
    assert!(decoded_subset.remove_vlan(100));
    let mut subset_buf2 = vec![0; vtp_encoded_len(&decoded_subset)?];
    encode_vtp(&decoded_subset, &mut subset_buf2)?;
    assert_eq!(decode_vtp(&subset_buf2)?, decoded_subset);

    // Request round-trip & negative cases
    let req = VtpFrame {
        version: 2,
        domain: b"req".to_vec(),
        kind: VtpKind::Request { start_value: 4 },
    };
    let mut req_buf = vec![0; vtp_encoded_len(&req)?];
    encode_vtp(&req, &mut req_buf)?;
    assert_eq!(decode_vtp(&req_buf)?, req);

    assert_eq!(decode_vtp(&[3, 1]), Err(VtpError::UnsupportedVersion(3)));
    assert_eq!(decode_vtp(&[2, 9]), Err(VtpError::UnsupportedMessage(9)));
    let bad_seq = VtpFrame {
        version: 2,
        domain: b"a".to_vec(),
        kind: VtpKind::Subset {
            revision: 1,
            sequence: 0,
            vlans: Vec::new(),
        },
    };
    assert_eq!(
        vtp_encoded_len(&bad_seq),
        Err(VtpEncodeError::InvalidSequence)
    );
    Ok(())
}

#[test]
fn isl_decode_mutate_encode_redecode() -> Result<(), Box<dyn Error>> {
    let [s0, s1, s2, s3, s4] = ISL_PREFIX_STANDARD;
    let header = IslHeader {
        destination: [s0, s1, s2, s3, s4, 0x03],
        source: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        length: 76,
        vlan_bpdu: (100 << 1) | 1,
        port_index: 12,
        reserved: 0,
    };
    let mut buf = [0_u8; ISL_HEADER_LEN];
    assert_eq!(encode_isl_header(&header, &mut buf)?, ISL_HEADER_LEN);
    assert!(has_isl_prefix(&buf));

    let mut decoded = decode_isl_header(&buf)?;
    assert_eq!(decoded, header);
    assert_eq!(decoded.vlan_id(), 100);
    assert!(decoded.bpdu());

    decoded.set_vlan_id(4094);
    decoded.set_bpdu(false);
    decoded.set_port_index(512);
    decoded.set_user(0x05);
    decoded.set_length(128);
    decoded.set_source([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);

    let mut short = [0x33; ISL_HEADER_LEN - 1];
    assert_eq!(
        encode_isl_header(&decoded, &mut short),
        Err(IslEncodeError::BufferTooShort {
            needed: ISL_HEADER_LEN,
            available: ISL_HEADER_LEN - 1,
        })
    );
    assert!(short.iter().all(|&b| b == 0x33));

    encode_isl_header(&decoded, &mut buf)?;
    let redecoded = decode_isl_header(&buf)?;
    assert_eq!(redecoded, decoded);
    assert_eq!(redecoded.vlan_id(), 4094);
    assert!(!redecoded.bpdu());
    assert_eq!(redecoded.port_index, 512);
    assert_eq!(redecoded.user(), 0x05);

    // Alternate prefix and negative cases
    let [a0, a1, a2, a3, a4] = ISL_PREFIX_ALTERNATE;
    let mut alt = decoded;
    alt.destination = [a0, a1, a2, a3, a4, 0x00];
    encode_isl_header(&alt, &mut buf)?;
    assert_eq!(decode_isl_header(&buf)?, alt);

    *buf.get_mut(5).ok_or("missing media byte")? = 0x20;
    assert_eq!(decode_isl_header(&buf), Err(IslError::UnsupportedMedia(2)));
    *buf.get_mut(5).ok_or("missing media byte")? = 0x00;
    *buf.get_mut(14).ok_or("missing llc byte")? = 0x00;
    assert_eq!(decode_isl_header(&buf), Err(IslError::InvalidLlcOrHsa));
    assert_eq!(decode_isl_header(&[0; 26]), Err(IslError::InvalidPrefix));
    Ok(())
}

#[test]
fn mpls_decode_mutate_encode_redecode() -> Result<(), Box<dyn Error>> {
    let mut stack = vec![
        MplsLabel::new(1000, 3, false, 64)?,
        MplsLabel::new(2000, 5, true, 32)?,
    ];
    let len = mpls_stack_encoded_len(&stack)?;
    let mut wire = vec![0; len + 4];
    assert_eq!(encode_mpls_stack(&stack, &mut wire)?, len);
    wire.get_mut(len..)
        .ok_or("missing payload")?
        .copy_from_slice(&[0x45, 0x00, 0x00, 0x14]);

    let (mut decoded, payload) = decode_mpls_stack(&wire, MPLS_DEFAULT_MAX_DEPTH)?;
    assert_eq!(decoded, stack);
    assert_eq!(payload, &[0x45, 0x00, 0x00, 0x14]);

    // Mutate top label and bottom label, re-encode, and re-decode
    let first = decoded.first_mut().ok_or("missing top label")?;
    first.set_value(0x000a_bcde)?;
    first.set_traffic_class(7)?;
    first.set_ttl(63);
    let last = decoded.last_mut().ok_or("missing bottom label")?;
    last.set_value(16)?;
    last.set_ttl(1);

    let mut short = vec![0x44; len - 1];
    assert_eq!(
        encode_mpls_stack(&decoded, &mut short),
        Err(MplsEncodeError::BufferTooShort {
            needed: len,
            available: len - 1,
        })
    );
    assert!(short.iter().all(|&b| b == 0x44));

    let mut reencoded = vec![0; len];
    encode_mpls_stack(&decoded, &mut reencoded)?;
    let (redecoded, rest) = decode_mpls_stack(&reencoded, MPLS_DEFAULT_MAX_DEPTH)?;
    assert_eq!(redecoded, decoded);
    assert_eq!(rest, []);

    // Negative cases: range, BOS, special-purpose labels, depth limit
    assert_eq!(
        MplsLabel::new(0x0010_0000, 0, true, 1),
        Err(MplsEncodeError::LabelOutOfRange { value: 0x0010_0000 })
    );
    assert_eq!(
        MplsLabel::new(16, 8, true, 1),
        Err(MplsEncodeError::TrafficClassOutOfRange { value: 8 })
    );
    stack
        .last_mut()
        .ok_or("missing last")?
        .set_bottom_of_stack(false);
    assert_eq!(
        mpls_stack_encoded_len(&stack),
        Err(MplsEncodeError::InvalidBottomOfStack)
    );
    let mut alert_at_bos = MplsLabel::new(1, 0, true, 64)?.to_bytes().to_vec();
    assert_eq!(
        decode_mpls_stack(&alert_at_bos, MPLS_DEFAULT_MAX_DEPTH),
        Err(MplsError::InvalidSpecialPurposeLabel {
            value: 1,
            decoded: 1,
        })
    );
    alert_at_bos = MplsLabel::new(7, 0, false, 64)?.to_bytes().to_vec();
    assert_eq!(
        decode_mpls_stack(&alert_at_bos, MPLS_DEFAULT_MAX_DEPTH),
        Err(MplsError::UnsupportedSpecialPurposeLabel {
            value: 7,
            decoded: 1,
        })
    );
    Ok(())
}

#[test]
fn dot1x_eapol_decode_mutate_encode_redecode() -> Result<(), Box<dyn Error>> {
    // EAPOL-Start round-trip
    let start = EapolFrame::start(2);
    let mut start_buf = [0; EAPOL_HEADER_LEN];
    assert_eq!(encode_eapol(&start, &mut start_buf)?, EAPOL_HEADER_LEN);
    assert_eq!(start_buf, [2, EAPOL_PACKET_START, 0, 0]);
    assert_eq!(decode_eapol(&start_buf)?, start);

    // EAP packet decode -> mutate version & body -> re-encode -> re-decode
    let raw = [1, EAPOL_PACKET_EAP, 0, 5, 1, 7, 0, 5, 1];
    let mut frame = decode_eapol(&raw)?;
    assert_eq!(frame.header.version, 1);
    assert_eq!(frame.body, &[1, 7, 0, 5, 1]);

    frame.set_version(3);
    frame.set_body(&[1, 8, 0, 6, 1, 0x41])?;
    let len = eapol_encoded_len(&frame)?;
    let mut short = vec![0x66; len - 1];
    assert_eq!(
        encode_eapol(&frame, &mut short),
        Err(EapolEncodeError::BufferTooShort {
            needed: len,
            available: len - 1,
        })
    );
    assert!(short.iter().all(|&b| b == 0x66));

    let mut out = vec![0; len];
    assert_eq!(encode_eapol(&frame, &mut out)?, len);
    let redecoded = decode_eapol(&out)?;
    assert_eq!(redecoded, frame);

    // Negative decode & encode cases
    assert_eq!(decode_eapol(&[0, 0, 0, 0]), Err(EapolError::InvalidVersion));
    assert_eq!(
        decode_eapol(&[4, 0, 0, 0]),
        Err(EapolError::UnsupportedVersion(4))
    );
    assert_eq!(
        decode_eapol(&[2, EAPOL_PACKET_LOGOFF, 0, 1, 0]),
        Err(EapolError::NonEmptyControlPacket {
            packet_type: EAPOL_PACKET_LOGOFF,
            body_length: 1,
        })
    );
    let bad = EapolFrame {
        header: EapolHeader {
            version: 2,
            packet_type: EAPOL_PACKET_EAP,
            body_length: 9,
        },
        body: &[1, 2],
    };
    assert_eq!(
        eapol_encoded_len(&bad),
        Err(EapolEncodeError::LengthMismatch {
            header_length: 9,
            body_len: 2,
        })
    );
    Ok(())
}
