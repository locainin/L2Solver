use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use l2_codecs::dot1x::{
    EAPOL_HEADER_LEN, EAPOL_PACKET_LOGOFF, EAPOL_PACKET_START, EapolEncodeError, EapolError,
    EapolFrame, EapolHeader, decode_eapol, eapol_encoded_len, encode_eapol,
};
use l2_codecs::isl::{
    ISL_HEADER_LEN, ISL_PREFIX_STANDARD, IslError, decode_isl_header, has_isl_prefix,
};
use l2_codecs::mpls::{MPLS_DEFAULT_MAX_DEPTH, MplsError, decode_mpls_stack};
use l2_codecs::switching::{DtpError, VtpError, VtpKind, decode_dtp, decode_vtp};
use l2_codecs::{FirstHopError, IpFamily, decode_hsrp_v1_frame, decode_vrrp_frame};

#[test]
fn first_hop_frame_decoders_extract_fields() -> Result<(), Box<dyn Error>> {
    let hsrp = [
        0, 0, 16, 3, 10, 110, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1,
    ];
    let frame = decode_hsrp_v1_frame(&hsrp)?;
    assert_eq!(frame.priority, 110);
    assert_eq!(frame.group, 7);
    assert_eq!(frame.virtual_ip, Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(
        decode_hsrp_v1_frame(hsrp.get(..19).ok_or("slice")?),
        Err(FirstHopError::Truncated)
    );

    let vrrp_v4 = [0x31, 42, 120, 1, 0x01, 0x2c, 0, 0, 192, 0, 2, 254];
    let decoded = decode_vrrp_frame(&vrrp_v4, IpFamily::V4)?;
    assert_eq!(decoded.version, 3);
    assert_eq!(decoded.virtual_router_id, 42);
    assert_eq!(decoded.max_adver_int, 300);
    assert_eq!(
        decoded.addresses,
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254))]
    );

    let mut vrrp_v6 = vec![0x31, 9, 100, 1, 0, 100, 0, 0];
    let addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    vrrp_v6.extend_from_slice(&addr.octets());
    let decoded6 = decode_vrrp_frame(&vrrp_v6, IpFamily::V6)?;
    assert_eq!(decoded6.addresses, vec![IpAddr::V6(addr)]);
    Ok(())
}

#[test]
fn dtp_vtp_isl_and_mpls_decoders_enforce_bounds() -> Result<(), Box<dyn Error>> {
    let dtp = [
        1, 0, 1, 0, 7, b'l', b'a', b'b', 0, 2, 0, 5, 0x03, 0, 3, 0, 5, 0xa5,
    ];
    let decoded = decode_dtp(&dtp)?;
    assert_eq!(decoded.domain.as_deref(), Some(b"lab".as_slice()));
    assert_eq!(decoded.status, Some(0x03));
    assert_eq!(decoded.trunk_type, Some(0xa5));
    assert_eq!(
        decode_dtp(&[2, 0, 2, 0, 5, 1]),
        Err(DtpError::UnsupportedVersion(2))
    );

    let mut vtp = vec![0_u8; 72];
    vtp.get_mut(..8)
        .ok_or("vtp header")?
        .copy_from_slice(&[2, 1, 1, 4, b'c', b'o', b'r', b'p']);
    vtp.get_mut(36..40)
        .ok_or("vtp rev")?
        .copy_from_slice(&12_u32.to_be_bytes());
    let parsed = decode_vtp(&vtp)?;
    assert_eq!(parsed.version, 2);
    assert_eq!(parsed.domain, b"corp");
    assert!(matches!(
        parsed.kind,
        VtpKind::Summary {
            revision: 12,
            followers: 1,
            ..
        }
    ));
    *vtp.first_mut().ok_or("vtp ver")? = 3;
    assert_eq!(decode_vtp(&vtp), Err(VtpError::UnsupportedVersion(3)));

    let mut isl = [0_u8; ISL_HEADER_LEN];
    isl.get_mut(..5)
        .ok_or("isl prefix")?
        .copy_from_slice(&ISL_PREFIX_STANDARD);
    *isl.get_mut(5).ok_or("isl user")? = 0x03;
    isl.get_mut(12..14)
        .ok_or("isl len")?
        .copy_from_slice(&76_u16.to_be_bytes());
    isl.get_mut(14..20)
        .ok_or("isl llc")?
        .copy_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0x0c]);
    isl.get_mut(20..22)
        .ok_or("isl vlan")?
        .copy_from_slice(&((100_u16 << 1) | 1).to_be_bytes());
    assert!(has_isl_prefix(&isl));
    let header = decode_isl_header(&isl)?;
    assert_eq!(header.vlan_id(), 100);
    assert!(header.bpdu());
    assert_eq!(
        decode_isl_header(isl.get(..10).ok_or("isl short")?),
        Err(IslError::Truncated { available: 10 })
    );

    let mpls = [0x00, 0x10, 0x00, 64, 0x00, 0x20, 0x05, 32, 0x45];
    let (labels, rest) = decode_mpls_stack(&mpls, MPLS_DEFAULT_MAX_DEPTH)?;
    assert_eq!(labels.len(), 2);
    assert_eq!(labels.first().ok_or("first")?.value(), 0x100);
    assert!(labels.get(1).ok_or("second")?.bottom_of_stack());
    assert_eq!(rest, &[0x45]);
    assert_eq!(
        decode_mpls_stack(&[0x00, 0x00, 0x31, 64], MPLS_DEFAULT_MAX_DEPTH),
        Err(MplsError::InvalidSpecialPurposeLabel {
            value: 3,
            decoded: 1
        })
    );
    Ok(())
}

#[test]
fn vtp_subset_preserves_nested_vlan_tlvs() -> Result<(), Box<dyn Error>> {
    let mut vtp = vec![0_u8; 40];
    vtp.get_mut(..7)
        .ok_or("vtp header")?
        .copy_from_slice(&[1, 2, 1, 3, b'L', b'A', b'B']);
    vtp.get_mut(36..40)
        .ok_or("vtp revision")?
        .copy_from_slice(&17_u32.to_be_bytes());
    vtp.extend_from_slice(&[
        20, 1, 2, 4, 0x03, 0xea, 0x11, 0x00, 0x00, 0x01, 0x86, 0xaa, b'F', b'D', b'D', b'I', 0x08,
        1, 0x12, 0x34,
    ]);

    let decoded = decode_vtp(&vtp)?;
    let VtpKind::Subset { vlans, .. } = decoded.kind else {
        return Err("expected VTP subset".into());
    };
    let vlan = vlans.first().ok_or("missing VLAN")?;
    assert_eq!((vlan.status, vlan.vlan_type), (1, 2));
    assert_eq!((vlan.mtu, vlan.said), (4352, 100_010));
    assert_eq!(vlan.name, b"FDDI");
    let extension = vlan.tlvs.first().ok_or("missing nested TLV")?;
    assert_eq!(extension.tag, 0x08);
    assert_eq!(extension.values, [0x1234]);
    Ok(())
}

#[test]
fn eapol_start_round_trip_and_validation() -> Result<(), Box<dyn Error>> {
    let start = EapolFrame::start(2);
    assert_eq!(eapol_encoded_len(&start)?, EAPOL_HEADER_LEN);
    let mut buf = [0_u8; EAPOL_HEADER_LEN];
    assert_eq!(encode_eapol(&start, &mut buf)?, EAPOL_HEADER_LEN);
    assert_eq!(decode_eapol(&buf)?, start);

    let bad = EapolFrame {
        header: EapolHeader {
            version: 2,
            packet_type: EAPOL_PACKET_LOGOFF,
            body_length: 1,
        },
        body: &[0xff],
    };
    assert!(matches!(
        encode_eapol(&bad, &mut [0; 8]),
        Err(EapolEncodeError::NonEmptyControlPacket { .. })
    ));
    assert!(matches!(
        decode_eapol(&[2, EAPOL_PACKET_START, 0, 1, 0xaa]),
        Err(EapolError::NonEmptyControlPacket { .. })
    ));
    Ok(())
}

#[test]
fn mpls_keeps_label_class_and_ttl_separate() -> Result<(), Box<dyn Error>> {
    // Exercise every combination of the shared label and traffic-class octet
    for low in 0..=15_u8 {
        for class in 0..=7_u8 {
            let entry = [0xab, 0xcd, low * 16 + class * 2 + 1, 239];
            let (labels, rest) = decode_mpls_stack(&entry, 1)?;
            let label = labels.first().ok_or("missing label")?;
            assert_eq!(label.value(), 0x000a_bcd0 + u32::from(low));
            assert_eq!((label.traffic_class(), label.ttl()), (class, 239));
            assert_eq!(rest, []);
        }
    }
    Ok(())
}

#[test]
fn mpls_rejects_misplaced_special_labels() {
    for (octet, value) in [(0, 0), (0x11, 1), (0x20, 2), (0x30, 3)] {
        let result = decode_mpls_stack(&[0, 0, octet, 64], 1).map(|_| ());
        assert_eq!(
            result,
            Err(MplsError::InvalidSpecialPurposeLabel { value, decoded: 1 })
        );
        if let Err(error) = result {
            assert_eq!(
                error.to_string(),
                format!("invalid special-purpose MPLS label {value} at depth 1")
            );
        }
    }
}

#[test]
fn mpls_depth_limit_requires_another_whole_label() -> Result<(), Box<dyn Error>> {
    // Router alert followed by IPv6 explicit null at the bottom of the stack
    let stack = [0, 0, 0x10, 64, 0, 0, 0x21, 32, 0x60];
    assert_eq!(
        decode_mpls_stack(stack.get(..7).ok_or("short stack")?, 1),
        Err(MplsError::TruncatedStack { decoded: 1 })
    );
    assert_eq!(
        decode_mpls_stack(&stack, 1),
        Err(MplsError::StackDepthLimit { max_depth: 1 })
    );
    let (labels, rest) = decode_mpls_stack(&stack, 2)?;
    assert_eq!(labels.last().map(|label| label.value()), Some(2));
    assert_eq!(rest, &[0x60]);
    for (octet, value) in [(0x41, 4), (0xf1, 15)] {
        assert_eq!(
            decode_mpls_stack(&[0, 1, 0, 64, 0, 0, octet, 32], 2),
            Err(MplsError::UnsupportedSpecialPurposeLabel { value, decoded: 2 })
        );
    }
    Ok(())
}

#[test]
fn isl_alternate_prefix_preserves_user_bits() -> Result<(), Box<dyn Error>> {
    let bytes = [
        3, 0, 12, 0, 0, 0x0e, 0, 0, 0, 0, 0, 0, 0, 76, 0xaa, 0xaa, 3, 0, 0, 12, 0xff, 0xfe, 1, 2,
        3, 4,
    ];
    let header = decode_isl_header(&bytes)?;
    assert_eq!(header.destination_prefix(), [3, 0, 12, 0, 0]);
    assert_eq!(
        (header.media_type(), header.user(), header.priority()),
        (0, 14, 2)
    );
    assert_eq!((header.vlan_id(), header.bpdu()), (32767, false));
    assert_eq!((header.port_index, header.reserved), (0x0102, 0x0304));
    for (offset, byte, error) in [
        (0, 2, IslError::InvalidPrefix),
        (5, 0x2e, IslError::UnsupportedMedia(2)),
        (16, 0, IslError::InvalidLlcOrHsa),
        (19, 0, IslError::InvalidLlcOrHsa),
    ] {
        let mut invalid = bytes;
        *invalid.get_mut(offset).ok_or("ISL field")? = byte;
        assert_eq!(decode_isl_header(&invalid), Err(error));
    }
    Ok(())
}
