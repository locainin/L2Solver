use l2_codecs::{
    FirstHopError::{Malformed, Truncated, Unsupported},
    GlbpAuthPosture, GlbpGatewayState, HsrpAuthPosture, HsrpHeader, IpFamily, VrrpHeader,
    classify_hsrp_v1_auth, classify_hsrp_v2_auth, decode_glbp_hello, decode_hsrp_v1,
    decode_hsrp_v2, decode_vrrp,
};

fn glbp_hello() -> Vec<u8> {
    let mut payload = vec![1, 0, 0, 1, 0, 0, 2, 0, 0, 0, 0, 1];
    payload.extend_from_slice(&[
        1, 28, 0, 32, 0, 100, 0, 0, 0, 0, 0x0b, 0xb8, 0, 0, 0x27, 0x10, 0x02, 0x58, 0x38, 0x40, 0,
        0, 1, 4, 192, 0, 2, 1,
    ]);
    payload
}

#[test]
fn glbp_hello_decodes_bounded_election_claims() -> Result<(), Box<dyn std::error::Error>> {
    let payload = glbp_hello();
    let hello = decode_glbp_hello(&payload)?;
    assert_eq!(hello.group, 1);
    assert_eq!(hello.owner_id, [2, 0, 0, 0, 0, 1]);
    assert_eq!(hello.state, GlbpGatewayState::Active);
    assert_eq!(hello.priority, 100);
    assert_eq!(hello.hello_millis, 3_000);
    assert_eq!(hello.hold_millis, 10_000);
    assert_eq!(hello.redirect_seconds, 600);
    assert_eq!(hello.forwarder_timeout_seconds, 14_400);
    assert_eq!(hello.virtual_ip, std::net::Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(hello.authentication, GlbpAuthPosture::None);

    let mut zero_redirect = payload.clone();
    zero_redirect
        .get_mut(28..30)
        .ok_or("missing redirect timer")?
        .copy_from_slice(&0_u16.to_be_bytes());
    let zero_decoded = decode_glbp_hello(&zero_redirect)?;
    assert_eq!(zero_decoded.redirect_seconds, 0);
    assert_eq!(zero_decoded.forwarder_timeout_seconds, 14_400);

    for end in 0..payload.len() {
        assert!(decode_glbp_hello(payload.get(..end).ok_or("prefix")?).is_err());
    }
    Ok(())
}

#[test]
fn glbp_hello_rejects_unknown_or_ambiguous_profile() {
    let original = glbp_hello();
    for (index, value) in [
        (0, 2),
        (1, 1),
        (4, 1),
        (6, 1),
        (12, 2),
        (13, 27),
        (14, 1),
        (15, 7),
        (16, 1),
        (18, 1),
        (34, 2),
        (35, 5),
    ] {
        let mut invalid = original.clone();
        if let Some(field) = invalid.get_mut(index) {
            *field = value;
        }
        assert!(decode_glbp_hello(&invalid).is_err(), "index {index}");
    }
    let mut duplicate = original;
    duplicate.extend_from_slice(&[
        1, 28, 0, 32, 0, 100, 0, 0, 0, 0, 0x0b, 0xb8, 0, 0, 0x27, 0x10, 0x02, 0x58, 0x38, 0x40, 0,
        0, 1, 4, 192, 0, 2, 1,
    ]);
    assert!(decode_glbp_hello(&duplicate).is_err());
}

#[test]
fn glbp_authentication_is_redacted_to_posture() -> Result<(), Box<dyn std::error::Error>> {
    let mut payload = glbp_hello();
    payload.extend_from_slice(&[3, 9, 1, 5]);
    payload.extend_from_slice(b"s3crt");
    let decoded = decode_glbp_hello(&payload)?;
    assert_eq!(decoded.authentication, GlbpAuthPosture::Plaintext);
    let rendered = format!("{decoded:?}");
    assert!(!rendered.contains("s3crt"));

    let mut none = glbp_hello();
    none.extend_from_slice(&[3, 4, 0, 0]);
    assert_eq!(
        decode_glbp_hello(&none)?.authentication,
        GlbpAuthPosture::None
    );
    Ok(())
}

#[test]
fn hsrp_v1_checks_the_fixed_header() {
    let mut body = [
        0, 2, 16, 3, 10, 100, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1,
    ];
    for len in 0..body.len() {
        assert_eq!(decode_hsrp_v1(body.split_at(len).0), Err(Truncated));
    }
    assert_eq!(
        decode_hsrp_v1(&body),
        Ok(HsrpHeader {
            opcode: 2,
            state: 16,
            group: 17,
            family: IpFamily::V4
        })
    );
    body[7] = 1;
    assert_eq!(decode_hsrp_v1(&body), Err(Malformed));
    body[0] = 2;
    assert_eq!(decode_hsrp_v1(&body), Err(Unsupported));
}

#[test]
fn hsrp_v2_bounds_group_and_optional_tlvs() {
    let mut body = [0; 42];
    body[..8].copy_from_slice(&[1, 40, 2, 0, 6, 6, 15, 255]);
    for len in 0..body.len() {
        assert_eq!(decode_hsrp_v2(body.split_at(len).0), Err(Truncated));
    }
    let expected = Ok(HsrpHeader {
        opcode: 0,
        state: 6,
        group: 4095,
        family: IpFamily::V6,
    });
    assert_eq!(decode_hsrp_v2(&body), expected);
    for (tail, error) in [
        (&[2][..], Truncated),
        (&[2, 0], Malformed),
        (&[3, 7], Malformed),
        (&[4, 28], Truncated),
        (&[99, 0], Unsupported),
    ] {
        let mut invalid = body.to_vec();
        invalid.extend_from_slice(tail);
        assert_eq!(decode_hsrp_v2(&invalid), Err(error));
    }
    let mut extended = body.to_vec();
    extended.extend_from_slice(&[2, 4, 0, 1, 0, 0]);
    extended.extend_from_slice(&[3, 8, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(decode_hsrp_v2(&extended), expected);
    extended.pop();
    assert_eq!(decode_hsrp_v2(&extended), Err(Truncated));
    assert_eq!(decode_hsrp_v2(&body.repeat(2)), Err(Malformed));
    body[5] = 4;
    assert_eq!(decode_hsrp_v2(&body).map(|h| h.family), Ok(IpFamily::V4));
    for (index, value, error) in [
        (0, 2, Unsupported),
        (1, 39, Malformed),
        (2, 9, Unsupported),
        (3, 3, Malformed),
        (4, 16, Malformed),
        (5, 5, Unsupported),
        (6, 16, Malformed),
    ] {
        let mut invalid = body;
        if let Some(field) = invalid.get_mut(index) {
            *field = value;
        }
        assert_eq!(decode_hsrp_v2(&invalid), Err(error));
    }
}

#[test]
fn vrrp_bounds_addresses_by_family() {
    let mut body = [0; 40];
    body[..4].copy_from_slice(&[0x31, 7, 90, 2]);
    for (family, size) in [(IpFamily::V4, 16), (IpFamily::V6, 40)] {
        for len in 0..size {
            assert_eq!(decode_vrrp(body.split_at(len).0, family), Err(Truncated));
        }
        assert_eq!(
            decode_vrrp(body.split_at(size).0, family),
            Ok(VrrpHeader {
                version: 3,
                virtual_router_id: 7,
                priority: 90,
                address_count: 2
            })
        );
    }
    body[0] = 0x21;
    assert_eq!(decode_vrrp(&body, IpFamily::V6), Err(Unsupported));
    assert_eq!(decode_vrrp(&body, IpFamily::V4).map(|h| h.version), Ok(2));
    body[3] = 255;
    assert_eq!(decode_vrrp(&body, IpFamily::V4), Err(Truncated));
    body[3] = 0;
    assert_eq!(decode_vrrp(&body, IpFamily::V4), Err(Malformed));
}

#[test]
fn hsrp_v2_bounds_opaque_extension() {
    const SAVED: &[u8] = &[
        1, 40, 2, 1, 3, 4, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 28, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    // The group alone is complete until the first extension byte appears
    for end in 43..SAVED.len() {
        assert_eq!(decode_hsrp_v2(SAVED.split_at(end).0), Err(Truncated));
    }
    assert_eq!(
        decode_hsrp_v2(SAVED),
        Ok(HsrpHeader {
            opcode: 1,
            state: 3,
            group: 256,
            family: l2_codecs::passive::IpFamily::V4,
        })
    );
}

#[test]
fn hsrp_v2_rejects_duplicate_or_mixed_auth_tlvs_and_bounds_tlv_count() {
    let mut base = [0_u8; 42];
    base[..8].copy_from_slice(&[1, 40, 2, 0, 6, 4, 0, 1]);
    let text_zero = [3, 8, 0, 0, 0, 0, 0, 0, 0, 0];
    let md5 = [
        4, 28, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];

    // Single MD5 TLV classifies as Md5; adding a trailing text TLV must not downgrade it
    let single_md5 = [base.as_slice(), &md5].concat();
    assert_eq!(
        classify_hsrp_v2_auth(&single_md5),
        Some(HsrpAuthPosture::Md5)
    );

    for combined in [
        [base.as_slice(), &md5, &text_zero].concat(),
        [base.as_slice(), &text_zero, &md5].concat(),
        [base.as_slice(), &text_zero, &text_zero].concat(),
        [base.as_slice(), &md5, &md5].concat(),
    ] {
        assert_eq!(decode_hsrp_v2(&combined), Err(Malformed));
        assert_eq!(classify_hsrp_v2_auth(&combined), None);
    }

    // HSRP v2 TLV budget accepts 64 extensions and rejects 65
    let iface_tlv = [2_u8, 4, 0, 1, 0, 0];
    let at_limit = [base.as_slice(), &iface_tlv.repeat(64)].concat();
    assert!(decode_hsrp_v2(&at_limit).is_ok());
    let over_limit = [base.as_slice(), &iface_tlv.repeat(65)].concat();
    assert_eq!(decode_hsrp_v2(&over_limit), Err(Malformed));
}

#[test]
fn hsrp_v1_auth_bounds_tlv_count_and_rejects_duplicate_md5() {
    let header = [
        0_u8, 0, 16, 3, 10, 100, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1,
    ];
    let mut md5 = vec![4_u8, 28, 1];
    md5.resize(30, 0);
    assert_eq!(
        classify_hsrp_v1_auth(&[header.as_slice(), &md5].concat()),
        Some(HsrpAuthPosture::Md5)
    );
    assert_eq!(
        classify_hsrp_v1_auth(&[header.as_slice(), &md5, &md5].concat()),
        None
    );

    let unknown_tlv = [9_u8, 0];
    assert_eq!(
        classify_hsrp_v1_auth(&[header.as_slice(), &unknown_tlv.repeat(64)].concat()),
        Some(HsrpAuthPosture::NoneOrEmpty)
    );
    assert_eq!(
        classify_hsrp_v1_auth(&[header.as_slice(), &unknown_tlv.repeat(65)].concat()),
        None
    );
}
