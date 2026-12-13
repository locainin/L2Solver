use l2_codecs::{
    FirstHopError::{Malformed, Truncated, Unsupported},
    HsrpHeader, IpFamily, VrrpHeader, decode_hsrp_v1, decode_hsrp_v2, decode_vrrp,
};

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
