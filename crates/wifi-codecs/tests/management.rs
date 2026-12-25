use std::error::Error;

use wifi_codecs::{
    AkmSuite, CipherSuite, ElementKind, GroupManagementCipherSuite, InformationElement,
    ManagementBody, ManagementError, PmfMode, SecurityError, SecurityProfile, SecurityProtocol,
    iter_elements, parse_beacon_view, parse_management, parse_security,
};
use wifi_core::decode;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn management_frame(subtype: u8, body: &[u8]) -> Vec<u8> {
    let frame_control = u16::from(subtype) << 4;
    let mut bytes = Vec::from(frame_control.to_le_bytes());
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(&[0xff; 6]);
    bytes.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    bytes.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(body);
    bytes
}

fn rsn_element(body: &[u8]) -> TestResult<Vec<u8>> {
    let mut ie = vec![48, u8::try_from(body.len())?];
    ie.extend_from_slice(body);
    Ok(ie)
}

fn rsn_ie() -> Vec<u8> {
    let mut body = Vec::from(1_u16.to_le_bytes());
    body.extend_from_slice(&[0x00, 0x0f, 0xac, 4]);
    body.extend_from_slice(&1_u16.to_le_bytes());
    body.extend_from_slice(&[0x00, 0x0f, 0xac, 4]);
    body.extend_from_slice(&1_u16.to_le_bytes());
    body.extend_from_slice(&[0x00, 0x0f, 0xac, 2]);
    body.extend_from_slice(&0x00c0_u16.to_le_bytes());
    let mut ie = vec![48, u8::try_from(body.len()).unwrap_or_default()];
    ie.extend_from_slice(&body);
    ie
}

fn parse_single_security(raw_ie: &[u8]) -> TestResult<Result<SecurityProfile, SecurityError>> {
    let mut iter = iter_elements(raw_ie);
    let element = iter.next().ok_or("missing IE")??;
    assert!(iter.next().is_none());
    Ok(parse_security(&element))
}

fn wpa_ie(tail: &[u8]) -> TestResult<Vec<u8>> {
    let mut body = vec![0x00, 0x50, 0xf2, 1];
    body.extend_from_slice(&1_u16.to_le_bytes());
    body.extend_from_slice(&[0x00, 0x50, 0xf2, 4]);
    body.extend_from_slice(&1_u16.to_le_bytes());
    body.extend_from_slice(&[0x00, 0x50, 0xf2, 4]);
    body.extend_from_slice(&1_u16.to_le_bytes());
    body.extend_from_slice(&[0x00, 0x50, 0xf2, 2]);
    body.extend_from_slice(tail);
    let mut raw = vec![221, u8::try_from(body.len())?];
    raw.extend_from_slice(&body);
    Ok(raw)
}

#[test]
fn beacon_and_zero_alloc_view_match() -> TestResult {
    let mut body = Vec::from(42_u64.to_le_bytes());
    body.extend_from_slice(&100_u16.to_le_bytes());
    body.extend_from_slice(&0x0010_u16.to_le_bytes());
    body.extend_from_slice(&[0, 4]);
    body.extend_from_slice(b"Corp");
    body.extend_from_slice(&[3, 1, 6]);
    body.extend_from_slice(&rsn_ie());
    let bytes = management_frame(8, &body);
    let frame = decode(&bytes)?;

    let decoded = parse_management(&frame)?;
    let ManagementBody::Beacon(beacon) = decoded.body() else {
        return Err("beacon body was not recognized".into());
    };
    let view = parse_beacon_view(&frame)?;
    assert_eq!(
        (view.timestamp(), view.beacon_interval(), view.capability()),
        (42, 100, 0x0010)
    );
    let view_elements: Vec<_> = view.elements().collect::<Result<_, _>>()?;
    assert_eq!(view_elements.as_slice(), beacon.elements());

    let security = beacon
        .elements()
        .iter()
        .find(|element| element.kind() == ElementKind::Rsn)
        .ok_or("missing RSN element")?;
    let profile = parse_security(security)?;
    assert_eq!(profile.protocol(), SecurityProtocol::Rsn);
    assert_eq!(profile.group_cipher(), CipherSuite::Ccmp128);
    assert_eq!(profile.pairwise_ciphers(), &[CipherSuite::Ccmp128]);
    assert_eq!(profile.akms(), &[AkmSuite::Psk]);
    assert_eq!(profile.pmf(), PmfMode::Required);
    assert_eq!(
        profile.group_management_cipher(),
        Some(GroupManagementCipherSuite::BipCmac128)
    );
    Ok(())
}

#[test]
fn sha256_akms_sae_ext_key_and_no_group_cipher_decoded() -> TestResult {
    let mut body = Vec::from(1_u16.to_le_bytes());
    body.extend_from_slice(&[0x00, 0x0f, 0xac, 7]); // NoGroupAddressedTraffic
    body.extend_from_slice(&1_u16.to_le_bytes());
    body.extend_from_slice(&[0x00, 0x0f, 0xac, 8]); // GCMP-128
    body.extend_from_slice(&3_u16.to_le_bytes());
    body.extend_from_slice(&[0x00, 0x0f, 0xac, 5]); // 802.1X-SHA256
    body.extend_from_slice(&[0x00, 0x0f, 0xac, 6]); // PSK-SHA256
    body.extend_from_slice(&[0x00, 0x0f, 0xac, 24]); // SAE-EXT-KEY
    body.extend_from_slice(&0x00c0_u16.to_le_bytes());

    let profile = parse_single_security(&rsn_element(&body)?)??;
    assert_eq!(profile.group_cipher(), CipherSuite::NoGroupAddressedTraffic);
    assert_eq!(profile.pairwise_ciphers(), &[CipherSuite::Gcmp128]);
    assert_eq!(
        profile.akms(),
        &[
            AkmSuite::Ieee8021xSha256,
            AkmSuite::PskSha256,
            AkmSuite::SaeExtKey,
        ]
    );
    Ok(())
}

#[test]
fn wpa3_sae_authentication_preserves_raw_crypto_payload() -> TestResult {
    // SAE Commit (alg=3, seq=1, status=0): group=19 + 32B scalar + 64B element (not TLV IEs!)
    let mut sae_commit = Vec::new();
    sae_commit.extend_from_slice(&3_u16.to_le_bytes());
    sae_commit.extend_from_slice(&1_u16.to_le_bytes());
    sae_commit.extend_from_slice(&0_u16.to_le_bytes());
    let crypto_tail = [0x13, 0x00, 0xff, 0xfe, 0x01, 0x02, 0x03];
    sae_commit.extend_from_slice(&crypto_tail);

    let sae_bytes = management_frame(11, &sae_commit);
    let frame = decode(&sae_bytes)?;
    let parsed = parse_management(&frame)?;
    let ManagementBody::Authentication(auth) = parsed.body() else {
        return Err("missing authentication body".into());
    };
    assert_eq!((auth.algorithm, auth.sequence, auth.status), (3, 1, 0));
    assert_eq!(auth.elements, []);
    assert_eq!(auth.payload, &crypto_tail);

    // SAE Confirm (alg=3, seq=2, status=0): send-confirm + 32B confirm hash
    let mut sae_confirm = vec![3, 0, 2, 0, 0, 0];
    sae_confirm.extend_from_slice(&[0x01, 0x00, 0xaa, 0xbb, 0xcc]);
    let confirm_bytes = management_frame(11, &sae_confirm);
    let confirm_frame = decode(&confirm_bytes)?;
    let confirm_parsed = parse_management(&confirm_frame)?;
    let ManagementBody::Authentication(confirm) = confirm_parsed.body() else {
        return Err("missing SAE confirm body".into());
    };
    assert_eq!(confirm.payload, &[0x01, 0x00, 0xaa, 0xbb, 0xcc]);

    // Open System authentication (alg=0) still parses TLV elements normally
    let open_auth = [0, 0, 1, 0, 0, 0, 0, 2, b'O', b'K'];
    let open_bytes = management_frame(11, &open_auth);
    let open_frame = decode(&open_bytes)?;
    let open_parsed = parse_management(&open_frame)?;
    let ManagementBody::Authentication(open) = open_parsed.body() else {
        return Err("missing open auth body".into());
    };
    assert_eq!(open.payload, []);
    assert_eq!(open.elements.len(), 1);
    Ok(())
}

#[test]
fn minimal_rsne_and_truncated_group_mgmt_cipher() -> TestResult {
    // IEEE 802.11-2020 section 9.4.2.24.1 minimal RSNEs at valid field boundaries
    let version_only = parse_single_security(&[48, 2, 1, 0])??;
    assert_eq!(version_only.group_cipher(), CipherSuite::Ccmp128);
    assert_eq!(version_only.pairwise_ciphers(), &[CipherSuite::Ccmp128]);
    assert_eq!(version_only.akms(), &[AkmSuite::Ieee8021x]);
    assert_eq!(version_only.pmf(), PmfMode::Disabled);

    let version_group = parse_single_security(&[48, 6, 1, 0, 0x00, 0x0f, 0xac, 2])??;
    assert_eq!(version_group.group_cipher(), CipherSuite::Tkip);
    assert_eq!(version_group.pairwise_ciphers(), &[CipherSuite::Ccmp128]);
    assert_eq!(version_group.akms(), &[AkmSuite::Ieee8021x]);

    let version_group_pairwise =
        parse_single_security(&[48, 12, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 8])??;
    assert_eq!(
        version_group_pairwise.pairwise_ciphers(),
        &[CipherSuite::Gcmp128]
    );
    assert_eq!(version_group_pairwise.akms(), &[AkmSuite::Ieee8021x]);

    // Truncated 1..=3 byte Group Management Cipher must report Truncated, not TrailingBytes
    for partial_len in 1_usize..=3 {
        let mut raw = rsn_ie();
        raw.extend_from_slice(&0_u16.to_le_bytes()); // PMKID count = 0
        raw.extend(std::iter::repeat_n(0x00, partial_len));
        *raw.get_mut(1).ok_or("missing len")? = u8::try_from(raw.len() - 2)?;
        assert!(
            matches!(
                parse_single_security(&raw)?,
                Err(SecurityError::Truncated {
                    context: "group management cipher",
                    ..
                })
            ),
            "partial_len={partial_len}"
        );
    }

    // Extra trailing byte after full 4-byte group management cipher still reports TrailingBytes
    let mut extra = rsn_ie();
    extra.extend_from_slice(&[0, 0, 0x00, 0x0f, 0xac, 6, 0x99]);
    *extra.get_mut(1).ok_or("missing len")? = u8::try_from(extra.len() - 2)?;
    assert_eq!(
        parse_single_security(&extra)?,
        Err(SecurityError::TrailingBytes(1))
    );
    Ok(())
}

#[test]
fn group_management_ciphers_and_pmf_modes() -> TestResult {
    for (selector, expected) in [
        (6, GroupManagementCipherSuite::BipCmac128),
        (7, GroupManagementCipherSuite::NoGroupAddressedTraffic),
        (11, GroupManagementCipherSuite::BipGmac128),
        (12, GroupManagementCipherSuite::BipGmac256),
        (13, GroupManagementCipherSuite::BipCmac256),
        (
            2,
            GroupManagementCipherSuite::Unknown([0x00, 0x0f, 0xac, 2]),
        ),
        (
            99,
            GroupManagementCipherSuite::Unknown([0x00, 0x0f, 0xac, 99]),
        ),
    ] {
        let mut raw = rsn_ie();
        *raw.get_mut(1).ok_or("missing RSN length")? = 26;
        raw.extend_from_slice(&0_u16.to_le_bytes());
        raw.extend_from_slice(&[0x00, 0x0f, 0xac, selector]);
        let security = parse_single_security(&raw)??;
        assert_eq!(security.group_management_cipher(), Some(expected));
    }

    for (capabilities, expected) in [
        (0x0000_u16, Ok(PmfMode::Disabled)),
        (0x0080, Ok(PmfMode::Capable)),
        (0x0040, Err(SecurityError::InvalidPmf)),
        (0x00c0, Ok(PmfMode::Required)),
    ] {
        let mut raw = rsn_ie();
        let cap_bytes = capabilities.to_le_bytes();
        raw.get_mut(20..22)
            .ok_or("missing capabilities")?
            .copy_from_slice(&cap_bytes);
        assert_eq!(
            parse_single_security(&raw)?.map(|p| p.pmf()),
            expected,
            "caps={capabilities:#06x}"
        );
    }
    Ok(())
}

#[test]
fn security_list_and_pmkid_limits_via_public_api() -> TestResult {
    // 16 pairwise ciphers accepted; 17 rejected
    let build_pairwise = |count: u16| -> TestResult<Vec<u8>> {
        let mut body = Vec::from(1_u16.to_le_bytes());
        body.extend_from_slice(&[0x00, 0x0f, 0xac, 4]);
        body.extend_from_slice(&count.to_le_bytes());
        for _ in 0..count {
            body.extend_from_slice(&[0x00, 0x0f, 0xac, 4]);
        }
        body.extend_from_slice(&1_u16.to_le_bytes());
        body.extend_from_slice(&[0x00, 0x0f, 0xac, 2]);
        rsn_element(&body)
    };
    assert!(parse_single_security(&build_pairwise(16)?)?.is_ok());
    assert_eq!(
        parse_single_security(&build_pairwise(17)?)?,
        Err(SecurityError::ListLimit {
            context: "pairwise cipher",
            count: 17,
            maximum: 16,
        })
    );

    // PMKID list truncation, exact count 1, and over-limit 17
    let mut trunc_pmkid = rsn_ie();
    trunc_pmkid.extend_from_slice(&1_u16.to_le_bytes());
    *trunc_pmkid.get_mut(1).ok_or("len")? = u8::try_from(trunc_pmkid.len() - 2)?;
    assert!(matches!(
        parse_single_security(&trunc_pmkid)?,
        Err(SecurityError::Truncated {
            context: "PMKID list",
            ..
        })
    ));

    let mut one_pmkid = rsn_ie();
    one_pmkid.extend_from_slice(&1_u16.to_le_bytes());
    one_pmkid.extend_from_slice(&[0x55; 16]);
    *one_pmkid.get_mut(1).ok_or("len")? = u8::try_from(one_pmkid.len() - 2)?;
    assert_eq!(
        parse_single_security(&one_pmkid)??.group_management_cipher(),
        Some(GroupManagementCipherSuite::BipCmac128)
    );

    let mut over_pmkid = rsn_ie();
    over_pmkid.extend_from_slice(&17_u16.to_le_bytes());
    *over_pmkid.get_mut(1).ok_or("len")? = u8::try_from(over_pmkid.len() - 2)?;
    assert_eq!(
        parse_single_security(&over_pmkid)?,
        Err(SecurityError::ListLimit {
            context: "PMKID",
            count: 17,
            maximum: 16,
        })
    );
    Ok(())
}

#[test]
fn assessment_information_elements_are_typed() -> TestResult {
    let raw = [
        7, 3, b'U', b'S', b' ', 11, 1, 0, 45, 1, 0, 52, 1, 0, 54, 1, 0, 127, 1, 0, 191, 1, 0, 192,
        1, 0, 221, 4, 0x00, 0x50, 0xf2, 1, 221, 4, 0x00, 0x50, 0xf2, 4, 244, 1, 0, 255, 2, 35, 0,
        255, 2, 108, 0, 1, 1, 2, 50, 1, 4, 61, 1, 6, 221, 3, 0, 0x50, 0xf2, 255, 1, 36, 255, 1,
        106, 255, 1, 240,
    ];
    let bytes = management_frame(4, &raw);
    let decoded = parse_management(&decode(&bytes)?)?;
    let ManagementBody::ProbeRequest(probe) = decoded.body() else {
        return Err("probe request was not recognized".into());
    };
    let kinds: Vec<_> = probe
        .elements()
        .iter()
        .map(InformationElement::kind)
        .collect();

    assert_eq!(
        kinds,
        [
            ElementKind::Country,
            ElementKind::BssLoad,
            ElementKind::HtCapabilities,
            ElementKind::NeighborReport,
            ElementKind::MobilityDomain,
            ElementKind::ExtendedCapabilities,
            ElementKind::VhtCapabilities,
            ElementKind::VhtOperation,
            ElementKind::Wpa,
            ElementKind::Wps,
            ElementKind::RsnExtension,
            ElementKind::HeCapabilities,
            ElementKind::EhtCapabilities,
            ElementKind::SupportedRates,
            ElementKind::ExtendedSupportedRates,
            ElementKind::HtOperation,
            ElementKind::VendorSpecific,
            ElementKind::HeOperation,
            ElementKind::EhtOperation,
            ElementKind::Extension(240),
        ]
    );
    Ok(())
}

#[test]
fn element_framing_boundaries_and_limits() -> TestResult {
    for (body, offset, needed, available) in [
        (&[0, 1, b'a', 3][..], 4, 5, 4),
        (&[0, 1, b'a', 3, 2, 6][..], 3, 7, 6),
    ] {
        assert_eq!(
            parse_management(&decode(&management_frame(4, body))?),
            Err(ManagementError::TruncatedElement {
                offset,
                needed,
                available,
            })
        );
    }

    let value = [0xa5; 255];
    let mut full = vec![222, 255];
    full.extend(value);
    full.extend([3, 1, 11]);
    let full_bytes = management_frame(4, &full);
    let parsed = parse_management(&decode(&full_bytes)?)?;
    let ManagementBody::ProbeRequest(probe) = parsed.body() else {
        return Err("missing probe request".into());
    };
    let [unknown, channel] = probe.elements() else {
        return Err("expected exactly two elements".into());
    };
    assert_eq!((unknown.id(), unknown.bytes()), (222, value.as_slice()));
    assert_eq!(
        (channel.kind(), channel.bytes()),
        (ElementKind::DsParameter, [11].as_slice())
    );

    assert!(matches!(
        parse_management(&decode(&management_frame(4, &[255, 0, 35, 0]))?),
        Err(ManagementError::InvalidElement { id: 255, .. })
    ));

    let mut limit_body = vec![0; 12];
    limit_body.extend([222, 0].repeat(256));
    let ok_bytes = management_frame(8, &limit_body);
    let ok_frame = decode(&ok_bytes)?;
    assert_eq!(parse_beacon_view(&ok_frame)?.elements().count(), 256);

    limit_body.extend([222, 0]);
    let over_bytes = management_frame(8, &limit_body);
    let over_frame = decode(&over_bytes)?;
    assert_eq!(
        parse_beacon_view(&over_frame),
        Err(ManagementError::ElementLimit { maximum: 256 })
    );
    Ok(())
}

#[test]
fn management_subtypes_guards_and_lengths() -> TestResult {
    let reassoc = management_frame(
        2,
        &[0x34, 0x12, 0x78, 0x56, 2, 3, 4, 5, 6, 7, 0, 2, b'a', b'b'],
    );
    let parsed = parse_management(&decode(&reassoc)?)?;
    let ManagementBody::ReassociationRequest(request) = parsed.body() else {
        return Err("missing reassociation request".into());
    };
    assert_eq!(
        (
            request.capability,
            request.listen_interval,
            request.current_access_point.octets()
        ),
        (0x1234, 0x5678, [2, 3, 4, 5, 6, 7])
    );

    for payload in [&[][..], &[10, 11, 12]] {
        let bytes = management_frame(13, &[&[7, 9][..], payload].concat());
        let decoded = parse_management(&decode(&bytes)?)?;
        let ManagementBody::Action(action) = decoded.body() else {
            return Err("action body was not recognized".into());
        };
        assert_eq!(
            (action.category, action.action, action.payload),
            (7, 9, payload)
        );
    }
    assert!(matches!(
        parse_management(&decode(&management_frame(13, &[7]))?),
        Err(ManagementError::TruncatedBody {
            needed: 2,
            available: 1,
            ..
        })
    ));

    // Protected, fragmented, and non-management rejections
    let mut prot = management_frame(12, &[1, 0]);
    *prot.get_mut(1).ok_or("flags")? |= 0x40;
    assert_eq!(
        parse_management(&decode(&prot)?),
        Err(ManagementError::ProtectedBody)
    );

    let mut frag = management_frame(8, &[0; 12]);
    *frag.get_mut(1).ok_or("flags")? |= 0x04;
    assert_eq!(
        parse_management(&decode(&frag)?),
        Err(ManagementError::FragmentedBody)
    );

    let mut data = management_frame(0, &[]);
    *data.get_mut(0).ok_or("fc")? = 0x08;
    assert_eq!(
        parse_management(&decode(&data)?),
        Err(ManagementError::NotManagement)
    );
    Ok(())
}

#[test]
fn fixed_management_subtype_lengths() -> TestResult {
    for (subtype, required) in [
        (0_u8, 4_usize),
        (1, 6),
        (2, 10),
        (3, 6),
        (5, 12),
        (10, 2),
        (11, 6),
        (12, 2),
    ] {
        let body = vec![0_u8; required];
        assert!(parse_management(&decode(&management_frame(subtype, &body))?).is_ok());
        let shorter = body.split_last().ok_or("missing fixed body")?.1;
        assert!(matches!(
            parse_management(&decode(&management_frame(subtype, shorter))?),
            Err(ManagementError::TruncatedBody { needed, available, .. })
                if needed == required && available == shorter.len()
        ));
    }

    for subtype in [6_u8, 7, 9, 14, 15] {
        let raw_bytes = management_frame(subtype, &[0xff, 0x80, 0]);
        let result = parse_management(&decode(&raw_bytes)?)?;
        assert_eq!(
            result.subtype(),
            wifi_core::ManagementSubtype::Other(subtype)
        );
        assert!(matches!(
            result.body(),
            ManagementBody::Other([0xff, 0x80, 0])
        ));
    }
    Ok(())
}

#[test]
fn wpa_and_security_error_fields() -> TestResult {
    let base = parse_single_security(&wpa_ie(&[])?)??;
    assert_eq!(
        (
            base.protocol(),
            base.group_cipher(),
            base.pairwise_ciphers(),
            base.akms(),
            base.pmf()
        ),
        (
            SecurityProtocol::WpaLegacy,
            CipherSuite::Ccmp128,
            [CipherSuite::Ccmp128].as_slice(),
            [AkmSuite::Psk].as_slice(),
            PmfMode::Disabled,
        )
    );
    assert_eq!(
        parse_single_security(&wpa_ie(&[0x34, 0x12])?)?.map(|p| p.protocol()),
        Ok(SecurityProtocol::WpaLegacy)
    );
    assert_eq!(
        parse_single_security(&wpa_ie(&[0x34])?)?,
        Err(SecurityError::TrailingBytes(1))
    );
    assert_eq!(
        parse_single_security(&wpa_ie(&[0x34, 0x12, 0x56])?)?,
        Err(SecurityError::TrailingBytes(3))
    );

    for (offset, value, expected) in [
        (2, 2, SecurityError::UnsupportedVersion(2)),
        (8, 0, SecurityError::EmptySuiteList("pairwise cipher")),
        (14, 0, SecurityError::EmptySuiteList("AKM")),
        (20, 0x40, SecurityError::InvalidPmf),
    ] {
        let mut raw = rsn_ie();
        *raw.get_mut(offset).ok_or("missing field")? = value;
        assert_eq!(parse_single_security(&raw)?.err(), Some(expected));
    }
    Ok(())
}
