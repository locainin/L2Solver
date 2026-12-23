pub use wifi_codecs::{
    AkmSuite, CipherSuite, ElementKind, GroupManagementCipherSuite, InformationElement,
    MAX_SECURITY_LIST_ENTRIES, ManagementBody, ManagementError, PmfMode, SecurityError,
    SecurityProtocol, parse_management, parse_security,
};
use wifi_core::decode;

pub struct SecurityProfile;

impl SecurityProfile {
    #[must_use]
    pub fn new(
        _protocol: SecurityProtocol,
        _group_cipher: CipherSuite,
        _pairwise_ciphers: Vec<CipherSuite>,
        _akms: Vec<AkmSuite>,
        _pmf: PmfMode,
        _group_management_cipher: Option<GroupManagementCipherSuite>,
    ) -> Self {
        Self
    }
}

pub mod security {
    include!("../src/security.rs");

    #[test]
    fn security_list_limits() {
        use crate::SecurityError;

        let exact_bytes = 16_u16.to_le_bytes();
        let mut exact = Cursor::new(&exact_bytes);
        assert_eq!(list_count(&mut exact, "pairwise cipher"), Ok(16));

        let over_bytes = 17_u16.to_le_bytes();
        let mut over = Cursor::new(&over_bytes);
        assert_eq!(
            list_count(&mut over, "pairwise cipher"),
            Err(SecurityError::ListLimit {
                context: "pairwise cipher",
                count: 17,
                maximum: 16,
            })
        );
    }

    #[test]
    fn pmkid_list_limits() {
        use crate::SecurityError;

        let mut exact = vec![16, 0];
        exact.extend_from_slice(&vec![0; 16 * 16]);
        assert_eq!(
            parse_optional_pmkids(&mut Cursor::new(&exact)),
            Ok(GroupManagementCipherSuite::BipCmac128)
        );

        let mut over = vec![17, 0];
        over.extend_from_slice(&vec![0; 17 * 16]);
        assert_eq!(
            parse_optional_pmkids(&mut Cursor::new(&over)),
            Err(SecurityError::ListLimit {
                context: "PMKID",
                count: 17,
                maximum: 16,
            })
        );

        assert_eq!(
            parse_optional_pmkids(&mut Cursor::new(&[1, 0])),
            Err(SecurityError::Truncated {
                context: "PMKID list",
                needed: 18,
                available: 2,
            })
        );

        let mut one = vec![1, 0];
        one.extend_from_slice(&[0; 16]);
        assert_eq!(
            parse_optional_pmkids(&mut Cursor::new(&one)),
            Ok(GroupManagementCipherSuite::BipCmac128)
        );

        let group = [0, 0, 0, 0, 0, 0];
        assert_eq!(
            parse_optional_pmkids(&mut Cursor::new(&group)),
            Ok(GroupManagementCipherSuite::Unknown([0; 4]))
        );
        assert_eq!(
            ensure_empty(&Cursor::new(&[1])),
            Err(SecurityError::TrailingBytes(1))
        );
    }

    #[test]
    fn security_ie_tail() {
        use crate::{PmfMode, SecurityError, SecurityProtocol};

        for (capabilities, expected) in [
            (
                0_u16,
                Ok((
                    PmfMode::Disabled,
                    Some(GroupManagementCipherSuite::BipCmac128),
                )),
            ),
            (
                0x0080,
                Ok((
                    PmfMode::Capable,
                    Some(GroupManagementCipherSuite::BipCmac128),
                )),
            ),
            (0x0040, Err(SecurityError::InvalidPmf)),
            (
                0x00c0,
                Ok((
                    PmfMode::Required,
                    Some(GroupManagementCipherSuite::BipCmac128),
                )),
            ),
        ] {
            let bytes = capabilities.to_le_bytes();
            assert_eq!(
                parse_tail(&mut Cursor::new(&bytes), SecurityProtocol::Rsn),
                expected
            );
        }

        assert_eq!(
            parse_tail(&mut Cursor::new(&[1, 0]), SecurityProtocol::WpaLegacy),
            Ok((PmfMode::Disabled, None))
        );
    }
}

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

#[test]
fn beacon_exposes_fixed_fields_rsn() -> Result<(), Box<dyn std::error::Error>> {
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
    assert_eq!(beacon.timestamp(), 42);
    assert_eq!(beacon.beacon_interval(), 100);
    assert_eq!(beacon.capability(), 0x0010);
    assert_eq!(beacon.elements().len(), 3);
    assert_eq!(
        beacon
            .elements()
            .first()
            .map(wifi_codecs::InformationElement::kind),
        Some(ElementKind::Ssid)
    );

    let security = beacon
        .elements()
        .iter()
        .find(|element| element.kind() == ElementKind::Rsn)
        .ok_or("missing RSN element")?;
    assert_eq!(security.id(), 48);
    let security = parse_security(security)?;
    assert_eq!(security.protocol(), SecurityProtocol::Rsn);
    assert_eq!(security.group_cipher(), CipherSuite::Ccmp128);
    assert_eq!(security.pairwise_ciphers(), &[CipherSuite::Ccmp128]);
    assert_eq!(security.akms(), &[AkmSuite::Psk]);
    assert_eq!(security.pmf(), PmfMode::Required);
    assert_eq!(
        security.group_management_cipher(),
        Some(GroupManagementCipherSuite::BipCmac128)
    );
    Ok(())
}

#[test]
fn group_management_ciphers() -> Result<(), Box<dyn std::error::Error>> {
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
            4,
            GroupManagementCipherSuite::Unknown([0x00, 0x0f, 0xac, 4]),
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
        let bytes = management_frame(4, &raw);
        let frame = decode(&bytes)?;
        let decoded = parse_management(&frame)?;
        let ManagementBody::ProbeRequest(probe) = decoded.body() else {
            return Err("probe request was not recognized".into());
        };
        let element = probe.elements().first().ok_or("missing RSN element")?;
        let security = parse_security(element)?;
        assert_eq!(security.group_management_cipher(), Some(expected));
    }
    Ok(())
}

#[test]
fn assessment_information_elements_are_typed() -> Result<(), Box<dyn std::error::Error>> {
    let raw = [
        7, 3, b'U', b'S', b' ', 11, 1, 0, 45, 1, 0, 52, 1, 0, 54, 1, 0, 127, 1, 0, 191, 1, 0, 192,
        1, 0, 221, 4, 0x00, 0x50, 0xf2, 1, 221, 4, 0x00, 0x50, 0xf2, 4, 244, 1, 0, 255, 2, 35, 0,
        255, 2, 108, 0, 1, 1, 2, 50, 1, 4, 61, 1, 6, 221, 3, 0, 0x50, 0xf2, 255, 1, 36, 255, 1,
        106, 255, 1, 240,
    ];
    let bytes = management_frame(4, &raw);
    let frame = decode(&bytes)?;
    let decoded = parse_management(&frame)?;
    let ManagementBody::ProbeRequest(probe) = decoded.body() else {
        return Err("probe request was not recognized".into());
    };
    let kinds: Vec<_> = probe
        .elements()
        .iter()
        .map(wifi_codecs::InformationElement::kind)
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
fn truncated_elements_report_the_missing_bytes() -> Result<(), Box<dyn std::error::Error>> {
    // The first element occupies three bytes. A missing length points at
    // byte four, while a short value points at the second element's ID
    for (body, offset, needed, available) in [
        (&[0, 1, b'a', 3][..], 4, 5, 4),
        (&[0, 1, b'a', 3, 2, 6][..], 3, 7, 6),
    ] {
        let bytes = management_frame(4, body);
        assert_eq!(
            parse_management(&decode(&bytes)?),
            Err(ManagementError::TruncatedElement {
                offset,
                needed,
                available,
            })
        );
    }
    Ok(())
}

#[test]
fn full_length_element_preserves_the_next_header() -> Result<(), Box<dyn std::error::Error>> {
    let value = [0xa5; 255];
    let mut body = vec![222, 255];
    body.extend(value);
    body.extend([3, 1, 11]);
    let bytes = management_frame(4, &body);
    let parsed = parse_management(&decode(&bytes)?)?;
    let ManagementBody::ProbeRequest(probe) = parsed.body() else {
        return Err("missing probe request".into());
    };
    let [unknown, channel] = probe.elements() else {
        return Err("expected exactly two elements".into());
    };
    assert_eq!(unknown.id(), 222);
    assert_eq!(unknown.bytes(), value);
    assert_eq!(channel.kind(), ElementKind::DsParameter);
    assert_eq!(channel.bytes(), [11]);
    Ok(())
}

#[test]
fn empty_extension_cannot_borrow_the_next_id() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = management_frame(4, &[255, 0, 35, 0]);
    let error = parse_management(&decode(&bytes)?)
        .err()
        .ok_or("accepted empty extension")?;
    assert!(matches!(
        error,
        ManagementError::InvalidElement { id: 255, .. }
    ));
    assert_eq!(
        error.to_string(),
        "invalid 802.11 information element 255: extension ID is missing"
    );
    Ok(())
}

#[test]
fn reassociation_fields_end_before_the_ssid() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = management_frame(
        2,
        &[
            0x34, 0x12, 0x78, 0x56, // Capability and listen interval
            2, 3, 4, 5, 6, 7, // Current access point
            0, 2, b'a', b'b',
        ],
    );
    let parsed = parse_management(&decode(&bytes)?)?;
    let ManagementBody::ReassociationRequest(request) = parsed.body() else {
        return Err("missing reassociation request".into());
    };
    assert_eq!(request.capability, 0x1234);
    assert_eq!(request.listen_interval, 0x5678);
    assert_eq!(request.current_access_point.octets(), [2, 3, 4, 5, 6, 7]);
    let [ssid] = request.elements.as_slice() else {
        return Err("expected one element after the address".into());
    };
    assert_eq!(ssid.kind(), ElementKind::Ssid);
    assert_eq!(ssid.bytes(), b"ab");
    Ok(())
}

#[test]
fn management_action_frames() -> Result<(), Box<dyn std::error::Error>> {
    for payload in [&[][..], &[10, 11, 12]] {
        let bytes = management_frame(13, &[&[7, 9][..], payload].concat());
        let frame = decode(&bytes)?;
        let decoded = parse_management(&frame)?;
        let ManagementBody::Action(action) = decoded.body() else {
            return Err("action body was not recognized".into());
        };
        assert_eq!(
            (action.category, action.action, action.payload),
            (7, 9, payload)
        );
    }
    for short in [&[][..], &[7]] {
        let bytes = management_frame(13, short);
        assert_eq!(
            parse_management(&decode(&bytes)?),
            Err(ManagementError::TruncatedBody {
                context: "action header",
                needed: 2,
                available: short.len()
            })
        );
    }
    Ok(())
}

#[test]
fn fixed_error() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = management_frame(8, &[]);
    let frame = decode(&bytes)?;
    assert_eq!(
        parse_management(&frame),
        Err(ManagementError::TruncatedBody {
            context: "beacon fixed fields",
            needed: 12,
            available: 0,
        })
    );
    Ok(())
}

#[test]
fn protected_management_body_not_parsed() -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = management_frame(12, &[1, 0]);
    let control = bytes.get_mut(1).ok_or("missing frame flags")?;
    *control |= 0x40;
    let frame = decode(&bytes)?;

    assert_eq!(
        parse_management(&frame),
        Err(ManagementError::ProtectedBody)
    );
    Ok(())
}

#[test]
fn fragmented_management_rejected() -> Result<(), Box<dyn std::error::Error>> {
    for (more_fragments, fragment_number) in [(true, 0), (false, 1)] {
        let mut bytes = management_frame(8, &[0; 12]);
        if more_fragments {
            *bytes.get_mut(1).ok_or("missing frame flags")? |= 0x04;
        }
        *bytes.get_mut(22).ok_or("missing sequence")? = fragment_number;
        assert_eq!(
            parse_management(&decode(&bytes)?),
            Err(ManagementError::FragmentedBody)
        );
    }
    Ok(())
}

#[test]
fn fixed_management_subtypes_enforce_lengths() -> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        (0_u8, 4_usize),
        (1, 6),
        (2, 10),
        (3, 6),
        (5, 12),
        (10, 2),
        (11, 6),
        (12, 2),
    ];
    for (subtype, required) in cases {
        let body = vec![0_u8; required];
        assert!(parse_management(&decode(&management_frame(subtype, &body))?).is_ok());
        let shorter = body.split_last().ok_or("missing fixed body")?.1;
        assert!(
            matches!(
                parse_management(&decode(&management_frame(subtype, shorter))?),
                Err(ManagementError::TruncatedBody { needed, available, .. })
                    if needed == required && available == shorter.len()
            ),
            "subtype {subtype}"
        );
    }
    Ok(())
}

#[test]
fn non_management_frame_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = management_frame(0, &[]);
    let first = bytes.get_mut(0).ok_or("missing frame control")?;
    *first = 0x08;
    let frame = decode(&bytes)?;

    assert_eq!(
        parse_management(&frame),
        Err(ManagementError::NotManagement)
    );
    Ok(())
}

#[test]
fn rsn_suite_count_is_bounded() -> Result<(), Box<dyn std::error::Error>> {
    let mut body = Vec::from(1_u16.to_le_bytes());
    body.extend_from_slice(&[0, 0x0f, 0xac, 4]);
    body.extend_from_slice(&17_u16.to_le_bytes());
    let mut raw = vec![48, u8::try_from(body.len()).unwrap_or_default()];
    raw.extend_from_slice(&body);
    let bytes = management_frame(4, &raw);
    let frame = decode(&bytes)?;
    let decoded = parse_management(&frame)?;
    let ManagementBody::ProbeRequest(probe) = decoded.body() else {
        return Err("probe request was not recognized".into());
    };
    let element = probe.elements().first().ok_or("missing RSN element")?;

    assert!(parse_security(element).is_err());
    Ok(())
}

#[test]
fn wpa_capabilities() -> Result<(), Box<dyn std::error::Error>> {
    let mut body = vec![0x00, 0x50, 0xf2, 1];
    body.extend_from_slice(&1_u16.to_le_bytes());
    body.extend_from_slice(&[0x00, 0x50, 0xf2, 4]);
    body.extend_from_slice(&1_u16.to_le_bytes());
    body.extend_from_slice(&[0x00, 0x50, 0xf2, 4]);
    body.extend_from_slice(&1_u16.to_le_bytes());
    body.extend_from_slice(&[0x00, 0x50, 0xf2, 2]);
    let mut raw = vec![221, u8::try_from(body.len())?];
    raw.extend_from_slice(&body);

    let bytes = management_frame(4, &raw);
    let frame = decode(&bytes)?;
    let decoded = parse_management(&frame)?;
    let ManagementBody::ProbeRequest(probe) = decoded.body() else {
        return Err("probe request was not recognized".into());
    };
    let element = probe.elements().first().ok_or("missing WPA element")?;
    let security = parse_security(element)?;
    assert_eq!(security.protocol(), SecurityProtocol::WpaLegacy);
    assert_eq!(security.group_cipher(), CipherSuite::Ccmp128);
    assert_eq!(security.pairwise_ciphers(), &[CipherSuite::Ccmp128]);
    assert_eq!(security.akms(), &[AkmSuite::Psk]);
    assert_eq!(security.pmf(), PmfMode::Disabled);
    Ok(())
}

#[test]
fn wpa_optional_capabilities_are_accepted() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        wpa_protocol(&[0x34, 0x12])?,
        Ok(SecurityProtocol::WpaLegacy)
    );
    Ok(())
}

#[test]
fn wpa_capabilities_tail_two_bytes() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(wpa_protocol(&[0x34])?, Err(SecurityError::TrailingBytes(1)));
    assert_eq!(
        wpa_protocol(&[0x34, 0x12, 0x56])?,
        Err(SecurityError::TrailingBytes(3))
    );
    Ok(())
}

fn wpa_protocol(
    tail: &[u8],
) -> Result<Result<SecurityProtocol, SecurityError>, Box<dyn std::error::Error>> {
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

    let bytes = management_frame(4, &raw);
    let frame = decode(&bytes)?;
    let decoded = parse_management(&frame)?;
    let ManagementBody::ProbeRequest(probe) = decoded.body() else {
        return Err("probe request was not recognized".into());
    };
    let element = probe.elements().first().ok_or("missing WPA element")?;
    Ok(parse_security(element).map(|profile| profile.protocol()))
}

#[test]
fn management_errors() {
    assert_eq!(
        ManagementError::NotManagement.to_string(),
        "802.11 frame is not management traffic"
    );
    assert_eq!(
        SecurityError::InvalidPmf.to_string(),
        "PMF required bit set without PMF capability"
    );
}

#[test]
fn zero_length_elements_still_count_toward_limit() -> Result<(), Box<dyn std::error::Error>> {
    let mut body = vec![0; 12];
    body.extend([222, 0].repeat(256));
    let bytes = management_frame(8, &body);
    let parsed = parse_management(&decode(&bytes)?)?;
    let ManagementBody::Beacon(beacon) = parsed.body() else {
        return Err("missing beacon".into());
    };
    assert_eq!(beacon.elements().len(), 256);
    assert!(
        beacon
            .elements()
            .iter()
            .all(|item| item.kind() == ElementKind::Unknown(222) && item.bytes().is_empty())
    );
    body.extend([222, 0]);
    let excess = management_frame(8, &body);
    assert!(matches!(
        parse_management(&decode(&excess)?),
        Err(ManagementError::ElementLimit { maximum: 256 })
    ));
    Ok(())
}

#[test]
fn unknown_management_subtypes_keep_the_raw_body() -> Result<(), Box<dyn std::error::Error>> {
    for subtype in [6, 7, 9, 14, 15] {
        let bytes = management_frame(subtype, &[0xff, 0x80, 0]);
        let frame = decode(&bytes)?;
        let result = parse_management(&frame)?;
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
fn security_errors_identify_the_failed_field() -> Result<(), Box<dyn std::error::Error>> {
    for (offset, value, expected) in [
        (2, 2, SecurityError::UnsupportedVersion(2)),
        (8, 0, SecurityError::EmptySuiteList("pairwise cipher")),
        (14, 0, SecurityError::EmptySuiteList("AKM")),
        (20, 0x40, SecurityError::InvalidPmf),
    ] {
        let mut raw = rsn_ie();
        *raw.get_mut(offset).ok_or("missing field")? = value;
        let bytes = management_frame(4, &raw);
        let frame = decode(&bytes)?;
        let parsed = parse_management(&frame)?;
        let ManagementBody::ProbeRequest(request) = parsed.body() else {
            return Err("missing elements".into());
        };
        let rsn = request.elements().first().ok_or("missing RSN")?;
        assert_eq!(parse_security(rsn).err(), Some(expected));
    }
    Ok(())
}
