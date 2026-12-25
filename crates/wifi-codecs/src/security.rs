use crate::{
    AkmSuite, CipherSuite, ElementKind, GroupManagementCipherSuite, InformationElement,
    MAX_SECURITY_LIST_ENTRIES, PmfMode, SecurityError, SecurityProfile, SecurityProtocol,
};
use wifi_core::wire::{WireCursor, WireReadError};

/// Decode a bounded RSN or WPA security element
///
/// # Errors
///
/// Returns [`SecurityError`] when the element has the wrong type, is truncated,
/// exceeds a list budget, or contains an unsupported or invalid security layout
pub fn parse_security(element: &InformationElement<'_>) -> Result<SecurityProfile, SecurityError> {
    // The outer element decides whether WPA vendor bytes need removal
    let (protocol, bytes) = match element.kind() {
        ElementKind::Rsn => (SecurityProtocol::Rsn, element.bytes()),
        ElementKind::Wpa => (
            SecurityProtocol::WpaLegacy,
            element
                .bytes()
                .get(4..)
                .ok_or_else(|| SecurityError::Truncated {
                    context: "WPA vendor prefix",
                    needed: 4,
                    available: element.bytes().len(),
                })?,
        ),
        _ => return Err(SecurityError::WrongElement),
    };
    let mut cursor = WireCursor::new(bytes);
    let version = read_u16(&mut cursor, "security version")?;
    if version != 1 {
        return Err(SecurityError::UnsupportedVersion(version));
    }
    // Per IEEE 802.11-2020 section 9.4.2.24.1, RSN fields after Version may be omitted
    // at field boundaries, falling back to CCMP-128 / 802.1X / PMF disabled / BIP-CMAC-128
    let group_cipher = if protocol == SecurityProtocol::Rsn && cursor.remaining() == 0 {
        CipherSuite::Ccmp128
    } else {
        cipher(read_suite(&mut cursor, "group cipher")?)
    };
    let pairwise_ciphers = if protocol == SecurityProtocol::Rsn && cursor.remaining() == 0 {
        vec![CipherSuite::Ccmp128]
    } else {
        parse_ciphers(&mut cursor)?
    };
    let akms = if protocol == SecurityProtocol::Rsn && cursor.remaining() == 0 {
        vec![AkmSuite::Ieee8021x]
    } else {
        parse_akms(&mut cursor)?
    };
    let (pmf, group_management_cipher) = parse_tail(&mut cursor, protocol)?;
    Ok(SecurityProfile::new(
        protocol,
        group_cipher,
        pairwise_ciphers,
        akms,
        pmf,
        group_management_cipher,
    ))
}

fn parse_ciphers(cursor: &mut WireCursor<'_>) -> Result<Vec<CipherSuite>, SecurityError> {
    // Validate the count before reserving memory from untrusted input
    let count = list_count(cursor, "pairwise cipher")?;
    let mut suites = Vec::with_capacity(count);
    for _ in 0..count {
        suites.push(cipher(read_suite(cursor, "pairwise cipher")?));
    }
    Ok(suites)
}

fn parse_akms(cursor: &mut WireCursor<'_>) -> Result<Vec<AkmSuite>, SecurityError> {
    // AKM lists use the same bounded count rule as cipher lists
    let count = list_count(cursor, "AKM")?;
    let mut suites = Vec::with_capacity(count);
    for _ in 0..count {
        suites.push(akm(read_suite(cursor, "AKM")?));
    }
    Ok(suites)
}

fn list_count(cursor: &mut WireCursor<'_>, context: &'static str) -> Result<usize, SecurityError> {
    let count = usize::from(read_u16(cursor, context)?);
    if count == 0 {
        return Err(SecurityError::EmptySuiteList(context));
    }
    if count > MAX_SECURITY_LIST_ENTRIES {
        return Err(SecurityError::ListLimit {
            context,
            count,
            maximum: MAX_SECURITY_LIST_ENTRIES,
        });
    }
    Ok(count)
}

fn parse_tail(
    cursor: &mut WireCursor<'_>,
    protocol: SecurityProtocol,
) -> Result<(PmfMode, Option<GroupManagementCipherSuite>), SecurityError> {
    if protocol == SecurityProtocol::WpaLegacy {
        // WPA may append one two-byte capabilities field after its AKM list
        if cursor.remaining() == 2 {
            let _ = read_u16(cursor, "WPA capabilities")?;
        }
        ensure_empty(cursor)?;
        return Ok((PmfMode::Disabled, None));
    }
    if cursor.remaining() == 0 {
        return Ok((
            PmfMode::Disabled,
            Some(GroupManagementCipherSuite::BipCmac128),
        ));
    }
    let capabilities = read_u16(cursor, "RSN capabilities")?;
    let capable = capabilities & 0x0080 != 0;
    let required = capabilities & 0x0040 != 0;
    // Required PMF without capable PMF is internally inconsistent
    if required && !capable {
        return Err(SecurityError::InvalidPmf);
    }
    let group_management_cipher = parse_optional_pmkids(cursor)?;
    let pmf = if required {
        PmfMode::Required
    } else if capable {
        PmfMode::Capable
    } else {
        PmfMode::Disabled
    };
    Ok((pmf, Some(group_management_cipher)))
}

fn parse_optional_pmkids(
    cursor: &mut WireCursor<'_>,
) -> Result<GroupManagementCipherSuite, SecurityError> {
    if cursor.remaining() == 0 {
        return Ok(GroupManagementCipherSuite::BipCmac128);
    }
    let count = usize::from(read_u16(cursor, "PMKID count")?);
    if count > MAX_SECURITY_LIST_ENTRIES {
        return Err(SecurityError::ListLimit {
            context: "PMKID",
            count,
            maximum: MAX_SECURITY_LIST_ENTRIES,
        });
    }
    // Each PMKID is exactly sixteen bytes on the wire
    let bytes = count.checked_mul(16).ok_or(SecurityError::LengthOverflow)?;
    map_err(cursor.skip(bytes), "PMKID list")?;
    // Any remaining bytes after PMKIDs begin the 4-byte group management cipher suite
    let group_management_cipher = if cursor.remaining() == 0 {
        GroupManagementCipherSuite::BipCmac128
    } else {
        group_management_cipher(read_suite(cursor, "group management cipher")?)
    };
    ensure_empty(cursor)?;
    Ok(group_management_cipher)
}

const fn group_management_cipher(selector: [u8; 4]) -> GroupManagementCipherSuite {
    match selector {
        [0x00, 0x0f, 0xac, 6] => GroupManagementCipherSuite::BipCmac128,
        [0x00, 0x0f, 0xac, 7] => GroupManagementCipherSuite::NoGroupAddressedTraffic,
        [0x00, 0x0f, 0xac, 11] => GroupManagementCipherSuite::BipGmac128,
        [0x00, 0x0f, 0xac, 12] => GroupManagementCipherSuite::BipGmac256,
        [0x00, 0x0f, 0xac, 13] => GroupManagementCipherSuite::BipCmac256,
        other => GroupManagementCipherSuite::Unknown(other),
    }
}

const fn ensure_empty(cursor: &WireCursor<'_>) -> Result<(), SecurityError> {
    if cursor.remaining() != 0 {
        return Err(SecurityError::TrailingBytes(cursor.remaining()));
    }
    Ok(())
}

const fn cipher(selector: [u8; 4]) -> CipherSuite {
    // Unknown selectors remain evidence for future registry assignments
    match selector {
        [0x00, 0x0f, 0xac, 0] | [0x00, 0x50, 0xf2, 0] => CipherSuite::UseGroup,
        [0x00, 0x0f, 0xac, 1] | [0x00, 0x50, 0xf2, 1] => CipherSuite::Wep40,
        [0x00, 0x0f, 0xac, 2] | [0x00, 0x50, 0xf2, 2] => CipherSuite::Tkip,
        [0x00, 0x0f, 0xac, 4] | [0x00, 0x50, 0xf2, 4] => CipherSuite::Ccmp128,
        [0x00, 0x0f, 0xac, 5] | [0x00, 0x50, 0xf2, 5] => CipherSuite::Wep104,
        [0x00, 0x0f, 0xac, 6] => CipherSuite::BipCmac128,
        [0x00, 0x0f, 0xac, 7] => CipherSuite::NoGroupAddressedTraffic,
        [0x00, 0x0f, 0xac, 8] => CipherSuite::Gcmp128,
        [0x00, 0x0f, 0xac, 9] => CipherSuite::Gcmp256,
        [0x00, 0x0f, 0xac, 10] => CipherSuite::Ccmp256,
        other => CipherSuite::Unknown(other),
    }
}

const fn akm(selector: [u8; 4]) -> AkmSuite {
    // Unknown selectors are preserved instead of becoming malformed input
    match selector {
        [0x00, 0x0f, 0xac, 1] | [0x00, 0x50, 0xf2, 1] => AkmSuite::Ieee8021x,
        [0x00, 0x0f, 0xac, 2] | [0x00, 0x50, 0xf2, 2] => AkmSuite::Psk,
        [0x00, 0x0f, 0xac, 3] => AkmSuite::FtIeee8021x,
        [0x00, 0x0f, 0xac, 4] => AkmSuite::FtPsk,
        [0x00, 0x0f, 0xac, 5] => AkmSuite::Ieee8021xSha256,
        [0x00, 0x0f, 0xac, 6] => AkmSuite::PskSha256,
        [0x00, 0x0f, 0xac, 8] => AkmSuite::Sae,
        [0x00, 0x0f, 0xac, 9] => AkmSuite::FtSae,
        [0x00, 0x0f, 0xac, 11] => AkmSuite::SuiteB,
        [0x00, 0x0f, 0xac, 12] => AkmSuite::SuiteB192,
        [0x00, 0x0f, 0xac, 18] => AkmSuite::Owe,
        [0x00, 0x0f, 0xac, 24] => AkmSuite::SaeExtKey,
        other => AkmSuite::Unknown(other),
    }
}

fn read_u16(cursor: &mut WireCursor<'_>, context: &'static str) -> Result<u16, SecurityError> {
    map_err(cursor.read_u16_le(), context)
}

fn read_suite(
    cursor: &mut WireCursor<'_>,
    context: &'static str,
) -> Result<[u8; 4], SecurityError> {
    map_err(cursor.read_array(), context)
}

fn map_err<T>(result: Result<T, WireReadError>, context: &'static str) -> Result<T, SecurityError> {
    match result {
        Ok(value) => Ok(value),
        Err(WireReadError::Truncated { needed, available }) => Err(SecurityError::Truncated {
            context,
            needed,
            available,
        }),
        Err(WireReadError::Overflow) => Err(SecurityError::LengthOverflow),
    }
}
