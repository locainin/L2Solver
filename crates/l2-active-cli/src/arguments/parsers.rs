//! Clap value parsers shared across active CLI argument modules

use std::{
    net::Ipv4Addr,
    num::{NonZeroU8, NonZeroU16, NonZeroU32},
};

use l2_active_linux::InterfaceSelector;
use l2_core::MacAddress;

use super::{dhcp::Dhcpv6Duid, encapsulation::VxlanMobilitySource};

pub fn interface_selector(name: &str) -> Result<InterfaceSelector, String> {
    InterfaceSelector::new(name).map_err(|error| error.to_string())
}

pub(super) fn pppoe_service_name(value: &str) -> Result<String, String> {
    if value.len() <= l2_active::pppoe::MAX_SERVICE_NAME_LEN {
        Ok(value.to_owned())
    } else {
        Err(format!(
            "PPPoE Service-Name exceeds {} bytes",
            l2_active::pppoe::MAX_SERVICE_NAME_LEN
        ))
    }
}

pub fn ipv4_address(value: &str) -> Result<Ipv4Addr, String> {
    let address = value
        .parse::<Ipv4Addr>()
        .map_err(|error| error.to_string())?;
    l2_active::validate_ipv4_target(address).map_err(|error| error.to_string())?;
    Ok(address)
}

pub(super) fn ipv4_literal(value: &str) -> Result<Ipv4Addr, String> {
    value.parse::<Ipv4Addr>().map_err(|error| error.to_string())
}

pub fn mac_address(value: &str) -> Result<MacAddress, String> {
    let mut parts = value.split(':');
    let mut bytes = [0_u8; 6];
    for byte in &mut bytes {
        let Some(part) = parts.next() else {
            return Err("MAC address requires six hexadecimal octets".into());
        };
        let &[high, low] = part.as_bytes() else {
            return Err("MAC address requires two digits per octet".into());
        };
        let high = hex_nibble(high).ok_or("invalid hexadecimal MAC address")?;
        let low = hex_nibble(low).ok_or("invalid hexadecimal MAC address")?;
        *byte = (high << 4) | low;
    }
    if parts.next().is_some() {
        return Err("MAC address requires six hexadecimal octets".into());
    }
    MacAddress::new(bytes).map_err(|error| error.to_string())
}

pub(super) fn vxlan_mobility_source(value: &str) -> Result<VxlanMobilitySource, String> {
    let (mac, ip) = value
        .split_once('@')
        .ok_or_else(|| "VXLAN mobility source must use MAC@IP".to_owned())?;
    if ip.contains('@') {
        return Err("VXLAN mobility source must contain exactly one @ separator".to_owned());
    }
    Ok(VxlanMobilitySource {
        mac: mac_address(mac)?,
        ip: ipv4_address(ip)?,
    })
}

fn printable_ascii(value: &str, min: usize, max: usize, label: &str) -> Result<String, String> {
    if (min..=max).contains(&value.len()) && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
    {
        Ok(value.to_owned())
    } else if min == 0 {
        Err(format!(
            "{label} must be at most {max} printable ASCII bytes"
        ))
    } else {
        Err(format!(
            "{label} must contain {min} through {max} printable ASCII bytes"
        ))
    }
}

pub(super) fn dtp_domain(value: &str) -> Result<String, String> {
    printable_ascii(value, 0, 32, "DTP domain")
}

pub(super) fn stp_region(value: &str) -> Result<String, String> {
    printable_ascii(value, 1, 32, "MST region")
}

pub(super) fn vtp_text(value: &str) -> Result<String, String> {
    printable_ascii(value, 1, 32, "VTP text")
}

pub(super) fn cdp_identity(value: &str) -> Result<String, String> {
    printable_ascii(value, 1, 64, "CDP identity")
}

pub(super) fn cdp_device_prefix(value: &str) -> Result<String, String> {
    printable_ascii(value, 1, 61, "CDP Device ID prefix")
}

pub(super) fn lldp_port_id(value: &str) -> Result<String, String> {
    printable_ascii(value, 1, 64, "LLDP Port ID")
}

pub(super) fn udld_identity(value: &str) -> Result<String, String> {
    printable_ascii(value, 1, 64, "UDLD identity")
}

pub fn nonzero_u8_range<const MIN: u8, const MAX: u8>(value: &str) -> Result<NonZeroU8, String> {
    let parsed = value.parse::<u8>().map_err(|error| error.to_string())?;
    if !(MIN..=MAX).contains(&parsed) {
        return Err(format!("{parsed} is not in {MIN}..={MAX}"));
    }
    NonZeroU8::new(parsed).ok_or_else(|| format!("value must be in {MIN}..={MAX}"))
}

pub fn nonzero_u16_range<const MIN: u16, const MAX: u16>(
    value: &str,
) -> Result<NonZeroU16, String> {
    let parsed = value.parse::<u16>().map_err(|error| error.to_string())?;
    if !(MIN..=MAX).contains(&parsed) {
        return Err(format!("{parsed} is not in {MIN}..={MAX}"));
    }
    NonZeroU16::new(parsed).ok_or_else(|| format!("value must be in {MIN}..={MAX}"))
}

pub fn nonzero_u32_range<const MIN: u32, const MAX: u32>(
    value: &str,
) -> Result<NonZeroU32, String> {
    let parsed = value.parse::<u32>().map_err(|error| error.to_string())?;
    if !(MIN..=MAX).contains(&parsed) {
        return Err(format!("{parsed} is not in {MIN}..={MAX}"));
    }
    NonZeroU32::new(parsed).ok_or_else(|| format!("value must be in {MIN}..={MAX}"))
}

pub(super) fn hex_16(value: &str) -> Result<[u8; 16], String> {
    let bytes = decode_hex(value, 16, 16, "digest")?;
    bytes
        .try_into()
        .map_err(|_| "digest requires exactly 32 hexadecimal digits".into())
}

pub(super) fn hex_3(value: &str) -> Result<[u8; 3], String> {
    let bytes = decode_hex(value, 3, 3, "transaction")?;
    bytes
        .try_into()
        .map_err(|_| "transaction requires exactly six hexadecimal digits".into())
}

pub(super) fn duid(value: &str) -> Result<Dhcpv6Duid, String> {
    decode_hex(value, 1, 128, "DUID").map(Dhcpv6Duid)
}

fn decode_hex(value: &str, minimum: usize, maximum: usize, label: &str) -> Result<Vec<u8>, String> {
    let bytes = value.as_bytes();
    if !bytes.len().is_multiple_of(2) || !(minimum * 2..=maximum * 2).contains(&bytes.len()) {
        return Err(format!(
            "{label} requires {} through {} hexadecimal digits",
            minimum * 2,
            maximum * 2
        ));
    }
    let mut decoded = Vec::new();
    decoded
        .try_reserve_exact(bytes.len() / 2)
        .map_err(|_| format!("could not allocate {label}"))?;
    for &[high, low] in bytes.as_chunks::<2>().0 {
        let high = hex_nibble(high).ok_or_else(|| format!("{label} contains non-hex data"))?;
        let low = hex_nibble(low).ok_or_else(|| format!("{label} contains non-hex data"))?;
        decoded.push((high << 4) | low);
    }
    Ok(decoded)
}

const fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

pub(super) fn lldp_med_application(
    value: &str,
) -> Result<l2_active::discovery::LldpMedApplication, String> {
    match value {
        "voice" => Ok(l2_active::discovery::LldpMedApplication::Voice),
        "voice-signaling" => Ok(l2_active::discovery::LldpMedApplication::VoiceSignaling),
        _ => Err("LLDP-MED application must be voice or voice-signaling".into()),
    }
}

pub(super) fn dcbx_u8_array(value: &str) -> Result<[u8; 8], String> {
    let values = value
        .split(',')
        .map(|item| item.parse::<u8>().map_err(|_| "invalid DCBX byte"))
        .collect::<Result<Vec<_>, _>>()?;
    values
        .try_into()
        .map_err(|_| "DCBX profile requires exactly eight comma-separated values".into())
}

pub(super) fn dcbx_algorithms(value: &str) -> Result<[l2_active::discovery::DcbxTsa; 8], String> {
    let values = value
        .split(',')
        .map(|item| match item {
            "strict" => Ok(l2_active::discovery::DcbxTsa::Strict),
            "credit-based" => Ok(l2_active::discovery::DcbxTsa::CreditBasedShaper),
            "ets" => Ok(l2_active::discovery::DcbxTsa::EnhancedTransmissionSelection),
            "vendor" => Ok(l2_active::discovery::DcbxTsa::VendorSpecific),
            _ => Err("DCBX algorithm must be strict, credit-based, ets, or vendor"),
        })
        .collect::<Result<Vec<_>, _>>()?;
    values
        .try_into()
        .map_err(|_| "DCBX profile requires exactly eight comma-separated algorithms".into())
}

pub(super) fn dcbx_application(
    value: &str,
) -> Result<l2_active::discovery::DcbxApplication, String> {
    let mut fields = value.split(':');
    let priority = fields
        .next()
        .ok_or("missing DCBX priority")?
        .parse::<u8>()
        .map_err(|_| "invalid DCBX priority")?;
    let selector = match fields.next().ok_or("missing DCBX selector")? {
        "ethertype" => l2_active::discovery::DcbxApplicationSelector::EtherType,
        "tcp" => l2_active::discovery::DcbxApplicationSelector::TcpOrSctp,
        "udp" => l2_active::discovery::DcbxApplicationSelector::UdpOrDccp,
        "any" => l2_active::discovery::DcbxApplicationSelector::AnyTransportPort,
        _ => return Err("DCBX selector must be ethertype, tcp, udp, or any".into()),
    };
    let protocol = parse_u16_auto(fields.next().ok_or("missing DCBX protocol")?)?;
    if fields.next().is_some() {
        return Err("DCBX application has too many fields".into());
    }
    l2_active::discovery::DcbxApplication::new(priority, selector, protocol)
        .map_err(|error| error.to_string())
}

fn parse_u16_auto(value: &str) -> Result<u16, String> {
    if let Some(hex) = value.strip_prefix("0x") {
        if !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return u16::from_str_radix(hex, 16)
                .map_err(|_| "invalid 16-bit protocol value".into());
        }
        return Err("invalid 16-bit protocol value".into());
    }
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value
            .parse::<u16>()
            .map_err(|_| "invalid 16-bit protocol value".into());
    }
    Err("invalid 16-bit protocol value".into())
}

pub(super) fn pagp_learn(value: &str) -> Result<l2_active::pagp::PagpLearnCapability, String> {
    match value {
        "source" => Ok(l2_active::pagp::PagpLearnCapability::SourceBased),
        "arbitrary" => Ok(l2_active::pagp::PagpLearnCapability::Arbitrary),
        _ => Err("PAgP learn capability must be source or arbitrary".into()),
    }
}

pub(super) fn udld_opcode(value: &str) -> Result<l2_active::udld::UdldOpcode, String> {
    match value {
        "probe" => Ok(l2_active::udld::UdldOpcode::Probe),
        "echo" => Ok(l2_active::udld::UdldOpcode::Echo),
        _ => Err("UDLD opcode must be probe or echo".into()),
    }
}
