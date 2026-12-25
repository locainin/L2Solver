use super::{Fingerprint, Protocol};
use crate::{FirstHopError, IpFamily, decode_hsrp_v1, decode_vrrp};

fn hsrp_version(payload: &[u8], family: IpFamily) -> Result<RedundancyVersion, FirstHopError> {
    // A group state TLV is distinct from the zero version byte in the fixed layout
    match payload.first() {
        None => Err(FirstHopError::Truncated),
        Some(&1) => {
            if crate::decode_hsrp_v2(payload)?.family != family {
                return Err(FirstHopError::Malformed);
            }
            Ok(RedundancyVersion::HsrpV2)
        }
        Some(_) if family == IpFamily::V4 => {
            decode_hsrp_v1(payload).map(|_| RedundancyVersion::HsrpV1)
        }
        Some(_) => Err(FirstHopError::Unsupported),
    }
}

pub fn hsrp(payload: &[u8], family: IpFamily) -> Fingerprint {
    fingerprint(Protocol::Hsrp, hsrp_version(payload, family).err(), false)
}

pub fn vrrp(payload: &[u8], family: IpFamily, capture_truncated: bool) -> Fingerprint {
    fingerprint(
        Protocol::Vrrp,
        decode_vrrp(payload, family).err(),
        capture_truncated,
    )
}

const fn fingerprint(
    protocol: Protocol,
    error: Option<FirstHopError>,
    capture_truncated: bool,
) -> Fingerprint {
    match error {
        Some(FirstHopError::Unsupported) => Fingerprint::unsupported(protocol),
        Some(FirstHopError::Malformed) => Fingerprint::malformed(protocol),
        Some(FirstHopError::Truncated) => Fingerprint::truncated(protocol),
        // Missing envelope bytes matter even when every advertised address was captured
        None if capture_truncated => Fingerprint::truncated(protocol),
        None => Fingerprint::observed(protocol),
    }
}

/// Version evidence for saved records, independent of the discovery policy
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedundancyVersion {
    HsrpV1,
    HsrpV2,
    VrrpV2,
    VrrpV3,
}

/// Read only the version of a structurally complete first-hop advertisement
///
/// The link protocol must have `EtherType` semantics. No identity, authentication
/// data or preference values are retained in the returned evidence
#[must_use]
pub fn redundancy_version(protocol: u16, packet: &[u8]) -> Option<RedundancyVersion> {
    use super::{ip_header_from_payload, transport, udp};
    let header = ip_header_from_payload(protocol, packet)?;
    if header.fragmented {
        return None;
    }
    let bytes = packet.get(..header.total_len)?;
    let family = match protocol {
        0x0800 => IpFamily::V4,
        0x86dd => IpFamily::V6,
        _ => return None,
    };
    match header.protocol {
        112 => {
            let body = bytes.get(header.header_len..)?;
            match decode_vrrp(body, family).ok()?.version {
                2 => Some(RedundancyVersion::VrrpV2),
                3 => Some(RedundancyVersion::VrrpV3),
                _ => None,
            }
        }
        17 => {
            let udp = transport::parse(header.protocol, bytes, header.header_len)?;
            let (src, dst) = udp.ports;
            if !udp.trailing_bytes.is_empty()
                || udp::protocol_for_ports(src, dst, family) != Some(Protocol::Hsrp)
            {
                return None;
            }
            hsrp_version(udp.payload, family).ok()
        }
        _ => None,
    }
}
