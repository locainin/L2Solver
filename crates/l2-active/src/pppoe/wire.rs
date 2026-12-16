//! RFC 2516 PADI encoding and strictly correlated PADO decoding

use l2_core::{EthernetFrame, FrameField};
use l2_onpath::MacAddress;

use super::{PppoeDiscoveryPlanError, PppoeDiscoveryProbe, PppoePado};

const PPPOE_DISCOVERY_ETHERTYPE: u16 = 0x8863;
const PPPOE_VERSION_TYPE: u8 = 0x11;
const PADI_CODE: u8 = 0x09;
const PADO_CODE: u8 = 0x07;
const TAG_END_OF_LIST: u16 = 0x0000;
const TAG_SERVICE_NAME: u16 = 0x0101;
const TAG_AC_NAME: u16 = 0x0102;
const TAG_HOST_UNIQ: u16 = 0x0103;
const TAG_AC_COOKIE: u16 = 0x0104;
const TAG_RELAY_SESSION_ID: u16 = 0x0110;
const MAX_TAGS: usize = 32;
const MAX_AC_NAME_LEN: usize = 256;
const MAX_OPAQUE_TAG_LEN: usize = 512;

struct ParsedTags {
    service_name: Vec<u8>,
    ac_name: Vec<u8>,
    ac_cookie: Option<Vec<u8>>,
    relay_session_id: Option<Vec<u8>>,
}

pub(super) fn padi(
    source_mac: MacAddress,
    service_name: &[u8],
    host_unique: [u8; 16],
) -> Result<Vec<u8>, PppoeDiscoveryPlanError> {
    // Write the 6-byte PPPoE header and both tags into a single payload buffer
    let tags_len = 4_usize
        .checked_add(service_name.len())
        .and_then(|n| n.checked_add(4 + host_unique.len()))
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(PppoeDiscoveryPlanError::ServiceNameTooLong)?;
    let mut payload = Vec::with_capacity(6 + usize::from(tags_len));
    payload.extend_from_slice(&[PPPOE_VERSION_TYPE, PADI_CODE, 0, 0]);
    payload.extend_from_slice(&tags_len.to_be_bytes());
    push_tag(&mut payload, TAG_SERVICE_NAME, service_name)?;
    push_tag(&mut payload, TAG_HOST_UNIQ, &host_unique)?;
    let pad_len = 46_usize.saturating_sub(payload.len());
    let ethernet = EthernetFrame {
        destination: [0xff; 6],
        source: source_mac.bytes(),
        vlan_tags: Vec::new(),
        field: FrameField::EtherType(PPPOE_DISCOVERY_ETHERTYPE),
        payload: &payload,
        padding: crate::wire::zero_pad(pad_len).unwrap_or(&[]),
    };
    let mut frame = vec![0_u8; 14 + payload.len() + pad_len];
    l2_core::encode(&ethernet, &mut frame).map_err(PppoeDiscoveryPlanError::Encode)?;
    Ok(frame)
}

pub(super) fn pado(probe: &PppoeDiscoveryProbe, bytes: &[u8]) -> Option<PppoePado> {
    let ethernet = l2_core::decode(bytes).ok()?;
    if !ethernet.vlan_tags.is_empty()
        || ethernet.field != FrameField::EtherType(PPPOE_DISCOVERY_ETHERTYPE)
        || ethernet.destination != probe.source_mac.bytes()
    {
        return None;
    }
    let source_mac = MacAddress::new(ethernet.source).ok()?;
    let &[
        version_type,
        code,
        session_hi,
        session_lo,
        length_hi,
        length_lo,
        ref rest @ ..,
    ] = ethernet.payload
    else {
        return None;
    };
    if version_type != PPPOE_VERSION_TYPE || code != PADO_CODE || [session_hi, session_lo] != [0, 0]
    {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([length_hi, length_lo]));
    let tags = rest.get(..length)?;
    let parsed = parse_tags(tags, probe.host_unique, probe.service_name())?;
    Some(PppoePado {
        source_mac,
        ac_name: parsed.ac_name,
        service_name: parsed.service_name,
        ac_cookie: parsed.ac_cookie,
        relay_session_id: parsed.relay_session_id,
    })
}

fn parse_tags(tags: &[u8], host_unique: [u8; 16], requested_service: &[u8]) -> Option<ParsedTags> {
    let mut offset = 0;
    let mut count = 0;
    let mut service_name: Option<&[u8]> = None;
    let mut ac_name: Option<&[u8]> = None;
    let mut matched_host = false;
    let mut ac_cookie: Option<&[u8]> = None;
    let mut relay_session_id: Option<&[u8]> = None;
    while offset < tags.len() {
        count += 1;
        if count > MAX_TAGS {
            return None;
        }
        let header = tags.get(offset..offset.checked_add(4)?)?;
        let &[kind_hi, kind_lo, length_hi, length_lo] = header else {
            return None;
        };
        let kind = u16::from_be_bytes([kind_hi, kind_lo]);
        let value_len = usize::from(u16::from_be_bytes([length_hi, length_lo]));
        offset = offset.checked_add(4)?;
        let end = offset.checked_add(value_len)?;
        let value = tags.get(offset..end)?;
        offset = end;
        match kind {
            TAG_END_OF_LIST if value.is_empty() && offset == tags.len() => break,
            TAG_SERVICE_NAME if value.len() <= super::MAX_SERVICE_NAME_LEN => {
                // RFC 2516 §5.2 allows multiple Service-Name tags; prefer an exact match or keep the first valid tag
                if service_name.is_none() || value == requested_service {
                    service_name = Some(value);
                }
            }
            TAG_AC_NAME
                if ac_name.is_none() && !value.is_empty() && value.len() <= MAX_AC_NAME_LEN =>
            {
                ac_name = Some(value);
            }
            TAG_HOST_UNIQ if !matched_host && value == host_unique => matched_host = true,
            TAG_AC_COOKIE if ac_cookie.is_none() && value.len() <= MAX_OPAQUE_TAG_LEN => {
                ac_cookie = Some(value);
            }
            TAG_RELAY_SESSION_ID
                if relay_session_id.is_none() && value.len() <= MAX_OPAQUE_TAG_LEN =>
            {
                relay_session_id = Some(value);
            }
            TAG_END_OF_LIST | TAG_SERVICE_NAME | TAG_AC_NAME | TAG_HOST_UNIQ | TAG_AC_COOKIE
            | TAG_RELAY_SESSION_ID => return None,
            _ => {}
        }
    }
    if !matched_host {
        return None;
    }
    Some(ParsedTags {
        ac_name: ac_name?.to_vec(),
        service_name: service_name?.to_vec(),
        ac_cookie: ac_cookie.map(ToOwned::to_owned),
        relay_session_id: relay_session_id.map(ToOwned::to_owned),
    })
}

fn push_tag(output: &mut Vec<u8>, kind: u16, value: &[u8]) -> Result<(), PppoeDiscoveryPlanError> {
    let length =
        u16::try_from(value.len()).map_err(|_| PppoeDiscoveryPlanError::ServiceNameTooLong)?;
    output.extend_from_slice(&kind.to_be_bytes());
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
    Ok(())
}
