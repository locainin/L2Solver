//! Interpret only the VLAN attributes needed to identify the selected scope

use std::io;

use netlink_packet_core::{NetlinkBuffer, NlasIterator};
use netlink_packet_route::link::VlanFlags;

use crate::invalid_data;

use super::{VlanData, VlanProtocol, unsupported};

// Linux UAPI netlink message and attribute numbers for RTM_NEWLINK / VLAN inspection
const RTM_NEWLINK: u16 = 16;
const LINK_HEADER_BYTES: usize = 16;
const NLA_HEADER_BYTES: usize = 4;
const IFLA_LINK: u16 = 5;
const IFLA_LINKINFO: u16 = 18;
const IFLA_LINK_NETNSID: u16 = 37;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const IFLA_VLAN_ID: u16 = 1;
const IFLA_VLAN_FLAGS: u16 = 2;
const IFLA_VLAN_PROTOCOL: u16 = 5;

pub(super) fn decode_link(bytes: &[u8], ifindex: u32) -> io::Result<Option<VlanData>> {
    let packet = NetlinkBuffer::new_checked(bytes).map_err(invalid_data)?;
    if usize::try_from(packet.length()).ok() != Some(bytes.len()) {
        return Err(invalid_data("link reply has an unexpected length"));
    }
    if packet.message_type() != RTM_NEWLINK {
        return Err(invalid_data("link reply has an unexpected type"));
    }
    let payload = packet.payload();
    let header = payload
        .get(..LINK_HEADER_BYTES)
        .ok_or_else(|| invalid_data("short link message"))?;
    let reported_index = u32::from_ne_bytes(
        header
            .get(4..8)
            .and_then(|slice| slice.try_into().ok())
            .ok_or_else(|| invalid_data("short link header"))?,
    );
    if ifindex == 0 || reported_index != ifindex {
        return Err(invalid_data("link reply has a different interface index"));
    }
    let attrs = payload
        .get(LINK_HEADER_BYTES..)
        .ok_or_else(|| invalid_data("short link message"))?;
    let scan = scan_link_attributes(attrs)?;
    let Some(info_bytes) = scan.link_info else {
        return Ok(None);
    };
    let Some(vlan_data) = parse_vlan_info_data(info_bytes)? else {
        return Ok(None);
    };
    if scan.has_netnsid {
        return Err(unsupported("VLAN parent is in another network namespace"));
    }
    let parent_ifindex = scan
        .parent
        .filter(|index| *index != 0 && *index != ifindex)
        .ok_or_else(|| invalid_data("VLAN parent index is missing or invalid"))?;
    let (id, protocol, reorders_headers) = parse_vlan_attributes(vlan_data)?;
    Ok(Some(VlanData {
        id,
        protocol,
        parent_ifindex,
        reorders_headers,
    }))
}

struct LinkScan<'a> {
    link_info: Option<&'a [u8]>,
    parent: Option<u32>,
    has_netnsid: bool,
}

fn scan_link_attributes(attrs: &[u8]) -> io::Result<LinkScan<'_>> {
    let mut link_info = None;
    let mut parent = None;
    let mut has_netnsid = false;
    for item in NlasIterator::new(attrs) {
        let item = item.map_err(invalid_data)?;
        let kind = item.kind();
        let value = nla_value(&item)?;
        match kind {
            IFLA_LINK => {
                let index = u32::from_ne_bytes(<[u8; 4]>::try_from(value).map_err(invalid_data)?);
                if parent.replace(index).is_some() {
                    return Err(invalid_data("VLAN has duplicate parent indices"));
                }
            }
            IFLA_LINK_NETNSID => {
                let _ = <[u8; 4]>::try_from(value).map_err(invalid_data)?;
                has_netnsid = true;
            }
            IFLA_LINKINFO if link_info.replace(value).is_some() => {
                return Err(invalid_data("link reply has duplicate link information"));
            }
            _ => {}
        }
    }
    Ok(LinkScan {
        link_info,
        parent,
        has_netnsid,
    })
}

fn parse_vlan_info_data(info_bytes: &[u8]) -> io::Result<Option<&[u8]>> {
    let mut kind = None;
    let mut data = None;
    for item in NlasIterator::new(info_bytes) {
        let item = item.map_err(invalid_data)?;
        let nla_kind = item.kind();
        let value = nla_value(&item)?;
        match nla_kind {
            IFLA_INFO_KIND if kind.replace(value).is_some() => {
                return Err(invalid_data("link reply has duplicate link kinds"));
            }
            IFLA_INFO_DATA if data.replace(value).is_some() => {
                return Err(invalid_data("VLAN has duplicate link data"));
            }
            _ => {}
        }
    }
    let is_vlan = kind
        .map(|raw| raw.strip_suffix(&[0]).unwrap_or(raw))
        .is_some_and(|raw| raw == b"vlan");
    if !is_vlan {
        return Ok(None);
    }
    let data = data.ok_or_else(|| invalid_data("VLAN link data is missing"))?;
    Ok(Some(data))
}

fn parse_vlan_attributes(data: &[u8]) -> io::Result<(u16, VlanProtocol, bool)> {
    let mut id = None;
    let mut flags = None;
    let mut protocol = None;
    for item in NlasIterator::new(data) {
        let item = item.map_err(invalid_data)?;
        let kind = item.kind();
        let value = nla_value(&item)?;
        match kind {
            IFLA_VLAN_ID => {
                let parsed = u16::from_ne_bytes(<[u8; 2]>::try_from(value).map_err(invalid_data)?);
                if id.replace(parsed).is_some() {
                    return Err(invalid_data("VLAN has duplicate identifiers"));
                }
            }
            IFLA_VLAN_FLAGS => {
                let raw = <[u8; 8]>::try_from(value).map_err(invalid_data)?;
                let active = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
                if flags.replace(active).is_some() {
                    return Err(invalid_data("VLAN has duplicate flags"));
                }
            }
            IFLA_VLAN_PROTOCOL => {
                let raw = u16::from_be_bytes(<[u8; 2]>::try_from(value).map_err(invalid_data)?);
                let parsed = match raw {
                    0x8100 => VlanProtocol::Ieee8021Q,
                    0x88a8 => VlanProtocol::Ieee8021Ad,
                    _ => return Err(unsupported("unsupported VLAN protocol")),
                };
                if protocol.replace(parsed).is_some() {
                    return Err(invalid_data("duplicate VLAN protocol attribute"));
                }
            }
            _ => {}
        }
    }
    let id = id
        .filter(|value| *value <= 4094)
        .ok_or_else(|| invalid_data("VLAN identifier is missing or reserved"))?;
    let protocol = protocol.ok_or_else(|| invalid_data("VLAN protocol is missing"))?;
    // Linux omits the flags attribute when no flags are enabled
    let reorders_headers = flags.is_some_and(|active| active & VlanFlags::ReorderHdr.bits() != 0);
    Ok((id, protocol, reorders_headers))
}

fn nla_value<'a>(item: &netlink_packet_core::NlaBuffer<&'a [u8]>) -> io::Result<&'a [u8]> {
    let end = usize::from(item.length());
    item.into_inner()
        .get(NLA_HEADER_BYTES..end)
        .ok_or_else(|| invalid_data("invalid attribute bounds"))
}
