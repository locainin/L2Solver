//! Encode one complete broadcast DHCP discovery frame

use std::{net::Ipv4Addr, num::NonZeroU32};

use l2_core::MacAddress;
use smoltcp::wire::{DhcpMessageType, DhcpPacket, DhcpRepr, EthernetAddress};

use crate::wire::encode_ipv4_udp_array;

use super::DhcpError;

const DHCP_LEN: usize = 300;
pub(super) const FRAME_LEN: usize = 14 + 20 + 8 + DHCP_LEN;
/// Standard RFC 2131 parameter request list: subnet mask, router, DNS, domain, lease, server ID
const PARAMETER_REQUEST_LIST: &[u8] = &[1, 3, 6, 15, 51, 54];
const MAX_MESSAGE_SIZE: u16 = 1_500;

pub(super) fn discover(
    source: MacAddress,
    transaction: NonZeroU32,
) -> Result<[u8; FRAME_LEN], DhcpError> {
    let payload = dhcp_payload(source, transaction)?;
    encode_ipv4_udp_array::<FRAME_LEN>(
        [0xff; 6],
        source.bytes(),
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::BROADCAST,
        64,
        68,
        67,
        &payload,
    )
    .ok_or(DhcpError::Encoding)
}

fn dhcp_payload(source: MacAddress, transaction: NonZeroU32) -> Result<[u8; DHCP_LEN], DhcpError> {
    let mut payload = [0_u8; DHCP_LEN];
    let mut packet =
        DhcpPacket::new_checked(payload.as_mut_slice()).map_err(|_| DhcpError::Encoding)?;
    let client_mac = EthernetAddress(source.bytes());
    let representation = DhcpRepr {
        message_type: DhcpMessageType::Discover,
        transaction_id: transaction.get(),
        secs: 0,
        client_hardware_address: client_mac,
        client_ip: Ipv4Addr::UNSPECIFIED,
        your_ip: Ipv4Addr::UNSPECIFIED,
        server_ip: Ipv4Addr::UNSPECIFIED,
        router: None,
        subnet_mask: None,
        relay_agent_ip: Ipv4Addr::UNSPECIFIED,
        broadcast: true,
        requested_ip: None,
        client_identifier: Some(client_mac),
        server_identifier: None,
        parameter_request_list: Some(PARAMETER_REQUEST_LIST),
        dns_servers: None,
        max_size: Some(MAX_MESSAGE_SIZE),
        lease_duration: None,
        renew_duration: None,
        rebind_duration: None,
        additional_options: &[],
    };
    representation
        .emit(&mut packet)
        .map_err(|_| DhcpError::Encoding)?;
    Ok(payload)
}
