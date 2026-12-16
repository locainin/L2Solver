//! Typed, single-send DHCPRELEASE lease-control assessment

use std::{fmt, net::Ipv4Addr, num::NonZeroU32, sync::atomic::AtomicBool, time::Instant};

use l2_onpath::MacAddress;
use smoltcp::wire::{DhcpMessageType, DhcpPacket, DhcpRepr, EthernetAddress};

use crate::{ActiveLink, Limits, RunError, RunSummary, session, wire::encode_ipv4_udp_array};

const DHCP_LEN: usize = 300;
const FRAME_LEN: usize = 14 + 20 + 8 + DHCP_LEN;

/// A scoped DHCPRELEASE could not be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum DhcpReleaseError {
    /// Client and server must be distinct usable unicast endpoints
    InvalidScope,
    /// The fixed DHCPRELEASE frame could not be encoded
    Encoding,
}

impl fmt::Display for DhcpReleaseError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScope => output.write_str(
                "DHCPRELEASE requires distinct usable client and server IPv4 and MAC endpoints",
            ),
            Self::Encoding => output.write_str("cannot encode DHCPRELEASE request"),
        }
    }
}

impl std::error::Error for DhcpReleaseError {}

/// One exact unicast DHCPRELEASE request with a single-send authorization
#[derive(Clone, Debug)]
pub struct DhcpReleaseProbe {
    source_mac: MacAddress,
    client_ip: Ipv4Addr,
    server_mac: MacAddress,
    server_ip: Ipv4Addr,
    transaction: NonZeroU32,
    limits: Limits,
    frame: [u8; FRAME_LEN],
}

impl DhcpReleaseProbe {
    /// Prepare one unicast DHCPRELEASE for an explicitly identified lease and server
    ///
    /// # Errors
    /// Rejects ambiguous endpoints or an encoding failure
    pub fn new(
        source_mac: MacAddress,
        client_ip: Ipv4Addr,
        server_mac: MacAddress,
        server_ip: Ipv4Addr,
        transaction: NonZeroU32,
        limits: Limits,
    ) -> Result<Self, DhcpReleaseError> {
        if source_mac == server_mac
            || client_ip == server_ip
            || crate::validate_ipv4_target(client_ip).is_err()
            || crate::validate_ipv4_target(server_ip).is_err()
        {
            return Err(DhcpReleaseError::InvalidScope);
        }
        let frame = encode(source_mac, client_ip, server_mac, server_ip, transaction)?;
        Ok(Self {
            source_mac,
            client_ip,
            server_mac,
            server_ip,
            transaction,
            limits,
            frame,
        })
    }

    /// Borrow the exact FCS-free Ethernet frame
    #[must_use]
    pub const fn frame(&self) -> &[u8; FRAME_LEN] {
        &self.frame
    }

    /// Return the client Ethernet identity
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the assigned client address released by this request
    #[must_use]
    pub const fn client_ip(&self) -> Ipv4Addr {
        self.client_ip
    }

    /// Return the selected DHCP server Ethernet identity
    #[must_use]
    pub const fn server_mac(&self) -> MacAddress {
        self.server_mac
    }

    /// Return the selected DHCP server identifier and IPv4 destination
    #[must_use]
    pub const fn server_ip(&self) -> Ipv4Addr {
        self.server_ip
    }

    /// Return the caller-supplied transaction identifier
    #[must_use]
    pub const fn transaction(&self) -> NonZeroU32 {
        self.transaction
    }

    /// Return the admitted deadline and accounting limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Submit the one preauthorized release without treating send acceptance as server action
    ///
    /// # Errors
    /// Returns a deadline error before transmission when the configured limit overflows
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<RunSummary, RunError> {
        self.run_until(link, cancelled, session::deadline_for(self.limits)?)
    }

    /// Submit under an absolute deadline shared with helper setup
    ///
    /// # Errors
    /// Returns a deadline error before transmission when the configured limit overflows
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<RunSummary, RunError> {
        session::send_only_until(link, self.frame(), self.limits, cancelled, deadline)
    }
}

fn encode(
    source_mac: MacAddress,
    client_ip: Ipv4Addr,
    server_mac: MacAddress,
    server_ip: Ipv4Addr,
    transaction: NonZeroU32,
) -> Result<[u8; FRAME_LEN], DhcpReleaseError> {
    let mut dhcp = [0_u8; DHCP_LEN];
    let mut packet =
        DhcpPacket::new_checked(dhcp.as_mut_slice()).map_err(|_| DhcpReleaseError::Encoding)?;
    let representation = DhcpRepr {
        message_type: DhcpMessageType::Release,
        transaction_id: transaction.get(),
        secs: 0,
        client_hardware_address: EthernetAddress(source_mac.bytes()),
        client_ip,
        your_ip: Ipv4Addr::UNSPECIFIED,
        server_ip: Ipv4Addr::UNSPECIFIED,
        router: None,
        subnet_mask: None,
        relay_agent_ip: Ipv4Addr::UNSPECIFIED,
        broadcast: false,
        requested_ip: None,
        client_identifier: None,
        server_identifier: Some(server_ip),
        parameter_request_list: None,
        dns_servers: None,
        max_size: None,
        lease_duration: None,
        renew_duration: None,
        rebind_duration: None,
        additional_options: &[],
    };
    representation
        .emit(&mut packet)
        .map_err(|_| DhcpReleaseError::Encoding)?;

    encode_ipv4_udp_array::<FRAME_LEN>(
        server_mac.bytes(),
        source_mac.bytes(),
        client_ip,
        server_ip,
        64,
        68,
        67,
        &dhcp,
    )
    .ok_or(DhcpReleaseError::Encoding)
}
