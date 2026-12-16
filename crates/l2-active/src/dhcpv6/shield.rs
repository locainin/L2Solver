//! Finite rogue-server stimuli for DHCPv6-Shield assessment

use std::{
    fmt,
    net::Ipv6Addr,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_onpath::MacAddress;

use crate::{
    ActiveLink, Limits, RunError, RunSummary,
    session::{deadline_for, send_only_until},
};

const CLIENT_PORT: u16 = 546;
const SERVER_PORT: u16 = 547;
const OPT_CLIENT_ID: u16 = 1;
const OPT_SERVER_ID: u16 = 2;
const OPT_IA_NA: u16 = 3;
const OPT_IA_ADDR: u16 = 5;
const MAX_DUID_LEN: usize = 128;

/// One standards-shaped `DHCPv6` server response type
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dhcpv6ServerMessage {
    /// Offer configuration in response to Solicit
    Advertise,
    /// Commit configuration in response to Request
    Reply,
}

impl Dhcpv6ServerMessage {
    const fn wire(self) -> u8 {
        match self {
            Self::Advertise => 2,
            Self::Reply => 7,
        }
    }
}

/// A client transaction identity that a rogue response must match exactly
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Dhcpv6ClientTransaction {
    transaction: [u8; 3],
    duid: Vec<u8>,
    iaid: u32,
}

impl Dhcpv6ClientTransaction {
    /// Construct a bounded client identity captured from a controlled client
    ///
    /// # Errors
    /// Rejects a zero transaction ID or empty/oversized DUID
    pub fn new(transaction: [u8; 3], duid: &[u8], iaid: u32) -> Result<Self, Dhcpv6ShieldError> {
        if transaction == [0; 3] {
            return Err(Dhcpv6ShieldError::ZeroTransaction);
        }
        if duid.is_empty() || duid.len() > MAX_DUID_LEN {
            return Err(Dhcpv6ShieldError::InvalidDuid);
        }
        Ok(Self {
            transaction,
            duid: duid.to_vec(),
            iaid,
        })
    }

    /// Return the correlated 24-bit transaction ID
    #[must_use]
    pub const fn transaction(&self) -> [u8; 3] {
        self.transaction
    }

    /// Return the exact correlated client DUID
    #[must_use]
    pub fn duid(&self) -> &[u8] {
        &self.duid
    }

    /// Return the correlated identity-association identifier
    #[must_use]
    pub const fn iaid(&self) -> u32 {
        self.iaid
    }
}

/// Failure to construct a scoped DHCPv6-Shield assessment response
#[derive(Debug)]
#[non_exhaustive]
pub enum Dhcpv6ShieldError {
    /// Transaction identifier cannot be zero
    ZeroTransaction,
    /// Client or server DUID is empty or oversized
    InvalidDuid,
    /// Server and client endpoints must be distinct link-local addresses
    InvalidEndpoint,
    /// Offered address must be usable and not link-local
    InvalidOfferedAddress,
    /// Preferred lifetime must not exceed valid lifetime
    InvalidLifetime,
    /// A length cannot be represented on the wire
    LengthOverflow,
    /// Shared Ethernet encoding failed
    Encode(l2_core::EncodeError),
}

impl fmt::Display for Dhcpv6ShieldError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroTransaction => output.write_str("DHCPv6 transaction ID cannot be zero"),
            Self::InvalidDuid => output.write_str("DHCPv6 DUID is empty or oversized"),
            Self::InvalidEndpoint => {
                output.write_str("DHCPv6 server and client must be distinct link-local endpoints")
            }
            Self::InvalidOfferedAddress => {
                output.write_str("offered DHCPv6 address is not usable global/ULA unicast")
            }
            Self::InvalidLifetime => output.write_str("preferred lifetime exceeds valid lifetime"),
            Self::LengthOverflow => output.write_str("DHCPv6 response length overflowed"),
            Self::Encode(error) => write!(output, "cannot encode DHCPv6 response: {error}"),
        }
    }
}

impl std::error::Error for Dhcpv6ShieldError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            _ => None,
        }
    }
}

/// One finite, transaction-correlated `DHCPv6` server response
#[derive(Clone, Debug)]
pub struct Dhcpv6ShieldAssessment {
    message: Dhcpv6ServerMessage,
    client: Dhcpv6ClientTransaction,
    server_mac: MacAddress,
    server_ip: Ipv6Addr,
    server_duid: Vec<u8>,
    client_mac: MacAddress,
    client_ip: Ipv6Addr,
    offered_address: Ipv6Addr,
    preferred_lifetime: Duration,
    valid_lifetime: Duration,
    limits: Limits,
    frame: Vec<u8>,
}

impl Dhcpv6ShieldAssessment {
    /// Build one bounded Advertise or Reply tied to an exact client transaction
    ///
    /// # Errors
    /// Rejects invalid identities, addresses, lifetimes, or wire lengths
    #[expect(
        clippy::too_many_arguments,
        reason = "server, client, lease, and transaction identities remain explicit at the security boundary"
    )]
    pub fn new(
        message: Dhcpv6ServerMessage,
        client: Dhcpv6ClientTransaction,
        server_mac: MacAddress,
        server_ip: Ipv6Addr,
        server_duid: &[u8],
        client_mac: MacAddress,
        client_ip: Ipv6Addr,
        offered_address: Ipv6Addr,
        preferred_lifetime: Duration,
        valid_lifetime: Duration,
        limits: Limits,
    ) -> Result<Self, Dhcpv6ShieldError> {
        if server_duid.is_empty() || server_duid.len() > MAX_DUID_LEN {
            return Err(Dhcpv6ShieldError::InvalidDuid);
        }
        if !server_ip.is_unicast_link_local()
            || !client_ip.is_unicast_link_local()
            || server_ip == client_ip
            || server_mac == client_mac
        {
            return Err(Dhcpv6ShieldError::InvalidEndpoint);
        }
        if offered_address.is_unspecified()
            || offered_address.is_loopback()
            || offered_address.is_multicast()
            || offered_address.is_unicast_link_local()
            || offered_address.to_ipv4().is_some()
        {
            return Err(Dhcpv6ShieldError::InvalidOfferedAddress);
        }
        if preferred_lifetime > valid_lifetime {
            return Err(Dhcpv6ShieldError::InvalidLifetime);
        }
        let frame = encode_response(
            message,
            &client,
            server_mac,
            server_ip,
            server_duid,
            client_mac,
            client_ip,
            offered_address,
            preferred_lifetime,
            valid_lifetime,
        )?;
        Ok(Self {
            message,
            client,
            server_mac,
            server_ip,
            server_duid: server_duid.to_vec(),
            client_mac,
            client_ip,
            offered_address,
            preferred_lifetime,
            valid_lifetime,
            limits,
            frame,
        })
    }

    /// Return the exact finite response frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Return the response kind
    #[must_use]
    pub const fn message(&self) -> Dhcpv6ServerMessage {
        self.message
    }

    /// Return the exact correlated transaction
    #[must_use]
    pub const fn client(&self) -> &Dhcpv6ClientTransaction {
        &self.client
    }

    /// Return the server MAC used on the wire
    #[must_use]
    pub const fn server_mac(&self) -> MacAddress {
        self.server_mac
    }

    /// Return the server IPv6 address used on the wire
    #[must_use]
    pub const fn server_ip(&self) -> Ipv6Addr {
        self.server_ip
    }

    /// Return the exact server DUID encoded in the response
    #[must_use]
    pub fn server_duid(&self) -> &[u8] {
        &self.server_duid
    }

    /// Return the selected client MAC
    #[must_use]
    pub const fn client_mac(&self) -> MacAddress {
        self.client_mac
    }

    /// Return the selected client IPv6 address
    #[must_use]
    pub const fn client_ip(&self) -> Ipv6Addr {
        self.client_ip
    }

    /// Return the offered address
    #[must_use]
    pub const fn offered_address(&self) -> Ipv6Addr {
        self.offered_address
    }

    /// Return the offered preferred lifetime
    #[must_use]
    pub const fn preferred_lifetime(&self) -> Duration {
        self.preferred_lifetime
    }

    /// Return the offered valid lifetime
    #[must_use]
    pub const fn valid_lifetime(&self) -> Duration {
        self.valid_lifetime
    }

    /// Return admitted execution limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Send the one exact transaction-correlated response
    ///
    /// # Errors
    /// Returns a bounded transport, accounting, or deadline error
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<RunSummary, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Send the response under one shared absolute deadline
    ///
    /// # Errors
    /// Returns a bounded transport, accounting, or deadline error
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<RunSummary, RunError> {
        send_only_until(link, self.frame(), self.limits, cancelled, deadline)
    }
}

fn push_option(buffer: &mut Vec<u8>, code: u16, value: &[u8]) -> Result<(), Dhcpv6ShieldError> {
    let length = u16::try_from(value.len()).map_err(|_| Dhcpv6ShieldError::LengthOverflow)?;
    buffer.extend_from_slice(&code.to_be_bytes());
    buffer.extend_from_slice(&length.to_be_bytes());
    buffer.extend_from_slice(value);
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "wire encoding consumes the explicit typed response scope"
)]
fn encode_response(
    message: Dhcpv6ServerMessage,
    client: &Dhcpv6ClientTransaction,
    server_mac: MacAddress,
    server_ip: Ipv6Addr,
    server_duid: &[u8],
    client_mac: MacAddress,
    client_ip: Ipv6Addr,
    offered_address: Ipv6Addr,
    preferred_lifetime: Duration,
    valid_lifetime: Duration,
) -> Result<Vec<u8>, Dhcpv6ShieldError> {
    let mut dhcp = Vec::with_capacity(320);
    dhcp.push(message.wire());
    dhcp.extend_from_slice(&client.transaction);
    push_option(&mut dhcp, OPT_CLIENT_ID, &client.duid)?;
    push_option(&mut dhcp, OPT_SERVER_ID, server_duid)?;

    let preferred = u32::try_from(preferred_lifetime.as_secs())
        .map_err(|_| Dhcpv6ShieldError::LengthOverflow)?;
    let valid =
        u32::try_from(valid_lifetime.as_secs()).map_err(|_| Dhcpv6ShieldError::LengthOverflow)?;
    let mut ia = [0_u8; 40];
    ia[..4].copy_from_slice(&client.iaid.to_be_bytes());
    ia[12..14].copy_from_slice(&OPT_IA_ADDR.to_be_bytes());
    ia[14..16].copy_from_slice(&24_u16.to_be_bytes());
    ia[16..32].copy_from_slice(&offered_address.octets());
    ia[32..36].copy_from_slice(&preferred.to_be_bytes());
    ia[36..40].copy_from_slice(&valid.to_be_bytes());
    push_option(&mut dhcp, OPT_IA_NA, &ia)?;

    crate::wire::encode_ipv6_udp_frame(
        client_mac.bytes(),
        server_mac.bytes(),
        server_ip,
        client_ip,
        1,
        SERVER_PORT,
        CLIENT_PORT,
        &dhcp,
    )
    .ok_or(Dhcpv6ShieldError::LengthOverflow)
}
