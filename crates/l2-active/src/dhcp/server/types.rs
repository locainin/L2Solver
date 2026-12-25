//! Typed DHCP server assessment scope, lease, error, and report types

use std::{fmt, net::Ipv4Addr, num::NonZeroU32};

use l2_capture::CapturedFrame;
use l2_core::MacAddress;

use crate::RunSummary;

const MAX_DOMAIN_LEN: usize = 63;

/// An authorized finite DHCP server exchange could not be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum DhcpRogueServerError {
    /// Server and client identities are not distinct usable unicast endpoints
    InvalidScope,
    /// Lease addresses, subnet, or durations are inconsistent
    InvalidLease,
    /// The advertised domain is empty, malformed, or exceeds the fixed bound
    InvalidDomain,
    /// Bounded storage could not be reserved
    Allocation,
    /// A fixed server response could not be encoded
    Encoding,
}

impl fmt::Display for DhcpRogueServerError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScope => output.write_str(
                "DHCP server assessment requires distinct usable server and client identities",
            ),
            Self::InvalidLease => output.write_str(
                "DHCP server assessment lease addresses, subnet, and durations must be consistent",
            ),
            Self::InvalidDomain => output.write_str(
                "DHCP server assessment domain must be 1 through 63 bytes of valid ASCII labels",
            ),
            Self::Allocation => output.write_str("cannot reserve DHCP server assessment storage"),
            Self::Encoding => output.write_str("cannot encode DHCP server assessment response"),
        }
    }
}

impl std::error::Error for DhcpRogueServerError {}

/// Exact server and client identities authorized for one exchange
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DhcpServerScope {
    server_mac: MacAddress,
    server_ip: Ipv4Addr,
    client_mac: MacAddress,
    transaction: NonZeroU32,
}

impl DhcpServerScope {
    /// Admit one server identity and one expected client transaction
    ///
    /// # Errors
    /// Rejects identical Ethernet identities or an unusable server address
    pub fn new(
        server_mac: MacAddress,
        server_ip: Ipv4Addr,
        client_mac: MacAddress,
        transaction: NonZeroU32,
    ) -> Result<Self, DhcpRogueServerError> {
        if server_mac == client_mac || crate::validate_ipv4_target(server_ip).is_err() {
            return Err(DhcpRogueServerError::InvalidScope);
        }
        Ok(Self {
            server_mac,
            server_ip,
            client_mac,
            transaction,
        })
    }

    /// Return the server Ethernet source used by fixed responses
    #[must_use]
    pub const fn server_mac(self) -> MacAddress {
        self.server_mac
    }

    /// Return the server identifier and IPv4 source
    #[must_use]
    pub const fn server_ip(self) -> Ipv4Addr {
        self.server_ip
    }

    /// Return the only client Ethernet identity admitted by this exchange
    #[must_use]
    pub const fn client_mac(self) -> MacAddress {
        self.client_mac
    }

    /// Return the only client transaction admitted by this exchange
    #[must_use]
    pub const fn transaction(self) -> NonZeroU32 {
        self.transaction
    }
}

/// Fixed configuration offered to the authorized client
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DhcpServerLease {
    address: Ipv4Addr,
    subnet_mask: Ipv4Addr,
    router: Ipv4Addr,
    dns_server: Ipv4Addr,
    lease_seconds: u32,
    renew_seconds: u32,
    domain: String,
}

impl DhcpServerLease {
    /// Admit one fixed lease without creating an address pool
    ///
    /// # Errors
    /// Rejects unusable addresses, a non-contiguous mask, invalid durations, or an invalid domain
    pub fn new(
        address: Ipv4Addr,
        subnet_mask: Ipv4Addr,
        router: Ipv4Addr,
        dns_server: Ipv4Addr,
        lease_seconds: u32,
        renew_seconds: u32,
        domain: &str,
    ) -> Result<Self, DhcpRogueServerError> {
        if crate::validate_ipv4_target(address).is_err()
            || crate::validate_ipv4_target(router).is_err()
            || crate::validate_ipv4_target(dns_server).is_err()
            || !usable_subnet_mask(subnet_mask)
            || lease_seconds == 0
            || renew_seconds == 0
            || renew_seconds >= lease_seconds
        {
            return Err(DhcpRogueServerError::InvalidLease);
        }
        if !valid_domain(domain) {
            return Err(DhcpRogueServerError::InvalidDomain);
        }
        let mut retained_domain = String::new();
        retained_domain
            .try_reserve_exact(domain.len())
            .map_err(|_| DhcpRogueServerError::Allocation)?;
        retained_domain.push_str(domain);
        Ok(Self {
            address,
            subnet_mask,
            router,
            dns_server,
            lease_seconds,
            renew_seconds,
            domain: retained_domain,
        })
    }

    /// Return the single IPv4 address offered by this assessment
    #[must_use]
    pub const fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// Return the advertised contiguous subnet mask
    #[must_use]
    pub const fn subnet_mask(&self) -> Ipv4Addr {
        self.subnet_mask
    }

    /// Return the advertised default router
    #[must_use]
    pub const fn router(&self) -> Ipv4Addr {
        self.router
    }

    /// Return the advertised DNS server
    #[must_use]
    pub const fn dns_server(&self) -> Ipv4Addr {
        self.dns_server
    }

    /// Return the advertised lease duration in seconds
    #[must_use]
    pub const fn lease_seconds(&self) -> u32 {
        self.lease_seconds
    }

    /// Return the advertised renewal interval in seconds
    #[must_use]
    pub const fn renew_seconds(&self) -> u32 {
        self.renew_seconds
    }

    /// Return the advertised ASCII domain
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }
}

/// Typed terminal response for the one matching DHCPREQUEST
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DhcpServerFinalResponse {
    /// Confirm the single offered lease
    Ack,
    /// Reject the single matching request without advertising lease configuration
    Nak,
}

/// Furthest phase reached by a finite server assessment
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DhcpRogueServerOutcome {
    /// No exactly correlated DHCPDISCOVER arrived
    NoDiscover,
    /// A discover arrived, but the fixed offer was not accepted by the link
    OfferNotSent,
    /// The offer was submitted, but no exactly correlated DHCPREQUEST arrived
    NoRequest,
    /// A request arrived, but the configured terminal response was not accepted by the link
    FinalResponseNotSent,
    /// The configured DHCPACK was accepted by the link
    Acknowledged,
    /// The configured DHCPNAK was accepted by the link
    Rejected,
}

/// Packet-backed phase evidence for one bounded server exchange
#[derive(Debug)]
pub struct DhcpRogueServerReport {
    pub(super) outcome: DhcpRogueServerOutcome,
    pub(super) discovery: RunSummary,
    pub(super) offer: Option<RunSummary>,
    pub(super) request: Option<RunSummary>,
    pub(super) final_response: Option<RunSummary>,
    pub(super) discover_frame: Option<CapturedFrame>,
    pub(super) request_frame: Option<CapturedFrame>,
}

impl DhcpRogueServerReport {
    /// Return the furthest completed exchange phase
    #[must_use]
    pub const fn outcome(&self) -> DhcpRogueServerOutcome {
        self.outcome
    }

    /// Return accounting for the bounded discovery wait
    #[must_use]
    pub const fn discovery(&self) -> &RunSummary {
        &self.discovery
    }

    /// Return accounting for the offer submission when a discover matched
    #[must_use]
    pub const fn offer(&self) -> Option<&RunSummary> {
        self.offer.as_ref()
    }

    /// Return accounting for the bounded request wait when the offer was submitted
    #[must_use]
    pub const fn request(&self) -> Option<&RunSummary> {
        self.request.as_ref()
    }

    /// Return accounting for the configured ACK or NAK submission
    #[must_use]
    pub const fn final_response(&self) -> Option<&RunSummary> {
        self.final_response.as_ref()
    }

    /// Borrow the exact correlated DHCPDISCOVER evidence
    #[must_use]
    pub const fn discover_frame(&self) -> Option<&CapturedFrame> {
        self.discover_frame.as_ref()
    }

    /// Borrow the exact correlated DHCPREQUEST evidence
    #[must_use]
    pub const fn request_frame(&self) -> Option<&CapturedFrame> {
        self.request_frame.as_ref()
    }
}

fn usable_subnet_mask(mask: Ipv4Addr) -> bool {
    let value = u32::from(mask);
    let prefix = value.leading_ones();
    (1..=30).contains(&prefix) && value == u32::MAX.checked_shl(32 - prefix).unwrap_or(0)
}

pub(super) fn lease_matches_scope(scope: DhcpServerScope, lease: &DhcpServerLease) -> bool {
    let mask = u32::from(lease.subnet_mask);
    let network = u32::from(scope.server_ip) & mask;
    let broadcast = network | !mask;
    let address = u32::from(lease.address);
    let server = u32::from(scope.server_ip);
    let router = u32::from(lease.router);
    address != server
        && [address, server, router].into_iter().all(|candidate| {
            candidate & mask == network && candidate != network && candidate != broadcast
        })
}

fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= MAX_DOMAIN_LEN
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= MAX_DOMAIN_LEN
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
        })
}
