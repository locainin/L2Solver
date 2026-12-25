//! Validate one link-local IPv6 source and prepare a `DHCPv6` Solicit frame

use std::{fmt, net::Ipv6Addr, sync::Arc};

use l2_core::MacAddress;

use crate::Limits;

use super::wire;

/// Maximum expected `DHCPv6` server MAC addresses accepted in an allowlist
pub const MAX_EXPECTED_SERVERS: usize = 64;

/// A `DHCPv6` Solicit probe cannot be prepared for the requested scope
#[derive(Debug)]
#[non_exhaustive]
pub enum Dhcpv6PlanError {
    /// Source IPv6 address must be a unicast link-local address (`fe80::/10`)
    InvalidSource,
    /// `DHCPv6` 24-bit transaction identifier cannot be all zero
    ZeroTransactionId,
    /// Expected server allowlist exceeded the fixed ceiling
    TooManyExpectedServers,
    /// The shared Ethernet encoder rejected the solicit frame
    Encode(l2_core::EncodeError),
}

impl fmt::Display for Dhcpv6PlanError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSource => {
                output.write_str("DHCPv6 Solicit requires a link-local IPv6 source address")
            }
            Self::ZeroTransactionId => {
                output.write_str("DHCPv6 transaction identifier must be non-zero")
            }
            Self::TooManyExpectedServers => {
                output.write_str("expected DHCPv6 server allowlist exceeds the supported limit")
            }
            Self::Encode(error) => write!(output, "cannot encode the DHCPv6 Solicit: {error}"),
        }
    }
}

impl std::error::Error for Dhcpv6PlanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            _ => None,
        }
    }
}

/// One RFC 8415 `DHCPv6` Solicit bound to a link-local source and 24-bit XID
#[derive(Clone, Debug)]
pub struct Dhcpv6Probe {
    pub(super) source_mac: MacAddress,
    pub(super) source_ip: Ipv6Addr,
    pub(super) transaction: [u8; 3],
    pub(super) expected: Option<Arc<[MacAddress]>>,
    pub(super) limits: Limits,
    frame: [u8; wire::SOLICIT_FRAME_LEN],
}

impl Dhcpv6Probe {
    /// Prepare the exact `DHCPv6` Solicit frame before acquiring transmit authority
    ///
    /// # Errors
    /// Rejects non-link-local sources, zero transaction IDs, oversized allowlists,
    /// or encoding errors
    pub fn new(
        source_mac: MacAddress,
        source_ip: Ipv6Addr,
        transaction: [u8; 3],
        expected: Option<Vec<MacAddress>>,
        limits: Limits,
    ) -> Result<Self, Dhcpv6PlanError> {
        if !source_ip.is_unicast_link_local() {
            return Err(Dhcpv6PlanError::InvalidSource);
        }
        if transaction == [0, 0, 0] {
            return Err(Dhcpv6PlanError::ZeroTransactionId);
        }
        if let Some(list) = &expected
            && list.len() > MAX_EXPECTED_SERVERS
        {
            return Err(Dhcpv6PlanError::TooManyExpectedServers);
        }
        let frame = wire::solicit(source_mac, source_ip, transaction)?;
        Ok(Self {
            source_mac,
            source_ip,
            transaction,
            expected: expected.map(Arc::from),
            limits,
            frame,
        })
    }

    /// Return the complete FCS-free `DHCPv6` Solicit frame
    #[must_use]
    pub const fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Return the selected source MAC
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the selected link-local source IPv6 address
    #[must_use]
    pub const fn source_ip(&self) -> Ipv6Addr {
        self.source_ip
    }

    /// Return the 24-bit `DHCPv6` transaction identifier
    #[must_use]
    pub const fn transaction(&self) -> [u8; 3] {
        self.transaction
    }

    /// Return the optional allowed `DHCPv6` server MAC list
    #[must_use]
    pub fn expected_servers(&self) -> Option<&[MacAddress]> {
        self.expected.as_deref()
    }

    /// Return the admitted receive limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }
}
