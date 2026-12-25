//! Validate one IPv6 link-local source and prepare its Router Solicitation

use std::{fmt, net::Ipv6Addr, sync::Arc};

use l2_core::MacAddress;

use crate::Limits;

use super::wire;

/// Maximum expected router MAC addresses accepted in an allowlist
pub const MAX_EXPECTED_ROUTERS: usize = 64;

/// A Router Solicitation probe cannot be prepared for the requested scope
#[derive(Debug)]
#[non_exhaustive]
pub enum RouterPlanError {
    /// Source IPv6 address must be a unicast link-local address (`fe80::/10`)
    InvalidSource,
    /// Expected router allowlist exceeded the fixed ceiling
    TooManyExpectedRouters,
    /// The shared Ethernet encoder rejected the solicitation
    Encode(l2_core::EncodeError),
}

impl fmt::Display for RouterPlanError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSource => {
                output.write_str("router solicitation requires a link-local IPv6 source address")
            }
            Self::TooManyExpectedRouters => {
                output.write_str("expected router allowlist exceeds the supported limit")
            }
            Self::Encode(error) => {
                write!(output, "cannot encode the router solicitation: {error}")
            }
        }
    }
}

impl std::error::Error for RouterPlanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            _ => None,
        }
    }
}

/// One RFC 4861 Router Solicitation bound to a link-local source
#[derive(Clone, Debug)]
pub struct RouterProbe {
    pub(super) source_mac: MacAddress,
    pub(super) source_ip: Ipv6Addr,
    pub(super) expected: Option<Arc<[MacAddress]>>,
    pub(super) limits: Limits,
    frame: [u8; wire::SOLICIT_FRAME_LEN],
}

impl RouterProbe {
    /// Prepare the exact Router Solicitation frame before acquiring transmit authority
    ///
    /// # Errors
    /// Rejects non-link-local sources, oversized allowlists, or encoding errors
    pub fn new(
        source_mac: MacAddress,
        source_ip: Ipv6Addr,
        expected: Option<Vec<MacAddress>>,
        limits: Limits,
    ) -> Result<Self, RouterPlanError> {
        if !source_ip.is_unicast_link_local() {
            return Err(RouterPlanError::InvalidSource);
        }
        if let Some(list) = &expected
            && list.len() > MAX_EXPECTED_ROUTERS
        {
            return Err(RouterPlanError::TooManyExpectedRouters);
        }
        let frame = wire::solicitation(source_mac, source_ip)?;
        Ok(Self {
            source_mac,
            source_ip,
            expected: expected.map(Arc::from),
            limits,
            frame,
        })
    }

    /// Return the complete FCS-free Router Solicitation frame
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

    /// Return the optional allowed router MAC list
    #[must_use]
    pub fn expected_routers(&self) -> Option<&[MacAddress]> {
        self.expected.as_deref()
    }

    /// Return the admitted receive limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }
}
