//! Validate and pre-encode one bounded `PPPoE` Active Discovery Initiation

use std::{fmt, sync::Arc};

use l2_core::MacAddress;

use crate::Limits;

use super::wire;

/// Maximum Service-Name bytes accepted in one discovery request
pub const MAX_SERVICE_NAME_LEN: usize = 64;

/// Maximum expected Access Concentrator identities accepted in one allowlist
pub const MAX_EXPECTED_ACCESS_CONCENTRATORS: usize = 64;

/// A `PPPoE` discovery probe cannot be prepared for the requested scope
#[derive(Debug)]
#[non_exhaustive]
pub enum PppoeDiscoveryPlanError {
    /// Host-Uniq must contain entropy and cannot be all zero
    ZeroHostUnique,
    /// Service-Name exceeded the fixed discovery ceiling
    ServiceNameTooLong,
    /// Expected Access Concentrator allowlist exceeded the fixed ceiling
    TooManyExpectedAccessConcentrators,
    /// The shared Ethernet encoder rejected the PADI frame
    Encode(l2_core::EncodeError),
}

impl fmt::Display for PppoeDiscoveryPlanError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroHostUnique => output.write_str("PPPoE Host-Uniq must be nonzero"),
            Self::ServiceNameTooLong => write!(
                output,
                "PPPoE Service-Name exceeds {MAX_SERVICE_NAME_LEN} bytes"
            ),
            Self::TooManyExpectedAccessConcentrators => write!(
                output,
                "expected PPPoE Access Concentrator allowlist exceeds {MAX_EXPECTED_ACCESS_CONCENTRATORS} entries"
            ),
            Self::Encode(error) => write!(output, "cannot encode PPPoE PADI: {error}"),
        }
    }
}

impl std::error::Error for PppoeDiscoveryPlanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            _ => None,
        }
    }
}

/// One RFC 2516 PADI request with an exact Service-Name and Host-Uniq scope
#[derive(Clone, Debug)]
pub struct PppoeDiscoveryProbe {
    pub(super) source_mac: MacAddress,
    pub(super) service_name: Vec<u8>,
    pub(super) host_unique: [u8; 16],
    pub(super) expected: Option<Arc<[MacAddress]>>,
    pub(super) limits: Limits,
    frame: Vec<u8>,
}

impl PppoeDiscoveryProbe {
    /// Prepare one exact PADI before acquiring transmit authority
    ///
    /// The caller must generate `host_unique` from a cryptographically secure
    /// random source. The fixed-size token is retained solely for PADO correlation.
    ///
    /// # Errors
    /// Rejects a zero Host-Uniq, oversized Service-Name or allowlist, and encoding failures
    pub fn new(
        source_mac: MacAddress,
        service_name: &[u8],
        host_unique: [u8; 16],
        expected: Option<Vec<MacAddress>>,
        limits: Limits,
    ) -> Result<Self, PppoeDiscoveryPlanError> {
        if host_unique == [0; 16] {
            return Err(PppoeDiscoveryPlanError::ZeroHostUnique);
        }
        if service_name.len() > MAX_SERVICE_NAME_LEN {
            return Err(PppoeDiscoveryPlanError::ServiceNameTooLong);
        }
        if expected
            .as_ref()
            .is_some_and(|items| items.len() > MAX_EXPECTED_ACCESS_CONCENTRATORS)
        {
            return Err(PppoeDiscoveryPlanError::TooManyExpectedAccessConcentrators);
        }
        let frame = wire::padi(source_mac, service_name, host_unique)?;
        Ok(Self {
            source_mac,
            service_name: service_name.to_vec(),
            host_unique,
            expected: expected.map(Arc::from),
            limits,
            frame,
        })
    }

    /// Return the exact FCS-free Ethernet PADI frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Return the explicitly selected source identity
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the exact requested Service-Name, which may be empty for any service
    #[must_use]
    pub fn service_name(&self) -> &[u8] {
        &self.service_name
    }

    /// Return the exact Host-Uniq correlation token
    #[must_use]
    pub const fn host_unique(&self) -> [u8; 16] {
        self.host_unique
    }

    /// Return the optional Access Concentrator allowlist
    #[must_use]
    pub fn expected_access_concentrators(&self) -> Option<&[MacAddress]> {
        self.expected.as_deref()
    }

    /// Return the admitted receive limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }
}
