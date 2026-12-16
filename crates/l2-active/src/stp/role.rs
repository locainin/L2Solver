//! Bounded typed RSTP alternate-role advertisement assessment

use std::{
    fmt,
    num::{NonZeroU16, NonZeroU32},
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_onpath::MacAddress;

use crate::{ActiveLink, Limits, RunError, session::deadline_for};

use super::{StpReport, probe::run_dedup_burst, wire};

/// Fixed number of alternate-role RSTP advertisements in one assessment
pub const STP_ALTERNATE_SENDS: u8 = 3;
/// Fixed delay between alternate-role advertisements
pub const STP_ALTERNATE_INTERVAL: Duration = Duration::from_millis(100);

/// An alternate-role RSTP advertisement could not be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum StpRoleProbeError {
    /// The claimed root must be distinct from the advertising bridge
    SameBridge,
    /// RSTP port numbers occupy twelve bits and must be from 1 through 4095
    InvalidPort,
    /// The shared Ethernet encoder rejected the fixed RSTP frame
    Encode(l2_core::EncodeError),
}

impl fmt::Display for StpRoleProbeError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SameBridge => {
                output.write_str("RSTP alternate role requires a distinct claimed root bridge")
            }
            Self::InvalidPort => output.write_str("RSTP port number must be from 1 through 4095"),
            Self::Encode(error) => {
                write!(output, "cannot encode RSTP alternate-role BPDU: {error}")
            }
        }
    }
}

impl std::error::Error for StpRoleProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            _ => None,
        }
    }
}

/// Three exact RSTP alternate/backup-role advertisements and a bounded response window
#[derive(Clone, Debug)]
pub struct StpAlternateProbe {
    source_mac: MacAddress,
    root_mac: MacAddress,
    root_path_cost: NonZeroU32,
    port_number: NonZeroU16,
    limits: Limits,
    frame: Vec<u8>,
}

impl StpAlternateProbe {
    /// Encode one fixed alternate/backup-role RSTP advertisement
    ///
    /// # Errors
    /// Rejects an ambiguous root identity, a reserved port number, or encoding failure
    pub fn new(
        source_mac: MacAddress,
        root_mac: MacAddress,
        root_path_cost: NonZeroU32,
        port_number: NonZeroU16,
        limits: Limits,
    ) -> Result<Self, StpRoleProbeError> {
        if source_mac == root_mac {
            return Err(StpRoleProbeError::SameBridge);
        }
        if port_number.get() > 0x0fff {
            return Err(StpRoleProbeError::InvalidPort);
        }
        let frame = wire::encode_alternate_probe(
            source_mac,
            root_mac,
            root_path_cost.get(),
            port_number.get(),
        )
        .map_err(StpRoleProbeError::Encode)?;
        Ok(Self {
            source_mac,
            root_mac,
            root_path_cost,
            port_number,
            limits,
            frame,
        })
    }

    /// Return the advertising bridge Ethernet identity
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the distinct root identity carried by the advertisement
    #[must_use]
    pub const fn root_mac(&self) -> MacAddress {
        self.root_mac
    }

    /// Return the nonzero root path cost
    #[must_use]
    pub const fn root_path_cost(&self) -> NonZeroU32 {
        self.root_path_cost
    }

    /// Return the twelve-bit nonzero RSTP port number
    #[must_use]
    pub const fn port_number(&self) -> NonZeroU16 {
        self.port_number
    }

    /// Return the admitted capture limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the exact FCS-free RSTP frame sent on every attempt
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Run the finite assessment under the configured timeout
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the wire operation begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<StpReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run under a shared deadline that cannot extend the configured timeout
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the wire operation begins
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<StpReport, RunError> {
        run_dedup_burst(
            link,
            self.frame(),
            STP_ALTERNATE_SENDS,
            STP_ALTERNATE_INTERVAL,
            self.limits,
            cancelled,
            deadline,
        )
    }
}
