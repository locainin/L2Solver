//! Active bounded IEEE 802.1D Topology Change Notification assessment

use std::{
    fmt,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_onpath::MacAddress;

use crate::{ActiveLink, Limits, RunError, session::deadline_for};

use super::{StpReport, probe::run_dedup_burst, wire};

/// Fixed number of TCN BPDUs in one assessment
pub const STP_TCN_SENDS: u8 = 3;
/// Fixed delay between TCN BPDUs
pub const STP_TCN_INTERVAL: Duration = Duration::from_millis(100);

/// A fixed Topology Change Notification BPDU could not be encoded
#[derive(Debug)]
pub struct StpTcnError(l2_core::EncodeError);

impl fmt::Display for StpTcnError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            output,
            "cannot encode STP Topology Change Notification BPDU: {}",
            self.0
        )
    }
}

impl std::error::Error for StpTcnError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Three exact IEEE 802.1D TCN BPDUs and a bounded response window
#[derive(Clone, Debug)]
pub struct StpTcnProbe {
    source_mac: MacAddress,
    limits: Limits,
    frame: Vec<u8>,
}

impl StpTcnProbe {
    /// Encode one fixed TCN BPDU for the selected interface
    ///
    /// # Errors
    /// Returns an error if the shared Ethernet encoder rejects the fixed frame
    pub fn new(source_mac: MacAddress, limits: Limits) -> Result<Self, StpTcnError> {
        let frame = wire::encode_tcn_probe(source_mac).map_err(StpTcnError)?;
        Ok(Self {
            source_mac,
            limits,
            frame,
        })
    }

    /// Return the selected Ethernet source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the admitted capture limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the exact FCS-free TCN frame sent on every attempt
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
            STP_TCN_SENDS,
            STP_TCN_INTERVAL,
            self.limits,
            cancelled,
            deadline,
        )
    }
}
