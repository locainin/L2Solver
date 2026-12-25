//! Finite multi-identity spanning-tree load assessment

use std::{
    fmt,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_core::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    session::{CollectAction, MAX_OBSERVATIONS, collect_sequence_until, deadline_for},
    wire::derive_virtual_mac,
};

use super::{StpObservation, StpReport, wire};

/// Hard ceiling for unique bridge identities in one assessment
pub const STP_LOAD_MAX_IDENTITIES: u8 = 16;
/// Minimum spacing between control-plane stimuli
pub const STP_LOAD_INTERVAL: Duration = Duration::from_millis(100);

/// Supported finite spanning-tree stimulus classes
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StpLoadKind {
    /// Configuration BPDUs with the topology-change flag set
    Configuration,
    /// Classic topology-change notification BPDUs
    TopologyChange,
}

/// A bounded STP load sequence could not be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum StpLoadError {
    /// Assessments require between two and sixteen identities
    InvalidCount,
    /// One derived identity could not be represented safely
    InvalidIdentity,
    /// The shared Ethernet encoder rejected a frame
    Encode(l2_core::EncodeError),
}

impl fmt::Display for StpLoadError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCount => write!(
                output,
                "STP load assessment requires 2 through {STP_LOAD_MAX_IDENTITIES} identities"
            ),
            Self::InvalidIdentity => output.write_str("cannot derive a distinct STP identity"),
            Self::Encode(error) => write!(output, "cannot encode STP load frame: {error}"),
        }
    }
}

impl std::error::Error for StpLoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            Self::InvalidCount | Self::InvalidIdentity => None,
        }
    }
}

/// A deterministic, rate-capped sequence of distinct STP bridge identities
#[derive(Clone, Debug)]
pub struct StpLoadProbe {
    source_mac: MacAddress,
    kind: StpLoadKind,
    identity_count: u8,
    limits: Limits,
    frames: Vec<Vec<u8>>,
}

impl StpLoadProbe {
    /// Construct a finite sequence without accepting arbitrary BPDU bytes
    ///
    /// # Errors
    /// Rejects counts outside the fixed safety ceiling, duplicate identities, or encoding errors
    pub fn new(
        source_mac: MacAddress,
        kind: StpLoadKind,
        identity_count: u8,
        limits: Limits,
    ) -> Result<Self, StpLoadError> {
        if !(2..=STP_LOAD_MAX_IDENTITIES).contains(&identity_count) {
            return Err(StpLoadError::InvalidCount);
        }
        let mut frames = Vec::with_capacity(usize::from(identity_count));
        let mut identities = Vec::with_capacity(usize::from(identity_count));
        for index in 0..identity_count {
            let identity = derive_virtual_mac(source_mac, index);
            if identities.contains(&identity) {
                return Err(StpLoadError::InvalidIdentity);
            }
            identities.push(identity);
            let frame = match kind {
                StpLoadKind::Configuration => {
                    wire::encode_superior_probe_with_flags(identity, 0x01)
                }
                StpLoadKind::TopologyChange => wire::encode_tcn_probe(identity),
            }
            .map_err(StpLoadError::Encode)?;
            frames.push(frame);
        }
        Ok(Self {
            source_mac,
            kind,
            identity_count,
            limits,
            frames,
        })
    }

    /// Return the physical identity from which local virtual identities were derived
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the selected stimulus class
    #[must_use]
    pub const fn kind(&self) -> StpLoadKind {
        self.kind
    }

    /// Return the exact finite identity and frame count
    #[must_use]
    pub const fn identity_count(&self) -> u8 {
        self.identity_count
    }

    /// Return the admitted capture limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the exact deterministic frame sequence
    #[must_use]
    pub fn frames(&self) -> &[Vec<u8>] {
        &self.frames
    }

    /// Run under the configured timeout
    ///
    /// # Errors
    /// Returns an allocation, deadline, I/O, or capture-budget error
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
    /// Returns an allocation, deadline, I/O, or capture-budget error
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<StpReport, RunError> {
        let collected = collect_sequence_until(
            link,
            self.frames.iter().map(Vec::as_slice),
            STP_LOAD_INTERVAL,
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| {
                wire::classify(&frame).map_or(CollectAction::Unmatched, |classified| {
                    CollectAction::Retain(StpObservation {
                        frame,
                        evidence: classified.evidence,
                        sender_root: classified.sender_root,
                    })
                })
            },
        )?;
        Ok(StpReport {
            observations: collected.observations,
            unrelated_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}
