//! Provider-bridge `QinQ` tag stack, transformation, matrix, and error types

use std::fmt;

use l2_core::{TPID_8021AD, TPID_8021Q, VlanTag};

pub(super) const BROADCAST_MAC: [u8; 6] = [0xff; 6];

/// Maximum number of distinct provider-bridge profiles admitted in one matrix
pub const PROVIDER_QINQ_MAX_CELLS: usize = 8;

/// Supported VLAN Tag Protocol Identifiers for a provider-bridge assessment
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QinQTpid {
    /// IEEE 802.1Q customer VLAN tag (`0x8100`)
    Customer,
    /// IEEE 802.1ad service VLAN tag (`0x88a8`)
    Service,
}

impl QinQTpid {
    /// Return the exact TPID placed on the wire
    #[must_use]
    pub const fn wire(self) -> u16 {
        match self {
            Self::Customer => TPID_8021Q,
            Self::Service => TPID_8021AD,
        }
    }
}

/// One validated customer or service VLAN tag
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QinQTag {
    tpid: QinQTpid,
    vlan: u16,
    pcp: u8,
    dei: bool,
}

impl QinQTag {
    /// Prepare one exact tag profile
    ///
    /// # Errors
    /// Rejects reserved VLAN identifiers and PCP values above seven
    pub const fn new(tpid: QinQTpid, vlan: u16, pcp: u8, dei: bool) -> Result<Self, QinQPlanError> {
        if vlan == 0 || vlan >= 4095 {
            return Err(QinQPlanError::InvalidVlan);
        }
        if pcp > 7 {
            return Err(QinQPlanError::InvalidPcp);
        }
        Ok(Self {
            tpid,
            vlan,
            pcp,
            dei,
        })
    }

    /// Return the selected TPID
    #[must_use]
    pub const fn tpid(self) -> QinQTpid {
        self.tpid
    }

    /// Return the VLAN identifier
    #[must_use]
    pub const fn vlan(self) -> u16 {
        self.vlan
    }

    /// Return the priority code point
    #[must_use]
    pub const fn pcp(self) -> u8 {
        self.pcp
    }

    /// Return the drop-eligible indicator
    #[must_use]
    pub const fn dei(self) -> bool {
        self.dei
    }

    /// Return the exact Tag Control Information value placed on the wire
    #[must_use]
    pub const fn tci(self) -> u16 {
        ((self.pcp as u16) << 13) | ((self.dei as u16) << 12) | self.vlan
    }

    pub(super) const fn wire(self) -> VlanTag {
        VlanTag {
            tpid: self.tpid.wire(),
            tci: self.tci(),
        }
    }
}

/// Exact outer and inner tag profiles for one provider-bridge matrix cell
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QinQStack {
    outer: QinQTag,
    inner: QinQTag,
}

impl QinQStack {
    /// Construct one two-tag stack
    #[must_use]
    pub const fn new(outer: QinQTag, inner: QinQTag) -> Self {
        Self { outer, inner }
    }

    /// Return the outer tag profile
    #[must_use]
    pub const fn outer(self) -> QinQTag {
        self.outer
    }

    /// Return the inner tag profile
    #[must_use]
    pub const fn inner(self) -> QinQTag {
        self.inner
    }
}

/// A received authenticated canary's exact provider-edge transformation
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QinQTransformation {
    /// Both transmitted tags arrived intact
    Intact,
    /// The outer service/customer tag was removed and the inner tag remained
    OuterTagPopped,
    /// Both tags were removed before the canary reached the receiver
    AllTagsPopped,
}

/// A provider `QinQ` plan cannot be constructed
#[derive(Debug)]
#[non_exhaustive]
pub enum QinQPlanError {
    /// VLAN identifiers zero and 4095 are reserved
    InvalidVlan,
    /// PCP is limited to three bits
    InvalidPcp,
    /// Destination must be broadcast or a valid unicast address
    InvalidDestination,
    /// A matrix must contain one through eight unique cells
    InvalidMatrix,
    /// Signing the authenticated canary failed
    Key(l2_canary::KeyError),
    /// The fixed payload does not contain the supplied typed canary identity
    InvalidPayload,
    /// Ethernet encoding failed
    Encode(l2_core::EncodeError),
}

impl fmt::Display for QinQPlanError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVlan => {
                output.write_str("QinQ VLAN identifiers must be from 1 through 4094")
            }
            Self::InvalidPcp => output.write_str("QinQ PCP must be from 0 through 7"),
            Self::InvalidDestination => {
                output.write_str("QinQ destination must be broadcast or a valid unicast MAC")
            }
            Self::InvalidMatrix => {
                output.write_str("QinQ matrix requires one through eight unique cells")
            }
            Self::Key(error) => write!(output, "cannot authenticate QinQ canary: {error}"),
            Self::InvalidPayload => {
                output.write_str("QinQ canary payload does not match its typed identity")
            }
            Self::Encode(error) => write!(output, "cannot encode QinQ canary: {error}"),
        }
    }
}

impl std::error::Error for QinQPlanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Key(error) => Some(error),
            Self::Encode(error) => Some(error),
            Self::InvalidVlan
            | Self::InvalidPcp
            | Self::InvalidDestination
            | Self::InvalidMatrix
            | Self::InvalidPayload => None,
        }
    }
}

/// A finite set of distinct provider-bridge profiles selected for an assessment
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderQinQMatrix {
    cells: Vec<QinQStack>,
}

impl ProviderQinQMatrix {
    /// Validate a finite set of distinct matrix cells
    ///
    /// # Errors
    /// Rejects an empty matrix, more than eight cells, or duplicate profiles
    pub fn new(cells: Vec<QinQStack>) -> Result<Self, QinQPlanError> {
        if cells.is_empty() || cells.len() > PROVIDER_QINQ_MAX_CELLS || !crate::wire::unique(&cells)
        {
            return Err(QinQPlanError::InvalidMatrix);
        }
        Ok(Self { cells })
    }

    /// Return the admitted matrix cells in execution order
    #[must_use]
    pub fn cells(&self) -> &[QinQStack] {
        &self.cells
    }
}
