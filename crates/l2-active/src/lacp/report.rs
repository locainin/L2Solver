//! Typed LACP participant descriptors, peer claims, and bounded reports

use l2_capture::CapturedFrame;
use l2_core::MacAddress;

use crate::RunSummary;

use super::LacpError;

/// Typed LACP state flags advertised by one participant
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LacpState(pub(super) u8);

impl LacpState {
    /// Construct the complete LACP state bitmap from named protocol flags
    #[must_use]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "each boolean is one named LACP state bit"
    )]
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one named LACP state bit"
    )]
    pub const fn new(
        active: bool,
        fast_timeout: bool,
        aggregatable: bool,
        synchronized: bool,
        collecting: bool,
        distributing: bool,
        defaulted: bool,
        expired: bool,
    ) -> Self {
        Self(
            (active as u8)
                | ((fast_timeout as u8) << 1)
                | ((aggregatable as u8) << 2)
                | ((synchronized as u8) << 3)
                | ((collecting as u8) << 4)
                | ((distributing as u8) << 5)
                | ((defaulted as u8) << 6)
                | ((expired as u8) << 7),
        )
    }

    /// Return the complete standards-defined state bitmap
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }
}

/// Six-octet LACP system identifier, which may be all zeroes for an initial/Defaulted partner
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct LacpSystem([u8; 6]);

impl LacpSystem {
    /// Return the raw six-octet system identifier
    #[must_use]
    pub const fn bytes(self) -> [u8; 6] {
        self.0
    }

    /// Borrow the raw six-octet system identifier
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }

    /// Convert to a checked unicast MAC when the system identifier is populated
    #[must_use]
    pub const fn as_mac(self) -> Option<MacAddress> {
        match MacAddress::new(self.0) {
            Ok(mac) => Some(mac),
            Err(_) => None,
        }
    }

    /// Return whether the system identifier is all zeroes (initial/Defaulted partner state)
    #[must_use]
    pub const fn is_unspecified(self) -> bool {
        matches!(self.0, [0, 0, 0, 0, 0, 0])
    }

    pub(super) const fn from_mac(mac: MacAddress) -> Self {
        Self(mac.bytes())
    }

    pub(super) const fn from_wire_partner(bytes: [u8; 6]) -> Option<Self> {
        if matches!(bytes, [0, 0, 0, 0, 0, 0]) || MacAddress::new(bytes).is_ok() {
            Some(Self(bytes))
        } else {
            None
        }
    }
}

impl From<MacAddress> for LacpSystem {
    fn from(mac: MacAddress) -> Self {
        Self::from_mac(mac)
    }
}

impl PartialEq<MacAddress> for LacpSystem {
    fn eq(&self, other: &MacAddress) -> bool {
        self.0 == other.bytes()
    }
}

impl PartialEq<LacpSystem> for MacAddress {
    fn eq(&self, other: &LacpSystem) -> bool {
        self.bytes() == other.0
    }
}

/// One typed LACP actor or partner description
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LacpParticipant {
    system_priority: u16,
    system: LacpSystem,
    key: u16,
    port_priority: u16,
    port: u16,
    state: LacpState,
}

impl LacpParticipant {
    /// Construct a participant with nonzero priority, key, and port fields
    ///
    /// # Errors
    /// Rejects zero-valued identifiers that cannot describe an operational member
    pub const fn new(
        system_priority: u16,
        system: MacAddress,
        key: u16,
        port_priority: u16,
        port: u16,
        state: LacpState,
    ) -> Result<Self, LacpError> {
        if system_priority == 0 || key == 0 || port_priority == 0 || port == 0 {
            return Err(LacpError::InvalidParticipant);
        }
        Ok(Self {
            system_priority,
            system: LacpSystem::from_mac(system),
            key,
            port_priority,
            port,
            state,
        })
    }

    /// Construct a decoded partner participant that permits initial/Defaulted zero fields
    pub(super) const fn from_decoded_partner(
        system_priority: u16,
        system: LacpSystem,
        key: u16,
        port_priority: u16,
        port: u16,
        state: LacpState,
    ) -> Self {
        Self {
            system_priority,
            system,
            key,
            port_priority,
            port,
            state,
        }
    }

    /// Return the advertised system identity
    #[must_use]
    pub const fn system(self) -> LacpSystem {
        self.system
    }
    /// Return the advertised system priority
    #[must_use]
    pub const fn system_priority(self) -> u16 {
        self.system_priority
    }
    /// Return the advertised aggregation key
    #[must_use]
    pub const fn key(self) -> u16 {
        self.key
    }
    /// Return the advertised port identifier
    #[must_use]
    pub const fn port(self) -> u16 {
        self.port
    }
    /// Return the advertised port priority
    #[must_use]
    pub const fn port_priority(self) -> u16 {
        self.port_priority
    }
    /// Return the advertised state bitmap
    #[must_use]
    pub const fn state(self) -> LacpState {
        self.state
    }
}

/// One structurally valid unauthenticated LACP claim
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LacpClaim {
    pub(super) source: MacAddress,
    pub(super) actor: LacpParticipant,
    pub(super) partner: LacpParticipant,
    pub(super) collector_max_delay: u16,
}

impl LacpClaim {
    /// Return the captured Ethernet source
    #[must_use]
    pub const fn source_mac(self) -> MacAddress {
        self.source
    }
    /// Return the claimed actor
    #[must_use]
    pub const fn actor(self) -> LacpParticipant {
        self.actor
    }
    /// Return the claimed partner
    #[must_use]
    pub const fn partner(self) -> LacpParticipant {
        self.partner
    }
    /// Return the claimed collector maximum delay
    #[must_use]
    pub const fn collector_max_delay(self) -> u16 {
        self.collector_max_delay
    }
}

/// One captured LACP claim and its source bytes
pub struct LacpObservation {
    pub(super) frame: CapturedFrame,
    pub(super) claim: LacpClaim,
}

impl_redacted_debug!(LacpObservation, |s| {
    "claim" => s.claim,
    "captured_len" => s.frame.captured_len(),
});

impl LacpObservation {
    /// Borrow the decoded unauthenticated claim
    #[must_use]
    pub const fn claim(&self) -> LacpClaim {
        self.claim
    }
    /// Borrow the original capture
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }
}

/// Bounded LACP assessment report
#[derive(Debug)]
pub struct LacpReport {
    pub(super) observations: Vec<LacpObservation>,
    pub(super) unmatched_packets: u32,
    pub(super) summary: RunSummary,
}

impl LacpReport {
    /// Borrow structurally valid peer claims
    #[must_use]
    pub fn observations(&self) -> &[LacpObservation] {
        &self.observations
    }
    /// Return capture candidates outside the exact LACP profile
    #[must_use]
    pub const fn unmatched_packets(&self) -> u32 {
        self.unmatched_packets
    }
    /// Borrow bounded transport accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}
