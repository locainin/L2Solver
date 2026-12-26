//! Shared `HSRPv1` probe profiles, error definitions, and wire constants

use std::{fmt, net::Ipv4Addr, time::Duration};

use super::super::{HsrpOpcode, HsrpState};

pub const HSRP_ACTIVE_SENDS: u8 = 3;
/// Fixed delay between frames in the takeover sequence
pub const HSRP_ACTIVE_INTERVAL: Duration = Duration::from_millis(100);
/// Fixed FCS-free length shared by every frame in the takeover sequence
pub const HSRP_ACTIVE_FRAME_LEN: usize = 62;
/// Largest finite advertisement sequence admitted by one typed assessment
pub const HSRP_ADVERTISEMENT_MAX_SENDS: u8 = 8;

pub(super) const HSRP_DESTINATION_MAC: [u8; 6] = [1, 0, 0x5e, 0, 0, 2];
pub(super) const HSRP_DESTINATION_IP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 2);
pub(super) const HSRP_PORT: u16 = 1985;
pub(super) const HSRP_BODY_LEN: usize = 20;
pub(super) const FRAME_LEN: usize = HSRP_ACTIVE_FRAME_LEN;
pub(super) const HSRP_COUP: u8 = 1;
pub(super) const HSRP_HELLO: u8 = 0;
pub(super) const HSRP_SPEAK_STATE: u8 = 4;
pub(super) const HSRP_ACTIVE_STATE: u8 = 16;
pub(super) const HSRP_DEFAULT_HELLO_SECONDS: u8 = 3;
pub(super) const HSRP_DEFAULT_HOLD_SECONDS: u8 = 10;

#[derive(Clone, Copy)]
pub(super) struct HsrpProfile {
    pub(super) virtual_ip: Ipv4Addr,
    pub(super) group: u8,
    pub(super) hello_seconds: u8,
    pub(super) hold_seconds: u8,
    pub(super) authentication: [u8; 8],
}

/// An HSRP Active-role claim could not be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum HsrpProbeError {
    /// Source and virtual addresses must be distinct usable unicast IPv4 addresses
    InvalidAddress,
    /// A learned target must be a Hello with a hold time longer than its hello time
    InvalidPeerHello,
    /// Opcode, state, timers, priority, or repetition schedule is not a valid bounded profile
    InvalidProfile,
    /// The finite advertisement schedule cannot complete before the operation timeout
    InvalidSchedule,
    /// The fixed Ethernet/IPv4/UDP frame could not be encoded
    Encode,
}

impl fmt::Display for HsrpProbeError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAddress => output.write_str(
                "HSRP source and virtual addresses must be distinct usable unicast IPv4 addresses",
            ),
            Self::InvalidPeerHello => output.write_str(
                "HSRP learned target must be a Hello with a valid hello and hold interval",
            ),
            Self::InvalidProfile => output.write_str("invalid typed HSRPv1 advertisement profile"),
            Self::InvalidSchedule => {
                output.write_str("HSRP advertisement schedule exceeds the admitted timeout")
            }
            Self::Encode => output.write_str("cannot encode HSRP Active-role claim"),
        }
    }
}

impl std::error::Error for HsrpProbeError {}

/// Validated fields for one typed `HSRPv1` control advertisement
#[derive(Clone, Copy)]
pub struct HsrpAdvertisementProfile {
    pub(super) virtual_ip: Ipv4Addr,
    pub(super) group: u8,
    pub(super) hello_seconds: u8,
    pub(super) hold_seconds: u8,
    pub(super) priority: u8,
    pub(super) opcode: HsrpOpcode,
    pub(super) state: HsrpState,
    pub(super) authentication: [u8; 8],
}

impl fmt::Debug for HsrpAdvertisementProfile {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("HsrpAdvertisementProfile")
            .field("virtual_ip", &self.virtual_ip)
            .field("group", &self.group)
            .field("hello_seconds", &self.hello_seconds)
            .field("hold_seconds", &self.hold_seconds)
            .field("priority", &self.priority)
            .field("opcode", &self.opcode)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl HsrpAdvertisementProfile {
    /// Validate a standards-shaped fixed-header advertisement
    ///
    /// # Errors
    /// Rejects unusable virtual addresses, invalid timers, and opcode/state combinations that do
    /// not represent a supported `HSRPv1` transition
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor validates the complete fixed HSRPv1 header as explicit typed fields"
    )]
    pub const fn new(
        virtual_ip: Ipv4Addr,
        group: u8,
        hello_seconds: u8,
        hold_seconds: u8,
        priority: u8,
        opcode: HsrpOpcode,
        state: HsrpState,
        authentication: [u8; 8],
    ) -> Result<Self, HsrpProbeError> {
        let valid_transition = matches!(
            (opcode, state),
            (
                HsrpOpcode::Hello,
                HsrpState::Speak | HsrpState::Standby | HsrpState::Active
            ) | (HsrpOpcode::Coup, HsrpState::Speak)
                | (HsrpOpcode::Resign, HsrpState::Active)
        );
        if crate::validate_ipv4_target(virtual_ip).is_err()
            || hello_seconds == 0
            || hold_seconds <= hello_seconds
            || !valid_transition
        {
            return Err(HsrpProbeError::InvalidProfile);
        }
        Ok(Self {
            virtual_ip,
            group,
            hello_seconds,
            hold_seconds,
            priority,
            opcode,
            state,
            authentication,
        })
    }

    /// Return the advertised virtual IPv4 address
    #[must_use]
    pub const fn virtual_ip(self) -> Ipv4Addr {
        self.virtual_ip
    }

    /// Return the advertised HSRP group
    #[must_use]
    pub const fn group(self) -> u8 {
        self.group
    }

    /// Return the advertised Hello interval
    #[must_use]
    pub const fn hello_seconds(self) -> u8 {
        self.hello_seconds
    }

    /// Return the advertised hold interval
    #[must_use]
    pub const fn hold_seconds(self) -> u8 {
        self.hold_seconds
    }

    /// Return the advertised election priority
    #[must_use]
    pub const fn priority(self) -> u8 {
        self.priority
    }

    /// Return the advertised operation
    #[must_use]
    pub const fn opcode(self) -> HsrpOpcode {
        self.opcode
    }

    /// Return the advertised role state
    #[must_use]
    pub const fn state(self) -> HsrpState {
        self.state
    }

    /// Return the fixed-width authentication field
    #[must_use]
    pub const fn authentication(self) -> [u8; 8] {
        self.authentication
    }
}
