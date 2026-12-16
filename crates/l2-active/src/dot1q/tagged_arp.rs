//! Prepare a finite tagged ARP claim and its exact restoration frame

use std::{
    fmt,
    net::Ipv4Addr,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_core::{EthernetFrame, FrameField, TPID_8021Q, VlanTag};
use l2_onpath::MacAddress;

use crate::{
    ActiveLink, Limits, RunError, RunSummary,
    session::{deadline_for, run_cleanup_sequence_until},
    validate_ipv4_target,
};

/// Fixed delay between the directed claim and mandatory restoration
pub const TAGGED_ARP_INTERVAL: Duration = Duration::from_millis(100);

const FRAME_LEN: usize = 60;

/// A tagged ARP assessment plan cannot be prepared
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TaggedArpPlanError {
    /// The selected VLAN is reserved
    InvalidVlan,
    /// A selected IPv4 address cannot name one unicast host
    InvalidAddress,
    /// The claimed and assessed target IPv4 addresses must differ
    SameAddress,
    /// The assessor, legitimate owner, and assessed target require distinct MAC identities
    SameIdentity,
    /// Timeout cannot fit the mandatory restoration delay
    ScheduleExceedsTimeout,
    /// The shared Ethernet encoder rejected a frame
    Encode(l2_core::EncodeError),
}

impl fmt::Display for TaggedArpPlanError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVlan => {
                output.write_str("tagged ARP requires a VLAN ID from 1 through 4094")
            }
            Self::InvalidAddress => {
                output.write_str("tagged ARP requires usable unicast IPv4 addresses")
            }
            Self::SameAddress => {
                output.write_str("claimed and assessed target IPv4 addresses must differ")
            }
            Self::SameIdentity => {
                output.write_str("assessor, legitimate owner, and assessed target MACs must differ")
            }
            Self::ScheduleExceedsTimeout => {
                output.write_str("tagged ARP restoration cannot finish before the timeout")
            }
            Self::Encode(error) => write!(output, "cannot encode tagged ARP frame: {error}"),
        }
    }
}

impl std::error::Error for TaggedArpPlanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            Self::InvalidVlan
            | Self::InvalidAddress
            | Self::SameAddress
            | Self::SameIdentity
            | Self::ScheduleExceedsTimeout => None,
        }
    }
}

/// One directed tagged ARP claim paired with an exact legitimate-binding restoration
///
/// This plan is deliberately finite and directed at one known neighbor. The restoration frame is
/// prepared before any transmit authority is acquired, so a caller can authorize both frames as
/// one indivisible assessment sequence.
#[derive(Clone, Debug)]
pub struct TaggedArpAssessment {
    assessor_mac: MacAddress,
    legitimate_owner_mac: MacAddress,
    target_mac: MacAddress,
    claimed_ip: Ipv4Addr,
    target_ip: Ipv4Addr,
    vlan: u16,
    limits: Limits,
    claim_frame: [u8; FRAME_LEN],
    restoration_frame: [u8; FRAME_LEN],
}

impl TaggedArpAssessment {
    /// Prepare the claim and restoration frames before transmission
    ///
    /// # Errors
    /// Rejects reserved VLANs, unusable or equal addresses, repeated identities, and encoding
    /// failures
    pub fn new(
        assessor_mac: MacAddress,
        legitimate_owner_mac: MacAddress,
        target_mac: MacAddress,
        claimed_ip: Ipv4Addr,
        target_ip: Ipv4Addr,
        vlan: u16,
        limits: Limits,
    ) -> Result<Self, TaggedArpPlanError> {
        if vlan == 0 || vlan >= 4095 {
            return Err(TaggedArpPlanError::InvalidVlan);
        }
        validate_ipv4_target(claimed_ip).map_err(|_| TaggedArpPlanError::InvalidAddress)?;
        validate_ipv4_target(target_ip).map_err(|_| TaggedArpPlanError::InvalidAddress)?;
        if claimed_ip == target_ip {
            return Err(TaggedArpPlanError::SameAddress);
        }
        if assessor_mac == legitimate_owner_mac
            || assessor_mac == target_mac
            || legitimate_owner_mac == target_mac
        {
            return Err(TaggedArpPlanError::SameIdentity);
        }
        if limits.timeout() < TAGGED_ARP_INTERVAL + crate::session::CLEANUP_SEND_RESERVE {
            return Err(TaggedArpPlanError::ScheduleExceedsTimeout);
        }

        // The claim names the assessor as owner; restoration names the known legitimate owner.
        let claim_frame = encode_reply(assessor_mac, target_mac, claimed_ip, target_ip, vlan)?;
        let restoration_frame = encode_reply(
            legitimate_owner_mac,
            target_mac,
            claimed_ip,
            target_ip,
            vlan,
        )?;
        Ok(Self {
            assessor_mac,
            legitimate_owner_mac,
            target_mac,
            claimed_ip,
            target_ip,
            vlan,
            limits,
            claim_frame,
            restoration_frame,
        })
    }

    /// Return the directed claim frame which names the assessor as owner of `claimed_ip`
    #[must_use]
    pub const fn claim_frame(&self) -> &[u8; FRAME_LEN] {
        &self.claim_frame
    }

    /// Return the precomputed restoration frame which reinstates the legitimate binding
    #[must_use]
    pub const fn restoration_frame(&self) -> &[u8; FRAME_LEN] {
        &self.restoration_frame
    }

    /// Return the frame authorized at `attempt`: claim first, restoration second
    #[must_use]
    pub const fn expected_frame(&self, attempt: u32) -> Option<&[u8; FRAME_LEN]> {
        match attempt {
            0 => Some(&self.claim_frame),
            1 => Some(&self.restoration_frame),
            _ => None,
        }
    }

    /// Return the MAC used only for the assessment claim
    #[must_use]
    pub const fn assessor_mac(&self) -> MacAddress {
        self.assessor_mac
    }

    /// Return the known legitimate owner restored after the claim
    #[must_use]
    pub const fn legitimate_owner_mac(&self) -> MacAddress {
        self.legitimate_owner_mac
    }

    /// Return the single neighbor to which both frames are directed
    #[must_use]
    pub const fn target_mac(&self) -> MacAddress {
        self.target_mac
    }

    /// Return the IPv4 binding temporarily claimed and then restored
    #[must_use]
    pub const fn claimed_ip(&self) -> Ipv4Addr {
        self.claimed_ip
    }

    /// Return the assessed neighbor IPv4 address
    #[must_use]
    pub const fn target_ip(&self) -> Ipv4Addr {
        self.target_ip
    }

    /// Return the explicit VLAN carried by both frames
    #[must_use]
    pub const fn vlan(&self) -> u16 {
        self.vlan
    }

    /// Return the finite receive and deadline budget admitted for a future coordinator
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Send the claim and mandatory restoration under the configured timeout
    ///
    /// # Errors
    /// Returns a bounded transport, accounting, or deadline error
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<RunSummary, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Send the complete sequence under one shared absolute deadline
    ///
    /// # Errors
    /// Returns a bounded transport, accounting, or deadline error
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<RunSummary, RunError> {
        run_cleanup_sequence_until(
            link,
            &[self.claim_frame.as_slice()],
            self.restoration_frame.as_slice(),
            TAGGED_ARP_INTERVAL,
            self.limits,
            cancelled,
            deadline,
        )
    }
}

fn encode_reply(
    sender_mac: MacAddress,
    target_mac: MacAddress,
    sender_ip: Ipv4Addr,
    target_ip: Ipv4Addr,
    vlan: u16,
) -> Result<[u8; FRAME_LEN], TaggedArpPlanError> {
    let payload = crate::wire::arp_reply_payload(
        sender_mac.bytes(),
        sender_ip,
        target_mac.bytes(),
        target_ip,
    );

    let ethernet = EthernetFrame {
        destination: target_mac.bytes(),
        source: sender_mac.bytes(),
        vlan_tags: vec![VlanTag {
            tpid: TPID_8021Q,
            tci: vlan,
        }],
        field: FrameField::EtherType(0x0806),
        payload: &payload,
        padding: &[0; 14],
    };
    let mut frame = [0_u8; FRAME_LEN];
    l2_core::encode(&ethernet, &mut frame).map_err(TaggedArpPlanError::Encode)?;
    Ok(frame)
}
