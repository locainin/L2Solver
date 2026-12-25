//! Finite Neighbor Advertisement override assessment with precomputed restoration

use std::{
    fmt,
    net::Ipv6Addr,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_core::MacAddress;
use l2_core::{EthernetFrame, FrameField};
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{
        Icmpv6Packet, Icmpv6Repr, IpProtocol, Ipv6Packet, Ipv6Repr, NdiscNeighborFlags, NdiscRepr,
        RawHardwareAddress,
    },
};

use crate::{
    ActiveLink, Limits, RunError, RunSummary,
    session::{deadline_for, run_cleanup_sequence_until},
};

use super::plan::usable_unicast;

const IPV6_LEN: usize = 40;
const NA_LEN: usize = 32;
const FRAME_LEN: usize = 14 + IPV6_LEN + NA_LEN;

/// Fixed delay between the directed claim and mandatory restoration
pub const NEIGHBOR_OVERRIDE_INTERVAL: Duration = Duration::from_millis(100);

/// Failure to prepare a scoped Neighbor Advertisement override assessment
#[derive(Debug)]
#[non_exhaustive]
pub enum NeighborOverrideError {
    /// Observer and target must be distinct usable unicast addresses
    InvalidAddress,
    /// Prefix length must be from 1 through 128
    InvalidPrefix,
    /// Target is not in the observer's selected on-link prefix
    TargetOffLink,
    /// Claimant, legitimate owner, and observer identities must be distinct
    InvalidIdentity,
    /// Timeout cannot fit the mandatory restoration delay
    ScheduleExceedsTimeout,
    /// Shared Ethernet encoding failed
    Encode(l2_core::EncodeError),
}

impl fmt::Display for NeighborOverrideError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAddress => {
                output.write_str("observer and target must be distinct usable IPv6 addresses")
            }
            Self::InvalidPrefix => output.write_str("IPv6 prefix length is outside 1 through 128"),
            Self::TargetOffLink => {
                output.write_str("target is outside the selected on-link prefix")
            }
            Self::InvalidIdentity => {
                output.write_str("observer, claimant, and legitimate owner MACs must be distinct")
            }
            Self::ScheduleExceedsTimeout => {
                output.write_str("neighbor override restoration cannot finish before the timeout")
            }
            Self::Encode(error) => write!(output, "cannot encode neighbor advertisement: {error}"),
        }
    }
}

impl std::error::Error for NeighborOverrideError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            _ => None,
        }
    }
}

/// A directed override claim followed by an exact legitimate-owner restoration
#[derive(Clone, Debug)]
pub struct NeighborOverrideAssessment {
    observer_mac: MacAddress,
    observer_ip: Ipv6Addr,
    target_ip: Ipv6Addr,
    claimant_mac: MacAddress,
    legitimate_owner_mac: MacAddress,
    prefix_len: u8,
    limits: Limits,
    claim: [u8; FRAME_LEN],
    restoration: [u8; FRAME_LEN],
}

impl NeighborOverrideAssessment {
    /// Construct one controlled NDP override and its mandatory restoration frame
    ///
    /// # Errors
    /// Rejects invalid addresses, identities, prefix scope, or encoding failures
    pub fn new(
        observer_mac: MacAddress,
        observer_ip: Ipv6Addr,
        prefix_len: u8,
        target_ip: Ipv6Addr,
        claimant_mac: MacAddress,
        legitimate_owner_mac: MacAddress,
        limits: Limits,
    ) -> Result<Self, NeighborOverrideError> {
        if !usable_unicast(observer_ip) || !usable_unicast(target_ip) || observer_ip == target_ip {
            return Err(NeighborOverrideError::InvalidAddress);
        }
        if !(1..=128).contains(&prefix_len) {
            return Err(NeighborOverrideError::InvalidPrefix);
        }
        let shift = 128 - u32::from(prefix_len);
        if observer_ip.is_unicast_link_local() != target_ip.is_unicast_link_local()
            || u128::from_be_bytes(observer_ip.octets()) >> shift
                != u128::from_be_bytes(target_ip.octets()) >> shift
        {
            return Err(NeighborOverrideError::TargetOffLink);
        }
        if observer_mac == claimant_mac
            || observer_mac == legitimate_owner_mac
            || claimant_mac == legitimate_owner_mac
        {
            return Err(NeighborOverrideError::InvalidIdentity);
        }
        if limits.timeout() <= NEIGHBOR_OVERRIDE_INTERVAL + crate::session::CLEANUP_SEND_RESERVE {
            return Err(NeighborOverrideError::ScheduleExceedsTimeout);
        }
        let claim = encode(
            claimant_mac,
            observer_mac,
            target_ip,
            observer_ip,
            claimant_mac,
        )?;
        let restoration = encode(
            legitimate_owner_mac,
            observer_mac,
            target_ip,
            observer_ip,
            legitimate_owner_mac,
        )?;
        Ok(Self {
            observer_mac,
            observer_ip,
            target_ip,
            claimant_mac,
            legitimate_owner_mac,
            prefix_len,
            limits,
            claim,
            restoration,
        })
    }

    /// Return the directed override claim
    #[must_use]
    pub const fn claim_frame(&self) -> &[u8] {
        &self.claim
    }

    /// Return the precomputed legitimate-owner restoration
    #[must_use]
    pub const fn restoration_frame(&self) -> &[u8] {
        &self.restoration
    }

    /// Authorize only claim attempt zero and restoration attempt one
    #[must_use]
    pub const fn expected_frame(&self, attempt: u32) -> Option<&[u8]> {
        match attempt {
            0 => Some(&self.claim),
            1 => Some(&self.restoration),
            _ => None,
        }
    }

    /// Return the observer MAC
    #[must_use]
    pub const fn observer_mac(&self) -> MacAddress {
        self.observer_mac
    }

    /// Return the observer IPv6 address
    #[must_use]
    pub const fn observer_ip(&self) -> Ipv6Addr {
        self.observer_ip
    }

    /// Return the explicitly owned target IPv6 address
    #[must_use]
    pub const fn target_ip(&self) -> Ipv6Addr {
        self.target_ip
    }

    /// Return the assessment claimant MAC
    #[must_use]
    pub const fn claimant_mac(&self) -> MacAddress {
        self.claimant_mac
    }

    /// Return the legitimate target owner used for restoration
    #[must_use]
    pub const fn legitimate_owner_mac(&self) -> MacAddress {
        self.legitimate_owner_mac
    }

    /// Return the admitted on-link prefix length
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Return the admitted assessment limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Send the directed claim and mandatory restoration sequence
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
            &[self.claim.as_slice()],
            self.restoration.as_slice(),
            NEIGHBOR_OVERRIDE_INTERVAL,
            self.limits,
            cancelled,
            deadline,
        )
    }
}

fn encode(
    ethernet_source: MacAddress,
    observer_mac: MacAddress,
    target_ip: Ipv6Addr,
    observer_ip: Ipv6Addr,
    advertised_mac: MacAddress,
) -> Result<[u8; FRAME_LEN], NeighborOverrideError> {
    let message = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
        flags: NdiscNeighborFlags::SOLICITED | NdiscNeighborFlags::OVERRIDE,
        target_addr: target_ip,
        lladdr: Some(RawHardwareAddress::from_bytes(advertised_mac.as_bytes())),
    });
    let header = Ipv6Repr {
        src_addr: target_ip,
        dst_addr: observer_ip,
        next_header: IpProtocol::Icmpv6,
        payload_len: NA_LEN,
        hop_limit: 255,
    };
    let mut payload = [0_u8; IPV6_LEN + NA_LEN];
    let mut ipv6 = Ipv6Packet::new_unchecked(&mut payload[..]);
    header.emit(&mut ipv6);
    let mut icmp = Icmpv6Packet::new_unchecked(ipv6.payload_mut());
    message.emit(
        &target_ip,
        &observer_ip,
        &mut icmp,
        &ChecksumCapabilities::default(),
    );
    let ethernet = EthernetFrame {
        destination: observer_mac.bytes(),
        source: ethernet_source.bytes(),
        vlan_tags: l2_core::VlanTags::new(),
        field: FrameField::EtherType(0x86dd),
        payload: &payload,
        padding: &[],
    };
    let mut frame = [0_u8; FRAME_LEN];
    l2_core::encode(&ethernet, &mut frame).map_err(NeighborOverrideError::Encode)?;
    Ok(frame)
}
