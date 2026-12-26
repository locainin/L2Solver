//! Priority-255 `HSRPv1` Active-role takeover assessment sequences

use std::{fmt, net::Ipv4Addr, sync::atomic::AtomicBool, time::Instant};

use l2_core::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    session::{MAX_OBSERVATIONS, collect_sequence_until, deadline_for},
};

use super::super::{HsrpAdvertisement, HsrpOpcode, HsrpReport};
use super::types::{
    FRAME_LEN, HSRP_ACTIVE_INTERVAL, HSRP_ACTIVE_SENDS, HSRP_COUP, HSRP_DEFAULT_HELLO_SECONDS,
    HSRP_DEFAULT_HOLD_SECONDS, HSRP_HELLO, HsrpProbeError, HsrpProfile,
};
use super::wire::{classify_hsrp, encode_gratuitous_arp, encode_hsrp};

/// A priority-255 `HSRPv1` takeover sequence and bounded response window
#[derive(Clone)]
pub struct HsrpActiveProbe {
    source_mac: MacAddress,
    source_ip: Ipv4Addr,
    virtual_ip: Ipv4Addr,
    group: u8,
    hello_seconds: u8,
    hold_seconds: u8,
    authentication: [u8; 8],
    limits: Limits,
    virtual_mac: MacAddress,
    frames: [[u8; FRAME_LEN]; HSRP_ACTIVE_SENDS as usize],
}

impl fmt::Debug for HsrpActiveProbe {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("HsrpActiveProbe")
            .field("source_mac", &self.source_mac)
            .field("source_ip", &self.source_ip)
            .field("virtual_ip", &self.virtual_ip)
            .field("virtual_mac", &self.virtual_mac)
            .field("group", &self.group)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl HsrpActiveProbe {
    /// Build a maximum-priority Active-role claim for one `HSRPv1` group
    ///
    /// # Errors
    /// Rejects unusable or identical addresses and encoding failures
    pub fn new(
        source_mac: MacAddress,
        source_ip: Ipv4Addr,
        virtual_ip: Ipv4Addr,
        group: u8,
        authentication: [u8; 8],
        limits: Limits,
    ) -> Result<Self, HsrpProbeError> {
        Self::build(
            source_mac,
            source_ip,
            HsrpProfile {
                virtual_ip,
                group,
                hello_seconds: HSRP_DEFAULT_HELLO_SECONDS,
                hold_seconds: HSRP_DEFAULT_HOLD_SECONDS,
                authentication,
            },
            limits,
        )
    }

    /// Build a takeover sequence scoped from one decoded peer Hello
    ///
    /// Authentication remains explicit because passive reports deliberately do not retain its
    /// cleartext bytes. The peer's unauthenticated group, virtual address, and election timers are
    /// copied into the finite sequence so an assessment can target the observed profile exactly.
    ///
    /// # Errors
    /// Rejects non-Hello input, invalid timers, unusable addresses, or encoding failures
    pub fn from_peer_hello(
        source_mac: MacAddress,
        source_ip: Ipv4Addr,
        peer: &HsrpAdvertisement,
        authentication: [u8; 8],
        limits: Limits,
    ) -> Result<Self, HsrpProbeError> {
        if peer.opcode() != HsrpOpcode::Hello
            || peer.hello_seconds() == 0
            || peer.hold_seconds() <= peer.hello_seconds()
        {
            return Err(HsrpProbeError::InvalidPeerHello);
        }
        Self::build(
            source_mac,
            source_ip,
            HsrpProfile {
                virtual_ip: peer.virtual_ip(),
                group: peer.group(),
                hello_seconds: peer.hello_seconds(),
                hold_seconds: peer.hold_seconds(),
                authentication,
            },
            limits,
        )
    }

    fn build(
        source_mac: MacAddress,
        source_ip: Ipv4Addr,
        profile: HsrpProfile,
        limits: Limits,
    ) -> Result<Self, HsrpProbeError> {
        let HsrpProfile {
            virtual_ip,
            group,
            hello_seconds,
            hold_seconds,
            authentication,
        } = profile;
        if source_ip == virtual_ip
            || crate::validate_ipv4_target(source_ip).is_err()
            || crate::validate_ipv4_target(virtual_ip).is_err()
        {
            return Err(HsrpProbeError::InvalidAddress);
        }
        let virtual_mac =
            MacAddress::new([0, 0, 0x0c, 0x07, 0xac, group]).map_err(|_| HsrpProbeError::Encode)?;
        let frames = [
            encode_hsrp(source_mac, source_ip, profile, HSRP_COUP)?,
            encode_hsrp(virtual_mac, source_ip, profile, HSRP_HELLO)?,
            encode_gratuitous_arp(virtual_mac, virtual_ip)?,
        ];
        Ok(Self {
            source_mac,
            source_ip,
            virtual_ip,
            group,
            hello_seconds,
            hold_seconds,
            authentication,
            limits,
            virtual_mac,
            frames,
        })
    }

    /// Return the selected Ethernet source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the assigned IPv4 source used by the claim
    #[must_use]
    pub const fn source_ip(&self) -> Ipv4Addr {
        self.source_ip
    }

    /// Return the claimed virtual IPv4 address
    #[must_use]
    pub const fn virtual_ip(&self) -> Ipv4Addr {
        self.virtual_ip
    }

    /// Return the selected `HSRPv1` group
    #[must_use]
    pub const fn group(&self) -> u8 {
        self.group
    }

    /// Return the Hello interval encoded in both HSRP messages
    #[must_use]
    pub const fn hello_seconds(&self) -> u8 {
        self.hello_seconds
    }

    /// Return the hold interval encoded in both HSRP messages
    #[must_use]
    pub const fn hold_seconds(&self) -> u8 {
        self.hold_seconds
    }

    /// Return the canonical `HSRPv1` virtual MAC for the selected group
    #[must_use]
    pub const fn virtual_mac(&self) -> MacAddress {
        self.virtual_mac
    }

    /// Return the fixed maximum election priority
    #[must_use]
    pub const fn priority(&self) -> u8 {
        255
    }

    /// Return the exact eight-byte cleartext `HSRPv1` authentication field
    #[must_use]
    pub const fn authentication(&self) -> [u8; 8] {
        self.authentication
    }

    /// Return the admitted time and capture limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the exact FCS-free Coup frame used to open the helper session
    #[must_use]
    pub const fn frame(&self) -> &[u8; FRAME_LEN] {
        &self.frames[0]
    }

    /// Borrow the exact Coup, Active Hello, and gratuitous ARP sequence
    #[must_use]
    pub const fn frames(&self) -> &[[u8; FRAME_LEN]; HSRP_ACTIVE_SENDS as usize] {
        &self.frames
    }

    /// Run under the configured timeout
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the operation begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<HsrpReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run under a shared absolute deadline
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the operation begins
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<HsrpReport, RunError> {
        let collected = collect_sequence_until(
            link,
            self.frames.iter().map(<[u8; FRAME_LEN]>::as_slice),
            HSRP_ACTIVE_INTERVAL,
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| classify_hsrp(frame, self.group),
        )?;
        Ok(HsrpReport {
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}
