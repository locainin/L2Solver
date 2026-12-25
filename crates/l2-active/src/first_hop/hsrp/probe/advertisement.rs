//! Finite typed `HSRPv1` control-advertisement sequences

use std::{
    fmt,
    net::Ipv4Addr,
    num::NonZeroU8,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_core::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    session::{MAX_OBSERVATIONS, collect_burst_until, deadline_for},
};

use super::super::{HsrpAdvertisement, HsrpOpcode, HsrpReport, HsrpState};
use super::types::{
    FRAME_LEN, HSRP_ADVERTISEMENT_MAX_SENDS, HsrpAdvertisementProfile, HsrpProbeError,
};
use super::wire::{classify_hsrp, encode_hsrp_profile};

/// A bounded sequence of one typed `HSRPv1` advertisement
#[derive(Clone)]
pub struct HsrpAdvertisementProbe {
    source_mac: MacAddress,
    source_ip: Ipv4Addr,
    profile: HsrpAdvertisementProfile,
    repetitions: NonZeroU8,
    interval: Duration,
    limits: Limits,
    frame: [u8; FRAME_LEN],
}

impl fmt::Debug for HsrpAdvertisementProbe {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("HsrpAdvertisementProbe")
            .field("source_mac", &self.source_mac)
            .field("source_ip", &self.source_ip)
            .field("profile", &self.profile)
            .field("repetitions", &self.repetitions)
            .field("interval", &self.interval)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl HsrpAdvertisementProbe {
    /// Build a finite typed advertisement sequence
    ///
    /// # Errors
    /// Rejects invalid source scope, more than eight sends, sub-millisecond intervals, schedules
    /// that cannot finish before the timeout, and wire-encoding failures
    pub fn new(
        source_mac: MacAddress,
        source_ip: Ipv4Addr,
        profile: HsrpAdvertisementProfile,
        repetitions: NonZeroU8,
        interval: Duration,
        limits: Limits,
    ) -> Result<Self, HsrpProbeError> {
        if source_ip == profile.virtual_ip || crate::validate_ipv4_target(source_ip).is_err() {
            return Err(HsrpProbeError::InvalidAddress);
        }
        if repetitions.get() > HSRP_ADVERTISEMENT_MAX_SENDS
            || interval < Duration::from_millis(10)
            || !interval.subsec_nanos().is_multiple_of(1_000_000)
        {
            return Err(HsrpProbeError::InvalidProfile);
        }
        if !crate::wire::fits_burst_timeout(repetitions.get(), interval, limits.timeout()) {
            return Err(HsrpProbeError::InvalidSchedule);
        }
        let frame = encode_hsrp_profile(source_mac, source_ip, profile)?;
        Ok(Self {
            source_mac,
            source_ip,
            profile,
            repetitions,
            interval,
            limits,
            frame,
        })
    }

    /// Derive a finite Active-Hello maintenance profile from one decoded peer Hello
    ///
    /// # Errors
    /// Rejects a non-Hello peer, invalid timers or addresses, an excessive count, an impossible
    /// schedule, or encoding failures
    pub fn from_peer_hello(
        source_ip: Ipv4Addr,
        peer: &HsrpAdvertisement,
        authentication: [u8; 8],
        repetitions: NonZeroU8,
        limits: Limits,
    ) -> Result<Self, HsrpProbeError> {
        if peer.opcode() != HsrpOpcode::Hello {
            return Err(HsrpProbeError::InvalidPeerHello);
        }
        let profile = HsrpAdvertisementProfile::new(
            peer.virtual_ip(),
            peer.group(),
            peer.hello_seconds(),
            peer.hold_seconds(),
            255,
            HsrpOpcode::Hello,
            HsrpState::Active,
            authentication,
        )?;
        let source_mac = MacAddress::new([0, 0, 0x0c, 0x07, 0xac, peer.group()])
            .map_err(|_| HsrpProbeError::Encode)?;
        Self::new(
            source_mac,
            source_ip,
            profile,
            repetitions,
            Duration::from_secs(u64::from(peer.hello_seconds())),
            limits,
        )
    }

    /// Borrow the exact FCS-free advertisement
    #[must_use]
    pub const fn frame(&self) -> &[u8; FRAME_LEN] {
        &self.frame
    }

    /// Return the selected Ethernet source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the selected IPv4 source
    #[must_use]
    pub const fn source_ip(&self) -> Ipv4Addr {
        self.source_ip
    }

    /// Return the complete typed advertisement profile
    #[must_use]
    pub const fn profile(&self) -> HsrpAdvertisementProfile {
        self.profile
    }

    /// Return the finite send count
    #[must_use]
    pub const fn repetitions(&self) -> NonZeroU8 {
        self.repetitions
    }

    /// Return the enforced interval
    #[must_use]
    pub const fn interval(&self) -> Duration {
        self.interval
    }

    /// Return the finite operation budgets
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Run the typed advertisement sequence under its configured timeout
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

    /// Run the typed advertisement sequence under one shared absolute deadline
    ///
    /// # Errors
    /// Returns an allocation, transport, accounting, or deadline error
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<HsrpReport, RunError> {
        let collected = collect_burst_until(
            link,
            self.frame(),
            self.repetitions,
            self.interval,
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| classify_hsrp(frame, self.profile.group),
        )?;
        Ok(HsrpReport {
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}
