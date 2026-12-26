//! Bounded CDP load, single-advertisement, and lifecycle refresh probes

use std::{
    num::NonZeroU8,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_core::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    session::{
        CollectAction, MAX_OBSERVATIONS, collect_burst_until, collect_sequence_until, deadline_for,
    },
    wire::derive_virtual_mac,
};

use super::super::{DiscoveryObservation, DiscoveryReport, decode};
use super::profile::{
    CDP_LOAD_INTERVAL, CDP_LOAD_MAX_IDENTITIES, CDP_PROBE_INTERVAL, CDP_PROBE_SENDS,
    CDP_REFRESH_MAX_SENDS, CdpProbeError, CdpProfile, MAX_IDENTITY, encode_profile, indexed_device,
    printable, valid_identity,
};

/// A small deterministic sequence of distinct `CDPv2` virtual neighbors
#[derive(Clone, Debug)]
pub struct CdpLoadProbe {
    source_mac: MacAddress,
    device_prefix: Vec<u8>,
    port: Vec<u8>,
    identity_count: u8,
    limits: Limits,
    frames: Vec<Vec<u8>>,
}

impl CdpLoadProbe {
    /// Build two through sixteen checksum-valid virtual neighbor advertisements
    ///
    /// Device IDs append a fixed-width hexadecimal index and each advertisement
    /// uses a deterministic locally administered source derived from `source_mac`
    ///
    /// # Errors
    /// Rejects an invalid count, prefix, port, or Ethernet encoding
    pub fn new(
        source_mac: MacAddress,
        device_prefix: &[u8],
        port: &[u8],
        identity_count: u8,
        limits: Limits,
    ) -> Result<Self, CdpProbeError> {
        if !(2..=CDP_LOAD_MAX_IDENTITIES).contains(&identity_count) {
            return Err(CdpProbeError::InvalidCount);
        }
        // The suffix is a dash and two hexadecimal digits
        if device_prefix.is_empty()
            || device_prefix.len() > MAX_IDENTITY - 3
            || !printable(device_prefix)
            || !valid_identity(port)
        {
            return Err(CdpProbeError::InvalidIdentity);
        }
        let mut frames = Vec::with_capacity(usize::from(identity_count));
        for index in 0..identity_count {
            let device = indexed_device(device_prefix, index);
            let profile = CdpProfile::new(&device, port)?;
            frames.push(
                encode_profile(derive_virtual_mac(source_mac, index), &profile)
                    .map_err(CdpProbeError::Encode)?,
            );
        }
        Ok(Self {
            source_mac,
            device_prefix: device_prefix.to_vec(),
            port: port.to_vec(),
            identity_count,
            limits,
            frames,
        })
    }

    /// Return the selected physical interface MAC used to derive identities
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Borrow the printable Device ID prefix
    #[must_use]
    pub fn device_prefix(&self) -> &[u8] {
        &self.device_prefix
    }

    /// Borrow the shared printable Port ID
    #[must_use]
    pub fn port(&self) -> &[u8] {
        &self.port
    }

    /// Return the exact finite virtual identity count
    #[must_use]
    pub const fn identity_count(&self) -> u8 {
        self.identity_count
    }

    /// Return the admitted time and capture limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the complete deterministic frame sequence
    #[must_use]
    pub fn frames(&self) -> &[Vec<u8>] {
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
    ) -> Result<DiscoveryReport, RunError> {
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
    ) -> Result<DiscoveryReport, RunError> {
        let collected = collect_sequence_until(
            link,
            self.frames.iter().map(Vec::as_slice),
            CDP_LOAD_INTERVAL,
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| classify_discovery(frame),
        )?;
        Ok(DiscoveryReport {
            summary: collected.summary,
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
        })
    }
}

fn classify_discovery(frame: l2_capture::CapturedFrame) -> CollectAction<DiscoveryObservation> {
    decode::decode(frame.bytes()).map_or(CollectAction::Unmatched, |decoded| {
        CollectAction::Retain(DiscoveryObservation::new(frame, decoded))
    })
}

/// Three fixed `CDPv2` virtual-device advertisements and a bounded response window
#[derive(Clone, Debug)]
pub struct CdpAdvertiseProbe {
    source_mac: MacAddress,
    profile: CdpProfile,
    limits: Limits,
    frame: Vec<u8>,
}

impl CdpAdvertiseProbe {
    /// Encode a minimal `CDPv2` neighbor advertisement with Router capability
    ///
    /// # Errors
    /// Rejects empty, non-printable, or oversized identities and encoding failures
    pub fn new(
        source_mac: MacAddress,
        device: &[u8],
        port: &[u8],
        limits: Limits,
    ) -> Result<Self, CdpProbeError> {
        Self::with_profile(source_mac, CdpProfile::new(device, port)?, limits)
    }

    /// Encode a caller-selected typed CDP profile
    ///
    /// # Errors
    /// Returns an error if the shared Ethernet encoder rejects the profile
    pub fn with_profile(
        source_mac: MacAddress,
        profile: CdpProfile,
        limits: Limits,
    ) -> Result<Self, CdpProbeError> {
        let frame = encode_profile(source_mac, &profile).map_err(CdpProbeError::Encode)?;
        Ok(Self {
            source_mac,
            profile,
            limits,
            frame,
        })
    }

    /// Return the selected Ethernet source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Borrow the advertised Device ID
    #[must_use]
    pub fn device(&self) -> &[u8] {
        &self.profile.device
    }

    /// Borrow the advertised Port ID
    #[must_use]
    pub fn port(&self) -> &[u8] {
        &self.profile.port
    }

    /// Borrow the complete typed profile
    #[must_use]
    pub const fn profile(&self) -> &CdpProfile {
        &self.profile
    }

    /// Return the admitted limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the exact FCS-free CDP advertisement
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Run under the configured timeout
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the wire operation begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<DiscoveryReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run under a shared absolute deadline
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the wire operation begins
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<DiscoveryReport, RunError> {
        run_discovery_burst(
            link,
            self.frame(),
            CDP_PROBE_SENDS,
            CDP_PROBE_INTERVAL,
            self.limits,
            cancelled,
            deadline,
        )
    }
}

/// A finite CDP virtual-device lifecycle refresh schedule
#[derive(Clone, Debug)]
pub struct CdpRefreshProbe {
    advertisement: CdpAdvertiseProbe,
    send_count: u8,
    interval: Duration,
}

impl CdpRefreshProbe {
    /// Build a finite refresh schedule derived from one nonzero hold time
    ///
    /// The interval follows the upstream lifecycle behavior while imposing a
    /// fixed send ceiling: one third of the TTL, with a five-second minimum.
    ///
    /// # Errors
    /// Rejects a zero hold time, an unsafe send count, or encoding failure
    pub fn new(
        source_mac: MacAddress,
        profile: CdpProfile,
        send_count: u8,
        limits: Limits,
    ) -> Result<Self, CdpProbeError> {
        if !(2..=CDP_REFRESH_MAX_SENDS).contains(&send_count) {
            return Err(CdpProbeError::InvalidRefreshCount);
        }
        if profile.hold_seconds == 0 {
            return Err(CdpProbeError::InvalidHoldTime);
        }
        let interval = Duration::from_secs(u64::from((profile.hold_seconds / 3).max(5)));
        if !crate::wire::fits_burst_timeout(send_count, interval, limits.timeout()) {
            return Err(CdpProbeError::InvalidRefreshWindow);
        }
        Ok(Self {
            advertisement: CdpAdvertiseProbe::with_profile(source_mac, profile, limits)?,
            send_count,
            interval,
        })
    }

    /// Borrow the underlying typed advertisement
    #[must_use]
    pub const fn advertisement(&self) -> &CdpAdvertiseProbe {
        &self.advertisement
    }

    /// Borrow the exact advertisement used on every refresh
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        self.advertisement.frame()
    }

    /// Return the exact finite send count
    #[must_use]
    pub const fn send_count(&self) -> u8 {
        self.send_count
    }

    /// Return the hold-time-derived refresh interval
    #[must_use]
    pub const fn interval(&self) -> Duration {
        self.interval
    }

    /// Run the finite lifecycle assessment under the configured timeout
    ///
    /// # Errors
    /// Returns an allocation, deadline, I/O, or capture-budget error
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<DiscoveryReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.advertisement.limits())?)
    }

    /// Run under a shared absolute deadline
    ///
    /// # Errors
    /// Returns an allocation, deadline, I/O, or capture-budget error
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<DiscoveryReport, RunError> {
        run_discovery_burst(
            link,
            self.frame(),
            self.send_count,
            self.interval,
            self.advertisement.limits(),
            cancelled,
            deadline,
        )
    }
}

fn run_discovery_burst(
    link: &mut impl ActiveLink,
    frame: &[u8],
    count: u8,
    interval: Duration,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<DiscoveryReport, RunError> {
    let repetitions = NonZeroU8::new(count).unwrap_or(NonZeroU8::MIN);
    let collected = collect_burst_until(
        link,
        frame,
        repetitions,
        interval,
        limits,
        cancelled,
        deadline,
        MAX_OBSERVATIONS,
        |captured, _| classify_discovery(captured),
    )?;
    Ok(DiscoveryReport {
        summary: collected.summary,
        observations: collected.observations,
        unmatched_packets: collected.unmatched_packets,
    })
}
