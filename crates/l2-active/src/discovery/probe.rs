//! Active bounded CDP virtual-device advertisement assessment

use std::{
    fmt,
    net::Ipv4Addr,
    num::NonZeroU8,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_onpath::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    cisco_snap::{CISCO_MULTICAST, push_tlv_u16},
    session::{
        CollectAction, MAX_OBSERVATIONS, collect_burst_until, collect_sequence_until, deadline_for,
    },
    wire::{derive_virtual_mac, is_printable_ascii, zero_pad},
};

use super::{DiscoveryObservation, DiscoveryReport, decode};

/// Fixed advertisement count for one CDP acceptance assessment
pub const CDP_PROBE_SENDS: u8 = 3;
/// Fixed delay between CDP advertisements
pub const CDP_PROBE_INTERVAL: Duration = Duration::from_millis(100);
/// Hard identity ceiling for one bounded neighbor-table load assessment
pub const CDP_LOAD_MAX_IDENTITIES: u8 = 16;
/// Fixed delay between distinct virtual CDP identities
pub const CDP_LOAD_INTERVAL: Duration = Duration::from_millis(50);
/// Hard ceiling for a bounded virtual-device refresh assessment
pub const CDP_REFRESH_MAX_SENDS: u8 = 8;
const MAX_IDENTITY: usize = 64;
const CDP_SNAP: [u8; 8] = [0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0];

/// A CDP virtual-device advertisement could not be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum CdpProbeError {
    /// Device and port values must be one through 64 printable ASCII bytes
    InvalidIdentity,
    /// Load assessments require two through sixteen deterministic identities
    InvalidCount,
    /// Refresh assessments require two through eight advertisements
    InvalidRefreshCount,
    /// CDP supports only wire versions one and two
    InvalidVersion,
    /// Lifecycle refresh requires a nonzero advertised hold time
    InvalidHoldTime,
    /// Software and platform values must be one through 64 printable ASCII bytes
    InvalidProfileField,
    /// The selected refresh schedule cannot complete within the operation timeout
    InvalidRefreshWindow,
    /// The shared Ethernet encoder rejected the fixed frame
    Encode(l2_core::EncodeError),
}

impl fmt::Display for CdpProbeError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentity => output.write_str(
                "CDP device and port identities must each contain 1 through 64 printable ASCII bytes",
            ),
            Self::InvalidCount => write!(
                output,
                "CDP load assessment requires 2 through {CDP_LOAD_MAX_IDENTITIES} identities",
            ),
            Self::InvalidRefreshCount => write!(
                output,
                "CDP refresh assessment requires 2 through {CDP_REFRESH_MAX_SENDS} advertisements",
            ),
            Self::InvalidVersion => output.write_str("CDP version must be one or two"),
            Self::InvalidHoldTime => {
                output.write_str("CDP refresh assessment requires a nonzero hold time")
            }
            Self::InvalidProfileField => output.write_str(
                "CDP software and platform fields must contain 1 through 64 printable ASCII bytes",
            ),
            Self::InvalidRefreshWindow => output.write_str(
                "CDP refresh schedule must fit completely within the operation timeout",
            ),
            Self::Encode(error) => write!(output, "cannot encode CDP advertisement: {error}"),
        }
    }
}

impl std::error::Error for CdpProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            Self::InvalidIdentity
            | Self::InvalidCount
            | Self::InvalidRefreshCount
            | Self::InvalidVersion
            | Self::InvalidHoldTime
            | Self::InvalidProfileField
            | Self::InvalidRefreshWindow => None,
        }
    }
}

/// Typed fields for one checksum-valid CDP virtual neighbor
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CdpProfile {
    version: u8,
    hold_seconds: u8,
    device: Vec<u8>,
    port: Vec<u8>,
    capabilities: u32,
    address: Option<Ipv4Addr>,
    software: Option<Vec<u8>>,
    platform: Option<Vec<u8>>,
}

impl CdpProfile {
    /// Start a `CDPv2` profile with a 180-second hold time and Router capability
    ///
    /// # Errors
    /// Rejects empty, non-printable, or oversized device and port identities
    pub fn new(device: &[u8], port: &[u8]) -> Result<Self, CdpProbeError> {
        if !valid_identity(device) || !valid_identity(port) {
            return Err(CdpProbeError::InvalidIdentity);
        }
        Ok(Self {
            version: 2,
            hold_seconds: 180,
            device: device.to_vec(),
            port: port.to_vec(),
            capabilities: 1,
            address: None,
            software: None,
            platform: None,
        })
    }

    /// Select a supported CDP wire version
    ///
    /// # Errors
    /// Only versions 1 and 2 are encodable
    pub fn with_version(mut self, version: u8) -> Result<Self, CdpProbeError> {
        if !matches!(version, 1 | 2) {
            return Err(CdpProbeError::InvalidVersion);
        }
        self.version = version;
        Ok(self)
    }

    /// Set the advertised hold time, including zero for an explicit withdrawal
    #[must_use]
    pub const fn with_hold_seconds(mut self, hold_seconds: u8) -> Self {
        self.hold_seconds = hold_seconds;
        self
    }

    /// Set the complete typed CDP capability bitmap
    #[must_use]
    pub const fn with_capabilities(mut self, capabilities: u32) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Add one IPv4 address TLV
    #[must_use]
    pub const fn with_address(mut self, address: Ipv4Addr) -> Self {
        self.address = Some(address);
        self
    }

    /// Add a printable software-version TLV
    ///
    /// # Errors
    /// Rejects empty, non-printable, or oversized values
    pub fn with_software(mut self, software: &[u8]) -> Result<Self, CdpProbeError> {
        if !valid_identity(software) {
            return Err(CdpProbeError::InvalidProfileField);
        }
        self.software = Some(software.to_vec());
        Ok(self)
    }

    /// Add a printable platform TLV
    ///
    /// # Errors
    /// Rejects empty, non-printable, or oversized values
    pub fn with_platform(mut self, platform: &[u8]) -> Result<Self, CdpProbeError> {
        if !valid_identity(platform) {
            return Err(CdpProbeError::InvalidProfileField);
        }
        self.platform = Some(platform.to_vec());
        Ok(self)
    }

    /// Return the selected CDP version
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Return the advertised hold time
    #[must_use]
    pub const fn hold_seconds(&self) -> u8 {
        self.hold_seconds
    }

    /// Return the complete capability bitmap
    #[must_use]
    pub const fn capabilities(&self) -> u32 {
        self.capabilities
    }

    /// Return the optional advertised IPv4 address
    #[must_use]
    pub const fn address(&self) -> Option<Ipv4Addr> {
        self.address
    }

    /// Borrow the optional software-version value
    #[must_use]
    pub fn software(&self) -> Option<&[u8]> {
        self.software.as_deref()
    }

    /// Borrow the optional platform value
    #[must_use]
    pub fn platform(&self) -> Option<&[u8]> {
        self.platform.as_deref()
    }
}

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
        let gaps = u32::from(send_count.saturating_sub(1));
        if interval
            .checked_mul(gaps)
            .is_none_or(|required| required >= limits.timeout())
        {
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

fn valid_identity(value: &[u8]) -> bool {
    is_printable_ascii(value, 1, MAX_IDENTITY)
}

fn printable(value: &[u8]) -> bool {
    value.iter().all(|byte| (0x20..=0x7e).contains(byte))
}

fn indexed_device(prefix: &[u8], index: u8) -> Vec<u8> {
    let mut value = Vec::with_capacity(prefix.len() + 3);
    value.extend_from_slice(prefix);
    value.push(b'-');
    value.push(hex_digit(index >> 4));
    value.push(hex_digit(index & 0x0f));
    value
}

const fn hex_digit(value: u8) -> u8 {
    if value < 10 {
        b'0' + value
    } else {
        b'a' + value - 10
    }
}

fn encode_profile(
    source: MacAddress,
    profile: &CdpProfile,
) -> Result<Vec<u8>, l2_core::EncodeError> {
    // Build SNAP + CDP header + TLVs in one payload buffer and patch the checksum in place
    let mut payload = Vec::with_capacity(80 + profile.device.len() + profile.port.len());
    payload.extend_from_slice(&CDP_SNAP);
    payload.extend_from_slice(&[profile.version, profile.hold_seconds, 0, 0]);
    let _ = push_tlv_u16(&mut payload, 1, &profile.device);
    if let Some(address) = profile.address {
        let [a, b, c, d] = address.octets();
        // NLPID 0xcc identifies IPv4 in a CDP Address TLV
        let value = [0, 0, 0, 1, 1, 1, 0xcc, 0, 4, a, b, c, d];
        let _ = push_tlv_u16(&mut payload, 2, &value);
    }
    let _ = push_tlv_u16(&mut payload, 3, &profile.port);
    let _ = push_tlv_u16(&mut payload, 4, &profile.capabilities.to_be_bytes());
    if let Some(software) = &profile.software {
        let _ = push_tlv_u16(&mut payload, 5, software);
    }
    if let Some(platform) = &profile.platform {
        let _ = push_tlv_u16(&mut payload, 6, platform);
    }
    let checksum = payload
        .get(CDP_SNAP.len()..)
        .map_or(0, l2_codecs::checksum::cdp_checksum);
    if let Some(slot) = payload.get_mut(CDP_SNAP.len() + 2..CDP_SNAP.len() + 4) {
        slot.copy_from_slice(&checksum.to_be_bytes());
    }
    let pad_len = 46_usize.saturating_sub(payload.len());
    let ethernet = l2_core::EthernetFrame {
        destination: CISCO_MULTICAST,
        source: source.bytes(),
        vlan_tags: Vec::new(),
        field: l2_core::FrameField::Length(u16::try_from(payload.len()).unwrap_or(u16::MAX)),
        payload: &payload,
        padding: zero_pad(pad_len).unwrap_or(&[]),
    };
    let mut frame = vec![0_u8; l2_core::encoded_len(&ethernet)?];
    l2_core::encode(&ethernet, &mut frame)?;
    Ok(frame)
}
