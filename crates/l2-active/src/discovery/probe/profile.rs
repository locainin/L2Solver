//! Typed CDP virtual-neighbor profiles, error definitions, and wire encoding

use std::{fmt, net::Ipv4Addr, time::Duration};

use l2_core::MacAddress;

use crate::{
    cisco_snap::{CISCO_MULTICAST, push_tlv_u16},
    wire::is_printable_ascii,
};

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
pub(super) const MAX_IDENTITY: usize = 64;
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
    pub(super) version: u8,
    pub(super) hold_seconds: u8,
    pub(super) device: Vec<u8>,
    pub(super) port: Vec<u8>,
    pub(super) capabilities: u32,
    pub(super) address: Option<Ipv4Addr>,
    pub(super) software: Option<Vec<u8>>,
    pub(super) platform: Option<Vec<u8>>,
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

pub(super) fn valid_identity(value: &[u8]) -> bool {
    is_printable_ascii(value, 1, MAX_IDENTITY)
}

pub(super) fn printable(value: &[u8]) -> bool {
    value.iter().all(|byte| (0x20..=0x7e).contains(byte))
}

pub(super) fn indexed_device(prefix: &[u8], index: u8) -> Vec<u8> {
    let mut value = Vec::with_capacity(prefix.len() + 3);
    value.extend_from_slice(prefix);
    value.push(b'-');
    value.push(l2_core::hex::hex_digit(index >> 4));
    value.push(l2_core::hex::hex_digit(index));
    value
}

pub(super) fn encode_profile(
    source: MacAddress,
    profile: &CdpProfile,
) -> Result<Vec<u8>, l2_core::EncodeError> {
    // Build Ethernet + SNAP + CDP header + TLVs in a single buffer and patch checksum/length in place
    let mut frame = crate::wire::start_8023_frame(
        CISCO_MULTICAST,
        source.bytes(),
        80 + profile.device.len() + profile.port.len(),
    );
    frame.extend_from_slice(&CDP_SNAP);
    let cdp_offset = frame.len();
    frame.extend_from_slice(&[profile.version, profile.hold_seconds, 0, 0]);
    let _ = push_tlv_u16(&mut frame, 1, &profile.device);
    if let Some(address) = profile.address {
        let [a, b, c, d] = address.octets();
        // NLPID 0xcc identifies IPv4 in a CDP Address TLV
        let value = [0, 0, 0, 1, 1, 1, 0xcc, 0, 4, a, b, c, d];
        let _ = push_tlv_u16(&mut frame, 2, &value);
    }
    let _ = push_tlv_u16(&mut frame, 3, &profile.port);
    let _ = push_tlv_u16(&mut frame, 4, &profile.capabilities.to_be_bytes());
    if let Some(software) = &profile.software {
        let _ = push_tlv_u16(&mut frame, 5, software);
    }
    if let Some(platform) = &profile.platform {
        let _ = push_tlv_u16(&mut frame, 6, platform);
    }
    let checksum = frame
        .get(cdp_offset..)
        .map_or(0, l2_codecs::checksum::cdp_checksum);
    if let Some(slot) = frame.get_mut(cdp_offset + 2..cdp_offset + 4) {
        slot.copy_from_slice(&checksum.to_be_bytes());
    }
    crate::wire::finish_8023_frame(&mut frame).ok_or(l2_core::EncodeError::LengthOverflow)?;
    Ok(frame)
}
