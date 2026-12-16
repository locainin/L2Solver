//! Bounded typed Cisco ISL authenticated-canary assessment

use std::{fmt, num::NonZeroU16, sync::atomic::AtomicBool, time::Instant};

use l2_canary::{Canary, CanaryIdentity, SessionKey};
use l2_codecs::isl::{ISL_HEADER_LEN, ISL_HSA, ISL_LLC, ISL_SUFFIX_LEN};
use l2_onpath::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    session::{MAX_OBSERVATIONS, deadline_for},
};

use super::{IslObservation, IslReport, wire};

/// One exact authenticated ISL canary is sent per assessment
pub const ISL_PROBE_SENDS: u8 = 1;

const MAX_VLAN: u16 = 4094;
const MAX_PRIORITY: u8 = 3;
const INNER_FCS_LEN: usize = 4;
const ISL_PREFIX_STANDARD: [u8; 5] = [1, 0, 0x0c, 0, 0];

/// A typed authenticated ISL canary could not be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum IslProbeError {
    /// VLAN IDs are restricted to ordinary IEEE 802.1Q values for assessment scope
    InvalidVlan,
    /// Ethernet ISL priority is a two-bit value
    InvalidPriority,
    /// The inner source and destination must name distinct unicast endpoints
    InvalidEndpoints,
    /// Canary authentication failed for the supplied key scope
    Key(l2_canary::KeyError),
    /// The authenticated payload does not match the supplied typed identity
    InvalidPayload,
    /// The inner Ethernet frame could not be encoded
    Encode(l2_core::EncodeError),
    /// The complete ISL envelope length cannot be represented on wire
    Length,
}

impl fmt::Display for IslProbeError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVlan => {
                output.write_str("ISL assessment VLAN must be from 1 through 4094")
            }
            Self::InvalidPriority => {
                output.write_str("ISL assessment priority must be from 0 through 3")
            }
            Self::InvalidEndpoints => {
                output.write_str("ISL inner source and destination MAC addresses must be distinct")
            }
            Self::Key(error) => write!(output, "cannot authenticate ISL canary payload: {error}"),
            Self::InvalidPayload => {
                output.write_str("ISL canary payload does not match its typed identity")
            }
            Self::Encode(error) => {
                write!(output, "cannot encode ISL inner Ethernet frame: {error}")
            }
            Self::Length => output.write_str("ISL assessment frame length is not representable"),
        }
    }
}

impl std::error::Error for IslProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Key(error) => Some(error),
            Self::Encode(error) => Some(error),
            Self::InvalidVlan
            | Self::InvalidPriority
            | Self::InvalidEndpoints
            | Self::InvalidPayload
            | Self::Length => None,
        }
    }
}

/// One exact Cisco ISL envelope carrying an HMAC-authenticated Ethernet canary
///
/// This profile deliberately supports only the standard ISL multicast prefix, Ethernet media,
/// ordinary VLAN IDs, a clear BPDU indicator, and one fixed canary `EtherType`. Kernel acceptance
/// does not establish that a peer accepted the encapsulation or forwarded the inner frame.
#[derive(Clone)]
pub struct IslCanaryProbe {
    source_mac: MacAddress,
    destination_mac: MacAddress,
    vlan_id: u16,
    priority: u8,
    port_index: NonZeroU16,
    canary_identity: CanaryIdentity,
    payload: [u8; l2_canary::WIRE_LEN],
    limits: Limits,
    frame: Vec<u8>,
}

impl fmt::Debug for IslCanaryProbe {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("IslCanaryProbe")
            .field("source_mac", &self.source_mac)
            .field("destination_mac", &self.destination_mac)
            .field("vlan_id", &self.vlan_id)
            .field("priority", &self.priority)
            .field("port_index", &self.port_index)
            .field("canary_identity", &self.canary_identity)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl IslCanaryProbe {
    /// Encode one typed ISL frame carrying an HMAC-authenticated canary
    ///
    /// # Errors
    /// Rejects reserved VLANs, invalid priorities, looped endpoints, key failures, and encoding
    /// failures
    #[expect(
        clippy::too_many_arguments,
        reason = "ISL identity, VLAN, port, authentication, and limits are explicit wire scope"
    )]
    pub fn new(
        source_mac: MacAddress,
        destination_mac: MacAddress,
        vlan_id: u16,
        priority: u8,
        port_index: NonZeroU16,
        canary: &Canary,
        key: &SessionKey,
        limits: Limits,
    ) -> Result<Self, IslProbeError> {
        let payload = l2_canary::encode(canary, key).map_err(IslProbeError::Key)?;
        Self::from_authenticated_payload(
            source_mac,
            destination_mac,
            vlan_id,
            priority,
            port_index,
            canary.identity(),
            payload,
            limits,
        )
    }

    /// Reconstruct the frame from typed fields and a previously authenticated fixed payload
    ///
    /// The privileged helper can use this boundary to independently encode the authorized frame
    /// without accepting an arbitrary ISL header or inner Ethernet packet.
    ///
    /// # Errors
    /// Rejects invalid scope, payload identity, or encoding and length failures
    #[expect(
        clippy::too_many_arguments,
        reason = "ISL identity, VLAN, port, authenticated payload, and limits remain explicit"
    )]
    pub fn from_authenticated_payload(
        source_mac: MacAddress,
        destination_mac: MacAddress,
        vlan_id: u16,
        priority: u8,
        port_index: NonZeroU16,
        canary_identity: CanaryIdentity,
        payload: [u8; l2_canary::WIRE_LEN],
        limits: Limits,
    ) -> Result<Self, IslProbeError> {
        validate_scope(source_mac, destination_mac, vlan_id, priority)?;
        validate_payload(&payload, canary_identity)?;
        let frame = encode(
            source_mac,
            destination_mac,
            vlan_id,
            priority,
            port_index,
            &payload,
        )?;
        Ok(Self {
            source_mac,
            destination_mac,
            vlan_id,
            priority,
            port_index,
            canary_identity,
            payload,
            limits,
            frame,
        })
    }

    /// Return the selected outer and inner Ethernet source
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the selected inner Ethernet destination
    #[must_use]
    pub const fn destination_mac(&self) -> MacAddress {
        self.destination_mac
    }

    /// Return the explicitly selected VLAN
    #[must_use]
    pub const fn vlan_id(&self) -> u16 {
        self.vlan_id
    }

    /// Return the two-bit Ethernet ISL priority
    #[must_use]
    pub const fn priority(&self) -> u8 {
        self.priority
    }

    /// Return the nonzero switch-port index claim
    #[must_use]
    pub const fn port_index(&self) -> NonZeroU16 {
        self.port_index
    }

    /// Return the authenticated canary identity
    #[must_use]
    pub const fn canary_identity(&self) -> CanaryIdentity {
        self.canary_identity
    }

    /// Return the exact fixed authenticated inner payload
    #[must_use]
    pub const fn payload(&self) -> &[u8; l2_canary::WIRE_LEN] {
        &self.payload
    }

    /// Return the admitted deadline and receive budgets
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the exact outer-FCS-free ISL frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Send the exact frame once and collect bounded ISL responses
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the operation begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<IslReport, RunError> {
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
    ) -> Result<IslReport, RunError> {
        let collected = crate::session::collect_single_until(
            link,
            self.frame(),
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| {
                wire::classify(frame.bytes()).map_or(
                    crate::session::CollectAction::Unmatched,
                    |evidence| {
                        crate::session::CollectAction::Retain(IslObservation { frame, evidence })
                    },
                )
            },
        )?;
        Ok(IslReport {
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}

fn validate_scope(
    source_mac: MacAddress,
    destination_mac: MacAddress,
    vlan_id: u16,
    priority: u8,
) -> Result<(), IslProbeError> {
    if !(1..=MAX_VLAN).contains(&vlan_id) {
        return Err(IslProbeError::InvalidVlan);
    }
    if priority > MAX_PRIORITY {
        return Err(IslProbeError::InvalidPriority);
    }
    if source_mac == destination_mac {
        return Err(IslProbeError::InvalidEndpoints);
    }
    Ok(())
}

fn validate_payload(
    payload: &[u8; l2_canary::WIRE_LEN],
    identity: CanaryIdentity,
) -> Result<(), IslProbeError> {
    if crate::wire::valid_canary_payload(payload, identity) {
        Ok(())
    } else {
        Err(IslProbeError::InvalidPayload)
    }
}

fn encode(
    source_mac: MacAddress,
    destination_mac: MacAddress,
    vlan_id: u16,
    priority: u8,
    port_index: NonZeroU16,
    payload: &[u8; l2_canary::WIRE_LEN],
) -> Result<Vec<u8>, IslProbeError> {
    let mut inner = [0_u8; crate::wire::ETHERNET_HEADER_LEN + l2_canary::WIRE_LEN];
    crate::wire::write_ethernet_header(
        &mut inner,
        destination_mac.bytes(),
        source_mac.bytes(),
        l2_canary::ETHER_TYPE,
    )
    .ok_or(IslProbeError::Length)?;
    inner[crate::wire::ETHERNET_HEADER_LEN..].copy_from_slice(payload);
    let inner_fcs = ethernet_crc32(&inner).to_le_bytes();
    let declared_length = usize::from(ISL_SUFFIX_LEN)
        .checked_add(inner.len())
        .and_then(|value| value.checked_add(INNER_FCS_LEN))
        .and_then(|value| u16::try_from(value).ok())
        .ok_or(IslProbeError::Length)?;
    let frame_len = ISL_HEADER_LEN
        .checked_add(inner.len())
        .and_then(|value| value.checked_add(INNER_FCS_LEN))
        .ok_or(IslProbeError::Length)?;
    let mut frame = Vec::new();
    frame
        .try_reserve_exact(frame_len)
        .map_err(|_| IslProbeError::Length)?;
    frame.extend_from_slice(&ISL_PREFIX_STANDARD);
    frame.push(priority);
    frame.extend_from_slice(&source_mac.bytes());
    frame.extend_from_slice(&declared_length.to_be_bytes());
    frame.extend_from_slice(&ISL_LLC);
    frame.extend_from_slice(&ISL_HSA);
    frame.extend_from_slice(&(vlan_id << 1).to_be_bytes());
    frame.extend_from_slice(&port_index.get().to_be_bytes());
    frame.extend_from_slice(&0_u16.to_be_bytes());
    frame.extend_from_slice(&inner);
    frame.extend_from_slice(&inner_fcs);
    debug_assert_eq!(frame.len(), frame_len);
    Ok(frame)
}

fn ethernet_crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            // Reflected Ethernet CRC-32 uses polynomial 0x04c11db7 in wire-bit order
            crc = (crc >> 1) ^ (0xedb8_8320 & 0_u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}
