//! Typed EAPOL/EAP frame reconstruction for a bounded two-interface relay

use std::{fmt, sync::atomic::AtomicBool, time::Instant};

use l2_codecs::dot1x::{
    EAPOL_ETHERTYPE, EAPOL_HEADER_LEN, EAPOL_PACKET_EAP, EapolFrame, EapolHeader, decode_eapol,
    encode_eapol,
};
use l2_core::FrameField;
use l2_onpath::MacAddress;

use crate::{ActiveLink, Limits, RunError, RunSummary, session};

const PAE_GROUP: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0x03];
const ETHERNET_MIN_PAYLOAD: usize = 46;
const MAX_RELAY_EAP: usize = 4_096;

/// Destination admitted for one reconstructed EAPOL/EAP frame
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayDestination {
    /// IEEE 802.1X PAE link-local multicast group
    PaeGroup,
    /// One explicitly selected supplicant or authenticator endpoint
    Unicast(MacAddress),
}

/// Ethernet source identity used when reconstructing a relay frame
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelaySource {
    /// Use the selected egress interface's own identity
    Interface(MacAddress),
    /// Preserve the captured endpoint identity on the opposite dedicated link
    IngressPeer {
        /// Selected interface identity, excluded from captured peer candidates
        interface: MacAddress,
    },
}

/// Expected transaction state for one relay receive window
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayExpectation {
    /// Admit an authenticator Request, or a correlated terminal claim after a Response
    Authenticator {
        /// Previously pinned authenticator identity, when known
        source: Option<MacAddress>,
        /// Identifier of the immediately preceding Response; terminal claims require it
        terminal_identifier: Option<u8>,
    },
    /// Admit only the correlated supplicant Response
    Supplicant {
        /// Previously pinned supplicant identity, when known
        source: Option<MacAddress>,
        /// Identifier of the immediately preceding Request
        request_identifier: u8,
    },
    /// Admit any valid EAP Request, Response, Success, or Failure
    Any,
}

impl RelayDestination {
    const fn bytes(self) -> [u8; 6] {
        match self {
            Self::PaeGroup => PAE_GROUP,
            Self::Unicast(mac) => mac.bytes(),
        }
    }
}

/// A captured frame could not become a typed relay frame
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RelayError {
    /// The input was not one complete untagged Ethernet EAPOL frame
    InvalidEthernet,
    /// The input EAPOL header, version, or declared length was invalid
    InvalidEapol,
    /// Only encapsulated EAP packets can enter the relay primitive
    UnsupportedPacketType(u8),
    /// The declared EAP message was malformed or inconsistent with EAPOL
    InvalidEap,
    /// The EAP body exceeded the fixed relay memory budget
    OversizedEap,
    /// The selected egress identities would feed the frame back to its source
    Loop,
    /// Canonical EAPOL or Ethernet reconstruction failed
    Encode,
}

impl fmt::Display for RelayError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEthernet => output.write_str("relay input is not untagged Ethernet EAPOL"),
            Self::InvalidEapol => output.write_str("relay input has an invalid EAPOL envelope"),
            Self::UnsupportedPacketType(kind) => {
                write!(
                    output,
                    "EAPOL packet type {kind} is not an encapsulated EAP packet"
                )
            }
            Self::InvalidEap => output.write_str("relay input has an invalid EAP message"),
            Self::OversizedEap => {
                output.write_str("relay EAP message exceeds the fixed byte limit")
            }
            Self::Loop => output.write_str("relay egress identity would loop the captured frame"),
            Self::Encode => output.write_str("cannot reconstruct the typed EAPOL relay frame"),
        }
    }
}

impl std::error::Error for RelayError {}

/// One validated EAPOL/EAP message reconstructed for a selected egress link
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Dot1xRelayFrame {
    ingress_source: MacAddress,
    egress_source: MacAddress,
    destination: RelayDestination,
    version: u8,
    eap_code: u8,
    identifier: u8,
    eap_type: Option<u8>,
    eap: Vec<u8>,
    frame: Vec<u8>,
    transparent: bool,
}

impl Dot1xRelayFrame {
    /// Validate a captured EAP packet and reconstruct it for one egress endpoint
    ///
    /// Ethernet padding and ingress identities are not forwarded. The exact
    /// declared EAP message is preserved under a fixed 4096-byte ceiling
    ///
    /// # Errors
    /// Rejects VLANs, non-EAP EAPOL packet types, malformed lengths, loops,
    /// oversized bodies, and encoding failures
    pub fn from_captured(
        captured: &[u8],
        egress_source: MacAddress,
        destination: RelayDestination,
    ) -> Result<Self, RelayError> {
        let (ingress_source, version, body) = decode_captured_eap(captured)?;
        Self::from_eap_inner(
            ingress_source,
            egress_source,
            destination,
            version,
            body,
            false,
        )
    }

    /// Preserve a captured endpoint source identity on the opposite dedicated link
    ///
    /// # Errors
    /// Applies the same strict EAP validation as [`Self::from_captured`]
    pub fn from_captured_transparent(
        captured: &[u8],
        destination: RelayDestination,
    ) -> Result<Self, RelayError> {
        let (ingress_source, version, body) = decode_captured_eap(captured)?;
        Self::from_eap_inner(
            ingress_source,
            ingress_source,
            destination,
            version,
            body,
            true,
        )
    }

    /// Reconstruct one relay frame from independently typed EAP fields
    ///
    /// This constructor is the privileged-helper boundary. It accepts no
    /// Ethernet envelope or arbitrary payload and independently validates the
    /// complete EAP message before reconstructing the fixed EAPOL envelope
    ///
    /// # Errors
    /// Rejects malformed or oversized EAP, identity loops, and encoding errors
    pub fn from_eap(
        ingress_source: MacAddress,
        egress_source: MacAddress,
        destination: RelayDestination,
        version: u8,
        eap: &[u8],
    ) -> Result<Self, RelayError> {
        Self::from_eap_inner(
            ingress_source,
            egress_source,
            destination,
            version,
            eap,
            false,
        )
    }

    /// Reconstruct a transparent relay frame from independently typed EAP fields
    ///
    /// # Errors
    /// Rejects malformed EAP, destination loops, unsupported versions, and encoding failures
    pub fn from_eap_transparent(
        ingress_source: MacAddress,
        destination: RelayDestination,
        version: u8,
        eap: &[u8],
    ) -> Result<Self, RelayError> {
        Self::from_eap_inner(
            ingress_source,
            ingress_source,
            destination,
            version,
            eap,
            true,
        )
    }

    fn from_eap_inner(
        ingress_source: MacAddress,
        egress_source: MacAddress,
        destination: RelayDestination,
        version: u8,
        eap: &[u8],
        transparent: bool,
    ) -> Result<Self, RelayError> {
        if (!transparent && ingress_source == egress_source)
            || destination.bytes() == egress_source.bytes()
            || (!transparent && destination.bytes() == ingress_source.bytes())
        {
            return Err(RelayError::Loop);
        }
        if eap.len() > MAX_RELAY_EAP {
            return Err(RelayError::OversizedEap);
        }
        if !(1..=l2_codecs::dot1x::EAPOL_MAX_VERSION).contains(&version) {
            return Err(RelayError::InvalidEapol);
        }
        let (eap_code, identifier, eap_type) = validate_eap(eap)?;
        let frame = encode(egress_source, destination, version, eap)?;
        let eap = eap.to_vec();
        Ok(Self {
            ingress_source,
            egress_source,
            destination,
            version,
            eap_code,
            identifier,
            eap_type,
            eap,
            frame,
            transparent,
        })
    }

    /// Return the captured endpoint that originated the EAP message
    #[must_use]
    pub const fn ingress_source(&self) -> MacAddress {
        self.ingress_source
    }

    /// Return the selected interface identity or preserved peer identity used on egress
    #[must_use]
    pub const fn egress_source(&self) -> MacAddress {
        self.egress_source
    }

    /// Return the selected egress destination
    #[must_use]
    pub const fn destination(&self) -> RelayDestination {
        self.destination
    }

    /// Return the preserved EAPOL protocol version
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Return the validated EAP code
    #[must_use]
    pub const fn eap_code(&self) -> u8 {
        self.eap_code
    }

    /// Return the EAP request/response identifier
    #[must_use]
    pub const fn identifier(&self) -> u8 {
        self.identifier
    }

    /// Return the EAP method type for Request/Response messages
    #[must_use]
    pub const fn eap_type(&self) -> Option<u8> {
        self.eap_type
    }

    /// Borrow the exact validated EAP message without ingress padding
    #[must_use]
    pub fn eap(&self) -> &[u8] {
        &self.eap
    }

    /// Borrow the canonical FCS-free Ethernet frame for the egress link
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Return whether the opposite endpoint identity is preserved as Ethernet source
    #[must_use]
    pub const fn is_transparent(&self) -> bool {
        self.transparent
    }
}

/// One independently reconstructed EAP-only frame with a single-send budget
#[derive(Clone, Debug)]
pub struct Dot1xRelayProbe {
    relay: Dot1xRelayFrame,
    limits: Limits,
}

/// One bounded receive window that retains the first valid EAP-only relay frame
#[derive(Clone, Debug)]
pub struct Dot1xRelayMonitor {
    relay_source: RelaySource,
    destination: RelayDestination,
    expectation: RelayExpectation,
    limits: Limits,
}

/// Actual evidence and transport accounting from one relay receive window
#[derive(Debug)]
pub struct Dot1xRelayCapture {
    relay: Option<Dot1xRelayFrame>,
    rejected_frames: u32,
    summary: RunSummary,
}

impl Dot1xRelayCapture {
    /// Borrow the first complete EAP frame reconstructed for the selected egress
    #[must_use]
    pub const fn relay(&self) -> Option<&Dot1xRelayFrame> {
        self.relay.as_ref()
    }

    /// Consume the retained frame for a subsequent typed send operation
    #[must_use]
    pub fn into_relay(self) -> Option<Dot1xRelayFrame> {
        self.relay
    }

    /// Count scoped frames rejected by strict EAP reconstruction
    #[must_use]
    pub const fn rejected_frames(&self) -> u32 {
        self.rejected_frames
    }

    /// Borrow receive quality and stop-reason accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}

impl Dot1xRelayMonitor {
    /// Prepare one receive window for a selected opposite-link identity
    #[must_use]
    pub const fn new(
        egress_source: MacAddress,
        destination: RelayDestination,
        limits: Limits,
    ) -> Self {
        Self {
            relay_source: RelaySource::Interface(egress_source),
            destination,
            expectation: RelayExpectation::Any,
            limits,
        }
    }

    /// Prepare a receive window that preserves each captured endpoint identity
    #[must_use]
    pub const fn transparent(
        interface_source: MacAddress,
        destination: RelayDestination,
        limits: Limits,
    ) -> Self {
        Self {
            relay_source: RelaySource::IngressPeer {
                interface: interface_source,
            },
            destination,
            expectation: RelayExpectation::Any,
            limits,
        }
    }

    /// Restrict this receive window to one transaction phase
    #[must_use]
    pub const fn with_expectation(mut self, expectation: RelayExpectation) -> Self {
        self.expectation = expectation;
        self
    }

    /// Return the finite receive budgets
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Collect the first strictly valid EAP relay candidate
    ///
    /// # Errors
    /// Returns allocation or deadline preparation failures
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<Dot1xRelayCapture, RunError> {
        self.run_until(link, cancelled, session::deadline_for(self.limits)?)
    }

    /// Collect under a shared absolute deadline
    ///
    /// # Errors
    /// Returns allocation or deadline preparation failures
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<Dot1xRelayCapture, RunError> {
        let mut relay = None;
        let mut rejected_frames = 0_u32;
        let summary =
            session::run_listen_until(link, self.limits, cancelled, deadline, |captured| {
                let candidate = match self.relay_source {
                    RelaySource::Interface(source) => {
                        Dot1xRelayFrame::from_captured(captured.bytes(), source, self.destination)
                    }
                    RelaySource::IngressPeer { interface } => {
                        match decode_captured_eap(captured.bytes()) {
                            Ok((ingress_source, _, _)) if ingress_source == interface => {
                                Err(RelayError::Loop)
                            }
                            Ok((ingress_source, version, body)) => Dot1xRelayFrame::from_eap_inner(
                                ingress_source,
                                ingress_source,
                                self.destination,
                                version,
                                body,
                                true,
                            ),
                            Err(error) => Err(error),
                        }
                    }
                };
                if let Ok(candidate) = candidate {
                    if expectation_matches(self.expectation, &candidate) {
                        relay = Some(candidate);
                        true
                    } else {
                        rejected_frames = rejected_frames.saturating_add(1);
                        false
                    }
                } else {
                    rejected_frames = rejected_frames.saturating_add(1);
                    false
                }
            })?;
        Ok(Dot1xRelayCapture {
            relay,
            rejected_frames,
            summary,
        })
    }
}

impl Dot1xRelayProbe {
    /// Prepare one typed relay transmission from a captured EAPOL/EAP frame
    ///
    /// # Errors
    /// Returns the same strict validation failures as [`Dot1xRelayFrame`]
    pub fn from_captured(
        captured: &[u8],
        egress_source: MacAddress,
        destination: RelayDestination,
        limits: Limits,
    ) -> Result<Self, RelayError> {
        Ok(Self {
            relay: Dot1xRelayFrame::from_captured(captured, egress_source, destination)?,
            limits,
        })
    }

    /// Reconstruct one probe from typed fields at the helper boundary
    ///
    /// # Errors
    /// Rejects malformed EAP, loops, unsupported versions, and encoding errors
    pub fn from_eap(
        ingress_source: MacAddress,
        egress_source: MacAddress,
        destination: RelayDestination,
        version: u8,
        eap: &[u8],
        limits: Limits,
    ) -> Result<Self, RelayError> {
        Ok(Self {
            relay: Dot1xRelayFrame::from_eap(
                ingress_source,
                egress_source,
                destination,
                version,
                eap,
            )?,
            limits,
        })
    }

    /// Reconstruct one transparent probe at the helper boundary
    ///
    /// # Errors
    /// Rejects malformed EAP, loops, unsupported versions, and encoding errors
    pub fn from_eap_transparent(
        ingress_source: MacAddress,
        destination: RelayDestination,
        version: u8,
        eap: &[u8],
        limits: Limits,
    ) -> Result<Self, RelayError> {
        Ok(Self {
            relay: Dot1xRelayFrame::from_eap_transparent(
                ingress_source,
                destination,
                version,
                eap,
            )?,
            limits,
        })
    }

    /// Borrow the validated relay metadata and EAP message
    #[must_use]
    pub const fn relay(&self) -> &Dot1xRelayFrame {
        &self.relay
    }

    /// Return the Ethernet source used on egress
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.relay.egress_source()
    }

    /// Return the admitted operation limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the exact reconstructed frame
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        self.relay.frame()
    }

    /// Submit exactly one independently reconstructed EAP-only frame
    ///
    /// # Errors
    /// Returns deadline preparation or bounded transport failures
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<RunSummary, RunError> {
        self.run_until(link, cancelled, session::deadline_for(self.limits)?)
    }

    /// Submit exactly one frame under a shared absolute deadline
    ///
    /// # Errors
    /// Returns deadline preparation or bounded transport failures
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<RunSummary, RunError> {
        session::send_only_until(link, self.frame(), self.limits, cancelled, deadline)
    }
}

fn expectation_matches(expectation: RelayExpectation, relay: &Dot1xRelayFrame) -> bool {
    let source_matches = |expected: Option<MacAddress>| {
        expected.is_none_or(|source| source == relay.ingress_source())
    };
    match expectation {
        RelayExpectation::Any => true,
        RelayExpectation::Authenticator {
            source,
            terminal_identifier,
        } => {
            source_matches(source)
                && (relay.eap_code() == 1
                    || (matches!(relay.eap_code(), 3 | 4)
                        && terminal_identifier == Some(relay.identifier())))
        }
        RelayExpectation::Supplicant {
            source,
            request_identifier,
        } => {
            source_matches(source)
                && relay.eap_code() == 2
                && relay.identifier() == request_identifier
        }
    }
}

fn validate_eap(body: &[u8]) -> Result<(u8, u8, Option<u8>), RelayError> {
    let [code, identifier, high, low] = *body.first_chunk::<4>().ok_or(RelayError::InvalidEap)?;
    let declared = usize::from(u16::from_be_bytes([high, low]));
    if declared != body.len() || declared < 4 {
        return Err(RelayError::InvalidEap);
    }
    match code {
        1 | 2 => {
            let eap_type = *body.get(4).ok_or(RelayError::InvalidEap)?;
            if eap_type == 0 {
                return Err(RelayError::InvalidEap);
            }
            Ok((code, identifier, Some(eap_type)))
        }
        3 | 4 if declared == 4 => Ok((code, identifier, None)),
        _ => Err(RelayError::InvalidEap),
    }
}

fn decode_captured_eap(captured: &[u8]) -> Result<(MacAddress, u8, &[u8]), RelayError> {
    let ethernet = l2_core::decode(captured).map_err(|_| RelayError::InvalidEthernet)?;
    if ethernet.field != FrameField::EtherType(EAPOL_ETHERTYPE) || !ethernet.vlan_tags.is_empty() {
        return Err(RelayError::InvalidEthernet);
    }
    let ingress_source =
        MacAddress::new(ethernet.source).map_err(|_| RelayError::InvalidEthernet)?;
    let eapol = decode_eapol(ethernet.payload).map_err(|_| RelayError::InvalidEapol)?;
    if eapol.header.packet_type != EAPOL_PACKET_EAP {
        return Err(RelayError::UnsupportedPacketType(eapol.header.packet_type));
    }
    Ok((ingress_source, eapol.header.version, eapol.body))
}

fn encode(
    source: MacAddress,
    destination: RelayDestination,
    version: u8,
    eap: &[u8],
) -> Result<Vec<u8>, RelayError> {
    let body_length = u16::try_from(eap.len()).map_err(|_| RelayError::OversizedEap)?;
    let packet = EapolFrame {
        header: EapolHeader {
            version,
            packet_type: EAPOL_PACKET_EAP,
            body_length,
        },
        body: eap,
    };
    let eapol_len = EAPOL_HEADER_LEN + eap.len();
    let payload_len = eapol_len.max(ETHERNET_MIN_PAYLOAD);
    let mut frame = vec![0_u8; crate::wire::ETHERNET_HEADER_LEN + payload_len];
    crate::wire::write_ethernet_header(
        &mut frame,
        destination.bytes(),
        source.bytes(),
        EAPOL_ETHERTYPE,
    )
    .ok_or(RelayError::Encode)?;
    let eapol_slot = frame
        .get_mut(crate::wire::ETHERNET_HEADER_LEN..crate::wire::ETHERNET_HEADER_LEN + eapol_len)
        .ok_or(RelayError::Encode)?;
    encode_eapol(&packet, eapol_slot).map_err(|_| RelayError::Encode)?;
    Ok(frame)
}
