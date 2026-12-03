//! Authenticated fixed-size UDP markers without network authority

use std::net::{Ipv4Addr, SocketAddrV4};

use crate::{
    Canary, DecodeError, HEADER_LEN, KeyError, SessionKey, TAG_LEN,
    wire::{
        authenticate, checked_wire_parts, decode_header, encode_header, read_array,
        validate_decode_scope, validate_key_scope, verify_tag, write_at,
    },
};

/// Current UDP marker format version
pub const UDP_VERSION: u8 = 1;

const SOURCE_ADDRESS_OFFSET: usize = HEADER_LEN;
const DESTINATION_ADDRESS_OFFSET: usize = SOURCE_ADDRESS_OFFSET + 4;
const SOURCE_PORT_OFFSET: usize = DESTINATION_ADDRESS_OFFSET + 4;
const DESTINATION_PORT_OFFSET: usize = SOURCE_PORT_OFFSET + 2;
const UDP_HEADER_LEN: usize = DESTINATION_PORT_OFFSET + 2;

/// Exact number of bytes in an authenticated UDP marker
pub const UDP_WIRE_LEN: usize = UDP_HEADER_LEN + TAG_LEN;

// The explicit protocol number and distinct domain bind this transcript to UDP
const UDP_DOMAIN: &[u8] = b"l2solver:udp-marker";
const UDP_PROTOCOL: &[u8] = &[17];

/// UDP marker fields, including the claimed IPv4 endpoints
///
/// The contained canary carries checked identity, sequence, and nonce fields
/// It is not proof of Ethernet canary authentication
///
/// Version 1 contains the following fields in network byte order:
///
/// | Bytes | Field |
/// | --- | --- |
/// | 0 | Version |
/// | 1..17 | Run ID |
/// | 17..33 | Source agent ID |
/// | 33..49 | Intended destination agent ID |
/// | 49..57 | Sequence |
/// | 57..73 | Nonce |
/// | 73..77 | Source IPv4 address |
/// | 77..81 | Destination IPv4 address |
/// | 81..83 | Source UDP port |
/// | 83..85 | Destination UDP port |
/// | 85..117 | HMAC-SHA-256 tag |
///
/// The tag covers `b"l2solver:udp-marker"`, the UDP protocol number `17`,
/// and bytes `0..85`, in that order, using the directional session key
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct UdpMarker {
    canary: Canary,
    source: SocketAddrV4,
    destination: SocketAddrV4,
}

impl UdpMarker {
    /// Construct a marker from checked identity fields and IPv4 endpoints
    #[must_use]
    pub const fn new(canary: Canary, source: SocketAddrV4, destination: SocketAddrV4) -> Self {
        Self {
            canary,
            source,
            destination,
        }
    }

    /// Return the checked identity, sequence, and nonce fields
    #[must_use]
    pub const fn canary(self) -> Canary {
        self.canary
    }

    /// Return the claimed source IPv4 address and UDP port
    #[must_use]
    pub const fn source(self) -> SocketAddrV4 {
        self.source
    }

    /// Return the claimed destination IPv4 address and UDP port
    #[must_use]
    pub const fn destination(self) -> SocketAddrV4 {
        self.destination
    }
}

/// Marker fields obtained from a successfully authenticated UDP payload
///
/// Authentication does not compare the claimed endpoints with a packet header
/// and does not reject repeated markers; callers must perform those checks
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct VerifiedUdpMarker {
    inner: UdpMarker,
}

impl VerifiedUdpMarker {
    /// Borrow the authenticated marker fields
    #[must_use]
    pub const fn as_marker(&self) -> &UdpMarker {
        &self.inner
    }

    /// Copy the authenticated marker fields out of the verification state
    #[must_use]
    pub const fn into_marker(self) -> UdpMarker {
        self.inner
    }
}

/// Encode one fixed-size UDP marker with a directional session key
///
/// # Errors
/// Returns a key-scope error when the marker belongs to another direction
pub fn encode_udp(marker: &UdpMarker, key: &SessionKey) -> Result<[u8; UDP_WIRE_LEN], KeyError> {
    validate_key_scope(marker.canary.identity(), key.identity())?;
    let mut header = [0; UDP_HEADER_LEN];
    // Pin the UDP version while reusing the canonical identity field encoding
    write_at(&mut header, 0, &encode_header(&marker.canary, UDP_VERSION)?)?;
    write_at(
        &mut header,
        SOURCE_ADDRESS_OFFSET,
        &marker.source.ip().octets(),
    )?;
    write_at(
        &mut header,
        DESTINATION_ADDRESS_OFFSET,
        &marker.destination.ip().octets(),
    )?;
    write_at(
        &mut header,
        SOURCE_PORT_OFFSET,
        &marker.source.port().to_be_bytes(),
    )?;
    write_at(
        &mut header,
        DESTINATION_PORT_OFFSET,
        &marker.destination.port().to_be_bytes(),
    )?;
    let tag = authenticate(key, UDP_DOMAIN, UDP_PROTOCOL, &header)?;

    let mut wire = [0; UDP_WIRE_LEN];
    write_at(&mut wire, 0, &header)?;
    write_at(&mut wire, UDP_HEADER_LEN, &tag)?;
    Ok(wire)
}

/// Authenticate and decode one exact-size UDP marker payload
///
/// The returned tuple is a signed claim, not an observed packet header
/// The receiver must compare it to the actual packet and enforce replay policy
///
/// # Errors
/// Returns a structural, version, scope, or authentication error for untrusted input
pub fn verify_udp(input: &[u8], key: &SessionKey) -> Result<VerifiedUdpMarker, DecodeError> {
    let (header, tag) = checked_wire_parts::<UDP_WIRE_LEN, UDP_HEADER_LEN>(input, UDP_VERSION)?;
    verify_tag(key, UDP_DOMAIN, UDP_PROTOCOL, header, tag)?;

    // Parse only authenticated fields after the complete tag has been checked
    let canary = decode_header(input)?;
    validate_decode_scope(canary.identity(), key.identity())?;
    let source_ip =
        read_array::<4>(input, SOURCE_ADDRESS_OFFSET).ok_or_else(|| truncated(input))?;
    let destination_ip =
        read_array::<4>(input, DESTINATION_ADDRESS_OFFSET).ok_or_else(|| truncated(input))?;
    let source_port = read_array::<2>(input, SOURCE_PORT_OFFSET).ok_or_else(|| truncated(input))?;
    let destination_port =
        read_array::<2>(input, DESTINATION_PORT_OFFSET).ok_or_else(|| truncated(input))?;
    let marker = UdpMarker::new(
        canary,
        SocketAddrV4::new(Ipv4Addr::from(source_ip), u16::from_be_bytes(source_port)),
        SocketAddrV4::new(
            Ipv4Addr::from(destination_ip),
            u16::from_be_bytes(destination_port),
        ),
    );
    Ok(VerifiedUdpMarker { inner: marker })
}

const fn truncated(input: &[u8]) -> DecodeError {
    DecodeError::Truncated {
        needed: UDP_WIRE_LEN,
        available: input.len(),
    }
}
