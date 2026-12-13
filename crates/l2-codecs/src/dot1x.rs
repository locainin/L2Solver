//! Canonical IEEE 802.1X EAPOL header decoding, mutation, and encoding

use core::fmt;

/// Fixed byte length of the IEEE 802.1X EAPOL header
pub const EAPOL_HEADER_LEN: usize = 4;
/// IEEE 802.1X `EtherType`
pub const EAPOL_ETHERTYPE: u16 = 0x888e;
/// Highest supported EAPOL protocol version in this profile
pub const EAPOL_MAX_VERSION: u8 = 3;
/// EAPOL packet type for encapsulated EAP packets
pub const EAPOL_PACKET_EAP: u8 = 0;
/// EAPOL packet type for EAPOL-Start
pub const EAPOL_PACKET_START: u8 = 1;
/// EAPOL packet type for EAPOL-Logoff
pub const EAPOL_PACKET_LOGOFF: u8 = 2;
/// EAPOL packet type for EAPOL-Key
pub const EAPOL_PACKET_KEY: u8 = 3;
/// EAPOL packet type for EAPOL-Encapsulated-ASF-Alert
pub const EAPOL_PACKET_ASF_ALERT: u8 = 4;
/// EAPOL packet type for EAPOL-MKA
pub const EAPOL_PACKET_MKA: u8 = 5;

/// Errors returned while decoding an EAPOL packet
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EapolError {
    /// Input had fewer than 4 header bytes
    TruncatedHeader { available: usize },
    /// Protocol version zero is invalid in IEEE 802.1X
    InvalidVersion,
    /// Protocol version is above [`EAPOL_MAX_VERSION`]
    UnsupportedVersion(u8),
    /// Fewer body bytes were present than declared in the header
    TruncatedBody { declared: usize, available: usize },
    /// EAPOL-Start or EAPOL-Logoff carried a non-empty body
    NonEmptyControlPacket { packet_type: u8, body_length: u16 },
}

impl fmt::Display for EapolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader { available } => {
                write!(
                    f,
                    "truncated EAPOL header: {available} of {EAPOL_HEADER_LEN} bytes"
                )
            }
            Self::InvalidVersion => f.write_str("invalid EAPOL protocol version 0"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported EAPOL protocol version {version}")
            }
            Self::TruncatedBody {
                declared,
                available,
            } => write!(
                f,
                "truncated EAPOL body: declared {declared} bytes, have {available}"
            ),
            Self::NonEmptyControlPacket {
                packet_type,
                body_length,
            } => write!(
                f,
                "EAPOL control packet type {packet_type} has nonzero length {body_length}"
            ),
        }
    }
}

impl std::error::Error for EapolError {}

/// Errors returned while mutating or encoding an EAPOL packet
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EapolEncodeError {
    /// Protocol version zero is invalid in IEEE 802.1X
    InvalidVersion,
    /// Protocol version is above [`EAPOL_MAX_VERSION`]
    UnsupportedVersion(u8),
    /// EAPOL-Start or EAPOL-Logoff cannot carry a non-empty body
    NonEmptyControlPacket { packet_type: u8, length: usize },
    /// Body length exceeds the 16-bit EAPOL body-length field
    BodyTooLong { length: usize, max: usize },
    /// Header `body_length` does not match the supplied body slice length
    LengthMismatch { header_length: u16, body_len: usize },
    /// The caller output slice is smaller than the encoded EAPOL packet
    BufferTooShort { needed: usize, available: usize },
}

impl fmt::Display for EapolEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVersion => f.write_str("invalid EAPOL protocol version 0"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported EAPOL protocol version {version}")
            }
            Self::NonEmptyControlPacket {
                packet_type,
                length,
            } => write!(
                f,
                "EAPOL control packet type {packet_type} cannot carry {length} body bytes"
            ),
            Self::BodyTooLong { length, max } => {
                write!(f, "EAPOL body length {length} exceeds maximum {max}")
            }
            Self::LengthMismatch {
                header_length,
                body_len,
            } => write!(
                f,
                "EAPOL header length {header_length} does not match body length {body_len}"
            ),
            Self::BufferTooShort { needed, available } => {
                write!(
                    f,
                    "EAPOL output buffer is too short: need {needed} bytes, have {available}"
                )
            }
        }
    }
}

impl std::error::Error for EapolEncodeError {}

/// Decoded 4-byte IEEE 802.1X EAPOL header
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EapolHeader {
    pub version: u8,
    pub packet_type: u8,
    pub body_length: u16,
}

impl EapolHeader {
    /// Update the EAPOL protocol version
    pub const fn set_version(&mut self, version: u8) {
        self.version = version;
    }

    /// Update the EAPOL packet type
    pub const fn set_packet_type(&mut self, packet_type: u8) {
        self.packet_type = packet_type;
    }

    /// Update the declared body length
    pub const fn set_body_length(&mut self, body_length: u16) {
        self.body_length = body_length;
    }
}

/// Decoded or constructible IEEE 802.1X EAPOL packet
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EapolFrame<'a> {
    pub header: EapolHeader,
    pub body: &'a [u8],
}

impl<'a> EapolFrame<'a> {
    /// Build a canonical EAPOL-Start frame for `version` (`1..=3`)
    #[must_use]
    pub const fn start(version: u8) -> Self {
        Self {
            header: EapolHeader {
                version,
                packet_type: EAPOL_PACKET_START,
                body_length: 0,
            },
            body: &[],
        }
    }

    /// Update the EAPOL protocol version
    pub const fn set_version(&mut self, version: u8) {
        self.header.version = version;
    }

    /// Update the EAPOL packet type
    pub const fn set_packet_type(&mut self, packet_type: u8) {
        self.header.packet_type = packet_type;
    }

    /// Replace the body slice and update `header.body_length` atomically
    ///
    /// # Errors
    /// Returns [`EapolEncodeError::BodyTooLong`] when `body.len() > u16::MAX`
    pub fn set_body(&mut self, body: &'a [u8]) -> Result<(), EapolEncodeError> {
        let body_length = u16::try_from(body.len()).map_err(|_| EapolEncodeError::BodyTooLong {
            length: body.len(),
            max: usize::from(u16::MAX),
        })?;
        self.header.body_length = body_length;
        self.body = body;
        Ok(())
    }
}

/// Decode one IEEE 802.1X EAPOL header and its declared body slice
///
/// # Errors
/// Returns [`EapolError`] when the header or body is truncated, the version is invalid or
/// unsupported, or a Start/Logoff packet has a nonzero body length
pub fn decode_eapol(input: &[u8]) -> Result<EapolFrame<'_>, EapolError> {
    let Some((header, remaining)) = input.split_first_chunk::<EAPOL_HEADER_LEN>() else {
        return Err(EapolError::TruncatedHeader {
            available: input.len(),
        });
    };
    let [version, packet_type, high, low] = *header;
    if version == 0 {
        return Err(EapolError::InvalidVersion);
    }
    if version > EAPOL_MAX_VERSION {
        return Err(EapolError::UnsupportedVersion(version));
    }
    let body_length = u16::from_be_bytes([high, low]);
    let body_len = usize::from(body_length);
    let body = remaining.get(..body_len).ok_or(EapolError::TruncatedBody {
        declared: body_len,
        available: remaining.len(),
    })?;
    if matches!(packet_type, EAPOL_PACKET_START | EAPOL_PACKET_LOGOFF) && body_length != 0 {
        return Err(EapolError::NonEmptyControlPacket {
            packet_type,
            body_length,
        });
    }
    Ok(EapolFrame {
        header: EapolHeader {
            version,
            packet_type,
            body_length,
        },
        body,
    })
}

/// Return the canonical encoded byte length of an EAPOL packet
///
/// # Errors
/// Returns [`EapolEncodeError`] when the header or body invariants are violated
pub const fn eapol_encoded_len(frame: &EapolFrame<'_>) -> Result<usize, EapolEncodeError> {
    if frame.header.version == 0 {
        return Err(EapolEncodeError::InvalidVersion);
    }
    if frame.header.version > EAPOL_MAX_VERSION {
        return Err(EapolEncodeError::UnsupportedVersion(frame.header.version));
    }
    if frame.body.len() > u16::MAX as usize {
        return Err(EapolEncodeError::BodyTooLong {
            length: frame.body.len(),
            max: u16::MAX as usize,
        });
    }
    if frame.header.body_length as usize != frame.body.len() {
        return Err(EapolEncodeError::LengthMismatch {
            header_length: frame.header.body_length,
            body_len: frame.body.len(),
        });
    }
    if matches!(
        frame.header.packet_type,
        EAPOL_PACKET_START | EAPOL_PACKET_LOGOFF
    ) && !frame.body.is_empty()
    {
        return Err(EapolEncodeError::NonEmptyControlPacket {
            packet_type: frame.header.packet_type,
            length: frame.body.len(),
        });
    }
    Ok(EAPOL_HEADER_LEN + frame.body.len())
}

/// Encode an IEEE 802.1X EAPOL header and body into `destination`
///
/// # Errors
/// Returns [`EapolEncodeError`] when the frame is invalid or `destination` is too short
pub fn encode_eapol(
    frame: &EapolFrame<'_>,
    destination: &mut [u8],
) -> Result<usize, EapolEncodeError> {
    let length = eapol_encoded_len(frame)?;
    let Some(output) = destination.get_mut(..length) else {
        return Err(EapolEncodeError::BufferTooShort {
            needed: length,
            available: destination.len(),
        });
    };
    let [high, low] = frame.header.body_length.to_be_bytes();
    let (header_slot, body_slot) = output.split_at_mut(EAPOL_HEADER_LEN);
    header_slot.copy_from_slice(&[frame.header.version, frame.header.packet_type, high, low]);
    body_slot.copy_from_slice(frame.body);
    Ok(length)
}
