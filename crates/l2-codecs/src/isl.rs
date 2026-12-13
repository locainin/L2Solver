//! Canonical Cisco ISL 26-byte header decoder

use core::fmt;

/// Fixed byte length of the Cisco ISL outer header
pub const ISL_HEADER_LEN: usize = 26;
/// Fixed byte length of the outer destination, source, and length fields
pub const ISL_OUTER_HEADER_LEN: usize = 14;
/// Byte count of ISL header fields covered by the declared ISL length
pub const ISL_SUFFIX_LEN: u16 = 12;
/// Fixed IEEE 802.2 LLC bytes carried in an ISL header
pub const ISL_LLC: [u8; 3] = [0xaa, 0xaa, 3];
/// Fixed Cisco high source address bytes carried in an ISL header
pub const ISL_HSA: [u8; 3] = [0, 0, 0x0c];
/// Standard 40-bit ISL multicast destination prefix (`01-00-0c-00-00`)
pub const ISL_PREFIX_STANDARD: [u8; 5] = [1, 0, 0x0c, 0, 0];
/// Alternate 40-bit ISL multicast destination prefix (`03-00-0c-00-00`)
pub const ISL_PREFIX_ALTERNATE: [u8; 5] = [3, 0, 0x0c, 0, 0];

/// Errors returned while decoding an ISL header
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IslError {
    /// Fewer than 26 header bytes were supplied
    Truncated { available: usize },
    /// The 40-bit destination prefix is not a recognized ISL multicast prefix
    InvalidPrefix,
    /// The fixed LLC or HSA bytes did not match the ISL specification
    InvalidLlcOrHsa,
    /// The encapsulated media type is outside the supported Ethernet profile (type 0)
    UnsupportedMedia(u8),
}

impl fmt::Display for IslError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { available } => {
                write!(
                    f,
                    "truncated ISL header: {available} of {ISL_HEADER_LEN} bytes"
                )
            }
            Self::InvalidPrefix => f.write_str("invalid ISL destination prefix"),
            Self::InvalidLlcOrHsa => f.write_str("invalid ISL LLC or HSA bytes"),
            Self::UnsupportedMedia(media) => write!(f, "unsupported ISL media type {media}"),
        }
    }
}

impl std::error::Error for IslError {}

/// Canonical Cisco ISL 26-byte header
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IslHeader {
    pub destination: [u8; 6],
    pub source: [u8; 6],
    pub length: u16,
    pub vlan_bpdu: u16,
    pub port_index: u16,
    pub reserved: u16,
}

impl IslHeader {
    /// Return the 40-bit ISL destination prefix
    #[must_use]
    pub const fn destination_prefix(self) -> [u8; 5] {
        let [b0, b1, b2, b3, b4, _] = self.destination;
        [b0, b1, b2, b3, b4]
    }

    /// Return the 4-bit media type (`0` for Ethernet)
    #[must_use]
    pub const fn media_type(self) -> u8 {
        let [.., media_user] = self.destination;
        media_user >> 4
    }

    /// Return all 4 USER bits from the sixth destination octet
    #[must_use]
    pub const fn user(self) -> u8 {
        let [.., media_user] = self.destination;
        media_user & 0x0f
    }

    /// Return the 2-bit Ethernet priority encoded in USER
    #[must_use]
    pub const fn priority(self) -> u8 {
        self.user() & 3
    }

    /// Return the 15-bit VLAN identifier
    #[must_use]
    pub const fn vlan_id(self) -> u16 {
        self.vlan_bpdu >> 1
    }

    /// Return whether the BPDU/CDP/VTP indicator bit is set
    #[must_use]
    pub const fn bpdu(self) -> bool {
        self.vlan_bpdu & 1 != 0
    }
}

/// Return whether `input` starts with either recognized 40-bit ISL multicast prefix
#[must_use]
pub fn has_isl_prefix(input: &[u8]) -> bool {
    input
        .first_chunk::<5>()
        .is_some_and(|prefix| *prefix == ISL_PREFIX_STANDARD || *prefix == ISL_PREFIX_ALTERNATE)
}

/// Decode a 26-byte Cisco Ethernet ISL header
///
/// # Errors
/// Returns [`IslError`] when the prefix, length, LLC/HSA constants, or media type are invalid
pub fn decode_isl_header(input: &[u8]) -> Result<IslHeader, IslError> {
    if !has_isl_prefix(input) {
        return Err(if input.len() < 5 {
            IslError::Truncated {
                available: input.len(),
            }
        } else {
            IslError::InvalidPrefix
        });
    }
    let Some(header) = input.first_chunk::<ISL_HEADER_LEN>() else {
        return Err(IslError::Truncated {
            available: input.len(),
        });
    };
    let destination = read_array::<6>(header, 0)?;
    let source = read_array::<6>(header, 6)?;
    let length = u16::from_be_bytes(read_array::<2>(header, 12)?);
    if header.get(14..17) != Some(ISL_LLC.as_slice())
        || header.get(17..20) != Some(ISL_HSA.as_slice())
    {
        return Err(IslError::InvalidLlcOrHsa);
    }
    let [.., media_user] = destination;
    let media = media_user >> 4;
    if media != 0 {
        return Err(IslError::UnsupportedMedia(media));
    }
    let vlan_bpdu = u16::from_be_bytes(read_array::<2>(header, 20)?);
    let port_index = u16::from_be_bytes(read_array::<2>(header, 22)?);
    let reserved = u16::from_be_bytes(read_array::<2>(header, 24)?);
    Ok(IslHeader {
        destination,
        source,
        length,
        vlan_bpdu,
        port_index,
        reserved,
    })
}

fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], IslError> {
    bytes
        .get(offset..offset + N)
        .and_then(|slice| <[u8; N]>::try_from(slice).ok())
        .ok_or(IslError::Truncated {
            available: bytes.len(),
        })
}
