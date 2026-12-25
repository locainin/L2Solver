use crate::hex::{hex_digit, hex_nibble};
use core::fmt;

/// Invalid Ethernet MAC address rejected when a unicast endpoint identity is required
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MacAddressError {
    /// A MAC address contained no identity bits
    Zero,
    /// A broadcast MAC cannot identify a single endpoint
    Broadcast,
    /// A multicast MAC cannot identify a single endpoint
    Multicast,
}

impl fmt::Display for MacAddressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Zero => formatter.write_str("endpoint MAC must not be all zeroes"),
            Self::Broadcast => formatter.write_str("endpoint MAC must not be broadcast"),
            Self::Multicast => formatter.write_str("endpoint MAC must be unicast"),
        }
    }
}

impl std::error::Error for MacAddressError {}

/// Error returned when parsing a colon-separated six-octet Ethernet MAC string
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MacParseError {
    /// Input did not contain exactly six colon-separated octets
    InvalidOctetCount,
    /// An octet did not contain exactly two ASCII characters
    InvalidOctetLength,
    /// An octet contained a non-hexadecimal character
    InvalidHexDigit,
}

impl fmt::Display for MacParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOctetCount => {
                formatter.write_str("MAC address requires six hexadecimal octets")
            }
            Self::InvalidOctetLength => {
                formatter.write_str("MAC address requires two digits per octet")
            }
            Self::InvalidHexDigit => formatter.write_str("invalid hexadecimal MAC address"),
        }
    }
}

impl std::error::Error for MacParseError {}

/// Checked six-octet unicast Ethernet MAC address
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MacAddress([u8; 6]);

impl MacAddress {
    /// Construct a unicast MAC identity
    ///
    /// # Errors
    /// Rejects zero, broadcast, and multicast values because none can name one
    /// endpoint unambiguously
    pub const fn new(bytes: [u8; 6]) -> Result<Self, MacAddressError> {
        if matches!(bytes, [0, 0, 0, 0, 0, 0]) {
            return Err(MacAddressError::Zero);
        }
        if matches!(bytes, [0xff, 0xff, 0xff, 0xff, 0xff, 0xff]) {
            return Err(MacAddressError::Broadcast);
        }
        let [first, ..] = bytes;
        if first & 1 == 1 {
            return Err(MacAddressError::Multicast);
        }
        Ok(Self(bytes))
    }

    /// Return the complete MAC value
    #[must_use]
    pub const fn bytes(self) -> [u8; 6] {
        self.0
    }

    /// Borrow the MAC without copying
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }
}

/// Format six MAC octets into lowercase colon-separated ASCII bytes on the stack
#[must_use]
pub const fn format_mac_ascii(bytes: [u8; 6]) -> [u8; 17] {
    let [b0, b1, b2, b3, b4, b5] = bytes;
    [
        hex_digit(b0 >> 4),
        hex_digit(b0),
        b':',
        hex_digit(b1 >> 4),
        hex_digit(b1),
        b':',
        hex_digit(b2 >> 4),
        hex_digit(b2),
        b':',
        hex_digit(b3 >> 4),
        hex_digit(b3),
        b':',
        hex_digit(b4 >> 4),
        hex_digit(b4),
        b':',
        hex_digit(b5 >> 4),
        hex_digit(b5),
    ]
}

/// Format six MAC octets as a lowercase colon-separated `String` without `fmt` overhead
#[must_use]
pub fn format_mac(bytes: [u8; 6]) -> String {
    let ascii = format_mac_ascii(bytes);
    String::from_utf8(ascii.to_vec()).unwrap_or_default()
}

/// Zero-allocation [`fmt::Display`] wrapper for a six-octet Ethernet MAC address
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MacDisplay([u8; 6]);

impl MacDisplay {
    /// Wrap six MAC octets for zero-allocation formatting
    #[must_use]
    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    /// Return the formatted lowercase ASCII bytes on the stack
    #[must_use]
    pub const fn as_ascii(self) -> [u8; 17] {
        format_mac_ascii(self.0)
    }

    /// Return the underlying six MAC octets
    #[must_use]
    pub const fn bytes(self) -> [u8; 6] {
        self.0
    }
}

impl fmt::Display for MacDisplay {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ascii = self.as_ascii();
        let text = core::str::from_utf8(&ascii).map_err(|_| fmt::Error)?;
        formatter.write_str(text)
    }
}

/// Create a zero-allocation [`fmt::Display`] adapter for six MAC octets
#[must_use]
pub const fn display_mac(bytes: [u8; 6]) -> MacDisplay {
    MacDisplay(bytes)
}

/// Parse a strict six-octet colon-separated hexadecimal MAC address (`xx:xx:xx:xx:xx:xx`)
///
/// # Errors
///
/// Returns [`MacParseError`] when the input does not have six two-digit hexadecimal octets
pub fn parse_mac(value: &str) -> Result<[u8; 6], MacParseError> {
    let mut parts = value.split(':');
    let mut bytes = [0_u8; 6];
    for byte in &mut bytes {
        let Some(part) = parts.next() else {
            return Err(MacParseError::InvalidOctetCount);
        };
        let &[high, low] = part.as_bytes() else {
            return Err(MacParseError::InvalidOctetLength);
        };
        let high = hex_nibble(high).ok_or(MacParseError::InvalidHexDigit)?;
        let low = hex_nibble(low).ok_or(MacParseError::InvalidHexDigit)?;
        *byte = (high << 4) | low;
    }
    if parts.next().is_some() {
        return Err(MacParseError::InvalidOctetCount);
    }
    Ok(bytes)
}
