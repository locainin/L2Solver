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
