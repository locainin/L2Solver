//! Checked little-endian slice readers shared by 802.11 frame and element codecs

use crate::MacAddress;

/// Failure while reading a fixed-width little-endian value from a byte slice
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireReadError {
    /// The input ended before the requested slice end
    Truncated { needed: usize, available: usize },
    /// The offset calculation overflowed `usize`
    Overflow,
}

/// Verify that `bytes` has at least `needed` bytes
///
/// # Errors
///
/// Returns [`WireReadError::Truncated`] when `bytes.len() < needed`
pub const fn require(bytes: &[u8], needed: usize) -> Result<(), WireReadError> {
    if bytes.len() < needed {
        return Err(WireReadError::Truncated {
            needed,
            available: bytes.len(),
        });
    }
    Ok(())
}

/// Return the subslice starting at `offset`
///
/// # Errors
///
/// Returns [`WireReadError::Truncated`] when `offset > bytes.len()`
pub fn tail(bytes: &[u8], offset: usize) -> Result<&[u8], WireReadError> {
    bytes.get(offset..).ok_or(WireReadError::Truncated {
        needed: offset,
        available: bytes.len(),
    })
}

/// Read an exact `N`-byte array starting at `offset`
///
/// # Errors
///
/// Returns [`WireReadError`] when `offset + N` overflows or exceeds `bytes.len()`
pub fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], WireReadError> {
    // Checked addition keeps hostile offsets from wrapping the slice range
    let end = offset.checked_add(N).ok_or(WireReadError::Overflow)?;
    let slice = bytes.get(offset..end).ok_or(WireReadError::Truncated {
        needed: end,
        available: bytes.len(),
    })?;
    slice.try_into().map_err(|_| WireReadError::Overflow)
}

/// Read a little-endian `u16` at `offset`
///
/// # Errors
///
/// Returns [`WireReadError`] when `offset + 2` overflows or exceeds `bytes.len()`
pub fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, WireReadError> {
    Ok(u16::from_le_bytes(read_array(bytes, offset)?))
}

/// Read a little-endian `u32` at `offset`
///
/// # Errors
///
/// Returns [`WireReadError`] when `offset + 4` overflows or exceeds `bytes.len()`
pub fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, WireReadError> {
    Ok(u32::from_le_bytes(read_array(bytes, offset)?))
}

/// Read a little-endian `u64` at `offset`
///
/// # Errors
///
/// Returns [`WireReadError`] when `offset + 8` overflows or exceeds `bytes.len()`
pub fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, WireReadError> {
    Ok(u64::from_le_bytes(read_array(bytes, offset)?))
}

/// Read a six-octet MAC address at `offset`
///
/// # Errors
///
/// Returns [`WireReadError`] when `offset + 6` overflows or exceeds `bytes.len()`
pub fn read_mac(bytes: &[u8], offset: usize) -> Result<MacAddress, WireReadError> {
    Ok(MacAddress::new(read_array(bytes, offset)?))
}

/// Forward-only checked cursor over a borrowed byte slice
#[derive(Clone, Copy, Debug)]
pub struct WireCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> WireCursor<'a> {
    /// Start a cursor at the beginning of `bytes`
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    /// Return how many unread bytes remain
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    /// Read an exact `N`-byte array and advance the cursor
    ///
    /// # Errors
    ///
    /// Returns [`WireReadError`] when fewer than `N` bytes remain
    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], WireReadError> {
        let value = read_array(self.bytes, self.offset)?;
        self.offset = self.offset.checked_add(N).ok_or(WireReadError::Overflow)?;
        Ok(value)
    }

    /// Read a little-endian `u16` and advance the cursor
    ///
    /// # Errors
    ///
    /// Returns [`WireReadError`] when fewer than two bytes remain
    pub fn read_u16_le(&mut self) -> Result<u16, WireReadError> {
        Ok(u16::from_le_bytes(self.read_array()?))
    }

    /// Advance the cursor by `count` bytes after verifying bounds
    ///
    /// # Errors
    ///
    /// Returns [`WireReadError`] when fewer than `count` bytes remain
    pub fn skip(&mut self, count: usize) -> Result<(), WireReadError> {
        let end = self
            .offset
            .checked_add(count)
            .ok_or(WireReadError::Overflow)?;
        if self.bytes.get(self.offset..end).is_none() {
            return Err(WireReadError::Truncated {
                needed: end,
                available: self.bytes.len(),
            });
        }
        self.offset = end;
        Ok(())
    }
}
