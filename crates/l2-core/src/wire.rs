//! Checked big-endian and little-endian integer readers and writers for wire buffers

fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    let (chunk, _) = bytes.get(offset..)?.split_first_chunk::<N>()?;
    Some(*chunk)
}

fn write_array<const N: usize>(bytes: &mut [u8], offset: usize, value: [u8; N]) -> Option<()> {
    let (chunk, _) = bytes.get_mut(offset..)?.split_first_chunk_mut::<N>()?;
    *chunk = value;
    Some(())
}

/// Read a big-endian `u16` at `offset`, returning `None` if out of bounds
#[must_use]
pub fn read_u16_be(bytes: &[u8], offset: usize) -> Option<u16> {
    read_array::<2>(bytes, offset).map(u16::from_be_bytes)
}

/// Read a big-endian `u32` at `offset`, returning `None` if out of bounds
#[must_use]
pub fn read_u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    read_array::<4>(bytes, offset).map(u32::from_be_bytes)
}

/// Read a big-endian `u64` at `offset`, returning `None` if out of bounds
#[must_use]
pub fn read_u64_be(bytes: &[u8], offset: usize) -> Option<u64> {
    read_array::<8>(bytes, offset).map(u64::from_be_bytes)
}

/// Read a little-endian `u16` at `offset`, returning `None` if out of bounds
#[must_use]
pub fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    read_array::<2>(bytes, offset).map(u16::from_le_bytes)
}

/// Read a little-endian `u32` at `offset`, returning `None` if out of bounds
#[must_use]
pub fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    read_array::<4>(bytes, offset).map(u32::from_le_bytes)
}

/// Read a little-endian `u64` at `offset`, returning `None` if out of bounds
#[must_use]
pub fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    read_array::<8>(bytes, offset).map(u64::from_le_bytes)
}

/// Read a little-endian `u128` at `offset`, returning `None` if out of bounds
#[must_use]
pub fn read_u128_le(bytes: &[u8], offset: usize) -> Option<u128> {
    read_array::<16>(bytes, offset).map(u128::from_le_bytes)
}

/// Write a big-endian `u16` at `offset`, returning `None` if out of bounds
#[must_use]
pub fn write_u16_be(bytes: &mut [u8], offset: usize, value: u16) -> Option<()> {
    write_array(bytes, offset, value.to_be_bytes())
}

/// Write a big-endian `u32` at `offset`, returning `None` if out of bounds
#[must_use]
pub fn write_u32_be(bytes: &mut [u8], offset: usize, value: u32) -> Option<()> {
    write_array(bytes, offset, value.to_be_bytes())
}

/// Write a little-endian `u16` at `offset`, returning `None` if out of bounds
#[must_use]
pub fn write_u16_le(bytes: &mut [u8], offset: usize, value: u16) -> Option<()> {
    write_array(bytes, offset, value.to_le_bytes())
}

/// Write a little-endian `u32` at `offset`, returning `None` if out of bounds
#[must_use]
pub fn write_u32_le(bytes: &mut [u8], offset: usize, value: u32) -> Option<()> {
    write_array(bytes, offset, value.to_le_bytes())
}
