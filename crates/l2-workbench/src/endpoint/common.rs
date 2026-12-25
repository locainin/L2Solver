use crate::{evidence::SourceRange, sha256};
use std::{error::Error, fmt};

/// Maximum number of detailed records retained by one native adapter
pub const MAX_ENDPOINT_RECORDS: usize = 65_536;

/// Failure to parse or validate a native endpoint source
#[derive(Debug)]
pub struct EndpointImportError(String);

impl fmt::Display for EndpointImportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for EndpointImportError {}

pub(super) fn source_id(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256(bytes))
}

pub(super) fn source_length(bytes: &[u8]) -> Result<u64, EndpointImportError> {
    u64::try_from(bytes.len()).map_err(|_| error("source length exceeds u64"))
}

pub(super) fn source_range(
    source: &str,
    offset: usize,
    length: usize,
) -> Result<SourceRange, EndpointImportError> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| error("source range overflows"))?;
    let _ = end;
    Ok(SourceRange {
        source: source.to_owned(),
        packet: None,
        offset: u64::try_from(offset).map_err(|_| error("source offset exceeds u64"))?,
        length: u64::try_from(length).map_err(|_| error("source range length exceeds u64"))?,
    })
}

pub(super) fn read_bytes(
    bytes: &[u8],
    offset: usize,
    length: usize,
) -> Result<&[u8], EndpointImportError> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| error("source offset overflows"))?;
    bytes
        .get(offset..end)
        .ok_or_else(|| error("source range exceeds input"))
}

pub(super) fn read_u8(bytes: &[u8], offset: usize) -> Result<u8, EndpointImportError> {
    bytes
        .get(offset)
        .copied()
        .ok_or_else(|| error("source range exceeds input"))
}

pub(super) fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, EndpointImportError> {
    l2_core::wire::read_u16_le(bytes, offset).ok_or_else(|| error("source range exceeds input"))
}

pub(super) fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, EndpointImportError> {
    l2_core::wire::read_u32_le(bytes, offset).ok_or_else(|| error("source range exceeds input"))
}

pub(super) fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, EndpointImportError> {
    l2_core::wire::read_u64_le(bytes, offset).ok_or_else(|| error("source range exceeds input"))
}

pub(super) fn read_u128(bytes: &[u8], offset: usize) -> Result<u128, EndpointImportError> {
    l2_core::wire::read_u128_le(bytes, offset).ok_or_else(|| error("source range exceeds input"))
}

pub(super) fn decode_utf16(bytes: &[u8], label: &str) -> Result<String, EndpointImportError> {
    if !bytes.len().is_multiple_of(2) {
        return Err(error(&format!("{label} has an odd byte length")));
    }
    let words = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect::<Vec<_>>();
    String::from_utf16(&words).map_err(|_| error(&format!("{label} has invalid UTF-16")))
}

pub(super) fn error(message: &str) -> EndpointImportError {
    EndpointImportError(message.to_owned())
}
