//! Shared classic PCAP byte-stream builders

use std::error::Error;

/// Build a little-endian classic PCAP global header for the given link type
pub fn empty_pcap_with_link_type(link_type: u32) -> Vec<u8> {
    let mut bytes = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    bytes.extend_from_slice(&65_535_u32.to_le_bytes());
    bytes.extend_from_slice(&link_type.to_le_bytes());
    bytes
}

/// Build a little-endian classic Ethernet PCAP global header
pub fn empty_pcap() -> Vec<u8> {
    empty_pcap_with_link_type(1)
}

/// Append one classic PCAP packet record with explicit original length
pub fn append_pcap_record_with_orig_len(
    capture: &mut Vec<u8>,
    seconds: u32,
    micros: u32,
    original_length: u32,
    frame: &[u8],
) -> Result<(), Box<dyn Error>> {
    let captured_length = u32::try_from(frame.len())?;
    capture.extend_from_slice(&seconds.to_le_bytes());
    capture.extend_from_slice(&micros.to_le_bytes());
    capture.extend_from_slice(&captured_length.to_le_bytes());
    capture.extend_from_slice(&original_length.to_le_bytes());
    capture.extend_from_slice(frame);
    Ok(())
}

/// Append one classic PCAP packet record with matching captured and original lengths
pub fn append_pcap_record(
    capture: &mut Vec<u8>,
    seconds: u32,
    micros: u32,
    frame: &[u8],
) -> Result<(), Box<dyn Error>> {
    append_pcap_record_with_orig_len(capture, seconds, micros, u32::try_from(frame.len())?, frame)
}
