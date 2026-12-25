use std::error::Error;

use l2_active::Limits;

pub use crate::support::{change, event};

pub const DTP: &[u8] = include_bytes!("fixtures/dtp.bin");
pub const SUMMARY: &[u8] = include_bytes!("fixtures/vtp-summary.bin");
pub const SUBSET: &[u8] = include_bytes!("fixtures/vtp-subset.bin");
pub const REQUEST: &[u8] = include_bytes!("fixtures/vtp-request.bin");

pub fn limits(packets: u32, bytes: u64) -> Result<Limits, Box<dyn Error>> {
    crate::support::limits_ms(25, packets, bytes)
}

pub fn frame(protocol: u16, payload: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut frame = vec![1, 0, 0x0c, 0xcc, 0xcc, 0xcc, 2, 0, 0, 0, 0, 2];
    frame.extend_from_slice(&u16::try_from(8 + payload.len())?.to_be_bytes());
    frame.extend_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0x0c]);
    frame.extend_from_slice(&protocol.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}
