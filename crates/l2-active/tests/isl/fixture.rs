use std::error::Error;

use l2_active::Limits;

pub use crate::support::{change, event};

pub const VALID: &[u8] = include_bytes!("fixtures/valid.bin");
pub const FOREIGN: &[u8] = include_bytes!("fixtures/other-prefix.bin");
pub const UNSUPPORTED_MEDIA: &[u8] = include_bytes!("fixtures/unsupported-media.bin");
pub const INVALID_LLC: &[u8] = include_bytes!("fixtures/malformed-llc.bin");
pub const UNSUPPORTED_LENGTH: &[u8] = include_bytes!("fixtures/unsupported-length.bin");

pub fn limits(packets: u32, bytes: u64) -> Result<Limits, Box<dyn Error>> {
    crate::support::limits_ms(25, packets, bytes)
}
