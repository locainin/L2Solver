//! Bounded, borrowed decoding and canonical encoding of selected CDP identity fields

mod decode;
mod encode;
mod error;
mod model;

pub use decode::decode_cdp;
pub use encode::{cdp_encoded_len, encode_cdp};
pub use error::{CdpEncodeError, CdpError};
pub use model::{CdpField, CdpFrame, CdpLimits, MAX_CDP_BYTES};
