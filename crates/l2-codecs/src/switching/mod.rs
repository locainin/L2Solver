//! Canonical bidirectional Cisco DTP v1 and VTP v1/v2 protocol codecs

mod dtp;
mod vtp;

pub use dtp::{
    DTP_MAX_DOMAIN_BYTES, DTP_MAX_TLVS, DtpEncodeError, DtpError, DtpFrame, decode_dtp,
    dtp_encoded_len, encode_dtp,
};
pub use vtp::{
    VTP_MAX_DOMAIN_BYTES, VTP_MAX_TLVS, VTP_MAX_VLANS, VtpEncodeError, VtpError, VtpFrame, VtpKind,
    VtpVlanRecord, decode_vtp, encode_vtp, vtp_encoded_len,
};
