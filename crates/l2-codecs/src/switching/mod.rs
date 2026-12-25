//! Canonical Cisco DTP v1 and VTP v1/v2 decoders

pub(crate) mod dtp;
pub(crate) mod vtp;

pub use dtp::{DTP_MAX_DOMAIN_BYTES, DTP_MAX_TLVS, DtpError, DtpFrame, decode_dtp};
pub use vtp::{
    VTP_MAX_DOMAIN_BYTES, VTP_MAX_TLVS, VTP_MAX_VLANS, VtpError, VtpFrame, VtpKind, VtpVlanRecord,
    VtpVlanTlv, decode_vtp,
};
