//! Bidirectional Layer-2 protocol codecs and checksum helpers
//!
//! Codecs examine and serialize bounded byte slices and never
//! open an interface or transmit anything

#![forbid(unsafe_code)]

mod cdp;
pub mod checksum;
mod decoder;
pub mod dot1x;
mod encoder;
mod error;
mod first_hop;
mod first_hop_encode;
pub mod isl;
mod model;
pub mod mpls;
pub mod passive;
pub mod review;
mod semantic;
mod stp;
mod stp_encode;
mod stp_error;
mod stp_model;
pub mod switching;

pub use cdp::{
    CdpEncodeError, CdpError, CdpField, CdpFrame, CdpLimits, MAX_CDP_BYTES, cdp_encoded_len,
    decode_cdp, encode_cdp,
};
pub use decoder::decode_lldp;
pub use dot1x::{
    EapolEncodeError, EapolError, EapolFrame, EapolHeader, decode_eapol, eapol_encoded_len,
    encode_eapol,
};
pub use encoder::{encode_lldp, lldp_encoded_len};
pub use error::{DecodeError, EncodeError};
pub use first_hop::{
    FirstHopError, HsrpHeader, VrrpHeader, decode_hsrp_v1, decode_hsrp_v2, decode_vrrp,
};
pub use first_hop_encode::{
    FirstHopEncodeError, HSRP_V1_LEN, HSRP_V2_LEN, HsrpV1Frame, HsrpV2Frame, VRRP_HEADER_LEN,
    VrrpFrame, decode_hsrp_v1_frame, decode_hsrp_v2_frame, decode_vrrp_frame, encode_hsrp_v1,
    encode_hsrp_v2, encode_vrrp, vrrp_encoded_len,
};
pub use isl::{IslEncodeError, IslError, IslHeader, decode_isl_header, encode_isl_header};
pub use model::{LldpFrame, MAX_FRAME_LEN, MAX_TLVS, Tlv, Validity};
pub use mpls::{
    MplsEncodeError, MplsError, MplsLabel, decode_mpls_stack, encode_mpls_stack,
    mpls_stack_encoded_len,
};
pub use passive::IpFamily;
pub use stp::decode_stp;
pub use stp_encode::{encode_stp, stp_encoded_len};
pub use stp_error::{StpContext, StpEncodeError, StpError};
pub use stp_model::{
    BridgeId, PortId, PortRole, StpBpduType, StpFlags, StpFrame, StpLlcHeader, StpTimers,
    StpVersion,
};
pub use switching::{
    DtpEncodeError, DtpError, DtpFrame, VtpEncodeError, VtpError, VtpFrame, VtpKind, VtpVlanRecord,
    decode_dtp, decode_vtp, dtp_encoded_len, encode_dtp, encode_vtp, vtp_encoded_len,
};
