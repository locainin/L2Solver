//! Layer-2 protocol codecs and checksum verification helpers
//!
//! Codecs examine bounded byte slices and never open an interface or transmit anything

#![forbid(unsafe_code)]

mod cdp;
pub mod checksum;
mod decoder;
pub mod dot1x;
mod encoder;
mod error;
pub mod evpn;
mod first_hop;
pub mod isl;
mod model;
pub mod mpls;
pub mod passive;
pub mod review;
mod semantic;
mod stp;
mod stp_error;
mod stp_model;
pub mod switching;

pub use cdp::{CdpError, CdpField, CdpFrame, CdpLimits, MAX_CDP_BYTES, decode_cdp};
pub use decoder::decode_lldp;
pub use dot1x::{
    EapolEncodeError, EapolError, EapolFrame, EapolHeader, decode_eapol, eapol_encoded_len,
    encode_eapol,
};
pub use encoder::{encode_lldp, lldp_encoded_len};
pub use error::{DecodeError, EncodeError};
pub use first_hop::{
    FirstHopError, GlbpAuthPosture, GlbpError, GlbpGatewayState, GlbpHello, HSRP_V1_LEN,
    HsrpAuthPosture, HsrpHeader, HsrpV1Frame, VRRP_HEADER_LEN, VrrpAuthPosture, VrrpFrame,
    VrrpHeader, classify_hsrp_v1_auth, classify_hsrp_v2_auth, classify_vrrp_auth,
    decode_glbp_hello, decode_hsrp_v1, decode_hsrp_v1_frame, decode_hsrp_v2, decode_vrrp,
    decode_vrrp_frame,
};
pub use isl::{IslError, IslHeader, decode_isl_header};
pub use model::{LldpFrame, MAX_FRAME_LEN, MAX_TLVS, Tlv, Validity};
pub use mpls::{MplsError, MplsLabel, decode_mpls_stack};
pub use passive::IpFamily;
pub use stp::decode_stp;
pub use stp_error::{StpContext, StpError};
pub use stp_model::{
    BridgeId, PortId, PortRole, StpBpduType, StpFlags, StpFrame, StpLlcHeader, StpTimers,
    StpVersion,
};
pub use switching::{
    DtpError, DtpFrame, VtpError, VtpFrame, VtpKind, VtpVlanRecord, VtpVlanTlv, decode_dtp,
    decode_vtp,
};
