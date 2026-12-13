//! Receive-only local helper boundary
//!
//! When built with the default `live` feature on Linux, `CaptureClient`
//! supervises a dedicated Linux capture executable whose private sequenced
//! socket carries live metadata and one response per request. The independent
//! pre-opened socket adapter uses the original session codec.

#![forbid(unsafe_code)]

mod budget;
mod client;
mod error;
#[cfg(all(target_os = "linux", feature = "live"))]
mod live;
mod receiver;
mod reply;
mod server;
mod transport;

pub use budget::{
    BudgetError, MAX_SESSION_BYTES, MAX_SESSION_DURATION, MAX_SESSION_FRAMES, SessionBudget,
    SessionLimits,
};
pub use client::{ClientReply, FrontendClient, MAX_FRONTEND_REPLY_WAIT};
pub use error::{BindingError, HelperError, ReplyError, TransportError};
pub use l2_helper_protocol::{InterfaceBindingRequest, ProtocolError, SessionId};
#[cfg(all(target_os = "linux", feature = "live"))]
pub use live::LiveReceiveSocket;
pub use receiver::{CancellationToken, QueueReceiveSocket, ReceiveSocket};
pub use reply::{
    HelperReply, HelperReplyKind, HelperReplyOwned, MAX_FRAME_BYTES, MAX_IPC_BYTES, ReplyErrorCode,
    decode_reply, encode_reply,
};
pub use server::{HelperConfig, HelperServer, SessionReport, SessionStop};
pub use transport::{
    FrontendTransport, HelperTransport, PeerIdentity, SocketType, local_transport_pair,
};

#[cfg(all(target_os = "linux", feature = "live"))]
mod capture;
#[cfg(all(target_os = "linux", feature = "live"))]
pub use capture::{CaptureCancellation, CaptureClient};
#[cfg(target_os = "linux")]
pub mod process_security;
