//! Receive-only local helper boundary
//!
//! When built with the default `live` feature on Linux, `CaptureClient`
//! supervises a dedicated Linux capture executable whose private sequenced
//! socket carries live metadata and one response per request.

#![forbid(unsafe_code)]

#[cfg(all(target_os = "linux", feature = "live"))]
mod capture;
#[cfg(all(target_os = "linux", feature = "live"))]
pub use capture::{CaptureCancellation, CaptureClient};
#[cfg(target_os = "linux")]
pub mod process_security;
