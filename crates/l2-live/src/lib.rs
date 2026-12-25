//! Linux receive-only packet socket adapter with explicit packet and duration limits

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

mod budget;
mod interface;
mod linux;
mod metadata;
mod packet;
mod receive;

pub use budget::{DEFAULT_CAPTURE_DURATION, StopReason, validate_capture_limits};
pub use interface::LiveInterfaceIdentity;
pub use packet::capture_with_link_type;
pub use receive::{LiveLink, LiveStatistics};

/// List capture interfaces in stable name order
///
/// On Linux, only sources with a kernel interface index are listed
///
/// # Errors
/// Returns an operating system error if interface enumeration fails
pub fn interfaces() -> std::io::Result<Vec<String>> {
    let interfaces = nix::net::if_::if_nameindex()?;
    // Lossy conversion could select a different interface with a similar name
    let mut names: Vec<_> = interfaces
        .iter()
        .filter_map(|entry| entry.name().to_str().ok().map(str::to_owned))
        .collect();
    names.sort_unstable();
    names.dedup();
    Ok(names)
}
