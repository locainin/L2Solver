//! Read Linux IPv6 assignments and prepare a checked on-link solicitation

mod admission;
mod discovery;

#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/ndp/internal.rs"]
mod tests;

pub(crate) use admission::{is_eligible, prefix_contains};
pub use admission::{prepare, prepare_dhcpv6, prepare_router, select_link_local};
pub use discovery::{Ipv6Assignment, NdpInterfaceInfo, discover, discover_until};
