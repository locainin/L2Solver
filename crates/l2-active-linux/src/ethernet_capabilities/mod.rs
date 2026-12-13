//! Read-only, identity-scoped Ethernet capability evidence

#[cfg(target_os = "linux")]
mod decode;
mod probe;
#[cfg(target_os = "linux")]
mod transport;
#[cfg(target_os = "linux")]
mod wire;

#[cfg(all(test, target_os = "linux"))]
use self::probe::classify;
pub use self::probe::{
    Capability, EthernetCapabilities, FeatureFlags, TimestampCapabilities, UnknownReason,
    VlanOffloads, discover,
};

#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/ethernet_capabilities/query.rs"]
mod query_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/ethernet_capabilities/decode.rs"]
mod decode_tests;
