//! Kernel-reported scope of a selected Linux VLAN interface

#[cfg(target_os = "linux")]
mod decode;
#[cfg(target_os = "linux")]
mod pin;
mod plan;
#[cfg(target_os = "linux")]
mod query;

#[cfg(target_os = "linux")]
pub use pin::{VlanPin, check_unscoped, check_unscoped_with_client, pin, pin_with_client};
#[cfg(target_os = "linux")]
use plan::{UnsupportedVlan, VlanData, unsupported};
pub use plan::{VlanInfo, VlanProtocol, VlanScopeChanged};
#[cfg(target_os = "linux")]
pub use query::MAX_REPLY_BYTES;

#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/vlan/metadata.rs"]
mod tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/vlan/pin.rs"]
mod pin_tests;
