//! Present first-hop claims without exposing sensitive frames by default

pub mod hsrp;
mod vrrp;

pub use crate::listen_output::collection::Context;
#[cfg(test)]
pub use crate::listen_output::collection::Disclosure;
pub use hsrp::write as write_hsrp;
pub use hsrp::write_probe as write_hsrp_probe;
pub use vrrp::write as write_vrrp;
