//! Present received discovery and spanning-tree evidence

pub mod collection;
mod discovery;
pub mod isl;
mod stp;
pub mod switching;

pub use discovery::write as write_discovery;
pub use discovery::{write_cdp_load_probe, write_cdp_probe};
pub use stp::write as write_stp;
pub use stp::{write_probe as write_stp_probe, write_tcn_probe as write_stp_tcn_probe};
