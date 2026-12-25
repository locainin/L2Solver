//! Shared preflight, helper-lifecycle, and platform-gate runners for active operations

mod engine;
mod macros;

#[cfg(all(test, target_os = "linux"))]
pub use engine::run_probe_until;
pub use engine::{
    InterfaceProbe, ObserverSpec, Preflight, ProbeSpec, run_interface_probe, run_observer,
    run_probe,
};
pub(crate) use macros::{define_interface_probe, define_observer, define_probe};
