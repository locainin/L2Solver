//! Privileged one-operation active helper worker loop and OPEN-record decoding

mod decode;
mod runtime;

#[cfg(test)]
#[path = "../../tests/worker/admission.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/worker/discovery.rs"]
mod discovery_tests;

#[cfg(test)]
#[path = "../../tests/worker/operation.rs"]
mod operation_tests;

#[cfg(test)]
#[path = "../../tests/worker/extended/mod.rs"]
mod extended_tests;

pub use runtime::run_helper;

#[cfg(test)]
use crate::direct::DirectLink;
#[cfg(test)]
use decode::decode_open_intent;
#[cfg(test)]
use runtime::{open_request, operation, start_cancellation_monitor};
