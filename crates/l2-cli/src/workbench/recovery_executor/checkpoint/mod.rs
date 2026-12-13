//! Capture executor state only between committed scheduler operations

mod buffer;
mod codec;
pub(in crate::workbench::recovery_executor) mod collections;
mod history_preflight;
mod memory;
mod state;
mod validate;

use super::RecoveryExecutionError;
use codec::operational;
#[cfg(test)]
pub(super) use codec::write;
pub(super) use codec::{
    CheckpointUnavailable, encode, measure, read, unavailable, unavailable_reason,
    write_with_memory,
};
use l2_workbench::recovery::RecoveryError;
