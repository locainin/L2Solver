//! Continue one queued relational candidate across durable search boundaries

mod boundary;
mod session;

#[cfg(test)]
use boundary::{admit_prepared, validate_saved_assessment};
pub(in crate::workbench::recovery_executor) use session::prepare;
#[cfg(test)]
use session::{decode_history, take_history};

#[cfg(test)]
#[path = "../../../../../tests/workbench/recovery_relational/live_checkpoint.rs"]
mod tests;
