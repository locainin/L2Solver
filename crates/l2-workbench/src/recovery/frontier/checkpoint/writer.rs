//! Stream a checkpoint without exceeding the caller's physical byte limit

use super::super::RecoveryError;
use crate::serialization::BoundedWriter;
use serde::Serialize;
use std::io::Write;

pub(super) fn write<W: Write>(
    output: &mut W,
    limit: usize,
    value: &impl Serialize,
) -> Result<usize, RecoveryError> {
    let mut bounded = BoundedWriter::new(output, u64::try_from(limit).unwrap_or(u64::MAX));
    if serde_json::to_writer(&mut bounded, value).is_err() {
        return Err(if bounded.exceeded() {
            RecoveryError::InvalidCheckpoint
        } else {
            RecoveryError::CheckpointWrite
        });
    }
    usize::try_from(bounded.written()).map_err(|_| RecoveryError::InvalidCheckpoint)
}
