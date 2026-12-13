//! Hash serialized identity data without retaining a complete JSON copy

use serde::Serialize;

pub(super) use crate::io_writers::DigestWriter;

#[cfg(test)]
#[path = "../../tests/refine/hash.rs"]
mod tests;

pub(super) fn hash_json(value: &impl Serialize) -> Result<String, serde_json::Error> {
    let mut output = DigestWriter::new();
    serde_json::to_writer(&mut output, value)?;
    Ok(output.finish())
}
