//! Read and revalidate saved control evidence

use super::snapshot::{Document, Frame, saved::Saved};
use crate::{bounded_json, input};
use serde::{Deserialize, de::DeserializeOwned};
use std::{error::Error, path::Path};

#[derive(Deserialize)]
struct Header {
    schema: String,
}

fn parse<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Box<dyn Error>> {
    // Parser messages can include rejected input values
    serde_json::from_slice(bytes).map_err(|e| {
        format!(
            "invalid control evidence at line {}, column {}",
            e.line(),
            e.column()
        )
        .into()
    })
}

const LIMIT: u64 = 1_048_576;

pub(super) fn read(path: &Path) -> Result<Frame, Box<dyn Error>> {
    Ok(parse::<Document>(&bounded_json::read_bytes(input::regular(path)?, LIMIT)?)?.resolve()?)
}

pub(super) fn previous(path: &Path) -> Result<Frame, Box<dyn Error>> {
    // Pretty-printed reports can expand beyond the raw evidence ceiling
    let bytes = bounded_json::read_bytes(input::regular(path)?, 16 * LIMIT)?;
    match parse::<Header>(&bytes)?.schema.as_str() {
        "control-report-v1" | "control-report-v2" => Ok(parse::<Saved>(&bytes)?.resolve()?),
        _ if u64::try_from(bytes.len())? > LIMIT => Err("JSON input exceeds its byte limit".into()),
        _ => Ok(parse::<Document>(&bytes)?.resolve()?),
    }
}
