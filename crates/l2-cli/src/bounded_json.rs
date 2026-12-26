//! JSON configuration reads retain the default parser depth limit and a byte ceiling

use serde::de::DeserializeOwned;
use std::{error::Error, io::Read};

pub fn read<T: DeserializeOwned>(reader: impl Read, maximum: u64) -> Result<T, Box<dyn Error>> {
    Ok(serde_json::from_slice(&read_bytes(reader, maximum)?)?)
}

pub fn read_bytes(reader: impl Read, maximum: u64) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = Vec::new();
    read_into(reader, maximum, &mut bytes)?;
    Ok(bytes)
}

pub fn read_into(
    reader: impl Read,
    maximum: u64,
    bytes: &mut Vec<u8>,
) -> Result<(), Box<dyn Error>> {
    let probe = maximum.checked_add(1).ok_or("JSON size limit overflow")?;
    bytes.clear();
    reader.take(probe).read_to_end(bytes)?;
    if u64::try_from(bytes.len())? > maximum {
        return Err("JSON input exceeds its byte limit".into());
    }
    Ok(())
}
