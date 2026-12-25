//! Shared stored-ZIP archive test builders

use std::{
    error::Error,
    io::{Cursor, Write},
};

/// Build an uncompressed (Stored) ZIP archive from UTF-8 entry names and payloads
pub fn stored_zip(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, bytes) in entries {
        archive.start_file(*name, options)?;
        archive.write_all(bytes)?;
    }
    Ok(archive.finish()?.into_inner())
}

/// Build an uncompressed (Stored) ZIP archive from byte-slice names and payloads
pub fn stored_zip_bytes(entries: &[(&[u8], &[u8])]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, bytes) in entries {
        archive.start_file(std::str::from_utf8(name)?, options)?;
        archive.write_all(bytes)?;
    }
    Ok(archive.finish()?.into_inner())
}
