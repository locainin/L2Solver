//! Shared test helpers and fixtures compiled once for the workbench integration binary

use sha2::{Digest, Sha256};
use std::{
    error::Error,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
};

pub type TestResult<T = ()> = Result<T, Box<dyn Error>>;
pub type SyncTestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

/// Reader/seeker whose reads always fail with `PermissionDenied`
pub struct FailedRead;

impl Read for FailedRead {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "read failed",
        ))
    }
}

impl Seek for FailedRead {
    fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
        Ok(0)
    }
}

/// Stream SHA-256 hex digest from the start of a seekable file
pub fn file_sha256(file: &mut File) -> TestResult<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(buffer.get(..count).ok_or("digest buffer length invalid")?);
    }
    Ok(l2_core::hex::encode_hex(&digest.finalize()))
}
