//! Shared bounded and digesting `io::Write` wrappers

use sha2::{Digest, Sha256};
use std::io::{self, Write};

pub struct DigestWriter(Sha256);

impl DigestWriter {
    pub fn new() -> Self {
        Self(Sha256::new())
    }

    #[cfg(feature = "workbench")]
    pub const fn from_digest(digest: Sha256) -> Self {
        Self(digest)
    }

    #[cfg(feature = "workbench")]
    pub fn finalize_bytes(self) -> [u8; 32] {
        self.0.finalize().into()
    }

    pub fn finish(self) -> String {
        l2_core::hex::encode_hex(&self.0.finalize())
    }
}

impl Write for DigestWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "workbench")]
pub struct FallibleVecWriter {
    bytes: Vec<u8>,
    allocation_error: &'static str,
}

#[cfg(feature = "workbench")]
impl FallibleVecWriter {
    pub const fn new(allocation_error: &'static str) -> Self {
        Self {
            bytes: Vec::new(),
            allocation_error,
        }
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.bytes
    }
}

#[cfg(feature = "workbench")]
impl Write for FallibleVecWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes
            .try_reserve(bytes.len())
            .map_err(|_| io::Error::other(self.allocation_error))?;
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "workbench")]
pub struct BoundedCounter {
    written: usize,
    attempted: usize,
    limit: usize,
    exceeded: bool,
    artifact: &'static str,
}

#[cfg(feature = "workbench")]
impl BoundedCounter {
    pub const fn new(limit: usize, artifact: &'static str) -> Self {
        Self {
            written: 0,
            attempted: 0,
            limit,
            exceeded: false,
            artifact,
        }
    }

    pub const fn written(&self) -> usize {
        self.written
    }

    pub const fn attempted(&self) -> usize {
        self.attempted
    }

    pub const fn exceeded(&self) -> bool {
        self.exceeded
    }
}

#[cfg(feature = "workbench")]
impl Write for BoundedCounter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let Some(total) = self.written.checked_add(bytes.len()) else {
            self.attempted = usize::MAX;
            self.exceeded = true;
            return Err(io::Error::other(format!(
                "{} byte count overflowed",
                self.artifact
            )));
        };
        if total > self.limit {
            self.attempted = total;
            self.exceeded = true;
            return Err(io::Error::other(format!(
                "{} exceeds {} bytes",
                self.artifact, self.limit
            )));
        }
        self.written = total;
        self.attempted = total;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Both receipt encoders need to distinguish a size limit from an allocation failure
#[cfg(feature = "workbench")]
pub struct BoundedReceiptWriter {
    pub counter: BoundedCounter,
    pub bytes: Vec<u8>,
    pub allocation_failed: bool,
}

#[cfg(feature = "workbench")]
impl BoundedReceiptWriter {
    pub const fn new(limit: usize, artifact: &'static str) -> Self {
        Self {
            counter: BoundedCounter::new(limit, artifact),
            bytes: Vec::new(),
            allocation_failed: false,
        }
    }
}

#[cfg(feature = "workbench")]
impl Write for BoundedReceiptWriter {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        self.counter.write_all(chunk)?;
        if self.bytes.try_reserve(chunk.len()).is_err() {
            self.allocation_failed = true;
            return Err(io::Error::other("receipt allocation failed"));
        }
        self.bytes.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
