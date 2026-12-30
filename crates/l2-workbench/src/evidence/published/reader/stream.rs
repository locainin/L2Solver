//! Canonical hashing writer and bounded JSONL record reader

use crate::{
    evidence::published::{
        PublishedEvidenceLimits,
        canonical::{HASH_DOMAIN, PLACEHOLDER},
        format::Record,
    },
    serialization::BoundedWriter,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, Read, Write};

pub(super) fn json<W: Write, T: Serialize + ?Sized>(writer: &mut W, value: &T) -> io::Result<()> {
    serde_json::to_writer(writer, value).map_err(io::Error::other)
}

pub(super) fn comma<W: Write>(writer: &mut W, index: usize) -> io::Result<()> {
    if index > 0 {
        writer.write_all(b",")?;
    }
    Ok(())
}

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) struct CanonicalWriter<'a, W> {
    output: &'a mut BoundedWriter<W>,
    digest: Sha256,
}

impl<'a, W: Write> CanonicalWriter<'a, W> {
    pub(super) fn new(output: &'a mut BoundedWriter<W>, ordinal: u64) -> Self {
        let mut digest = Sha256::new();
        digest.update(HASH_DOMAIN);
        digest.update(ordinal.to_be_bytes());
        Self { output, digest }
    }

    pub(super) fn write_id(&mut self, id: &str) -> io::Result<()> {
        self.output.write_all(id.as_bytes())?;
        // Case identity is hashed with its ID field replaced by the fixed placeholder
        self.digest.update(PLACEHOLDER.as_bytes());
        Ok(())
    }

    pub(super) fn finalize_digest(self) -> [u8; 32] {
        self.digest.finalize().into()
    }
}

impl<W: Write> Write for CanonicalWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.output.write(bytes)?;
        let written = bytes
            .get(..n)
            .ok_or_else(|| invalid("invalid canonical write length"))?;
        self.digest.update(written);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

pub(super) struct RecordReader<R> {
    input: R,
    buffer: Vec<u8>,
    bytes: u64,
    limits: PublishedEvidenceLimits,
}

impl<R: BufRead> RecordReader<R> {
    pub(super) const fn new(input: R, limits: PublishedEvidenceLimits) -> Self {
        Self {
            input,
            buffer: Vec::new(),
            bytes: 0,
            limits,
        }
    }

    pub(super) const fn remaining(&self) -> u64 {
        self.limits.maximum_stream_bytes.saturating_sub(self.bytes)
    }

    pub(super) fn next(&mut self) -> io::Result<Option<Record>> {
        self.buffer.clear();
        let record_maximum =
            u64::try_from(self.limits.maximum_record_bytes).map_err(io::Error::other)?;
        // Probe at most one byte past the tighter of the record and stream limits
        let maximum = record_maximum.min(self.remaining());
        let length = (&mut self.input)
            .take(maximum.saturating_add(1))
            .read_until(b'\n', &mut self.buffer)?;
        if length == 0 {
            return Ok(None);
        }
        let length = u64::try_from(length).map_err(io::Error::other)?;
        self.bytes = self
            .bytes
            .checked_add(length)
            .ok_or_else(|| invalid("evidence input count overflow"))?;
        if self.bytes > self.limits.maximum_stream_bytes
            || length > maximum
            || self.buffer.last() != Some(&b'\n')
        {
            return Err(invalid(
                "evidence record exceeds its limit or is incomplete",
            ));
        }
        serde_json::from_slice(&self.buffer)
            .map(Some)
            .map_err(io::Error::other)
    }

    pub(super) fn required(&mut self) -> io::Result<Record> {
        self.next()?
            .ok_or_else(|| invalid("incomplete evidence Case"))
    }
}
