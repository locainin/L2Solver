use sha2::{Digest, Sha256};
use std::io::{self, Write};

pub mod base64;

/// Stream encoded bytes directly into a SHA-256 digest without buffering them
pub struct Sha256Writer(Sha256);

impl Sha256Writer {
    pub(super) fn new() -> Self {
        Self(Sha256::new())
    }

    pub(super) fn update(&mut self, bytes: impl AsRef<[u8]>) {
        self.0.update(bytes);
    }

    pub(super) fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }

    pub(super) fn finalize_hex(self) -> String {
        format!("{:x}", self.0.finalize())
    }
}

impl Write for Sha256Writer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Discard written bytes while supporting `const` construction
pub struct Sink;

impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Count or forward encoded bytes within a `u64` byte ceiling
pub struct BoundedWriter<W> {
    inner: W,
    maximum: u64,
    written: u64,
    attempted: u64,
    exceeded: bool,
    overflowed: bool,
    allow_partial: bool,
}

impl<W> BoundedWriter<W> {
    pub(super) const fn new(inner: W, maximum: u64) -> Self {
        Self::with_mode(inner, maximum, false)
    }

    pub(super) const fn partial(inner: W, maximum: u64) -> Self {
        Self::with_mode(inner, maximum, true)
    }

    const fn with_mode(inner: W, maximum: u64, allow_partial: bool) -> Self {
        Self {
            inner,
            maximum,
            written: 0,
            attempted: 0,
            exceeded: false,
            overflowed: false,
            allow_partial,
        }
    }

    pub(super) const fn written(&self) -> u64 {
        self.written
    }

    pub(super) const fn attempted(&self) -> u64 {
        self.attempted
    }

    pub(super) const fn exceeded(&self) -> bool {
        self.exceeded
    }

    pub(super) const fn overflowed(&self) -> bool {
        self.overflowed
    }

    fn checked_next(&mut self, len: usize) -> io::Result<u64> {
        u64::try_from(len)
            .ok()
            .and_then(|count| self.written.checked_add(count))
            .ok_or_else(|| {
                self.overflowed = true;
                io::Error::other("encoded byte count overflow")
            })
    }

    fn record_written(&mut self, written: usize) -> io::Result<usize> {
        self.written = self.checked_next(written)?;
        self.attempted = self.written;
        Ok(written)
    }

    fn write_partial(&mut self, bytes: &[u8]) -> io::Result<usize>
    where
        W: Write,
    {
        if bytes.is_empty() {
            return Ok(0);
        }
        let remaining = self.maximum.saturating_sub(self.written);
        if remaining == 0 {
            self.exceeded = true;
            return Err(io::Error::other("encoded output exceeds byte limit"));
        }
        let length = bytes
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let slice = bytes
            .get(..length)
            .ok_or_else(|| io::Error::other("bounded write slice was out of range"))?;
        let written = self.inner.write(slice)?;
        self.record_written(written)
    }
}

impl BoundedWriter<Sink> {
    pub(super) const fn counter(maximum: Option<u64>) -> Self {
        Self::new(
            Sink,
            match maximum {
                Some(limit) => limit,
                None => u64::MAX,
            },
        )
    }
}

impl<W: Write> Write for BoundedWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.allow_partial {
            return self.write_partial(bytes);
        }
        let next = self.checked_next(bytes.len())?;
        if next > self.maximum {
            self.attempted = next;
            self.exceeded = true;
            return Err(io::Error::other("encoded output exceeds byte limit"));
        }
        let written = self.inner.write(bytes)?;
        self.record_written(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Count encoded bytes without allocating an output document
pub struct CountWriter {
    maximum: usize,
    written: usize,
    exceeded: bool,
}

impl CountWriter {
    pub(super) const fn new(maximum: usize) -> Self {
        Self {
            maximum,
            written: 0,
            exceeded: false,
        }
    }

    pub(super) const fn written(&self) -> usize {
        self.written
    }
    pub(super) const fn exceeded(&self) -> bool {
        self.exceeded
    }
}

impl Write for CountWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let Some(next) = self.written.checked_add(bytes.len()) else {
            self.exceeded = true;
            return Err(io::Error::other("encoded JSON size overflow"));
        };
        if next > self.maximum {
            self.exceeded = true;
            return Err(io::Error::other("encoded JSON exceeds size limit"));
        }
        self.written = next;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
