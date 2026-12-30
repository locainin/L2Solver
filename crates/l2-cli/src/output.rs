//! Output limits and pipe handling keep automation failures explicit

use std::{
    error::Error,
    io::{self, Write},
};

pub const MAX_SURVEY_JSON_BYTES: usize = 32 * 1024 * 1024;

pub struct BoundedWriter<W> {
    inner: W,
    limit: usize,
    written: usize,
    artifact: &'static str,
    hint: &'static str,
}

pub use l2_io::BrokenPipeWriter;

/// Count a report entry without building a temporary copy of its text
#[cfg(feature = "workbench")]
pub fn display_bytes(value: &impl std::fmt::Display) -> io::Result<usize> {
    let mut writer = BoundedWriter::named(io::sink(), usize::MAX, "report entry");
    write!(writer, "{value}")?;
    Ok(writer.written())
}

impl<W> BoundedWriter<W> {
    #[must_use]
    pub(crate) const fn written(&self) -> usize {
        self.written
    }

    /// Create a bounded writer with a precise artifact name for diagnostics
    #[must_use]
    pub const fn named(inner: W, limit: usize, artifact: &'static str) -> Self {
        Self {
            inner,
            limit,
            written: 0,
            artifact,
            hint: "",
        }
    }
}

impl<W: Write> Write for BoundedWriter<W> {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let remaining = self.limit - self.written();
        if bytes.len() > remaining {
            return Err(io::Error::other(format!(
                "{} output exceeds {} bytes{}",
                self.artifact, self.limit, self.hint
            )));
        }
        let count = self.inner.write(bytes)?;
        if count > bytes.len() {
            return Err(io::Error::other(
                "output writer reported more bytes than supplied",
            ));
        }
        // A successful write consumes at most the remaining budget, even on a short write
        self.written += count;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub fn write_json_line(
    value: &impl serde::Serialize,
    output: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    serde_json::to_writer(&mut *output, value)?;
    writeln!(output)?;
    Ok(())
}

pub fn write_json_pretty(
    value: &(impl serde::Serialize + ?Sized),
    output: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    serde_json::to_writer_pretty(&mut *output, value)?;
    writeln!(output)?;
    Ok(())
}

pub fn write_bounded(
    output: &mut impl Write,
    limit: usize,
    artifact: &'static str,
    render: impl FnOnce(&mut BoundedWriter<Vec<u8>>) -> Result<(), Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    // Include the final newline in the limit before publishing any document bytes
    let mut document = BoundedWriter::named(Vec::new(), limit, artifact);
    render(&mut document)?;
    output.write_all(&document.inner)?;
    Ok(())
}

pub fn write_json(
    value: &impl serde::Serialize,
    output: &mut impl Write,
    limit: usize,
) -> Result<(), Box<dyn Error>> {
    write_json_named(value, output, limit, "survey JSON")
}

pub fn write_json_named(
    value: &impl serde::Serialize,
    output: &mut impl Write,
    limit: usize,
    artifact: &'static str,
) -> Result<(), Box<dyn Error>> {
    write_bounded(output, limit, artifact, |doc| write_json_line(value, doc))
}

/// Only the publisher can guarantee that a partial render stays private
#[derive(Clone, Copy)]
pub enum Destination {
    Stdout,
    Staged,
}

impl Destination {
    pub(crate) fn write_assessment(
        self,
        value: &impl serde::Serialize,
        output: &mut impl Write,
    ) -> Result<(), Box<dyn Error>> {
        let mut document = Vec::new();
        let sink: &mut dyn Write = match self {
            Self::Staged => output,
            Self::Stdout => &mut document,
        };
        let mut bounded = BoundedWriter::named(sink, MAX_SURVEY_JSON_BYTES, "survey JSON");
        bounded.hint = ". Use --summary-only for compact JSON without packet details";
        // Batch the small serde writes before charging the budget, including the newline
        let mut chunks = io::BufWriter::with_capacity(64 * 1024, bounded);
        let result = write_json_line(value, &mut chunks).and_then(|()| Ok(chunks.flush()?));
        // Discard pending bytes on failure instead of retrying on drop
        let _ = chunks.into_parts();
        result?;
        if matches!(self, Self::Stdout) {
            output.write_all(&document)?;
        }
        Ok(())
    }
}
