use crate::output;
use std::{
    error::Error,
    io::{self, Write},
};

struct OverReportingWriter;

impl Write for OverReportingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len().saturating_add(1))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FailedFlush;

impl Write for FailedFlush {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("flush failed"))
    }
}

#[derive(Default)]
struct ClosingPipe {
    before_close: usize,
    attempts: usize,
    accepted: usize,
}

impl Write for ClosingPipe {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.attempts += 1;
        if self.accepted == self.before_close {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let count = bytes.len().min(self.before_close - self.accepted);
        self.accepted += count;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.attempts += 1;
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

struct OtherOutputError;

impl Write for OtherOutputError {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("injected output failure"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("injected output failure"))
    }
}

#[derive(Default)]
struct InterruptedOnce {
    attempts: usize,
    bytes: Vec<u8>,
}

impl Write for InterruptedOnce {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.attempts += 1;
        if self.attempts == 1 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

use crate::cli_support::FailAfter;

#[test]
fn rejects_bytes_after_output_limit() -> Result<(), Box<dyn Error>> {
    const { assert!(output::MAX_SURVEY_JSON_BYTES == 33_554_432) };
    let mut destination = Vec::new();
    let mut writer = output::BoundedWriter::named(&mut destination, 256, "survey JSON");
    writer.write_all(&[0; 256])?;
    let error = match writer.write_all(&[1]) {
        Ok(()) => return Err("bytes over the limit were accepted".into()),
        Err(error) => error,
    };
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert!(error.to_string().contains("256 bytes"));
    assert_eq!(writer.written(), 256);
    assert_eq!(destination.len(), 256);

    let mut named_destination = Vec::new();
    let mut named = output::BoundedWriter::named(&mut named_destination, 1, "baseline JSON");
    let named_error = named
        .write_all(&[1, 2])
        .err()
        .ok_or("named writer accepted bytes over its limit")?;
    assert!(named_error.to_string().contains("baseline JSON"));
    assert_eq!(named.written(), 0);
    assert_eq!(named_destination.len(), 0);
    Ok(())
}

#[test]
fn bounded_writer_validates_counts_flushes() -> Result<(), Box<dyn Error>> {
    let mut invalid = output::BoundedWriter::named(OverReportingWriter, 8, "test");
    assert!(invalid.write(&[1]).is_err());

    let mut failed = output::BoundedWriter::named(FailedFlush, 8, "test");
    let Err(error) = failed.flush() else {
        return Err("flush failure was discarded".into());
    };
    assert_eq!(error.kind(), io::ErrorKind::Other);
    Ok(())
}

#[test]
fn closed_pipe_discards_later_output() -> Result<(), Box<dyn Error>> {
    let mut pipe = ClosingPipe::default();
    let mut writer = output::BrokenPipeWriter::new(&mut pipe);

    writer.write_all(b"first")?;
    writer.write_all(b"second")?;
    writer.flush()?;

    assert_eq!(pipe.attempts, 1);
    Ok(())
}

#[test]
fn pipe_writer_preserves_other_errors() {
    let mut writer = output::BrokenPipeWriter::new(OtherOutputError);

    assert!(writer.write_all(b"data").is_err());
    assert!(writer.flush().is_err());
}

#[test]
fn pipe_write_all_interrupt_zero() -> Result<(), Box<dyn Error>> {
    let mut sink = InterruptedOnce::default();
    output::BrokenPipeWriter::new(&mut sink).write_all(b"data")?;
    assert_eq!(sink.attempts, 2);
    assert_eq!(sink.bytes, b"data");

    let mut limited = output::BrokenPipeWriter::new(io::Cursor::new([0; 2]));
    let error = limited
        .write_all(b"data")
        .err()
        .ok_or("write zero ignored")?;
    assert_eq!(error.kind(), io::ErrorKind::WriteZero);
    Ok(())
}

#[test]
fn buffered_pipe_errors() -> Result<(), Box<dyn Error>> {
    let mut pipe = ClosingPipe {
        before_close: 2,
        ..ClosingPipe::default()
    };
    {
        let sink = output::BrokenPipeWriter::new(&mut pipe);
        let mut writer = io::BufWriter::with_capacity(4, sink);
        writer.write_all(b"abcdef")?;
        writer.write_all(b"later")?;
        writer.flush()?;
    }
    assert_eq!((pipe.attempts, pipe.accepted), (2, 2));

    let sink = output::BrokenPipeWriter::new(FailedFlush);
    let mut writer = io::BufWriter::new(sink);
    writer.write_all(b"data")?;
    assert!(writer.flush().is_err());
    Ok(())
}

#[test]
fn json_publisher_each_short() -> Result<(), Box<dyn Error>> {
    let value = serde_json::json!({"status": "complete", "frames": 17});
    let mut complete = Vec::new();
    output::write_json(&value, &mut complete, 1_024)?;

    for boundary in 0..complete.len() {
        let mut sink = FailAfter::new(boundary);
        assert!(
            output::write_json(&value, &mut sink, 1_024).is_err(),
            "accepted a sink that fails after byte {boundary}"
        );
        assert!(sink.accepted <= boundary);
    }
    Ok(())
}

#[test]
fn json_lines_count_the_final_newline() -> Result<(), Box<dyn Error>> {
    let value = serde_json::json!({"a": 1});
    let mut output = Vec::new();
    output::write_json_pretty(&value, &mut output)?;
    assert_eq!(output, b"{\n  \"a\": 1\n}\n");

    output.clear();
    let expected = b"{\"a\":1}\n";
    let error = output::write_json(&value, &mut output, expected.len() - 1)
        .err()
        .ok_or("accepted a document without room for its newline")?;
    assert!(error.to_string().contains("survey JSON"));
    assert_eq!(output, b"");
    output::write_json(&value, &mut output, expected.len())?;
    assert_eq!(output, expected);
    Ok(())
}

#[test]
fn short_write_accounting() -> io::Result<()> {
    let mut destination = [0; 2];
    let mut writer = output::BoundedWriter::named(destination.as_mut_slice(), 4, "record");
    assert_eq!(writer.write(b"abcd")?, 2);
    assert_eq!(writer.written(), 2);
    assert_eq!(writer.write(b"cd")?, 0);
    assert_eq!(writer.written(), 2);
    assert_eq!(destination, *b"ab");
    Ok(())
}

#[test]
fn rejected_chunk_retry() -> Result<(), Box<dyn Error>> {
    let mut destination = Vec::new();
    let mut writer = output::BoundedWriter::named(&mut destination, 5, "record");
    writer.write_all(b"abc")?;
    assert!(writer.write(b"xyz").is_err());
    assert_eq!(writer.written(), 3);
    writer.write_all(b"de")?;
    assert_eq!(writer.write(b"")?, 0);
    assert_eq!(writer.written(), 5);
    assert_eq!(destination, b"abcde");
    Ok(())
}

#[test]
fn interrupted_write_budget() -> io::Result<()> {
    let mut sink = InterruptedOnce::default();
    let mut writer = output::BoundedWriter::named(&mut sink, 3, "record");
    writer.write_all(b"abc")?;
    assert_eq!(writer.written(), 3);
    assert_eq!(sink.attempts, 2);
    assert_eq!(sink.bytes, b"abc");
    Ok(())
}

#[test]
fn failed_render_preserves_prior() -> Result<(), Box<dyn Error>> {
    let mut destination = b"first\n".to_vec();
    let error = output::write_bounded(&mut destination, 8, "record", |doc| {
        doc.write_all(b"partial")?;
        Err(io::Error::from(io::ErrorKind::InvalidData).into())
    })
    .err()
    .ok_or("published failed render")?;
    assert_eq!(
        error.downcast::<io::Error>()?.kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(destination, b"first\n");
    output::write_json(&true, &mut destination, 5)?;
    assert_eq!(destination, b"first\ntrue\n");
    Ok(())
}

#[test]
fn staged_assessment_checks_flush_and_short_writes() -> Result<(), Box<dyn Error>> {
    let value = "x".repeat(70_000);
    let mut stdout = Vec::new();
    output::Destination::Stdout.write_assessment(&value, &mut stdout)?;
    let mut staged = InterruptedOnce::default();
    output::Destination::Staged.write_assessment(&value, &mut staged)?;
    assert_eq!(staged.bytes, stdout);
    assert!(stdout.ends_with(b"\"\n"));
    for limit in [0, 1, 65_536, stdout.len() - 1] {
        let mut sink = FailAfter::new(limit);
        assert!(
            output::Destination::Staged
                .write_assessment(&value, &mut sink)
                .is_err()
        );
        assert_eq!(sink.accepted, limit);
    }
    let error = output::Destination::Staged
        .write_assessment(&value, &mut FailedFlush)
        .err()
        .ok_or("missing flush error")?;
    assert_eq!(error.to_string(), "flush failed");
    Ok(())
}

#[test]
#[cfg(feature = "workbench")]
fn report_sizes_count_encoded_bytes_across_format_fields() -> io::Result<()> {
    let input = "vérifié";
    let message = format_args!("packet {} is {input}", 17);
    assert_eq!(
        output::display_bytes(&message)?,
        "packet 17 is vérifié".len()
    );
    Ok(())
}
