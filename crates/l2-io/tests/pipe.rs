use l2_io::BrokenPipeWriter;
use std::io::{self, ErrorKind, Write};

#[derive(Default)]
struct Destination {
    writes: usize,
    flushes: usize,
    write_error: Option<ErrorKind>,
    flush_error: Option<ErrorKind>,
}

impl Write for Destination {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.writes += 1;
        if let Some(error) = self.write_error.take() {
            return Err(error.into());
        }
        // A short successful write must remain visible to write_all
        Ok(bytes.len().min(2))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        self.flush_error
            .take()
            .map_or(Ok(()), |kind| Err(kind.into()))
    }
}

#[test]
fn closed_reader_stops_all_output() -> io::Result<()> {
    for during_write in [true, false] {
        let mut destination = Destination {
            write_error: during_write.then_some(ErrorKind::BrokenPipe),
            flush_error: (!during_write).then_some(ErrorKind::BrokenPipe),
            ..Destination::default()
        };
        let mut writer = BrokenPipeWriter::new(&mut destination);
        if during_write {
            assert_eq!(writer.write(b"first")?, 5);
        } else {
            writer.flush()?;
        }
        assert_eq!(writer.write(b"next")?, 4);
        writer.flush()?;
        assert_eq!(
            (destination.writes, destination.flushes),
            if during_write { (1, 0) } else { (0, 1) }
        );
    }
    Ok(())
}

#[test]
fn other_errors_allow_retry() -> io::Result<()> {
    let mut destination = Destination {
        write_error: Some(ErrorKind::WouldBlock),
        flush_error: Some(ErrorKind::TimedOut),
        ..Destination::default()
    };
    let mut writer = BrokenPipeWriter::new(&mut destination);
    assert_eq!(
        writer.write(b"data").err().map(|e| e.kind()),
        Some(ErrorKind::WouldBlock)
    );
    writer.write_all(b"data")?;
    assert_eq!(
        writer.flush().err().map(|e| e.kind()),
        Some(ErrorKind::TimedOut)
    );
    writer.flush()?;
    assert_eq!((destination.writes, destination.flushes), (3, 2));
    Ok(())
}
