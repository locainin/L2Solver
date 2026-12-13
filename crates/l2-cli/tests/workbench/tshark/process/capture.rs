use super::super::{ProcessError, capture};
use std::{
    error::Error,
    io::{self, Cursor, Read},
};

#[test]
fn capture_capacity_limit() -> Result<(), Box<dyn Error>> {
    for maximum in [1, 17, 31, 33, 65, 513, 4097, 1_048_576] {
        for length in [maximum - 1, maximum] {
            let source: Vec<u8> = b"0123456789abcdef"
                .iter()
                .copied()
                .cycle()
                .take(length)
                .collect();
            let captured = capture(source.as_slice(), maximum)?;
            assert_eq!(captured, source, "maximum {maximum}, length {length}");
            assert!(
                captured.capacity() <= maximum,
                "maximum {maximum}, length {length}, capacity {}",
                captured.capacity()
            );
        }
    }
    let chunks = Cursor::new(b"a")
        .chain(Cursor::new(b"b"))
        .chain(Cursor::new(b"c"))
        .chain(Cursor::new(b"d"));
    let captured = capture(chunks, 64)?;
    assert_eq!(captured, b"abcd");
    assert_eq!(
        captured.capacity(),
        4,
        "a filled buffer must not grow before another byte arrives"
    );
    Ok(())
}

#[test]
fn capture_limits_and_bounds() -> Result<(), Box<dyn Error>> {
    assert!(matches!(
        capture(&b"abcd"[..], 3),
        Err(ProcessError::OutputLimit)
    ));

    let empty = capture(&b""[..], 0)?;
    assert_eq!(empty, b"");
    assert_eq!(empty.capacity(), 0);
    assert!(matches!(
        capture(&b"x"[..], 0),
        Err(ProcessError::OutputLimit)
    ));

    let small = capture(&b"small"[..], usize::MAX)?;
    assert_eq!(small, b"small");
    assert!(small.capacity() < 1024);
    Ok(())
}

struct FaultyReader {
    remaining: Cursor<&'static [u8]>,
    reads: usize,
    fail_with: io::ErrorKind,
}

impl Read for FaultyReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        if self.fail_with == io::ErrorKind::BrokenPipe {
            return if self.reads == 1 {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            } else {
                Ok(0)
            };
        }
        if self.reads == 1 || self.reads == 3 {
            return Err(io::Error::from(self.fail_with));
        }
        self.remaining.read(buffer)
    }
}

#[test]
fn capture_read_failure_and_interrupted_read() -> Result<(), Box<dyn Error>> {
    let failing = FaultyReader {
        remaining: Cursor::new(b""),
        reads: 0,
        fail_with: io::ErrorKind::BrokenPipe,
    };
    assert!(matches!(
        capture(failing, 8),
        Err(ProcessError::Read(error)) if error.kind() == io::ErrorKind::BrokenPipe
    ));

    let interrupted = FaultyReader {
        remaining: Cursor::new(b"captured"),
        reads: 0,
        fail_with: io::ErrorKind::Interrupted,
    };
    let captured = capture(interrupted, 8)?;
    assert_eq!(captured, b"captured");
    assert!(captured.capacity() <= 8);
    Ok(())
}
