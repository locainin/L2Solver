//! Shared CLI test helpers for sink failures and broken-pipe runs

use std::io::{self, Write};
#[cfg(unix)]
use std::process::{Command, Stdio};

/// Writer that accepts up to `remaining` bytes before failing with an I/O error
pub struct FailAfter {
    remaining: usize,
    pub accepted: usize,
}

impl FailAfter {
    pub const fn new(limit: usize) -> Self {
        Self {
            remaining: limit,
            accepted: 0,
        }
    }
}

impl Write for FailAfter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Err(io::Error::other("injected sink failure"));
        }
        let accepted = self.remaining.min(bytes.len());
        self.remaining -= accepted;
        self.accepted += accepted;
        Ok(accepted)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Run a command with stdout closed immediately so the child observes `BrokenPipe`
#[cfg(unix)]
pub fn run_with_closed_stdout(
    command: &mut Command,
) -> Result<Option<i32>, Box<dyn std::error::Error>> {
    command.stdout(Stdio::piped());
    let mut producer = command.spawn()?;
    // Dropping the only reader closes the pipe before the output flushes
    drop(producer.stdout.take().ok_or("missing stdout")?);
    Ok(producer.wait()?.code())
}
