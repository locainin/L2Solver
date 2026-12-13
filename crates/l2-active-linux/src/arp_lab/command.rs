//! Bounded execution of the two fixed topology utilities

use std::{
    io::{self, Read},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

const OUTPUT_LIMIT: usize = 65_536;
const POLL_INTERVAL: Duration = Duration::from_millis(5);

#[derive(Clone, Copy, Debug)]
pub(super) enum Program {
    Ip,
    NamespaceEnter,
}

pub(super) fn command(program: Program, args: &[&str]) -> Command {
    let executable = match program {
        Program::Ip => "/usr/bin/ip",
        Program::NamespaceEnter => "/usr/bin/nsenter",
    };
    let mut command = Command::new(executable);
    command
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

pub(super) fn run(program: Program, args: &[&str], deadline: Instant) -> io::Result<Vec<u8>> {
    crate::deadline::ensure_before(deadline)?;
    let mut job = Job::new(command(program, args).spawn()?);
    let child = job.child()?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing command output"))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing command error output"))?;
    fcntl_setfl(&stdout, fcntl_getfl(&stdout)? | OFlags::NONBLOCK)?;
    fcntl_setfl(&stderr, fcntl_getfl(&stderr)? | OFlags::NONBLOCK)?;

    let mut output = Vec::new();
    let mut error = Vec::new();
    let mut stdout_closed = false;
    let mut stderr_closed = false;
    let status = loop {
        crate::deadline::ensure_before(deadline)?;
        stdout_closed |= drain(&mut stdout, &mut output)?;
        stderr_closed |= drain(&mut stderr, &mut error)?;
        let status = child.try_wait()?;
        if stdout_closed && stderr_closed && status.is_some() {
            break status.ok_or_else(|| io::Error::other("missing command status"))?;
        }
        thread::sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
    };
    job.reaped();
    command_result(program, status, output, &error)
}

fn command_result(
    program: Program,
    status: ExitStatus,
    output: Vec<u8>,
    error: &[u8],
) -> io::Result<Vec<u8>> {
    if status.success() {
        return Ok(output);
    }
    let details: String = String::from_utf8_lossy(error).chars().take(256).collect();
    Err(io::Error::other(format!(
        "{program:?} failed: {}",
        details.escape_debug()
    )))
}

fn drain(input: &mut impl Read, output: &mut Vec<u8>) -> io::Result<bool> {
    let mut bytes = [0; 4096];
    match input.read(&mut bytes) {
        Ok(0) => Ok(true),
        Ok(count) => {
            let next = output
                .len()
                .checked_add(count)
                .filter(|length| *length <= OUTPUT_LIMIT)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "command output too large")
                })?;
            output.reserve(next - output.len());
            output.extend_from_slice(
                bytes
                    .get(..count)
                    .ok_or_else(|| io::Error::other("invalid command read length"))?,
            );
            Ok(false)
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

struct Job(Option<Child>);

impl Job {
    const fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn child(&mut self) -> io::Result<&mut Child> {
        self.0
            .as_mut()
            .ok_or_else(|| io::Error::other("command already reaped"))
    }

    fn reaped(&mut self) {
        self.0.take();
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(test)]
#[path = "../../tests/arp_lab/command.rs"]
mod tests;
