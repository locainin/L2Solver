//! Linux sandbox output-export bootstrap handshake and completion control stream

use super::POLL_SLEEP;
use super::group::observe_exit;
use super::streaming::StreamingMonitor;
use super::types::{
    ProcessError, ScopeSession, StreamingPolicy, check_budget, containment_other, invalid_control,
};
use l2_workbench::job::Job;
use std::{
    io::{self, Read, Write},
    path::PathBuf,
    process::{Child, ChildStdout, ExitStatus},
    thread,
    time::Instant,
};

#[cfg_attr(
    not(target_env = "uclibc"),
    expect(
        clippy::needless_pass_by_ref_mut,
        reason = "uClibc uses Child::try_wait to observe the child"
    )
)]
pub(super) fn poll_output_control(
    control: Option<&mut OutputControl<ChildStdout>>,
    child: &mut Child,
    policy: StreamingPolicy<'_>,
    scope: &mut ScopeSession<'_>,
    monitor: &mut StreamingMonitor,
) -> Result<(), ProcessError> {
    use std::os::unix::process::ExitStatusExt;

    let Some(control) = control else {
        return Ok(());
    };
    match control.poll(policy.deadline, policy.job) {
        Ok(Some(status)) => {
            scope.finish_output(child.id(), policy.deadline, policy.job)?;
            monitor.status = Some(ExitStatus::from_raw(i32::from(status) << 8));
        }
        Ok(None) => {
            if !control.complete && observe_exit(child).map_err(ProcessError::Read)?.is_some() {
                scope.sample_usage();
                return Err(invalid_control(
                    "sandbox supervisor exited before completion",
                ));
            }
        }
        Err(error) => {
            scope.sample_usage();
            return Err(error);
        }
    }
    Ok(())
}

pub(super) struct OutputControl<R> {
    reader: R,
    line: Vec<u8>,
    bytes: usize,
    reported_exit: Option<u8>,
    complete: bool,
}

impl<R: Read> OutputControl<R> {
    pub(super) const fn new(reader: R) -> Self {
        Self {
            reader,
            line: Vec::new(),
            bytes: 0,
            reported_exit: None,
            complete: false,
        }
    }

    pub(super) fn poll(
        &mut self,
        deadline: Instant,
        job: Option<&Job>,
    ) -> Result<Option<u8>, ProcessError> {
        const MAX_CONTROL_BYTES: usize = 4096;
        if self.complete {
            return Ok(None);
        }
        loop {
            check_budget(deadline, job)?;
            match read_nonblocking_byte(&mut self.reader)? {
                NonblockingByte::WouldBlock => return Ok(None),
                NonblockingByte::Eof => {
                    return Err(invalid_control("sandbox control ended before completion"));
                }
                NonblockingByte::Byte(byte) => {
                    self.bytes += 1;
                    if self.bytes > MAX_CONTROL_BYTES {
                        return Err(invalid_control("sandbox control exceeded its byte limit"));
                    }
                    if byte == b'\n' {
                        if let Some(status) = self.finish_line()? {
                            self.complete = true;
                            return Ok(Some(status));
                        }
                    } else {
                        self.line.push(byte);
                    }
                }
            }
        }
    }

    fn finish_line(&mut self) -> Result<Option<u8>, ProcessError> {
        let line = std::mem::take(&mut self.line);
        if line.starts_with(b"{") {
            let value: serde_json::Value = serde_json::from_slice(&line)
                .map_err(|_| invalid_control("invalid sandbox exit status"))?;
            let status = value
                .as_object()
                .filter(|object| object.len() == 1)
                .and_then(|object| object.get("exit-code"))
                .and_then(serde_json::Value::as_u64)
                .and_then(|status| u8::try_from(status).ok())
                .ok_or_else(|| invalid_control("invalid sandbox exit status"))?;
            if self.reported_exit.replace(status).is_some() {
                return Err(invalid_control("duplicate sandbox exit status"));
            }
            return Ok(None);
        }
        let text = line
            .strip_prefix(b"L2_EXPORT_DONE:")
            .and_then(|value| std::str::from_utf8(value).ok())
            .ok_or_else(|| invalid_control("invalid sandbox completion signal"))?;
        let status = text
            .parse::<u8>()
            .map_err(|_| invalid_control("invalid sandbox completion status"))?;
        if text != status.to_string() || self.reported_exit.is_some_and(|exit| exit != status) {
            return Err(invalid_control("sandbox completion status disagrees"));
        }
        Ok(Some(status))
    }
}

pub(super) fn bootstrap_output(
    child: &mut Child,
    storage: &mut Option<super::super::output_storage::OutputStorage>,
    scope: &ScopeSession<'_>,
    deadline: Instant,
    job: Option<&Job>,
) -> Result<(PathBuf, OutputControl<ChildStdout>), ProcessError> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| containment_other("sandbox status pipe unavailable"))?;
    let flags = fcntl_getfl(&stdout).map_err(|error| ProcessError::Containment(error.into()))?;
    fcntl_setfl(&stdout, flags | OFlags::NONBLOCK)
        .map_err(|error| ProcessError::Containment(error.into()))?;
    let status = read_bootstrap_line(&mut stdout, deadline, job)?;
    let status: serde_json::Value = serde_json::from_slice(&status).map_err(|error| {
        ProcessError::Containment(io::Error::new(io::ErrorKind::InvalidData, error))
    })?;
    let pid = status
        .get("child-pid")
        .and_then(serde_json::Value::as_u64)
        .and_then(|pid| u32::try_from(pid).ok())
        .filter(|&pid| pid > 0)
        .ok_or_else(|| invalid_control("invalid sandbox child PID"))?;
    let mount_namespace = status
        .get("mnt-namespace")
        .and_then(serde_json::Value::as_u64)
        .filter(|&namespace| namespace > 0)
        .ok_or_else(|| invalid_control("invalid sandbox mount namespace"))?;
    let sandbox = super::super::output_storage::SandboxProcess::pin(pid, mount_namespace)
        .map_err(ProcessError::Containment)?;
    if read_bootstrap_line(&mut stdout, deadline, job)? != b"L2_EXPORT_READY\n" {
        return Err(invalid_control("invalid sandbox readiness signal"));
    }
    // Only the trusted monitor and blocked bootstrap can write before release
    match stdout.read(&mut [0_u8; 1]) {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
        Err(error) => return Err(ProcessError::Containment(error)),
        Ok(_) => return Err(invalid_control("unexpected sandbox status data")),
    }
    check_budget(deadline, job)?;
    scope.verify_member(sandbox.directory())?;
    let output = sandbox.output().map_err(ProcessError::Containment)?;
    let root = output.path().map_err(ProcessError::Containment)?;
    *storage = Some(output);
    check_budget(deadline, job)?;
    let input = child
        .stdin
        .as_mut()
        .ok_or_else(|| containment_other("sandbox bootstrap input unavailable"))?;
    input
        .write_all(b"L2_EXPORT_GO\n")
        .map_err(ProcessError::Containment)?;
    Ok((root, OutputControl::new(stdout)))
}

enum NonblockingByte {
    Byte(u8),
    WouldBlock,
    Eof,
}

fn read_nonblocking_byte(reader: &mut impl Read) -> Result<NonblockingByte, ProcessError> {
    let mut byte = [0_u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => return Ok(NonblockingByte::Eof),
            Ok(_) => return Ok(NonblockingByte::Byte(byte[0])),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                return Ok(NonblockingByte::WouldBlock);
            }
            Err(error) => return Err(ProcessError::Containment(error)),
        }
    }
}

pub(super) fn read_bootstrap_line(
    reader: &mut impl Read,
    deadline: Instant,
    job: Option<&Job>,
) -> Result<Vec<u8>, ProcessError> {
    const MAX_STATUS_LINE: usize = 4096;
    let mut line = Vec::new();
    loop {
        check_budget(deadline, job)?;
        match read_nonblocking_byte(reader)? {
            NonblockingByte::Eof => {
                return Err(ProcessError::Containment(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "sandbox bootstrap ended early",
                )));
            }
            NonblockingByte::WouldBlock => thread::sleep(POLL_SLEEP),
            NonblockingByte::Byte(byte) => {
                line.push(byte);
                if byte == b'\n' {
                    return Ok(line);
                }
                if line.len() >= MAX_STATUS_LINE {
                    return Err(invalid_control("sandbox status line is too long"));
                }
            }
        }
    }
}
