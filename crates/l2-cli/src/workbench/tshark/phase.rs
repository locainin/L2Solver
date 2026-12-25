use super::{preparation::PreparedCapture, process};
use l2_workbench::job::{Job, JobError};
use std::{error::Error, ffi::OsString, process::ExitStatus, time::Instant};

pub(super) fn run_phase(
    prepared: &PreparedCapture,
    arguments: &[OsString],
    stdout_maximum: usize,
) -> Result<process::Output, Box<dyn Error>> {
    run_phase_with_job(prepared, arguments, stdout_maximum, None)
}

pub(super) fn run_phase_with_job(
    prepared: &PreparedCapture,
    arguments: &[OsString],
    stdout_maximum: usize,
    job: Option<&Job>,
) -> Result<process::Output, Box<dyn Error>> {
    if let Some(job) = job {
        job.check_cancelled()?;
    }
    let remaining = prepared.deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(process::ProcessError::TimedOut.into());
    }
    let mut launch = prepared
        .sandbox
        .command(arguments, &prepared.environment, None)?;
    match process::run_launch(
        &mut launch,
        remaining,
        stdout_maximum,
        prepared.diagnostic_maximum,
        job,
    ) {
        Ok(output) => Ok(output),
        Err(process::ProcessError::Cancelled) => Err(JobError::Cancelled.into()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn require_success(
    phase: &str,
    status: ExitStatus,
    stderr: &[u8],
) -> Result<(), Box<dyn Error>> {
    if status.success() {
        return Ok(());
    }
    let diagnostics = String::from_utf8_lossy(stderr);
    Err(format!(
        "TShark {phase} failed with {status}: {}",
        diagnostics.trim()
    )
    .into())
}

#[cfg(test)]
mod regression_tests {
    use super::*;

    #[test]
    fn cancelled_job_returns_typed_job_error() {
        let job = Job::new("phase-cancel");
        job.request_cancel();
        let error = job.check_cancelled().err();
        assert_eq!(error, Some(JobError::Cancelled));
    }
}
