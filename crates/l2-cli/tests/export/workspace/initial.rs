//! A failed attempt before the first commit leaves the job name reusable

use super::Workspace;
use crate::arguments::{Command, parse_from};
use std::{error::Error, fs};

#[test]
fn no_public_job_until_source_is_pinned() -> Result<(), Box<dyn Error>> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("job");
    let capture = temp.path().join("capture.pcap");
    fs::write(&capture, b"source identity")?;
    let Command::Export(mut options) = parse_from(["l2solver", "extract", "capture.pcap"])? else {
        return Err("expected extraction".into());
    };
    options.capture = capture;
    options.output = Some(temp.path().join("result"));
    options.workspace = Some(root.clone());
    let first = Workspace::prepare(&mut options)?.ok_or("missing workspace")?;
    assert!(!root.try_exists()?, "uninitialized workspace was visible");
    drop(first);
    // A stop before the first source digest cannot leave a job with no plan
    let retry = Workspace::prepare(&mut options)?.ok_or("could not retry preflight")?;
    assert!(!root.try_exists()?);
    let mut diagnostic = Vec::new();
    crate::recovery_job::write_interruption(
        &mut diagnostic,
        &options.recovery,
        true,
        Some(&retry),
    )?;
    let message = String::from_utf8(diagnostic)?;
    assert!(!message.contains("--resume") && !message.contains("shared cache"));
    let job = l2_workbench::job::Job::new("workspace init");
    let identity = crate::export::session::identity(&options, &job)?;
    retry.begin(&options, &identity)?;
    let mut diagnostic = Vec::new();
    crate::recovery_job::write_interruption(
        &mut diagnostic,
        &options.recovery,
        true,
        Some(&retry),
    )?;
    let message = String::from_utf8(diagnostic)?;
    assert!(message.contains("l2solver extract --resume"));
    assert!(message.contains(root.to_str().ok_or("workspace path")?));
    Ok(())
}
