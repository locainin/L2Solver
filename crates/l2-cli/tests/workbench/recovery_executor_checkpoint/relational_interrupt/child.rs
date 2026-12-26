//! Coordinate the two child processes at the committed checkpoint

use super::{AGGREGATE_MEMORY, CHILD_INTERRUPT, CHILD_ROOT, CHILD_TEST, Interruption, TestResult};
use serde_json::Value;
use std::{
    fs,
    os::unix::process::ExitStatusExt,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

pub(super) fn run_interrupted_child(root: &Path, interruption: Interruption) -> TestResult<u64> {
    let log = fs::File::create(root.join("child.log"))?;
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.args(["--exact", CHILD_TEST, "--ignored", "--nocapture"])
        .env(CHILD_ROOT, root)
        .env_remove(CHILD_INTERRUPT)
        .stdout(Stdio::from(log.try_clone()?))
        .stderr(Stdio::from(log));
    if interruption == Interruption::Interrupt {
        cmd.env(CHILD_INTERRUPT, "1");
    }
    let mut child = OwnedChild(cmd.spawn()?);
    let ready = root.join("ready");
    let deadline = Instant::now() + Duration::from_mins(3);
    while !ready.exists() && Instant::now() < deadline {
        if child.0.try_wait()?.is_some() {
            return Err(format!(
                "child exited early: {}",
                fs::read_to_string(root.join("child.log"))?
            )
            .into());
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        ready.exists(),
        "no populated relational checkpoint committed"
    );
    let marker: Value = serde_json::from_slice(&fs::read(&ready)?)?;
    let f = |k: &str| {
        marker
            .get(k)
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("missing {k}"))
    };
    let committed = f("candidates_examined")?;
    assert!(committed > 0 && f("work_candidates_examined")? >= committed && f("work_bytes")? > 0);
    let hb = f("history_storage_bytes")?;
    assert!(hb <= f("history_ceiling_bytes")? && (f("history_entries")? == 0 || hb > 0));
    assert!(f("cached_plans")? > 0 && (1..=AGGREGATE_MEMORY).contains(&f("aggregate_peak_bytes")?));
    interrupt_child(&mut child, interruption, root)?;
    Ok(committed)
}

fn interrupt_child(child: &mut OwnedChild, interruption: Interruption, root: &Path) -> TestResult {
    match interruption {
        Interruption::Kill => {
            child.0.kill()?;
            assert_eq!(child.0.wait()?.signal(), Some(libc::SIGKILL));
        }
        Interruption::Interrupt => {
            let pid = i32::try_from(child.0.id())?;
            nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid),
                nix::sys::signal::Signal::SIGINT,
            )?;
            let deadline = Instant::now() + Duration::from_secs(30);
            let status = loop {
                if let Some(s) = child.0.try_wait()? {
                    break s;
                }
                if Instant::now() >= deadline {
                    return Err("child did not stop after SIGINT".into());
                }
                thread::sleep(Duration::from_millis(20));
            };
            assert!(
                status.success(),
                "child did not cancel: {}",
                fs::read_to_string(root.join("child.log"))?
            );
        }
    }
    Ok(())
}
