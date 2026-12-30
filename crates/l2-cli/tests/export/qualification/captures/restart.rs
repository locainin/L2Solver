//! Kill the CLI after durable progress, then require a byte-identical clean replay

use super::{TestResult, root};
use rusqlite::{Connection, OpenFlags};
use std::{
    path::Path,
    process::{Child, Command},
    time::{Duration, Instant},
};

fn reached_page(path: &Path, child: &mut Child, threshold: u64) -> TestResult {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(180) {
        if let Some(exit) = child.try_wait()? {
            return Err(format!("collection exited before requested interruption ({exit})").into());
        }
        if let Ok(db) = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY) {
            // A busy writer should not have to wait for this observer
            db.busy_timeout(Duration::ZERO)?;
            if db
                .query_row("SELECT count(*) FROM commits", [], |r| r.get::<_, u64>(0))
                .is_ok_and(|pages| pages >= threshold)
            {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err("no collection checkpoint before deadline".into())
}

#[test]
#[ignore = "requires Crosscurrent and Linux process control"]
fn kill_during_flow_and_database_work() -> TestResult {
    use std::os::unix::process::ExitStatusExt;
    let capture = root()?.join("crosscurrent.pcap");
    let temp = tempfile::tempdir()?;
    let output = temp.path().join("output");
    let job = temp.path().join("job");
    let database = job.join("collections.sqlite");
    let command = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_l2solver"));
        cmd.args(["workbench", "recover-collections"])
            .arg(&capture)
            .arg("-o")
            .arg(&output);
        cmd
    };
    // At 4,007 flows this input has 32 flow pages, four transfer pages,
    // several group pages and sixteen independent databases
    for (flag, threshold) in [("--workspace", 4), ("--resume", 50)] {
        let mut child = command().arg(flag).arg(&job).spawn()?;
        let observed = reached_page(&database, &mut child, threshold);
        let killed = child.kill();
        let exit = child.wait()?;
        observed?;
        killed?;
        assert_eq!(exit.signal(), Some(nix::libc::SIGKILL));
        assert!(!output.exists());
    }
    let result = command().arg("--resume").arg(&job).output()?;
    assert_eq!(result.status.code(), Some(3), "{result:?}");
    let verified = command().arg("--verify").output()?;
    assert_eq!(result.status, verified.status, "{verified:?}");
    let mut expected: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    expected
        .as_object_mut()
        .ok_or("report")?
        .insert("verified".into(), true.into());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&verified.stdout)?,
        expected
    );
    Ok(())
}

#[test]
fn collection_interrupt_cleans_index_and_keeps_journal() -> TestResult {
    use crate::export::support::{BODY, capture_with_http_flows};
    use nix::{
        sys::signal::{Signal, kill},
        unistd::Pid,
    };
    use std::{fs, process::Stdio};
    let dir = tempfile::tempdir()?;
    let capture = dir.path().join("input.pcap");
    let output = dir.path().join("out");
    let workspace = dir.path().join("job");
    let database = workspace.join("collections.sqlite");
    let flows: Vec<_> = (40_000..41_024).map(|port| (port, BODY)).collect();
    fs::write(&capture, capture_with_http_flows(&flows)?)?;
    let command = |flag: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_l2solver"));
        cmd.args(["workbench", "recover-collections"])
            .arg(&capture)
            .arg("-o")
            .arg(&output)
            .arg(flag)
            .arg(&workspace)
            .stderr(Stdio::piped());
        cmd
    };
    let attempt = workspace.join(".collection-attempt");
    // Wait until a full private capture copy exists and a flow page has committed
    for (flag, signal) in [
        ("--workspace", Signal::SIGINT),
        ("--resume", Signal::SIGKILL),
    ] {
        let threshold =
            if database.exists() {
                // The first signal may have arrived several pages past the observation
                Connection::open_with_flags(&database, OpenFlags::SQLITE_OPEN_READ_ONLY)?
                    .query_row("SELECT count(*)+1 FROM commits", [], |row| row.get(0))?
            } else {
                2
            };
        let mut child = command(flag).spawn()?;
        if let Err(error) = reached_page(&database, &mut child, threshold) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        let sent = kill(Pid::from_raw(i32::try_from(child.id())?), signal);
        let result = child.wait_with_output()?;
        sent?;
        let diagnostic = String::from_utf8(result.stderr)?;
        assert!(
            diagnostic.contains("--resume")
                && diagnostic.contains(workspace.to_str().ok_or("job path")?),
            "{diagnostic}"
        );
        if signal == Signal::SIGINT {
            assert_eq!(result.status.code(), Some(130), "{diagnostic}");
            assert!(!attempt.exists());
        } else {
            assert!(attempt.is_dir());
        }
        assert!(!output.exists());
    }
    let inspection = command("--resume").arg("--inspect-scratch").output()?;
    assert!(inspection.status.success(), "{inspection:?}");
    let inventory: serde_json::Value = serde_json::from_slice(&inspection.stdout)?;
    assert!(
        inventory
            .get("bytes")
            .and_then(serde_json::Value::as_u64)
            .ok_or("inventory")?
            > fs::metadata(&capture)?.len()
    );
    let resumed = command("--resume").output()?;
    assert!(matches!(resumed.status.code(), Some(0 | 3)), "{resumed:?}");
    assert!(output.join("report.json").is_file());
    assert!(database.is_file());
    assert!(!attempt.exists());
    assert_eq!(fs::read_dir(dir.path())?.count(), 3);
    Ok(())
}
