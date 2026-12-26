//! Check that the live correlation fixture cannot capture without a private scope

use super::support::TestResult;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const CHILD_MODE: &str = "L2_TEST_ENDPOINT_NAMESPACE_CHILD";
const PARENT_FDS: &str = "L2_TEST_ENDPOINT_PARENT_FDS";
const PARENT_UID: &str = "L2_TEST_ENDPOINT_PARENT_UID";

use crate::support::isolated_child;

fn fixture_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/endpoint/namespace.py")
}

pub fn run_in_private_namespace() -> TestResult<bool> {
    let fixture = fixture_path();
    if let Some(child) = std::env::var_os(CHILD_MODE) {
        // Inherited descriptors must prove the caller's actual namespace identities
        let missing =
            std::env::var_os(PARENT_FDS).is_none() || std::env::var_os(PARENT_UID).is_none();
        if child != "1" || missing {
            return Err("unproved private namespace: missing parent descriptors".into());
        }
        let out = Command::new("python3")
            .arg(&fixture)
            .arg("--verify")
            .output()
            .map_err(|e| format!("unproved private namespace: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(format!("unproved private namespace: {err}").into());
        }
        return Ok(true);
    }
    // The fixture owns and bounds the child before the parent reports success
    let out = Command::new("python3")
        .arg(fixture)
        .arg("--run")
        .arg(std::env::current_exe()?)
        .output()?;
    let passed = out
        .stdout
        .windows(24)
        .any(|w| w == b"capture_test_passed=true");
    if !out.status.success() || !passed {
        let (so, se) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        return Err(format!("isolated capture fixture failed: {so} {se}").into());
    }
    Ok(false)
}

fn setup_fake_capture() -> TestResult<(tempfile::TempDir, PathBuf)> {
    let dir = tempfile::tempdir()?;
    let dumpcap = dir.path().join("dumpcap");
    // Record any attempt to start capture without touching a network interface
    fs::write(
        &dumpcap,
        "#!/bin/sh\n: > \"$L2_TEST_CAPTURE_MARKER\"\nexit 99\n",
    )?;
    fs::set_permissions(&dumpcap, fs::Permissions::from_mode(0o700))?;
    let marker = dir.path().join("capture-started");
    Ok((dir, marker))
}

fn assert_rejected(out: &Output, marker: &Path) {
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "an unproved child was accepted");
    assert!(
        !marker.exists(),
        "capture started before scope verification"
    );
    assert!(
        err.contains("unproved private namespace"),
        "unexpected error: {err}"
    );
}

#[test]
fn child_rejects_unproved_and_current_namespace() -> TestResult {
    let (dir, marker) = setup_fake_capture()?;
    let out =
        isolated_child::exact_command("endpoint::artifacts::strace_correlate_io_captured_packets")?
            .env(CHILD_MODE, "1")
            .env_remove(PARENT_FDS)
            .env_remove(PARENT_UID)
            .env("L2_TEST_CAPTURE_MARKER", &marker)
            .env("PATH", dir.path())
            .output()?;
    assert_rejected(&out, &marker);

    let (dir, marker) = setup_fake_capture()?;
    let cur = std::env::var_os("PATH").unwrap_or_default();
    let path = std::env::join_paths(
        std::iter::once(dir.path().to_path_buf()).chain(std::env::split_paths(&cur)),
    )?;
    // Pass real descriptors for the current namespaces to test identity rejection
    let launcher = r"
import os, sys
fds = [os.open('/proc/self/ns/' + n, os.O_RDONLY) for n in ('user', 'mnt', 'net', 'pid')]
for fd in fds: os.set_inheritable(fd, True)
os.environ['L2_TEST_ENDPOINT_PARENT_FDS'] = ','.join(map(str, fds))
os.environ['L2_TEST_ENDPOINT_PARENT_UID'] = str(os.getuid())
os.execv(sys.argv[1], [sys.argv[1], '--exact', 'endpoint::artifacts::strace_correlate_io_captured_packets', '--nocapture'])
";
    let out = Command::new("python3")
        .args(["-c", launcher])
        .arg(std::env::current_exe()?)
        .env(CHILD_MODE, "1")
        .env("L2_TEST_CAPTURE_MARKER", &marker)
        .env("PATH", path)
        .output()?;
    assert_rejected(&out, &marker);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("user namespace did not change"),
        "wrong reason: {err}"
    );
    Ok(())
}

#[test]
fn timeout_kills_the_owned_process_group() -> TestResult {
    let dir = tempfile::tempdir()?;
    let check = r"
import importlib.util, os, signal, subprocess, sys, time
from pathlib import Path
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('endpoint_namespace', sys.argv[1])
fixture = importlib.util.module_from_spec(spec); spec.loader.exec_module(fixture)
marker = Path(sys.argv[2])
launcher = '''import os, subprocess, sys, time
c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
t = sys.argv[1] + '.tmp'
w = open(t, 'w'); w.write(str(c.pid)); w.close(); os.replace(t, sys.argv[1]); time.sleep(60)'''
p = subprocess.Popen([sys.executable, '-c', launcher, str(marker)], start_new_session=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(RuntimeError('cleanup test timed out')))
signal.alarm(8)
try:
    end = time.monotonic() + 4
    while not marker.exists() and time.monotonic() < end: time.sleep(0.01)
    if not marker.exists(): raise RuntimeError('child process did not start')
    child = int(marker.read_text())
    try: fixture.ns.wait_for_owned_process(p, 0.1)
    except subprocess.TimeoutExpired: pass
    else: raise RuntimeError('hung fixture did not time out')
    if p.poll() is None: raise RuntimeError('fixture leader survived timeout')
    end = time.monotonic() + 2
    while time.monotonic() < end:
        try:
            if Path(f'/proc/{child}/stat').read_text().split()[2] == 'Z': break
        except (FileNotFoundError, ProcessLookupError): break
        time.sleep(0.01)
    else: raise RuntimeError('fixture descendant survived timeout')
finally:
    signal.alarm(0)
    try: os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError: pass
    p.communicate(timeout=2)
";
    let out = Command::new("python3")
        .args(["-c", check])
        .arg(fixture_path())
        .arg(dir.path().join("child-pid"))
        .output()?;
    assert!(
        out.status.success(),
        "timeout cleanup failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}
