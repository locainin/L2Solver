use sha2::{Digest, Sha256};
use std::{
    error::Error,
    fs,
    io::{Read, Write},
    net::Shutdown,
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;
const SAMPLE: &[u8] = br#"{"schema_version":1,"tool_version":"test","analysis_complete":true,"quality":{"frames":10},"interfaces":[],"findings":[],"coverage":[],"evidence":[]}"#;

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    cmd.current_dir(dir).arg("reports");
    cmd
}

fn client(dir: &Path) -> Command {
    let mut cmd = cli(dir);
    cmd.args(["--socket", "service"]);
    cmd
}

fn start(dir: &Path, clients: &str, duration: &str) -> Result<std::process::Child> {
    configured(dir, clients, duration, &[])
}

fn configured(
    dir: &Path,
    clients: &str,
    duration: &str,
    flags: &[&str],
) -> Result<std::process::Child> {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    fs::write(dir.join("one"), SAMPLE)?;
    fs::write(dir.join("two"), [SAMPLE, b" "].concat())?;
    let mut child = client(dir)
        .args([
            "serve",
            "--report",
            "one",
            "--report",
            "two",
            "--max-clients",
            clients,
            "--duration",
            duration,
        ])
        .args(flags)
        .stderr(Stdio::piped())
        .spawn()?;
    let start = Instant::now();
    while !dir.join("service").exists() {
        if child.try_wait()?.is_some() || start.elapsed() > Duration::from_secs(4) {
            return Err("registry did not start".into());
        }
        thread::sleep(Duration::from_millis(10));
    }
    Ok(child)
}

#[test]
fn registry_pins_bytes_and_audits_requests() -> Result {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let child = start(dir, "6", "8")?;
    fs::remove_file(dir.join("one"))?;
    let stalled = UnixStream::connect(dir.join("service"))?;
    let start = Instant::now();
    for (command, expected) in [
        ("health", "ok"),
        ("capabilities", "download"),
        ("list", "wired"),
    ] {
        let response = client(dir).arg(command).output()?;
        assert!(response.status.success(), "{response:?}");
        let json: serde_json::Value = serde_json::from_slice(&response.stdout)?;
        assert!(json.to_string().contains(expected));
        assert_eq!(json.get("version"), Some(&1.into()));
    }
    assert!(start.elapsed() < Duration::from_secs(2));
    drop(stalled);
    let id = l2_core::hex::encode_hex(&Sha256::digest(SAMPLE));
    let mut download = client(dir);
    download.args(["download", &id, "saved"]);
    assert!(download.output()?.status.success());
    assert_eq!(fs::read(dir.join("saved"))?, SAMPLE);
    let mut invalid = UnixStream::connect(dir.join("service"))?;
    invalid.write_all(b"L2REPORT/2 GET ../private\n")?;
    invalid.shutdown(Shutdown::Write)?;
    let mut bytes = Vec::new();
    invalid.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"");
    let output = child.wait_with_output()?;
    assert!(output.status.success());
    let log = String::from_utf8(output.stderr)?;
    assert_eq!(log.lines().count(), 6);
    assert!(log.contains("rejected") && log.contains(&id) && !log.contains("private"));
    assert!(!dir.join("service").exists());
    Ok(())
}

#[test]
fn shell_browses_snapshots_without_running_commands() -> Result {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let service = start(dir, "2", "6")?;
    let id = l2_core::hex::encode_hex(&Sha256::digest(SAMPLE));
    let other = l2_core::hex::encode_hex(&Sha256::digest([SAMPLE, b" "].concat()));
    let mut shell = client(dir)
        .arg("shell")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    writeln!(
        shell.stdin.take().ok_or("missing pipe")?,
        "help\ncomplete su\nlist\nsummary {id}\nquality {id}\ncompare {id} {other}\ndownload {id} copy\ntouch surprise\nhistory\nquit"
    )?;
    let response = shell.wait_with_output()?;
    let text = String::from_utf8(response.stdout)?;
    assert!(response.status.success(), "{text}");
    for field in [
        "summary",
        "analysis_complete",
        "frames",
        "same_digest",
        "unknown",
        "complete su",
    ] {
        assert!(text.contains(field), "{text}");
    }
    assert!(!dir.join("surprise").exists());
    assert_eq!(fs::read(dir.join("copy"))?, SAMPLE);
    assert!(service.wait_with_output()?.status.success());
    Ok(())
}

#[test]
fn rejects_substitution_and_existing_destinations() -> Result {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let id = l2_core::hex::encode_hex(&Sha256::digest(SAMPLE));
    let (server, _shutdown) = fake_service(dir, vec![Some(b"{}".to_vec()), Some(SAMPLE.to_vec())])?;
    let mut download = client(dir);
    download.args(["download", &id, "saved"]);
    assert!(!download.output()?.status.success());
    assert!(!dir.join("saved").exists());
    fs::write(dir.join("saved"), "keep")?;
    assert!(!download.output()?.status.success());
    assert_eq!(fs::read(dir.join("saved"))?, b"keep");
    server.join().map_err(|_| "server failed")??;
    Ok(())
}

#[test]
fn idle_service_expires() -> Result {
    let temp = tempfile::tempdir()?;
    let child = start(temp.path(), "4", "1")?;
    assert!(child.wait_with_output()?.status.success());
    assert!(!temp.path().join("service").exists());
    Ok(())
}

#[test]
fn receive_and_verify_require_the_expected_digest() -> Result {
    let dir = tempfile::tempdir()?;
    let id = l2_core::hex::encode_hex(&Sha256::digest(SAMPLE));
    let mut receiver = cli(dir.path())
        .args(["receive", &id, "copy"])
        .stdin(Stdio::piped())
        .spawn()?;
    receiver
        .stdin
        .take()
        .ok_or("missing pipe")?
        .write_all(SAMPLE)?;
    assert!(receiver.wait()?.success());
    let mut verify = cli(dir.path());
    verify.args(["verify", &id, "copy"]);
    assert!(verify.output()?.status.success());
    fs::write(dir.path().join("copy"), [SAMPLE, b" "].concat())?;
    assert!(!verify.output()?.status.success());
    Ok(())
}

#[test]
fn publication_rejects_duplicates_and_invalid_limits() -> Result {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    fs::write(dir.join("one"), SAMPLE)?;
    for extra in [
        ["--report", "one"],
        ["--duration", "0"],
        ["--max-clients", "129"],
        ["--max-requests-per-pid", "0"],
        ["--timeout-ms", "2001"],
        ["--expires-unix", "1"],
    ] {
        let output = client(dir)
            .args(["serve", "--report", "one"])
            .args(extra)
            .output()?;
        assert!(!output.status.success());
        assert!(!dir.join("service").exists());
    }
    Ok(())
}

#[test]
fn invalid_ids_cannot_change_the_wire_request() -> Result {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let service = start(dir, "1", "4")?;
    for id in ["../one", "a\nL2REPORT/1 LIST", &"0".repeat(64)] {
        let output = client(dir).args(["download", id, "copy"]).output()?;
        assert!(!output.status.success());
        assert!(!dir.join("copy").exists());
    }
    let log = service.wait_with_output()?;
    assert!(log.status.success());
    assert_eq!(
        String::from_utf8(log.stderr)?.matches("rejected").count(),
        1
    );
    Ok(())
}

fn fake_service(
    dir: &Path,
    replies: Vec<Option<Vec<u8>>>,
) -> Result<(
    thread::JoinHandle<std::io::Result<()>>,
    std::sync::mpsc::Sender<()>,
)> {
    let listener = UnixListener::bind(dir.join("service"))?;
    let (shutdown_tx, shutdown_rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || -> std::io::Result<()> {
        listener.set_nonblocking(true)?;
        for reply in replies {
            let start = Instant::now();
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && start.elapsed() < Duration::from_secs(4) =>
                    {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => return Err(e),
                }
            };
            stream.set_read_timeout(Some(Duration::from_secs(4)))?;
            let mut request = String::new();
            stream.read_to_string(&mut request)?;
            if let Some(bytes) = reply {
                stream.write_all(&bytes)?;
            } else {
                // Hold the connection open until the client times out or the test finishes
                let _ = shutdown_rx.recv_timeout(Duration::from_secs(3));
            }
        }
        Ok(())
    });
    Ok((handle, shutdown_tx))
}

#[test]
fn client_limits_untrusted_responses() -> Result {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let (server, shutdown) = fake_service(
        dir,
        vec![
            Some(vec![b' '; 4097]),
            Some(br#"{"version":2,"status":"ok"}"#.to_vec()),
            None,
        ],
    )?;
    for reason in ["oversized", "unexpected", "timed out"] {
        let output = client(dir).arg("health").output()?;
        assert!(!output.status.success());
        assert_eq!(output.stdout, b"");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(reason),
            "{output:?}"
        );
    }
    let _ = shutdown.send(());
    server.join().map_err(|_| "server failed")??;
    Ok(())
}

#[test]
fn access_controls_discovery_and_direct_download() -> Result {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let id = l2_core::hex::encode_hex(&Sha256::digest(SAMPLE));
    for access in ["health", "metadata"] {
        let service = configured(dir, "4", "5", &["--access", access])?;
        assert!(client(dir).arg("health").output()?.status.success());
        let caps = client(dir).arg("capabilities").output()?;
        assert!(caps.status.success(), "{caps:?}");
        let value: serde_json::Value = serde_json::from_slice(&caps.stdout)?;
        let operations = value
            .get("operations")
            .and_then(serde_json::Value::as_array)
            .ok_or("operations")?;
        assert_eq!(operations.contains(&"list".into()), access == "metadata");
        assert!(!operations.contains(&"download".into()));
        assert_eq!(
            client(dir).arg("list").output()?.status.success(),
            access == "metadata"
        );
        assert!(
            !client(dir)
                .args(["download", &id, "copy"])
                .output()?
                .status
                .success()
        );
        assert!(!dir.join("copy").exists());
        let log = String::from_utf8(service.wait_with_output()?.stderr)?;
        assert!(!log.contains(&id));
        let records = log
            .lines()
            .map(serde_json::from_str::<serde_json::Value>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        assert_eq!(records.len(), 4);
        assert!(records.iter().any(|r| r["operation"] == "download"
            && r["result"] == "denied"
            && r["pid"].is_number()));
    }
    Ok(())
}

#[test]
fn stalled_request_spends_peer_budget() -> Result {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let service = configured(
        dir,
        "3",
        "6",
        &["--max-requests-per-pid", "1", "--timeout-ms", "100"],
    )?;
    let start = Instant::now();
    let mut bytes = Vec::new();
    UnixStream::connect(dir.join("service"))?.read_to_end(&mut bytes)?;
    assert!(start.elapsed() < Duration::from_secs(2));
    // Exhausted peers are closed before they can occupy another read deadline
    UnixStream::connect(dir.join("service"))?.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"");
    assert!(client(dir).arg("health").output()?.status.success());
    let log = String::from_utf8(service.wait_with_output()?.stderr)?;
    assert!(log.contains("timeout") && log.contains("limited"), "{log}");
    Ok(())
}

#[test]
fn shell_json_frames_commands_and_errors() -> Result {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let service = start(dir, "2", "5")?;
    let mut shell = client(dir)
        .args(["shell", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    writeln!(
        shell.stdin.take().ok_or("stdin")?,
        "complete su\nlist\ntouch private\nhealth\nhistory\nquit"
    )?;
    let response = shell.wait_with_output()?;
    assert!(response.status.success());
    let text = String::from_utf8(response.stdout)?;
    let rows = text
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let [complete, list, error, health, _, quit] = rows.as_slice() else {
        return Err(text.into());
    };
    assert_eq!(complete["data"], serde_json::json!(["summary"]));
    assert!(
        list.pointer("/data/reports")
            .is_some_and(serde_json::Value::is_array)
    );
    assert_eq!(error["ok"], false);
    assert_eq!(health.pointer("/data/status"), Some(&"ok".into()));
    assert_eq!(quit["command"], "quit");
    assert!(!text.contains("private") && !dir.join("private").exists());
    assert!(service.wait_with_output()?.status.success());
    Ok(())
}

#[test]
fn absolute_expiry_caps_manifest_and_stalled_connection() -> Result {
    use std::time::{SystemTime, UNIX_EPOCH};
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let expiry = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 2;
    let service = configured(dir, "3", "8", &["--expires-unix", &expiry.to_string()])?;
    let list = client(dir).arg("list").output()?;
    let manifest: serde_json::Value = serde_json::from_slice(&list.stdout)?;
    assert_eq!(manifest.get("expires_unix"), Some(&expiry.into()));
    let stalled = UnixStream::connect(dir.join("service"))?;
    assert!(service.wait_with_output()?.status.success());
    assert!(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() <= expiry + 1);
    drop(stalled);
    Ok(())
}

#[test]
fn full_unix_backlog_recovers_when_drained() -> Result {
    use rustix::net::{
        AddressFamily, SocketAddrUnix, SocketFlags, SocketType, bind, connect, listen, socket_with,
    };
    use std::os::unix::net::UnixListener;

    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let sock = dir.join("service");
    let address = SocketAddrUnix::new(&sock)?;
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    bind(&fd, &address)?;
    listen(&fd, 1)?;
    let listener = UnixListener::from(fd);

    // Saturate the tiny listen queue using nonblocking sockets so setup cannot stall
    let mut held = Vec::new();
    for _ in 0..64 {
        let probe = socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )?;
        match connect(&probe, &address) {
            Ok(()) => held.push(probe),
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INPROGRESS) => break,
            Err(error) => return Err(error.into()),
        }
    }

    // Drain the backlog after 100 ms and serve one valid HEALTH reply
    let responder = thread::spawn(move || -> std::io::Result<()> {
        thread::sleep(Duration::from_millis(100));
        drop(held);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(2) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_read_timeout(Some(Duration::from_millis(200)))?;
                    let mut req = String::new();
                    if stream.read_to_string(&mut req).is_ok() && req == "L2REPORT/1 HEALTH\n" {
                        stream.write_all(br#"{"version":1,"status":"ok"}"#)?;
                        return Ok(());
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => return Err(error),
            }
        }
        Err(std::io::ErrorKind::TimedOut.into())
    });

    let output = client(dir).arg("health").output()?;
    assert!(output.status.success(), "{output:?}");
    responder.join().map_err(|_| "responder panicked")??;
    Ok(())
}
