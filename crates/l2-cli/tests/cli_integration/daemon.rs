use crate::captures;
use std::{
    error::Error,
    fs,
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::PathBuf,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

struct Fixture {
    directory: tempfile::TempDir,
    report: PathBuf,
    socket: PathBuf,
}

impl Fixture {
    fn new() -> Result<Self> {
        let directory = tempfile::tempdir()?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        let capture = directory.path().join("input.pcap");
        fs::write(&capture, captures::LLDP)?;
        let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .arg("assess")
            .arg(capture)
            .args(["--format", "json"])
            .output()?;
        assert!(output.status.success());
        let report = directory.path().join("report.json");
        fs::write(&report, output.stdout)?;
        let socket = directory.path().join("report.sock");
        Ok(Self {
            directory,
            report,
            socket,
        })
    }

    fn command(&self, clients: u32, seconds: u32) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
        command
            .args(["daemon", "--socket"])
            .arg(&self.socket)
            .arg("--report")
            .arg(&self.report)
            .arg("--max-clients")
            .arg(clients.to_string())
            .arg("--duration")
            .arg(seconds.to_string());
        command
    }

    fn connect(&self, child: &mut Child) -> Result<UnixStream> {
        let start = Instant::now();
        loop {
            match UnixStream::connect(&self.socket) {
                Ok(stream) => {
                    stream.set_read_timeout(Some(Duration::from_secs(4)))?;
                    return Ok(stream);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                    ) && start.elapsed() < Duration::from_secs(4)
                        && child.try_wait()?.is_none() =>
                {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn reject(&self, clients: u32, seconds: u32) -> Result {
        assert!(!self.command(clients, seconds).output()?.status.success());
        Ok(())
    }
}

fn request(mut stream: UnixStream, bytes: &[u8]) -> Result<Vec<u8>> {
    stream.write_all(bytes)?;
    stream.shutdown(Shutdown::Write)?;
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply)?;
    Ok(reply)
}

#[test]
fn serves_only_the_startup_snapshot() -> Result {
    let fixture = Fixture::new()?;
    let original = fs::read(&fixture.report)?;
    let mut child = fixture.command(3, 5).spawn()?;
    let first = fixture.connect(&mut child)?;
    fs::write(&fixture.report, b"replacement")?;
    assert_eq!(request(first, b"GETX\n")?, b"");
    assert_eq!(request(fixture.connect(&mut child)?, b"GET\nX")?, b"");
    assert_eq!(request(fixture.connect(&mut child)?, b"GET\n")?, original);
    let start = Instant::now();
    assert!(child.wait()?.success());
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(!fixture.socket.exists());
    Ok(())
}

#[test]
fn deadline_ends_a_stalled_request_and_preserves_replacement() -> Result {
    let fixture = Fixture::new()?;
    let mut child = fixture.command(2, 1).spawn()?;
    let mut stream = fixture.connect(&mut child)?;
    stream.write_all(b"G")?;
    fs::remove_file(&fixture.socket)?;
    fs::write(&fixture.socket, b"keep")?;
    let start = Instant::now();
    assert!(child.wait()?.success());
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(fs::read(&fixture.socket)?, b"keep");
    Ok(())
}

#[test]
fn refuses_public_directory_collisions_and_zero_limits() -> Result {
    let fixture = Fixture::new()?;
    fixture.reject(0, 1)?;
    fixture.reject(1, 0)?;
    fs::write(&fixture.socket, b"keep")?;
    fixture.reject(1, 1)?;
    assert_eq!(fs::read(&fixture.socket)?, b"keep");
    fs::remove_file(&fixture.socket)?;
    fs::set_permissions(fixture.directory.path(), fs::Permissions::from_mode(0o750))?;
    fixture.reject(1, 1)?;
    assert!(!fixture.socket.exists());
    Ok(())
}

#[test]
fn rejects_invalid_unrelated_and_oversized_reports() -> Result {
    let fixture = Fixture::new()?;
    // Pad a valid document so only the size ceiling can reject it
    let mut bytes = fs::read(&fixture.report)?;
    bytes.resize(32 * 1024 * 1024 + 1, b' ');
    fs::write(&fixture.report, bytes)?;
    fixture.reject(1, 1)?;
    for bytes in ["{", "{}", "[]"] {
        fs::write(&fixture.report, bytes)?;
        fixture.reject(1, 1)?;
    }
    assert!(!fixture.socket.exists());
    Ok(())
}

#[test]
fn termination_cleans_up_during_a_request() -> Result {
    use rustix::process::{Pid, Signal, kill_process};

    let fixture = Fixture::new()?;
    for signal in [Signal::INT, Signal::TERM, Signal::HUP] {
        let mut child = fixture.command(2, 5).spawn()?;
        let _stream = fixture.connect(&mut child)?;
        let start = Instant::now();
        let pid = Pid::from_raw(i32::try_from(child.id())?).ok_or("invalid child pid")?;
        kill_process(pid, signal)?;
        assert!(child.wait()?.success(), "failed on {signal:?}");
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(!fixture.socket.exists());
    }
    Ok(())
}

#[test]
fn slow_reader_cannot_hold_the_next_slot() -> Result {
    let fixture = Fixture::new()?;
    // Exceed the socket send buffer without changing the assessment contents
    let mut report = fs::read(&fixture.report)?;
    report.resize(4 * 1024 * 1024, b' ');
    fs::write(&fixture.report, &report)?;
    let mut child = fixture.command(2, 6).spawn()?;
    let mut stalled = fixture.connect(&mut child)?;
    stalled.write_all(b"GET\n")?;
    stalled.shutdown(Shutdown::Write)?;
    assert_eq!(request(fixture.connect(&mut child)?, b"GET\n")?, report);
    assert!(child.wait()?.success());
    Ok(())
}

#[test]
fn forced_command_only_returns_the_configured_snapshot() -> Result {
    let fixture = Fixture::new()?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command
        .args(["report-stdio", "--report"])
        .arg(&fixture.report);
    let success = command
        .env("SSH_ORIGINAL_COMMAND", "l2solver-report")
        .output()?;
    assert!(success.status.success());
    assert_eq!(success.stdout, fs::read(&fixture.report)?);
    let bad = command
        .env("SSH_ORIGINAL_COMMAND", "l2solver-report other.json")
        .output()?;
    assert!(!bad.status.success());
    assert_eq!(bad.stdout, b"");
    fs::write(&fixture.report, b"{}")?;
    let invalid = command.env_remove("SSH_ORIGINAL_COMMAND").output()?;
    assert!(!invalid.status.success());
    assert_eq!(invalid.stdout, b"");
    Ok(())
}

#[test]
fn reads_summary_wireless_and_combined_snapshots() -> Result {
    let fixture = Fixture::new()?;
    let folder = fixture.directory.path();
    fs::write(folder.join("radio.pcap"), captures::WIFI_DRIFT)?;
    let binary = env!("CARGO_BIN_EXE_l2solver");
    let summary = Command::new(binary)
        .current_dir(folder)
        .args(["assess", "input.pcap", "--format", "json", "--summary-only"])
        .output()?;
    assert!(summary.status.success());
    fs::write(folder.join("summary.json"), &summary.stdout)?;
    let wifi = Command::new(binary)
        .current_dir(folder)
        .args(["wifi", "assess", "radio.pcap", "--format", "json"])
        .output()?;
    assert!(matches!(wifi.status.code(), Some(0 | 3)));
    fs::write(folder.join("radio.json"), &wifi.stdout)?;
    let combined = Command::new(binary)
        .current_dir(folder)
        .args([
            "aggregate",
            "--sensor",
            "wired=report.json",
            "--sensor",
            "wifi=radio.json",
        ])
        .output()?;
    assert_eq!(combined.status.code(), Some(3));
    fs::write(folder.join("combined.json"), &combined.stdout)?;
    for (name, bytes) in [
        ("summary.json", summary.stdout),
        ("radio.json", wifi.stdout),
        ("combined.json", combined.stdout),
    ] {
        let output = Command::new(binary)
            .current_dir(folder)
            .args(["report-stdio", "--report", name])
            .env("SSH_ORIGINAL_COMMAND", "l2solver-report")
            .output()?;
        assert!(output.status.success(), "{name}");
        assert_eq!(output.stdout, bytes);
    }
    // All production formats must also project into registry metadata
    let mut service = Command::new(binary)
        .current_dir(folder)
        .args([
            "reports",
            "--socket",
            "report.sock",
            "serve",
            "--report",
            "report.json",
            "--report",
            "radio.json",
            "--report",
            "combined.json",
            "--report",
            "summary.json",
            "--max-clients",
            "1",
            "--duration",
            "4",
        ])
        .spawn()?;
    let list = request(fixture.connect(&mut service)?, b"L2REPORT/1 LIST\n")?;
    assert!(service.wait()?.success());
    let manifest: serde_json::Value = serde_json::from_slice(&list)?;
    let entries = manifest
        .get("reports")
        .and_then(serde_json::Value::as_array)
        .ok_or("no reports")?;
    assert_eq!(entries.len(), 4);
    for (report, kind) in entries.iter().zip(["wired", "wifi", "aggregate", "wired"]) {
        assert_eq!(
            report.get("kind").and_then(serde_json::Value::as_str),
            Some(kind)
        );
        assert!(report.get("frames").is_some_and(serde_json::Value::is_u64));
    }
    Ok(())
}
