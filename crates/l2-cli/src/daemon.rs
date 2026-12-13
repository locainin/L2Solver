//! Publish saved reports through private Linux sockets or a fixed SSH command

mod client;
mod registry;
mod shell;

pub use client::reports;

use crate::output::MAX_SURVEY_JSON_BYTES;
use rustix::{net::sockopt::socket_peercred, process::geteuid};
use std::{
    error::Error,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
            net::{SocketAddr, UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const REQUEST: &[u8] = b"GET\n";
const CLIENT_LIMIT: Duration = Duration::from_secs(2);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

// Zero-sized array items avoid building an in-memory tree for large evidence lists
type Entries = Vec<serde::de::IgnoredAny>;

#[derive(serde::Deserialize)]
struct Envelope {
    schema_version: Option<u64>,
    tool_version: Option<String>,
    interfaces: Option<Entries>,
    findings: Option<Entries>,
    coverage: Option<Entries>,
    evidence: Option<Entries>,
    analysis_complete: Option<bool>,
    summary: Option<Summary>,
    access_points: Option<Entries>,
    stations: Option<Entries>,
    diagnostics: Option<Entries>,
    assessment: Option<Assessment>,
    count_semantics: Option<String>,
    totals: Option<Summary>,
    sensors: Option<Entries>,
}

#[derive(serde::Deserialize)]
struct Summary {
    frames: u64,
}

#[derive(serde::Deserialize)]
struct Assessment {
    findings: Entries,
    #[serde(rename = "exposures")]
    _exposures: Entries,
}

impl Envelope {
    fn supported(&self) -> bool {
        match (self.schema_version, &self.summary, &self.sensors) {
            (Some(_), None, None) => {
                self.tool_version.is_some()
                    && self.interfaces.is_some()
                    && self.findings.is_some()
                    && self.coverage.is_some()
                    && self.evidence.is_some()
            }
            (None, Some(_), None) => {
                self.analysis_complete.is_some()
                    && self.assessment.is_some()
                    && self.access_points.is_some()
                    && self.stations.is_some()
                    && self.diagnostics.is_some()
            }
            (Some(1), None, Some(sensors)) => {
                self.analysis_complete.is_some()
                    && self.totals.is_some()
                    && self.count_semantics.as_deref() == Some("sum_of_sensor_observations")
                    && (2..=16).contains(&sensors.len())
            }
            _ => false,
        }
    }
}

fn snapshot(path: &Path) -> Result<(Vec<u8>, Envelope), Box<dyn Error>> {
    // A FIFO must not block startup before the regular-file check
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY)
        .open(path)?;
    let metadata = file.metadata()?;
    let limit = u64::try_from(MAX_SURVEY_JSON_BYTES)?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err("expected a regular assessment file up to 32 MiB".into());
    }
    // Probe one extra byte in case the file grew after opening
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SURVEY_JSON_BYTES {
        return Err("assessment exceeds 32 MiB".into());
    }
    let report = validate(&bytes)?;
    Ok((bytes, report))
}

fn validate(bytes: &[u8]) -> Result<Envelope, Box<dyn Error>> {
    // Ignore nested evidence while checking the envelope, then serve the original bytes
    let report: Envelope = serde_json::from_slice(bytes)?;
    if !report.supported() {
        return Err("expected saved L2Solver assessment JSON".into());
    }
    Ok(report)
}

// Authentication and the fixed report path belong to the server's SSH configuration
pub fn write_snapshot(path: &Path, output: &mut impl Write) -> Result<(), Box<dyn Error>> {
    // Client arguments never become paths or commands, even under a forced command
    if std::env::var_os("SSH_ORIGINAL_COMMAND").is_some_and(|command| command != "l2solver-report")
    {
        return Err("expected the exact SSH command l2solver-report".into());
    }
    output.write_all(&snapshot(path)?.0)?;
    Ok(())
}

struct Endpoint {
    listener: UnixListener,
    // Keep the checked directory pinned through cleanup even if an ancestor moves
    _directory: File,
    path: PathBuf,
    inode: u64,
}

impl Endpoint {
    fn bind(socket: &Path) -> Result<Self, Box<dyn Error>> {
        // Clients must also be able to address the original pathname
        SocketAddr::from_pathname(socket)?;
        let name = socket.file_name().ok_or("missing socket name")?;
        let parent = socket
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent)?;
        let metadata = directory.metadata()?;
        if metadata.uid() != geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
            return Err("socket directory must be private and owned by the current user".into());
        }
        // Bind directly without removing any pre-existing directory entry
        let path = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name);
        let listener = UnixListener::bind(&path)?;
        let inode = path.symlink_metadata()?.ino();
        let endpoint = Self {
            listener,
            _directory: directory,
            path,
            inode,
        };
        endpoint.listener.set_nonblocking(true)?;
        Ok(endpoint)
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        // Leave a replacement entry alone if the owner moved the original socket
        if self
            .path
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_socket() && m.ino() == self.inode)
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

// Recheck the absolute deadline after every partial transfer and idle interval
fn retry<T>(
    stop: &AtomicBool,
    deadline: Instant,
    mut operation: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    while !stop.load(Ordering::Relaxed) && Instant::now() < deadline {
        match operation() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(
                    POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())),
                );
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

fn serve(
    mut stream: UnixStream,
    report: &[u8],
    stop: &AtomicBool,
    deadline: Instant,
) -> io::Result<()> {
    if socket_peercred(&stream)?.uid != geteuid() {
        return Ok(());
    }
    stream.set_nonblocking(true)?;
    // Require EOF after the request and reject any suffix with a single extra byte
    let mut request = [0; REQUEST.len() + 1];
    let mut used = 0;
    while used < request.len() {
        let tail = request.split_at_mut(used).1;
        let count = retry(stop, deadline, || stream.read(tail))?;
        if count == 0 {
            break;
        }
        used += count;
    }
    if request.split_at(used).0 != REQUEST {
        return Ok(());
    }
    send(&mut stream, report, stop, deadline)
}

fn send(
    stream: &mut UnixStream,
    mut report: &[u8],
    stop: &AtomicBool,
    deadline: Instant,
) -> io::Result<()> {
    while !report.is_empty() {
        let count = retry(stop, deadline, || stream.write(report))?;
        if count == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        report = report.split_at(count).1;
    }
    Ok(())
}

pub fn run(options: &crate::arguments::DaemonOptions) -> Result<(), Box<dyn Error>> {
    let (bytes, _) = snapshot(&options.report)?;
    let stop = Arc::new(AtomicBool::new(false));
    let interrupted = Arc::clone(&stop);
    ctrlc::set_handler(move || interrupted.store(true, Ordering::Relaxed))?;
    let endpoint = Endpoint::bind(&options.socket)?;
    let deadline = Instant::now() + Duration::from_secs(options.duration);
    for _ in 0..options.max_clients {
        let (stream, _) = match retry(&stop, deadline, || endpoint.listener.accept()) {
            Ok(connection) => connection,
            Err(error) if error.kind() == io::ErrorKind::TimedOut => break,
            Err(error) => return Err(error.into()),
        };
        // Every accept consumes a slot, but a failed client cannot abort later requests
        let _ = serve(
            stream,
            &bytes,
            &stop,
            deadline.min(Instant::now() + CLIENT_LIMIT),
        );
    }
    Ok(())
}
