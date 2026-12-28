//! Publish saved reports through private Linux sockets or a fixed SSH command

mod client;
mod registry;
mod shell;

pub use client::reports;

use crate::output::MAX_SURVEY_JSON_BYTES;
use rustix::{
    event::{EventfdFlags, PollFd, PollFlags, Timespec, eventfd, poll},
    net::sockopt::socket_peercred,
    process::geteuid,
};
use std::{
    error::Error,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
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
    time::{Duration, Instant},
};

const REQUEST: &[u8] = b"GET\n";
const CLIENT_LIMIT: Duration = Duration::from_secs(2);

// Zero-sized array items avoid building an in-memory tree for large evidence lists
type Entries = Vec<serde::de::IgnoredAny>;

#[derive(serde::Deserialize, Default)]
struct Counts {
    frames: Option<u64>,
    findings: Option<u64>,
    malformed: Option<u64>,
    truncated: Option<u64>,
    dropped: Option<u64>,
}

#[derive(serde::Deserialize)]
struct Envelope {
    schema_version: Option<u64>,
    report_kind: Option<crate::survey::ReportKind>,
    omitted: Option<Entries>,
    tool_version: Option<String>,
    interfaces: Option<Entries>,
    findings: Option<Entries>,
    coverage: Option<Entries>,
    evidence: Option<Entries>,
    analysis_complete: Option<bool>,
    quality: Option<Counts>,
    summary: Option<Counts>,
    access_points: Option<Entries>,
    stations: Option<Entries>,
    diagnostics: Option<Entries>,
    assessment: Option<Assessment>,
    count_semantics: Option<String>,
    totals: Option<Counts>,
    sensors: Option<Entries>,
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
            (Some(version), None, None) if version == u64::from(crate::survey::SUMMARY_SCHEMA) => {
                matches!(
                    self.report_kind,
                    Some(crate::survey::ReportKind::WiredSummary)
                ) && self.omitted.as_ref().is_some_and(|items| !items.is_empty())
                    && self.tool_version.is_some()
                    && self.interfaces.is_some()
                    && self.findings.is_some()
                    && self.analysis_complete.is_some()
                    && self.quality.as_ref().is_some_and(|q| q.frames.is_some())
            }
            _ if self.report_kind.is_some() => false,
            (Some(_), None, None) => {
                self.tool_version.is_some()
                    && self.interfaces.is_some()
                    && self.findings.is_some()
                    && self.coverage.is_some()
                    && self.evidence.is_some()
            }
            (None, Some(summary), None) => {
                summary.frames.is_some()
                    && self.analysis_complete.is_some()
                    && self.assessment.is_some()
                    && self.access_points.is_some()
                    && self.stations.is_some()
                    && self.diagnostics.is_some()
            }
            (Some(1), None, Some(sensors)) => {
                self.analysis_complete.is_some()
                    && self.totals.as_ref().is_some_and(|t| t.frames.is_some())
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
    // Probe one extra byte in case the file grew after opening; pre-reserve the observed length
    let capacity = usize::try_from(metadata.len())?.saturating_add(1);
    let mut bytes = Vec::with_capacity(capacity);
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

struct StopSignal {
    stopped: AtomicBool,
    wake: OwnedFd,
}

impl StopSignal {
    fn install() -> Result<Arc<Self>, Box<dyn Error>> {
        let wake = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?;
        let signal = Arc::new(Self {
            stopped: AtomicBool::new(false),
            wake,
        });
        let handle = Arc::clone(&signal);
        ctrlc::set_handler(move || {
            handle.stopped.store(true, Ordering::Release);
            let _ = rustix::io::write(&handle.wake, &1_u64.to_ne_bytes());
        })?;
        Ok(signal)
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }
}

// Wait via poll on the socket and optional Ctrl-C eventfd with zero idle wakeups
fn retry<T>(
    fd: impl AsFd,
    events: PollFlags,
    stop: Option<&StopSignal>,
    deadline: Instant,
    mut operation: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    while !stop.is_some_and(StopSignal::is_stopped) {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        match operation() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let timeout = Timespec::try_from(remaining).map_err(io::Error::other)?;
                let ready = stop.map_or_else(
                    || {
                        let mut fds = [PollFd::new(&fd, events)];
                        poll(&mut fds, Some(&timeout))
                    },
                    |signal| {
                        let mut fds = [
                            PollFd::new(&fd, events),
                            PollFd::new(&signal.wake, PollFlags::IN),
                        ];
                        poll(&mut fds, Some(&timeout))
                    },
                );
                match ready {
                    Ok(0) => break,
                    Ok(_) | Err(rustix::io::Errno::INTR) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

fn read_until_eof(
    stream: &UnixStream,
    buffer: &mut [u8],
    stop: &StopSignal,
    deadline: Instant,
) -> io::Result<usize> {
    let mut used = 0;
    while used < buffer.len() {
        let tail = buffer.split_at_mut(used).1;
        let count = retry(stream, PollFlags::IN, Some(stop), deadline, || {
            (&*stream).read(tail)
        })?;
        if count == 0 {
            break;
        }
        used += count;
    }
    Ok(used)
}

fn serve(
    stream: &UnixStream,
    report: &[u8],
    stop: &StopSignal,
    deadline: Instant,
) -> io::Result<()> {
    if socket_peercred(stream)?.uid != geteuid() {
        return Ok(());
    }
    stream.set_nonblocking(true)?;
    // Require EOF after the request and reject any suffix with a single extra byte
    let mut request = [0; REQUEST.len() + 1];
    let used = read_until_eof(stream, &mut request, stop, deadline)?;
    if request.split_at(used).0 != REQUEST {
        return Ok(());
    }
    send(stream, report, Some(stop), deadline)
}

fn send(
    stream: &UnixStream,
    mut report: &[u8],
    stop: Option<&StopSignal>,
    deadline: Instant,
) -> io::Result<()> {
    while !report.is_empty() {
        let count = retry(stream, PollFlags::OUT, stop, deadline, || {
            (&*stream).write(report)
        })?;
        if count == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        report = report.split_at(count).1;
    }
    Ok(())
}

pub fn run(options: &crate::arguments::DaemonOptions) -> Result<(), Box<dyn Error>> {
    let (bytes, _) = snapshot(&options.report)?;
    let stop = StopSignal::install()?;
    let endpoint = Endpoint::bind(&options.socket)?;
    let deadline = Instant::now() + Duration::from_secs(options.duration);
    for _ in 0..options.max_clients {
        let (stream, _) = match retry(
            &endpoint.listener,
            PollFlags::IN,
            Some(&stop),
            deadline,
            || endpoint.listener.accept(),
        ) {
            Ok(connection) => connection,
            Err(error) if error.kind() == io::ErrorKind::TimedOut => break,
            Err(error) => return Err(error.into()),
        };
        // Every accept consumes a slot, but a failed client cannot abort later requests
        let _ = serve(
            &stream,
            &bytes,
            &stop,
            deadline.min(Instant::now() + CLIENT_LIMIT),
        );
    }
    Ok(())
}
