//! Bounded registry client and local verification

use super::{
    CLIENT_LIMIT, MAX_SURVEY_JSON_BYTES,
    registry::{self, Manifest, Metadata},
    retry, send, shell, snapshot, validate,
};
use crate::arguments::{ReportsArgs, ReportsCommand as Action};
use rustix::{
    event::PollFlags,
    net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType, sockopt::socket_peercred},
    process::geteuid,
};
use std::{
    error::Error,
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::Path,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

pub(super) type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

// Linux reports POLLOUT|POLLHUP immediately on a nonblocking Unix connect whose listen
// backlog is full; bound retries with a short sleep instead of busy-spinning on poll
const CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(10);

fn connect_with_deadline(
    fd: &rustix::fd::OwnedFd,
    address: &SocketAddrUnix,
    deadline: Instant,
    retries: &mut u32,
) -> io::Result<()> {
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        match net::connect(fd, address) {
            Ok(()) => return Ok(()),
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INPROGRESS) => {
                *retries = retries.saturating_add(1);
                thread::sleep(CONNECT_RETRY_INTERVAL.min(remaining));
            }
            Err(rustix::io::Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

fn request(socket: &Path, command: &str, limit: usize) -> Result<Vec<u8>> {
    let deadline = Instant::now() + CLIENT_LIMIT;
    // A full Unix listen backlog must not block connect indefinitely
    let fd = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    let address = SocketAddrUnix::new(socket)?;
    let mut retries = 0;
    connect_with_deadline(&fd, &address, deadline, &mut retries)?;
    let stream = UnixStream::from(fd);
    if socket_peercred(&stream)?.uid != geteuid() {
        return Err("unexpected service owner".into());
    }
    let message = format!("{}{command}\n", registry::PREFIX);
    send(&stream, message.as_bytes(), None, deadline)?;
    stream.shutdown(Shutdown::Write)?;
    let mut reply = Vec::new();
    let mut buffer = [0; 16384];
    loop {
        let count = retry(&stream, PollFlags::IN, None, deadline, || {
            (&stream).read(&mut buffer)
        })?;
        if count == 0 {
            break;
        }
        if count > limit - reply.len() {
            return Err("oversized response".into());
        }
        reply.extend_from_slice(buffer.split_at(count).0);
    }
    if reply.is_empty() {
        return Err("request rejected or unknown ID".into());
    }
    Ok(reply)
}

fn manifest(socket: &Path) -> Result<Manifest> {
    let list: Manifest = serde_json::from_slice(&request(socket, "LIST", 65536)?)?;
    list.check()?;
    Ok(list)
}

fn verify(id: &str, bytes: &[u8]) -> Result {
    if registry::digest(bytes) != id {
        return Err("report SHA-256 mismatch".into());
    }
    Ok(())
}

fn save(path: &Path, id: &str, bytes: &[u8]) -> Result {
    verify(id, bytes)?;
    validate(bytes)?;
    // Publish complete verified files only, never replacing an existing entry
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().unwrap_or_else(|| Path::new(".")))?;
    file.write_all(bytes)?;
    file.persist_noclobber(path)?;
    Ok(())
}

pub(super) fn download(socket: &Path, id: &str, path: &Path) -> Result {
    if !registry::valid_id(id) {
        return Err("expected lowercase SHA-256".into());
    }
    let bytes = request(socket, &format!("GET {id}"), MAX_SURVEY_JSON_BYTES)?;
    save(path, id, &bytes)
}

fn receive(id: &str, path: &Path) -> Result {
    if !registry::valid_id(id) {
        return Err("expected lowercase SHA-256".into());
    }
    // Only the one-shot receive command reads a pipe. A stalled SSH peer cannot
    // prevent process exit, and the reader never touches the destination
    let (sender, receiver) = mpsc::sync_channel(1);
    let limit = u64::try_from(MAX_SURVEY_JSON_BYTES)?;
    thread::Builder::new().spawn(move || {
        let mut bytes = Vec::new();
        let result = io::stdin().lock().take(limit + 1).read_to_end(&mut bytes);
        let _ = sender.send(result.map(|_| bytes));
    })?;
    let bytes = receiver.recv_timeout(Duration::from_secs(30))??;
    if bytes.len() > MAX_SURVEY_JSON_BYTES {
        return Err("report exceeds 32 MiB".into());
    }
    save(path, id, &bytes)
}

pub(super) fn json(value: &impl serde::Serialize, output: &mut impl Write) -> Result {
    serde_json::to_writer(&mut *output, value)?;
    writeln!(output)?;
    Ok(())
}

// Decimal text preserves the full signed difference of two u64 counts
fn delta(first: Option<u64>, second: Option<u64>) -> Option<String> {
    Some((i128::from(second?) - i128::from(first?)).to_string())
}

impl Manifest {
    fn find(&self, id: &str) -> Result<&Metadata> {
        self.reports
            .iter()
            .find(|report| report.id == id)
            .ok_or_else(|| "unknown report ID".into())
    }

    pub fn display(&self, action: &Action, output: &mut impl Write) -> Result {
        self.check()?;
        match action {
            Action::List => json(self, output),
            Action::Summary { id } => json(self.find(id)?, output),
            Action::Quality { id } => json(&self.find(id)?.quality, output),
            Action::Compare { left, right } => {
                let first = self.find(left)?;
                let second = self.find(right)?;
                json(
                    &serde_json::json!({"same_digest":left==right,"left":first,"right":second,
                    "bytes_delta":(i128::try_from(second.bytes)?-i128::try_from(first.bytes)?).to_string(),
                    "malformed_delta":delta(first.quality.malformed,second.quality.malformed),
                    "truncated_delta":delta(first.quality.truncated,second.quality.truncated),
                    "dropped_delta":delta(first.quality.dropped,second.quality.dropped),
                    "frames_delta":delta(first.frames,second.frames),
                    "findings_delta":delta(first.findings,second.findings)}),
                    output,
                )
            }
            _ => Err("expected a metadata operation".into()),
        }
    }
}

pub fn reports(options: &ReportsArgs, output: &mut impl Write) -> Result {
    let socket = || options.socket.as_deref().ok_or("provide --socket PATH");
    match &options.command {
        Action::Serve(publication) => registry::publish(socket()?, publication),
        Action::Verify { id, path } => verify(id, &snapshot(path)?.0),
        Action::Receive { id, path } => receive(id, path),
        Action::Download { id, path } => download(socket()?, id, path),
        Action::Shell { json } => shell::browse(socket()?, &manifest(socket()?)?, output, *json),
        Action::Health | Action::Capabilities => {
            let health = matches!(options.command, Action::Health);
            let command = if health { "HEALTH" } else { "CAPABILITIES" };
            let reply = request(socket()?, command, 4096)?;
            let valid = if health {
                reply == registry::HEALTH
            } else {
                serde_json::from_slice(&reply)
                    .is_ok_and(|mut value| registry::valid_capabilities(&mut value))
            };
            if !valid {
                return Err("unexpected registry response".into());
            }
            output.write_all(&reply)?;
            writeln!(output)?;
            Ok(())
        }
        action => manifest(socket()?)?.display(action, output),
    }
}

#[cfg(test)]
#[path = "../../tests/daemon/client.rs"]
mod tests;
