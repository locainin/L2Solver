//! Version one serves only precomputed responses and pinned report bytes

use super::{CLIENT_LIMIT, Endpoint, Envelope, MAX_SURVEY_JSON_BYTES, retry, send, snapshot};
use rustix::{net::sockopt::socket_peercred, process::geteuid};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    error::Error,
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const WORKERS: u32 = 4;
const COUNT: usize = 32;
const TOTAL: usize = 2 * MAX_SURVEY_JSON_BYTES;
pub(super) const VERSION: u8 = 1;
pub(super) const PREFIX: &str = "L2REPORT/1 ";
pub(super) const HEALTH: &[u8] = br#"{"version":1,"status":"ok"}"#;

pub(super) fn capabilities() -> Vec<u8> {
    serde_json::json!({"version":VERSION,"operations":["health","capabilities","list","download"],
        "digest":"sha256","max_reports":COUNT,"max_report_bytes":MAX_SURVEY_JSON_BYTES,
        "max_total_bytes":TOTAL,"workers":WORKERS,"timeout_seconds":CLIENT_LIMIT.as_secs()})
    .to_string()
    .into_bytes()
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Wired,
    Wifi,
    Aggregate,
}

#[derive(Serialize, Deserialize, Default)]
pub(super) struct Quality {
    pub analysis_complete: Option<bool>,
    malformed: Option<u64>,
    truncated: Option<u64>,
    dropped: Option<u64>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Metadata {
    pub id: String,
    pub bytes: usize,
    kind: Kind,
    schema_version: Option<u64>,
    pub frames: Option<u64>,
    pub findings: Option<u64>,
    pub quality: Quality,
}

// Keep optional projections separate from the legacy envelope acceptance rules
#[derive(Deserialize, Default)]
struct Counts {
    frames: Option<u64>,
    findings: Option<u64>,
    malformed: Option<u64>,
    truncated: Option<u64>,
    dropped: Option<u64>,
}

#[derive(Deserialize)]
struct Projection {
    quality: Option<Counts>,
    totals: Option<Counts>,
    summary: Option<Counts>,
}

pub(super) fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(super) fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl Metadata {
    fn new(bytes: &[u8], report: &Envelope) -> Result<Self, Box<dyn Error>> {
        let projection: Projection = serde_json::from_slice(bytes)?;
        let (kind, counts) = if report.sensors.is_some() {
            (Kind::Aggregate, projection.totals.unwrap_or_default())
        } else if let Some(summary) = &report.summary {
            let mut counts = projection.summary.unwrap_or_default();
            counts.frames = Some(summary.frames);
            counts.findings = report.assessment.as_ref().map(|a| a.findings.len() as u64);
            (Kind::Wifi, counts)
        } else {
            let mut counts = projection.quality.unwrap_or_default();
            counts.findings = report.findings.as_ref().map(|a| a.len() as u64);
            (Kind::Wired, counts)
        };
        let quality = Quality {
            analysis_complete: report.analysis_complete,
            malformed: counts.malformed,
            truncated: counts.truncated,
            dropped: counts.dropped,
        };
        Ok(Self {
            id: digest(bytes),
            bytes: bytes.len(),
            kind,
            schema_version: report.schema_version,
            frames: counts.frames,
            findings: counts.findings,
            quality,
        })
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Manifest {
    pub version: u8,
    pub expires_unix: u64,
    pub reports: Vec<Metadata>,
}

impl Manifest {
    pub fn check(&self) -> Result<(), Box<dyn Error>> {
        if self.version != VERSION
            || !(1..=COUNT).contains(&self.reports.len())
            || self.expires_unix <= SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()
        {
            return Err("invalid or expired registry".into());
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut remaining = TOTAL;
        for item in &self.reports {
            if !valid_id(&item.id)
                || !ids.insert(&item.id)
                || !(1..=MAX_SURVEY_JSON_BYTES.min(remaining)).contains(&item.bytes)
            {
                return Err("invalid report metadata".into());
            }
            remaining -= item.bytes;
        }
        Ok(())
    }
}

struct Registry {
    files: BTreeMap<String, Vec<u8>>,
    list: Vec<u8>,
    capabilities: Vec<u8>,
}

impl Registry {
    fn load(paths: &[PathBuf], lifetime: Duration) -> Result<Self, Box<dyn Error>> {
        if !(1..=COUNT).contains(&paths.len()) {
            return Err("expected 1 to 32 reports".into());
        }
        let mut files = BTreeMap::new();
        let mut reports = Vec::new();
        let mut remaining = TOTAL;
        for path in paths {
            let (bytes, report) = snapshot(path)?;
            remaining = remaining
                .checked_sub(bytes.len())
                .ok_or("registry exceeds 64 MiB")?;
            let meta = Metadata::new(&bytes, &report)?;
            if files.insert(meta.id.clone(), bytes).is_some() {
                return Err("duplicate report digest".into());
            }
            reports.push(meta);
        }
        let expiry = SystemTime::now().duration_since(UNIX_EPOCH)? + lifetime;
        let manifest = Manifest {
            version: VERSION,
            expires_unix: expiry.as_secs() + 1,
            reports,
        };
        Ok(Self {
            files,
            list: serde_json::to_vec(&manifest)?,
            capabilities: capabilities(),
        })
    }

    fn response(&self, request: &[u8]) -> Option<(&str, &[u8])> {
        let command = std::str::from_utf8(request)
            .ok()?
            .strip_prefix(PREFIX)?
            .strip_suffix('\n')?;
        match command {
            "LIST" => Some(("list", &self.list)),
            "HEALTH" => Some(("health", HEALTH)),
            "CAPABILITIES" => Some(("capabilities", &self.capabilities)),
            _ => {
                let id = command.strip_prefix("GET ")?;
                let (key, bytes) = self.files.get_key_value(id)?;
                Some((key, bytes))
            }
        }
    }

    fn serve(
        &self,
        mut stream: UnixStream,
        stop: &AtomicBool,
        deadline: Instant,
    ) -> io::Result<&str> {
        if socket_peercred(&stream)?.uid != geteuid() {
            return Ok("rejected");
        }
        stream.set_nonblocking(true)?;
        // A full buffer cannot be a valid request. Require EOF to reject suffixes
        let mut buffer = [0; 96];
        let mut used = 0;
        while used < buffer.len() {
            let tail = buffer.split_at_mut(used).1;
            let count = retry(stop, deadline, || stream.read(tail))?;
            if count == 0 {
                break;
            }
            used += count;
        }
        let Some((label, reply)) = self.response(buffer.split_at(used).0) else {
            return Ok("rejected");
        };
        send(&mut stream, reply, stop, deadline)?;
        Ok(label)
    }
}

pub(super) fn publish(
    socket: &Path,
    paths: &[PathBuf],
    max_clients: u32,
    seconds: u64,
) -> Result<(), Box<dyn Error>> {
    let lifetime = Duration::from_secs(seconds);
    let registry = Registry::load(paths, lifetime)?;
    let stop = Arc::new(AtomicBool::new(false));
    let interrupted = Arc::clone(&stop);
    ctrlc::set_handler(move || interrupted.store(true, Ordering::Relaxed))?;
    let endpoint = Endpoint::bind(socket)?;
    let deadline = Instant::now() + lifetime;
    let remaining = AtomicU32::new(max_clients);
    // Reserve a finite slot before accept so stalled peers cannot grow a queue of threads
    thread::scope(|scope| -> io::Result<()> {
        let mut workers = Vec::new();
        for _ in 0..WORKERS.min(max_clients) {
            workers.push(
                thread::Builder::new().spawn_scoped(scope, || -> io::Result<()> {
                    while remaining
                        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                        .is_ok()
                    {
                        let (stream, _) =
                            match retry(&stop, deadline, || endpoint.listener.accept()) {
                                Ok(pair) => pair,
                                Err(e) if e.kind() == io::ErrorKind::TimedOut => break,
                                Err(e) => return Err(e),
                            };
                        let result = registry.serve(
                            stream,
                            &stop,
                            deadline.min(Instant::now() + CLIENT_LIMIT),
                        );
                        // Audit only server-defined labels and known digests, never request text
                        let status = result.unwrap_or("failed");
                        let _ = writeln!(
                            io::stderr().lock(),
                            "reports v1 uid={} result={status}",
                            geteuid().as_raw()
                        );
                    }
                    Ok(())
                })?,
            );
        }
        for worker in workers {
            worker
                .join()
                .map_err(|_| io::Error::other("report worker failed"))??;
        }
        Ok(())
    })?;
    Ok(())
}
