//! Version one serves only precomputed responses and pinned report bytes

use super::{Endpoint, Envelope, MAX_SURVEY_JSON_BYTES, retry, send, snapshot};
use crate::arguments::reports::{Access, Publication};
use rustix::{net::sockopt::socket_peercred, process::geteuid};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    error::Error,
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    sync::{
        Arc, Mutex,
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

const fn operations(access: Access) -> &'static [&'static str] {
    match access {
        Access::Health => &["health", "capabilities"],
        Access::Metadata => &["health", "capabilities", "list"],
        Access::Full => &["health", "capabilities", "list", "download"],
    }
}

fn capabilities(access: Access) -> serde_json::Value {
    serde_json::json!({"version":VERSION,"operations":operations(access),
        "digest":"sha256","max_reports":COUNT,"max_report_bytes":MAX_SURVEY_JSON_BYTES,
        "max_total_bytes":TOTAL,"workers":WORKERS,"timeout_seconds":super::CLIENT_LIMIT.as_secs()})
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    max_clients: u32,
    max_requests_per_pid: u32,
    timeout_ms: u64,
    expires_unix: u64,
}

// Accept the original v1 document or a known policy with bounded effective limits
pub(super) fn valid_capabilities(value: &mut serde_json::Value) -> bool {
    let Some(object) = value.as_object_mut() else {
        return false;
    };
    let Some(raw) = object.remove("limits") else {
        return *value == capabilities(Access::Full);
    };
    let Ok(limits) = serde_json::from_value::<Limits>(raw) else {
        return false;
    };
    (1..=128).contains(&limits.max_clients)
        && (1..=limits.max_clients).contains(&limits.max_requests_per_pid)
        && (1..=2000).contains(&limits.timeout_ms)
        && SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .is_ok_and(|now| now.as_secs() < limits.expires_unix)
        && [Access::Health, Access::Metadata, Access::Full]
            .into_iter()
            .any(|access| *value == capabilities(access))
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
    pub malformed: Option<u64>,
    pub truncated: Option<u64>,
    pub dropped: Option<u64>,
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
    deadline: Instant,
    budget: Mutex<BTreeMap<i32, u32>>,
    limits: Limits,
    access: Access,
}

impl Registry {
    fn load(options: &Publication) -> Result<Self, Box<dyn Error>> {
        let paths = &options.report;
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
        // Anchor both clocks together after loading, before accepting any requests
        let start = Instant::now();
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
        let mut expiry = now + Duration::from_secs(options.duration);
        if let Some(cutoff) = options.expires_unix {
            expiry = expiry.min(Duration::from_secs(cutoff));
        }
        if expiry <= now {
            return Err("publication expired".into());
        }
        let limits = Limits {
            max_clients: options.max_clients,
            max_requests_per_pid: options.max_requests_per_pid.min(options.max_clients),
            timeout_ms: options.timeout_ms,
            expires_unix: expiry.as_secs() + u64::from(expiry.subsec_nanos() != 0),
        };
        let mut caps = capabilities(options.access);
        // Original clients compare the entire default capabilities document byte for byte
        if options.access != Access::Full
            || options.max_requests_per_pid < options.max_clients
            || Duration::from_millis(options.timeout_ms) != super::CLIENT_LIMIT
            || options.expires_unix.is_some()
        {
            caps.as_object_mut()
                .ok_or("invalid capabilities")?
                .insert("limits".into(), serde_json::to_value(&limits)?);
        }
        let manifest = Manifest {
            version: VERSION,
            expires_unix: limits.expires_unix,
            reports,
        };
        Ok(Self {
            files,
            list: serde_json::to_vec(&manifest)?,
            capabilities: serde_json::to_vec(&caps)?,
            deadline: start + expiry.saturating_sub(now),
            budget: Mutex::default(),
            limits,
            access: options.access,
        })
    }

    fn serve<'a>(
        &'a self,
        mut stream: UnixStream,
        stop: &AtomicBool,
        audit: &mut Audit<'a>,
    ) -> io::Result<&'static str> {
        let deadline = self
            .deadline
            .min(Instant::now() + Duration::from_millis(self.limits.timeout_ms));
        let peer = socket_peercred(&stream)?;
        let pid = peer.pid.as_raw_pid();
        audit.uid = Some(peer.uid.as_raw());
        audit.pid = Some(pid);
        if peer.uid != geteuid() {
            return Ok("rejected");
        }
        // The global accept cap also bounds this table. Never hold its lock across I/O
        let limited = {
            let mut budget = self
                .budget
                .lock()
                .map_err(|_| io::Error::other("budget unavailable"))?;
            let count = budget.entry(pid).or_default();
            *count += 1;
            let used = *count;
            drop(budget);
            used > self.limits.max_requests_per_pid
        };
        if limited {
            return Ok("limited");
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
        let Some(command) = std::str::from_utf8(buffer.split_at(used).0)
            .ok()
            .and_then(|line| line.strip_prefix(PREFIX)?.strip_suffix('\n'))
        else {
            return Ok("rejected");
        };
        audit.operation = match command {
            "LIST" => "list",
            "HEALTH" => "health",
            "CAPABILITIES" => "capabilities",
            _ if command.starts_with("GET ") => "download",
            _ => return Ok("rejected"),
        };
        if !operations(self.access).contains(&audit.operation) {
            return Ok("denied");
        }
        let reply: &[u8] = match command {
            "LIST" => &self.list,
            "HEALTH" => HEALTH,
            "CAPABILITIES" => &self.capabilities,
            _ => {
                let Some((key, bytes)) = command
                    .strip_prefix("GET ")
                    .and_then(|id| self.files.get_key_value(id))
                else {
                    return Ok("rejected");
                };
                audit.report_id = Some(key);
                bytes
            }
        };
        send(&mut stream, reply, stop, deadline)?;
        Ok("ok")
    }

    fn handle(&self, stream: UnixStream, stop: &AtomicBool) {
        let mut audit = Audit {
            version: VERSION,
            unix_seconds: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|t| t.as_secs()),
            uid: None,
            pid: None,
            operation: "unknown",
            report_id: None,
            result: "failed",
        };
        audit.result = match self.serve(stream, stop, &mut audit) {
            Ok(status) => status,
            Err(error) if error.kind() == io::ErrorKind::TimedOut => "timeout",
            Err(_) => "failed",
        };
        // Serialize a complete record before taking the shared stderr lock
        if let Ok(line) = serde_json::to_string(&audit) {
            let _ = writeln!(io::stderr().lock(), "{line}");
        }
    }
}

#[derive(Serialize)]
struct Audit<'a> {
    version: u8,
    unix_seconds: Option<u64>,
    uid: Option<u32>,
    pid: Option<i32>,
    operation: &'static str,
    report_id: Option<&'a str>,
    result: &'static str,
}

pub(super) fn publish(socket: &Path, options: &Publication) -> Result<(), Box<dyn Error>> {
    let registry = Registry::load(options)?;
    let max_clients = options.max_clients;
    let stop = Arc::new(AtomicBool::new(false));
    let interrupted = Arc::clone(&stop);
    ctrlc::set_handler(move || interrupted.store(true, Ordering::Relaxed))?;
    let endpoint = Endpoint::bind(socket)?;
    let deadline = registry.deadline;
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
                        registry.handle(stream, &stop);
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
