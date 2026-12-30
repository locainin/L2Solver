//! Capture-wide assembly over original indexed flows, without imported intermediates

mod database;
mod http;
mod journal;
mod ledger;
mod output;
mod parts;
mod resolve;
#[cfg(test)]
#[path = "../../tests/investigation/collections/streams.rs"]
mod streams;
mod transfers;
mod verify;
pub(super) use journal::last_commit;
pub(super) use output::compare;
pub(super) use verify::{MAX_LINE, MAX_LOG, read, valid_digest};

use crate::workbench::full_source::{AcquisitionOptions, IndexedSource, acquire_indexed_source};
use journal::{Cursor, Phase, Workspace};
use l2_workbench::{
    job::{Job, cache::SourceIdentity},
    reconstruction::{Reconstructor, Stream},
};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{io::Write, path::Path};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAX_BYTES: usize = 16 << 20;

fn unique(stream: &Stream) -> Option<&[u8]> {
    if stream.sequence_ambiguous
        || stream.outside_segments != 0
        || !stream.start_known
        || !stream.coverage.as_ref()?.unique()
    {
        return None;
    }
    let runs = stream.runs();
    let [run] = runs.as_slice() else { return None };
    (run.offset == 0).then_some(run.bytes)
}

fn zip_signature(body: &[u8]) -> bool {
    // Empty archives start at the end record instead of a member header
    body.starts_with(b"PK\x03\x04") || body.starts_with(b"PK\x05\x06")
}

pub(super) fn scratch_inventory(
    capture: &Path,
    directory: &Path,
    workspace: &Path,
    cleanup: bool,
    out: &mut impl Write,
) -> Result<bool> {
    let job = workspace_open(workspace, capture, directory, true)?;
    // Validate the source, destination and sealed journal before any cleanup
    let _checked = checked_journal(&job, capture, directory)?;
    let inventory = job.scratch(cleanup)?;
    serde_json::to_writer(&mut *out, &inventory)?;
    writeln!(out)?;
    Ok(true)
}

fn workspace_open(path: &Path, capture: &Path, output: &Path, resume: bool) -> Result<Workspace> {
    Workspace::open(path, capture, output, resume).map_err(|error| {
        format!(
            "collection workspace {} for {} at {}: {error}",
            path.display(),
            capture.display(),
            output.display()
        )
        .into()
    })
}

struct Checked<'a> {
    owner: &'a Workspace,
    source: String,
    db: Connection,
    progress: journal::Journal,
}

pub(super) fn capture_hash(capture: &Path) -> Result<String> {
    let identity = SourceIdentity::sha256_file(capture)
        .map_err(|error| crate::input::capture_access_error(capture, error))?;
    match identity {
        SourceIdentity::Sha256(hash) => Ok(hash),
        _ => Err("missing capture identity".into()),
    }
}

fn checked_journal<'a>(job: &'a Workspace, capture: &Path, output: &Path) -> Result<Checked<'a>> {
    let hash = capture_hash(capture)?;
    job.check_plan(capture, output, &hash)?;
    let source = format!("sha256:{hash}");
    let (db, progress) = journal::open(output, Some(job), &source, output)?;
    Ok(Checked {
        owner: job,
        source,
        db,
        progress,
    })
}

pub(super) fn with_cancellation<T>(op: impl FnOnce(&Job) -> Result<T>) -> Result<T> {
    let control = Job::new("recover-collections");
    let _guard = l2_cli::job_ui::CancellationHandler::install()?.activate(control.clone())?;
    let result = op(&control);
    // An interrupted read can be wrapped by both the parser and the publisher
    if result.is_err() && control.is_cancelled() {
        return Err(l2_workbench::job::JobError::Cancelled.into());
    }
    result
}

pub(super) fn run(
    capture: &Path,
    directory: &Path,
    workspace: Option<&Path>,
    resume: Option<&Path>,
    verify: bool,
) -> Result<Value> {
    if capture == Path::new("-") {
        return Err("collection recovery requires a stable capture file".into());
    }
    let replay = verify
        || (resume.is_some()
            && directory
                .try_exists()
                .map_err(|e| format!("collection output {}: {e}", directory.display()))?);
    if replay {
        verify::verify(directory)
            .map_err(|e| format!("collection verification {}: {e}", directory.display()))?;
    } else {
        crate::publish::check_new_directory_destination(directory)
            .map_err(|e| format!("collection output {}: {e}", directory.display()))?;
    }
    with_cancellation(|control| {
        let path = workspace.or(resume);
        let job = path
            .map(|path| workspace_open(path, capture, directory, resume.is_some()))
            .transpose()?;
        let ready = if let (Some(job), Some(path)) = (&job, path) {
            let checked = checked_journal(job, capture, directory)?;
            resume_hint(path, capture, directory);
            Some(durable(capture, checked, control)?)
        } else {
            None
        };
        let analyze = |stage: &Path| {
            ready.map_or_else(
                || disposable(capture, stage, control),
                |data| data.write(stage, control, None),
            )
        };
        if replay {
            let temp = replay_directory()?;
            let summary = analyze(temp.path())?;
            output::compare(temp.path(), directory)?;
            control.check_cancelled()?;
            Ok(summary)
        } else {
            Ok(crate::publish::create_directory_with_precommit(
                directory,
                analyze,
                || {
                    control.check_cancelled()?;
                    job.as_ref().map_or(Ok(()), Workspace::check)
                },
            )?)
        }
    })
}

fn durable(capture: &Path, checked: Checked<'_>, control: &Job) -> Result<Ready> {
    let job = checked.owner;
    let previous = job.scratch(true)?;
    if previous.removed {
        let _ = writeln!(
            std::io::stderr().lock(),
            "Removed {} bytes of interrupted collection scratch",
            previous.bytes
        );
    }
    // Never write a capture copy into a sibling publication stage
    let scratch = job.start_scratch()?;
    let collected = collect(capture, &scratch, Some(checked), control);
    job.scratch(true)?;
    collected
}

// A recursive job holds the cancellation registration across all captures
pub(super) fn child(
    capture: &Path,
    directory: &Path,
    workspace: &Path,
    control: &Job,
) -> Result<Value> {
    let resume = workspace.try_exists()?;
    if !resume && directory.try_exists()? {
        return Err("collection package is missing its durable job".into());
    }
    let job = workspace_open(workspace, capture, directory, resume)?;
    let checked = checked_journal(&job, capture, directory)?;
    if directory.try_exists()? {
        if !matches!(checked.progress.cursor.phase, Phase::Ready) {
            return Err("child package precedes its committed evidence".into());
        }
        let report: Value = serde_json::from_slice(&verify::verify(directory)?)?;
        if report.pointer("/source/source_id").and_then(Value::as_str) != Some(&checked.source) {
            return Err("child package belongs to another capture".into());
        }
        // The package may already have been renamed when a process stopped before
        // committing its traversal step. Reconcile it to the original transaction log
        let expected = report
            .get("receipts_sha256")
            .and_then(Value::as_str)
            .ok_or("missing child receipt digest")?;
        let digest = journal::visit_receipts(&checked.db, |_| Ok(control.check_cancelled()?))?;
        if digest != expected {
            return Err("collection package differs from committed receipts".into());
        }
        return Ok(report);
    }
    let ready = durable(capture, checked, control)?;
    Ok(crate::publish::create_directory_with_precommit(
        directory,
        |stage| ready.write(stage, control, None),
        || {
            control.check_cancelled()?;
            job.check()
        },
    )?)
}

pub(super) fn verify_package(directory: &Path) -> Result<()> {
    verify::verify(directory).map(drop)
}

// Replays may contain complete source captures even on a permissive umask
pub(super) fn replay_directory() -> Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    Ok(builder.tempdir()?)
}

fn resume_hint(path: &Path, capture: &Path, output: &Path) {
    // Quote shell metacharacters and prevent terminal control bytes in path names
    use crate::publish::quote_path as quote;
    let hint = if [path, capture, output]
        .iter()
        .all(|p| p.to_str().is_some_and(|s| !s.chars().any(char::is_control)))
    {
        format!(
            "l2solver workbench recover-collections {} -o {} --resume {}",
            quote(capture),
            quote(output),
            quote(path)
        )
    } else {
        format!(
            "rerun with the original capture and output and --resume {}",
            crate::publish::escape_retained_path(path)
        )
    };
    let _ = writeln!(
        std::io::stderr().lock(),
        "Collection workspace ready. If interrupted, resume with {hint}"
    );
}

pub(super) fn disposable(capture: &Path, stage: &Path, control: &Job) -> Result<Value> {
    let scratch = tempfile::tempdir_in(stage)?;
    let ready = collect(capture, scratch.path(), None, control)?;
    ready.write(stage, control, Some(scratch))
}

struct Ready {
    db: Connection,
    package: output::Package,
    source: l2_workbench::store::IngestReceipt,
    visited: u64,
}

impl Ready {
    fn write(
        self,
        stage: &Path,
        control: &Job,
        scratch: Option<tempfile::TempDir>,
    ) -> Result<Value> {
        control.check_cancelled()?;
        let summary = self
            .package
            .finish(&self.db, stage, &self.source, self.visited)?;
        drop(self.db);
        if let Some(scratch) = scratch {
            scratch.close()?;
        }
        // Only published files may remain when verifying the staged package
        verify::verify(stage)?;
        Ok(summary)
    }
}

fn collect(
    capture: &Path,
    scratch: &Path,
    workspace: Option<Checked<'_>>,
    control: &Job,
) -> Result<Ready> {
    control.check_cancelled()?;
    let indexed = acquire_indexed_source(
        capture,
        scratch,
        &AcquisitionOptions {
            job: Some(control),
            ..AcquisitionOptions::default()
        },
    )?;
    let (job, (mut db, mut progress)) = if let Some(checked) = workspace {
        // Never commit observations from an input replaced after job validation
        if indexed.receipt.source_id != checked.source {
            return Err("source capture changed before recovery".into());
        }
        (Some(checked.owner), (checked.db, checked.progress))
    } else {
        (
            None,
            journal::open(scratch, None, &indexed.receipt.source_id, scratch)?,
        )
    };
    let mut package = output::Package::open(&db)?;
    while !matches!(progress.cursor.phase, Phase::Ready) {
        control.check_cancelled()?;
        let tx = db.transaction()?;
        if matches!(progress.cursor.phase, Phase::Flows) {
            flows(&tx, &indexed, &mut progress.cursor)?;
        } else {
            progress.cursor.phase = resolve::step(&tx, &mut package, &progress.cursor.phase)?;
        }
        if let Some(job) = job {
            job.check()?;
        }
        control.check_cancelled()?;
        progress.save(&tx)?;
        tx.commit()?;
    }
    indexed.store.verify_sources()?;
    let hash = capture_hash(capture)?;
    if indexed.receipt.source_id.strip_prefix("sha256:") != Some(hash.as_str()) {
        return Err("source capture changed during recovery".into());
    }
    Ok(Ready {
        db,
        package,
        source: indexed.receipt,
        visited: progress.cursor.visited,
    })
}

fn flows(tx: &Connection, indexed: &IndexedSource, cursor: &mut Cursor) -> Result<()> {
    let before = cursor.flow;
    indexed.store.visit_flows(before, Some(128), |flow| {
        let changes = tx.total_changes();
        let mut engine = Reconstructor::new();
        indexed.store.visit_flow_frames(flow.id, |packet, frame| {
            engine.observe_selected(packet.number, &frame)?;
            Ok(())
        })?;
        let report = engine.finish_for_source(&flow.source_id, indexed.receipt.packets)?;
        if !report.complete {
            parts::issue(
                tx,
                "reconstruction",
                json!({"flow":flow.id,"reason":"incomplete_transport"}),
            )?;
        }
        transfers::observe(tx, &flow, &report)?;
        for session in &report.sessions {
            if session.generation_ambiguous {
                parts::issue(
                    tx,
                    "session",
                    json!({"flow":flow.id,"reason":"ambiguous_generation"}),
                )?;
                continue;
            }
            http::observe(tx, flow.id, session)?;
            for stream in &session.directions {
                parts::mail(tx, flow.id, stream)?;
            }
        }
        // Negative applies only to this plan's candidate discovery. Every
        // retained candidate gets its own later validation or blocked receipt
        let status = if !report.complete || report.sessions.iter().any(|s| s.generation_ambiguous) {
            "inconclusive"
        } else if tx.total_changes() == changes {
            "negative"
        } else {
            "completed"
        };
        parts::event(
            tx,
            &json!({"stage":"flow","flow":flow.id,"packets":flow.packets,
            "first_packet":flow.first_packet,"last_packet":flow.last_packet,"status":status}),
        )?;
        cursor.visited += 1;
        cursor.flow = flow.id;
        Ok(())
    })?;
    if cursor.flow == before {
        cursor.phase = Phase::Transfers((0, 0));
    }
    Ok(())
}
