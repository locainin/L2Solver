//! Read-only job inventory. Only the owner-specific cleanup path may remove scratch

use super::{Result, SINGLE, TREE, load};
use serde::Serialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, io::Write, path::Path};

pub(in crate::investigation) fn capacity(path: &Path) -> Result<u64> {
    #[cfg(target_os = "linux")]
    {
        let stats = rustix::fs::statvfs(path)
            .map_err(|e| format!("cannot inspect storage {}: {e}", path.display()))?;
        let bytes = stats.f_bavail.saturating_mul(stats.f_frsize);
        Ok(l2_workbench::job::workspace_capacity(bytes))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Err("storage inspection requires Linux".into())
    }
}

#[derive(Default, Serialize)]
struct Usage {
    logical_bytes: u64,
    allocated_bytes: u64,
    files: u64,
    skipped_special_entries: u64,
    categories: BTreeMap<&'static str, u64>,
}

fn category(name: &str) -> Option<&'static str> {
    match name {
        ".collection-attempt" => Some("disposable_index"),
        "results" => Some("staged_results"),
        "steps" => Some("traversal_checkpoints"),
        "collections.sqlite" => Some("collection_database"),
        "receipts.jsonl" | "evidence.jsonl.gz" => Some("evidence"),
        "cache" => Some("cache"),
        _ if name.ends_with("-wal") || name.ends_with("-journal") => Some("journals"),
        _ => match Path::new(name)
            .extension()?
            .to_str()?
            .to_ascii_lowercase()
            .as_str()
        {
            "pcap" | "pcapng" => Some("captures"),
            "zip" | "bin" | "body" | "download" => Some("artifacts"),
            "sqlite" | "db" => Some("databases"),
            _ => None,
        },
    }
}

impl Usage {
    fn walk(&mut self, dir: &Path, parent: Option<&'static str>, depth: u8) -> Result<()> {
        if depth > 64 {
            return Err("storage inventory exceeds 64 directory levels".into());
        }
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let md = entry.metadata()?;
            let name = entry.file_name();
            let kind = parent.or_else(|| category(&name.to_string_lossy()));
            if md.is_dir() {
                self.walk(&entry.path(), kind, depth + 1)?;
            } else if md.is_file() {
                self.files += 1;
                self.logical_bytes = self
                    .logical_bytes
                    .checked_add(md.len())
                    .ok_or("storage size overflow")?;
                *self.categories.entry(kind.unwrap_or("other")).or_default() += md.len();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    self.allocated_bytes = self
                        .allocated_bytes
                        .saturating_add(md.blocks().saturating_mul(512));
                }
            } else {
                self.skipped_special_entries += 1;
            }
        }
        Ok(())
    }
}

fn marker(path: &Path) -> Result<Option<&'static str>> {
    for name in [
        TREE,
        SINGLE,
        "plan.json",
        "investigation.json",
        "report.json",
        "manifest.json",
    ] {
        if path.join(name).try_exists()? {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

fn progress(dir: &Path) -> Value {
    // Active writers can hold a temporary exclusive lock, and an interrupted
    // commit can require recovery. Preserve the inventory in either case
    super::collections::last_commit(dir)
        .unwrap_or_else(|error| json!({"cursor_unavailable":error.to_string()}))
}

fn children(path: &Path) -> Result<Value> {
    let jobs = path.join("jobs");
    if !jobs.symlink_metadata()?.is_dir() {
        return Err("missing investigation job directory".into());
    }
    let mut results = serde_json::Map::new();
    for child in fs::read_dir(jobs)? {
        let child = child?;
        let name = child.file_name();
        let Some(name) = name.to_str() else { continue };
        if child.file_type()?.is_dir() && (name == "root" || super::collections::valid_digest(name))
        {
            if results.len() >= super::tree::MAX_CAPTURES {
                return Err("too many investigation jobs".into());
            }
            results.insert(name.to_owned(), progress(&child.path()));
        }
    }
    Ok(Value::Object(results))
}

fn describe(path: &Path, name: &str) -> Result<Value> {
    let mut report = match name {
        TREE | SINGLE | "plan.json" | "investigation.json" | "report.json" => load(path, name)?,
        _ => json!({"kind":"extract_result"}),
    };
    let object = report.as_object_mut().ok_or("invalid job metadata")?;
    object.remove("captures");
    object.remove("branches");
    if name == TREE {
        object.insert("collections".into(), children(path)?);
        if !path.join("steps").symlink_metadata()?.is_dir() {
            return Err("missing investigation steps".into());
        }
        let count = fs::read_dir(path.join("steps"))?.try_fold(0u64, |n, e| -> Result<u64> {
            let entry = e?;
            Ok(n + u64::from(
                entry.file_type()?.is_file()
                    && entry.path().extension().is_some_and(|ext| ext == "json"),
            ))
        })?;
        object.insert("completed_steps".into(), count.into());
        object.insert(
            "traversal_sealed".into(),
            path.join("results/investigation.json").try_exists()?.into(),
        );
    } else if name == SINGLE {
        object.insert("collection".into(), progress(path));
    } else if name == "plan.json" && path.join("status.json").try_exists()? {
        object.insert("status".into(), load(path, "status.json")?);
    }
    Ok(report)
}

pub(super) fn list(dir: &Path, out: &mut impl Write) -> Result<bool> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let path = entry.path();
        if let Some(name @ (TREE | SINGLE | "plan.json")) = marker(&path)? {
            let plan = load(&path, name)?;
            let known = match name {
                TREE => {
                    plan.get("format").and_then(Value::as_str)
                        == Some("l2solver_investigation_job_v1")
                }
                SINGLE => {
                    plan.get("format").and_then(Value::as_str) == Some("l2solver_collection_job_v5")
                }
                _ => plan.pointer("/plan/identity").is_some() && plan.get("sha256").is_some(),
            };
            if known {
                writeln!(out, "{}", json!({"workspace":path,"plan":name}))?;
            }
        }
    }
    Ok(true)
}

pub(super) fn inspect(dir: &Path, out: &mut impl Write) -> Result<bool> {
    if !dir.symlink_metadata()?.is_dir() {
        return Err("expected directory".into());
    }
    let report = marker(dir)?.map(|name| describe(dir, name)).transpose()?;
    let mut usage = Usage::default();
    usage.walk(dir, None, 0)?;
    let mut status = json!({"directory":dir,"storage":usage,"usable_after_reserve":capacity(dir)?,"report":report});
    #[cfg(target_os = "linux")]
    status.as_object_mut().ok_or("invalid inventory")?.insert(
        "automatic_memory_budget".into(),
        l2_cli::system_memory::automatic_limit(Path::new("/proc"))?.into(),
    );
    writeln!(out, "{status}")?;
    Ok(true)
}
