//! Reconstruct the queue from a sealed prefix of per-capture traversal decisions

mod extension;
mod publication;
use extension::Reuse;
pub(in crate::investigation) use extension::extend;

use super::{Limits, MAX_INDEX_BYTES, Result, Tree, collections};
use crate::{export::workspace_files as files, publish};
use l2_workbench::{
    job::{Job, cache::SourceIdentity},
    sha256,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

const PLAN: &str = "investigation-plan.json";
const FORMAT: &str = "l2solver_investigation_job_v1";

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Plan {
    format: String,
    capture: PathBuf,
    output: PathBuf,
    source_sha256: String,
    fragment_map: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reuse_sha256: Option<String>,
    limits: Limits,
}

impl Plan {
    fn new(capture: &Path, output: &Path, fields: Option<&str>, limits: Limits) -> Result<Self> {
        let SourceIdentity::Sha256(hash) = SourceIdentity::sha256_file(capture)? else {
            return Err("missing investigation source identity".into());
        };
        Ok(Self {
            format: FORMAT.into(),
            capture: files::destination(capture)?,
            output: files::destination(output)?,
            source_sha256: hash,
            fragment_map: fields.map(str::to_owned),
            reuse_sha256: None,
            limits,
        })
    }
}

pub(super) struct Workspace {
    path: PathBuf,
    lock: File,
    results: PathBuf,
    pub source: String,
    previous: String,
    next: usize,
    reuse: Option<Reuse>,
    inspect_only: bool,
}

impl Workspace {
    fn initialize(stage: &Path, plan: &Plan) -> Result<File> {
        let encoded = serde_json::to_vec(plan)?;
        let lock = files::lock(&stage.canonicalize()?)?;
        File::create_new(stage.join(PLAN))?.write_all(&encoded)?;
        for name in ["jobs", "steps", "results"] {
            let mut dir = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                dir.mode(0o700);
            }
            dir.create(stage.join(name))?;
        }
        Ok(lock)
    }

    pub fn open(
        path: &Path,
        capture: &Path,
        output: &Path,
        fields: Option<&str>,
        limits: Limits,
        resume: bool,
    ) -> Result<Self> {
        let path = files::destination(path)
            .map_err(|e| format!("investigation workspace {}: {e}", path.display()))?;
        let mut plan = Plan::new(capture, output, fields, limits)?;
        files::check_paths(&path, &plan.capture, &plan.output)?;
        let lock = if resume {
            let lock = files::lock(&path)?;
            let bytes = collections::read(&path, PLAN, 128 << 10)?;
            plan.reuse_sha256 = serde_json::from_slice::<Plan>(&bytes)?.reuse_sha256;
            if bytes != serde_json::to_vec(&plan)? {
                return Err("investigation plan, source or destination changed".into());
            }
            lock
        } else {
            publish::create_directory(&path, |stage| Self::initialize(stage, &plan))?
        };
        let reuse = Reuse::load(&path, &plan)?;
        let encoded = serde_json::to_vec(&plan)?;
        let results = path.join("results");
        let job = Self {
            path,
            lock,
            results,
            source: plan.source_sha256,
            previous: sha256(&encoded),
            next: 0,
            reuse,
            inspect_only: false,
        };
        job.check()?;
        Ok(job)
    }

    pub fn run(
        &mut self,
        capture: &Path,
        output: &Path,
        fields: Option<[&str; 4]>,
        limits: Limits,
        control: &Job,
    ) -> Result<Value> {
        if !self.inspect_only {
            let _ = writeln!(
                io::stderr().lock(),
                "Investigation workspace ready. If interrupted, run l2solver resume {}",
                crate::publish::quote_path(&self.path)
            );
        }
        let summary = super::build(
            capture,
            &self.results.clone(),
            fields,
            control,
            limits,
            Some(self),
        )?;
        self.publish(capture, output, &summary, control)?;
        Ok(summary)
    }

    pub fn check(&self) -> Result<()> {
        files::verify_directory(&self.path, &self.lock)?;
        for name in ["jobs", "steps", "results"] {
            let path = self.path.join(name);
            if !path.symlink_metadata()?.is_dir() {
                return Err("investigation directory replaced".into());
            }
            files::verify_directory(&path, &File::open(&path)?)?;
        }
        Ok(())
    }

    pub fn child(&self, capture: &Path, name: &str, control: &Job) -> Result<Value> {
        self.check()?;
        let dir = self.results.join(name);
        if self.inspect_only && (!self.step().try_exists()? || !dir.try_exists()?) {
            return Err("parent investigation has unfinished steps or missing results".into());
        }
        if let Some(digest) = self.reuse.as_ref().and_then(|r| r.packages.get(name)) {
            return Reuse::check(&dir, capture, digest);
        }
        collections::child(
            capture,
            &self.results.join(name),
            &self.path.join("jobs").join(name),
            control,
        )
    }

    fn step(&self) -> PathBuf {
        self.path
            .join("steps")
            .join(format!("{:04}.json", self.next))
    }

    pub fn restore(&mut self, tree: &mut Tree, report: &Value, depth: usize) -> Result<bool> {
        let path = self.step();
        if !path.try_exists()? {
            if self.inspect_only {
                return Err("missing parent checkpoint".into());
            }
            return Ok(false);
        }
        let bytes = collections::read(
            &self.path.join("steps"),
            &format!("{:04}.json", self.next),
            MAX_INDEX_BYTES,
        )?;
        let step: Step = serde_json::from_slice(&bytes)?;
        if step.seal != self.seal(&step.delta, report)?
            || step.delta.manifests > tree.manifests
            || step.delta.child_bytes < tree.child_bytes
            || step.delta.child_bytes > tree.limits.max_total_bytes
        {
            return Err("investigation checkpoint disagrees with committed traversal".into());
        }
        tree.manifests = step.delta.manifests;
        tree.child_bytes = step.delta.child_bytes;
        for receipt in step.delta.branches {
            match receipt.get("status").and_then(Value::as_str) {
                Some("completed") => {
                    let hash = receipt
                        .get("sha256")
                        .and_then(Value::as_str)
                        .filter(|h| collections::valid_digest(h))
                        .ok_or("invalid child digest in checkpoint")?;
                    let fresh = tree.seen.insert(hash.to_owned());
                    if receipt.get("reused") != Some(&Value::Bool(!fresh))
                        || depth >= tree.limits.max_depth
                        || tree.seen.len() > tree.limits.max_captures
                    {
                        return Err("checkpoint exceeds investigation bounds".into());
                    }
                    if fresh {
                        let file = self.results.join(format!("{hash}.pcap"));
                        if super::file_digest(&file, tree.limits.max_child_bytes as u64)? != hash {
                            return Err("retained child capture changed".into());
                        }
                        tree.queue.push_back((depth + 1, hash.to_owned()));
                    }
                }
                Some("blocked") => {}
                _ => return Err("invalid investigation checkpoint disposition".into()),
            }
            tree.append(receipt)?;
        }
        self.previous = step.seal;
        self.next += 1;
        Ok(true)
    }

    fn seal(&self, delta: &Delta, report: &Value) -> Result<String> {
        Ok(sha256(&serde_json::to_vec(&(
            &self.previous,
            self.next,
            report,
            delta,
        ))?))
    }

    pub fn commit(&mut self, tree: &Tree, report: &Value, start: usize) -> Result<()> {
        self.check()?;
        let delta = Delta {
            child_bytes: tree.child_bytes,
            manifests: tree.manifests,
            branches: tree
                .branches
                .get(start..)
                .ok_or("invalid branch cursor")?
                .to_vec(),
        };
        let seal = self.seal(&delta, report)?;
        let bytes = serde_json::to_vec(&Step {
            seal: seal.clone(),
            delta,
        })?;
        if bytes.len() as u64 > MAX_INDEX_BYTES {
            return Err("investigation checkpoint is oversized".into());
        }
        publish::create(&self.step(), |f| f.write_all(&bytes))?;
        self.previous = seal;
        self.next += 1;
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    seal: String,
    delta: Delta,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Delta {
    manifests: usize,
    child_bytes: usize,
    branches: Vec<Value>,
}

pub(super) fn persist(file: &Path, bytes: &[u8], durable: bool) -> Result<()> {
    if durable {
        // A crash before the step commit may have installed these exact bytes
        if file.try_exists()? {
            if super::file_digest(file, bytes.len() as u64)? != sha256(bytes) {
                return Err("retained investigation file changed".into());
            }
        } else {
            publish::create(file, |f| f.write_all(bytes))?;
        }
    } else {
        File::create_new(file)?.write_all(bytes)?;
    }
    Ok(())
}

pub(in crate::investigation) fn scratch(path: &Path, clean: bool) -> Result<Value> {
    let path = files::destination(path)?;
    let _lock = files::lock(&path)?;
    let plan: Plan = serde_json::from_slice(&collections::read(&path, PLAN, 128 << 10)?)?;
    let mut expected = Plan::new(
        &plan.capture,
        &plan.output,
        plan.fragment_map.as_deref(),
        plan.limits,
    )?;
    expected.reuse_sha256.clone_from(&plan.reuse_sha256);
    Reuse::load(&path, &plan)?;
    if plan != expected {
        return Err("investigation source or plan changed".into());
    }
    files::check_paths(&path, &plan.capture, &plan.output)?;
    for subdir in ["jobs", "results"] {
        let child = path.join(subdir);
        files::verify_directory(&child, &File::open(&child)?)?;
    }
    let mut attempts = Vec::new();
    let mut bytes = 0u64;
    for entry in fs::read_dir(path.join("jobs"))? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "invalid child job name")?;
        let source = if name == "root" {
            plan.capture.clone()
        } else if collections::valid_digest(&name) {
            path.join("results").join(format!("{name}.pcap"))
        } else {
            continue;
        };
        if !entry.file_type()?.is_dir() || !entry.path().join(".collection-attempt").try_exists()? {
            continue;
        }
        let mut result = Vec::new();
        collections::scratch_inventory(
            &source,
            &path.join("results").join(&name),
            &entry.path(),
            clean,
            &mut result,
        )?;
        let item: Value = serde_json::from_slice(&result)?;
        bytes = bytes
            .checked_add(
                item.get("bytes")
                    .and_then(Value::as_u64)
                    .ok_or("missing scratch bytes")?,
            )
            .ok_or("scratch count overflow")?;
        attempts.push(item);
    }
    Ok(
        json!({"present":!attempts.is_empty(),"bytes":bytes,"removed":clean && !attempts.is_empty(),"attempts":attempts}),
    )
}
