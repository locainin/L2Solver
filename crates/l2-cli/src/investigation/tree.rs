//! Automatic or operator-mapped, content-addressed child captures in one atomic publication

pub(super) mod fragments;
mod limits;
mod workspace;
use super::{
    collection_search::{self, Limitations},
    collections,
};
use l2_workbench::job::Job;
pub(super) use limits::Limits;
use serde_json::{Value, json};
use std::{
    collections::{HashSet, VecDeque},
    error::Error,
    fs, io,
    path::Path,
};
pub(super) use workspace::{extend, scratch};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
pub(super) const MAX_INDEX_BYTES: u64 = 32 << 20;
pub(super) const MAX_CAPTURES: usize = 1024;
const MAX_CHILD_BYTES: usize = 256 << 20;

fn parse_fields(fields: &str) -> Result<[&str; 4]> {
    let keys: [&str; 4] = fields
        .split(',')
        .map(str::trim)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| "expected four comma-separated fragment field names")?;
    if keys.iter().any(|k| k.is_empty() || k.len() > 128)
        || keys.iter().collect::<HashSet<_>>().len() != 4
    {
        return Err(
            "fragment mapping requires four distinct nonempty field names up to 128 bytes".into(),
        );
    }
    Ok(keys)
}

pub(super) fn run(
    capture: &Path,
    directory: &Path,
    fields: Option<&str>,
    verify: bool,
    workspace: Option<&Path>,
    resume: Option<&Path>,
    limits: Limits,
) -> Result<Value> {
    let keys = fields.map(parse_fields).transpose()?;
    limits.validate()?;
    if capture == Path::new("-") {
        return Err("recursive investigation requires a stable capture file".into());
    }
    if verify && (workspace.is_some() || resume.is_some())
        || (workspace.is_some() && resume.is_some())
    {
        return Err("choose one investigation operation".into());
    }
    if !(verify || resume.is_some() && directory.try_exists()?) {
        crate::publish::check_new_directory_destination(directory)
            .map_err(|e| format!("investigation output {}: {e}", directory.display()))?;
    }
    collections::with_cancellation(|control| {
        if let Some(path) = workspace.or(resume) {
            let mut job = workspace::Workspace::open(
                path,
                capture,
                directory,
                fields,
                limits,
                resume.is_some(),
            )?;
            return job.run(capture, directory, keys, limits, control);
        }
        let analyze = |stage: &Path| build(capture, stage, keys, control, limits, None);
        let summary = if verify {
            // Reconstruct the traversal from the original. Never follow links from a supplied index
            if !directory
                .symlink_metadata()
                .map_err(|e| format!("investigation {}: {e}", directory.display()))?
                .is_dir()
            {
                return Err("expected investigation directory".into());
            }
            let private = collections::replay_directory()?;
            let summary = analyze(private.path())?;
            compare(private.path(), directory)?;
            summary
        } else {
            crate::publish::create_directory_with_precommit(directory, analyze, || {
                control.check_cancelled()?;
                Ok(())
            })?
        };
        Ok(summary)
    })
}

struct Tree {
    limits: Limits,
    durable: bool,
    seen: HashSet<String>,
    queue: VecDeque<(usize, String)>,
    captures: Vec<Value>,
    branches: Vec<Value>,
    manifests: usize,
    child_bytes: usize,
    branch_bytes: u64,
    limitations: Limitations,
}

impl Tree {
    fn append(&mut self, receipt: Value) -> Result<()> {
        // Bound cumulative queue evidence before retaining another parsed receipt
        self.branch_bytes = self
            .branch_bytes
            .checked_add(serde_json::to_vec(&receipt)?.len() as u64)
            .filter(|n| *n <= MAX_INDEX_BYTES)
            .ok_or("investigation branches exceed 32 MiB")?;
        self.limitations.observe_branch(&receipt)?;
        self.branches.push(receipt);
        Ok(())
    }

    fn follow(
        &mut self,
        root: &Path,
        group: &fragments::Group,
        depth: usize,
        parent: &str,
    ) -> Result<()> {
        let mut receipt = serde_json::Map::new();
        receipt.insert("parent".into(), json!(parent));
        receipt.insert("sha256".into(), json!(group.hash));
        receipt.insert("parts".into(), json!(group.parts));
        let result = if depth >= self.limits.max_depth {
            Err(json!("depth_limit"))
        } else if !self.seen.contains(&group.hash) && self.seen.len() >= self.limits.max_captures {
            Err(json!("capture_count_limit"))
        } else {
            let dir = if depth == 0 { "root" } else { parent };
            group.assemble(&root.join(dir), &mut self.child_bytes, self.limits)?
        };
        match result {
            Err(reason) => {
                receipt.insert("status".into(), json!("blocked"));
                receipt.insert("reason".into(), reason);
            }
            Ok(bytes) => {
                // Every delivery is independently checked, even if the child is already queued
                receipt.insert("status".into(), json!("completed"));
                let fresh = self.seen.insert(group.hash.clone());
                receipt.insert("reused".into(), json!(!fresh));
                if fresh {
                    if !collections::valid_digest(&group.hash)
                        || l2_workbench::sha256(&bytes) != group.hash
                    {
                        return Err("invalid child digest".into());
                    }
                    workspace::persist(
                        &root.join(format!("{}.pcap", group.hash)),
                        &bytes,
                        self.durable,
                    )?;
                    self.queue.push_back((depth + 1, group.hash.clone()));
                }
            }
        }
        self.append(Value::Object(receipt))
    }
}

fn build(
    source: &Path,
    root: &Path,
    fields: Option<[&str; 4]>,
    control: &Job,
    limits: Limits,
    mut workspace: Option<&mut workspace::Workspace>,
) -> Result<Value> {
    let mut tree = Tree {
        limits,
        durable: workspace.is_some(),
        manifests: limits.max_manifests,
        seen: HashSet::new(),
        queue: VecDeque::from([(0, "root".to_owned())]),
        captures: Vec::new(),
        branches: Vec::new(),
        child_bytes: 0,
        branch_bytes: 0,
        limitations: Limitations::default(),
    };
    let mut total = 0u64;
    let mut complete = true;
    while let Some((depth, name)) = tree.queue.pop_front() {
        let capture = if depth == 0 {
            source.to_owned()
        } else {
            root.join(format!("{name}.pcap"))
        };
        let dir = root.join(&name);
        control.check_cancelled()?;
        let child = control.child(&name);
        let report = if let Some(work) = workspace.as_deref() {
            work.child(&capture, &name, &child)?
        } else {
            fs::create_dir(&dir)?;
            collections::disposable(&capture, &dir, &child)?
        };
        let digest = collection_search::source_digest(&report)?;
        if depth == 0 {
            if workspace.as_ref().is_some_and(|w| w.source != digest) {
                return Err("investigation source changed".into());
            }
            tree.seen.insert(digest.to_owned());
        } else if name != digest {
            return Err("child capture identity changed".into());
        }
        let count = report
            .get("distinct_archives")
            .and_then(Value::as_u64)
            .ok_or("missing archive count")?;
        // Recount restored reports as well as fresh work so resume retains upstream failures
        tree.limitations.observe_report(&report)?;
        total += count;
        complete &= report.get("complete") == Some(&Value::Bool(true));
        tree.captures.push(json!({"sha256":digest,"directory":name,"depth":depth,
            "receipts_sha256":report.get("receipts_sha256"),"complete":report.get("complete"),"distinct_archives":count}));
        if let Some(work) = workspace.as_deref_mut()
            && work.restore(&mut tree, &report, depth)?
        {
            continue;
        }
        let start = tree.branches.len();
        for group in fragments::groups(&dir, digest, fields, &mut tree.manifests, control, limits)?
        {
            control.check_cancelled()?;
            tree.follow(root, &group, depth, digest)?;
        }
        if let Some(work) = workspace.as_deref_mut() {
            work.commit(&tree, &report, start)?;
        }
    }
    finish(tree, root, fields, total, complete)
}

fn finish(
    tree: Tree,
    root: &Path,
    fields: Option<[&str; 4]>,
    total: u64,
    complete: bool,
) -> Result<Value> {
    let blocked = tree.limitations.blocked_branches;
    let mut summary = json!({"format":"l2solver_investigation_v1","fragment_fields":fields,"limits":tree.limits,
        "capture_count":tree.captures.len(),"archives_across_captures":total,
        "blocked_branches":blocked,"complete":complete && blocked == 0});
    let mut index = summary
        .as_object()
        .ok_or("missing investigation summary")?
        .clone();
    index.insert("captures".into(), Value::Array(tree.captures));
    index.insert("branches".into(), Value::Array(tree.branches));
    let bytes = serde_json::to_vec(&index)?;
    if u64::try_from(bytes.len())? > MAX_INDEX_BYTES {
        return Err("investigation index exceeds 32 MiB".into());
    }
    workspace::persist(&root.join("investigation.json"), &bytes, tree.durable)?;
    // Keep derived diagnostics outside the sealed index for byte-exact historical replay
    let fields = summary
        .as_object_mut()
        .ok_or("missing investigation summary")?;
    fields.insert("index_sha256".into(), json!(l2_workbench::sha256(&bytes)));
    fields.insert(
        "limitations".into(),
        serde_json::to_value(tree.limitations)?,
    );
    Ok(summary)
}

fn file_digest(path: &Path, max: u64) -> Result<String> {
    let (_, digest) = crate::input::hash_reader(
        &mut crate::input::regular_no_follow(path)?,
        max,
        || io::Error::other("oversize investigation file"),
        || Ok(()),
    )?;
    Ok(digest)
}

fn compare(reference: &Path, directory: &Path) -> Result<()> {
    if !directory.symlink_metadata()?.is_dir() {
        return Err("expected an investigation directory".into());
    }
    for item in fs::read_dir(reference)? {
        let item = item?;
        let path = directory.join(item.file_name());
        if item.file_type()?.is_dir() {
            collections::compare(&item.path(), &path)?;
        } else if file_digest(&item.path(), MAX_CHILD_BYTES as u64)?
            != file_digest(&path, MAX_CHILD_BYTES as u64)?
        {
            return Err(
                format!("investigation file differs from replay: {}", path.display()).into(),
            );
        }
    }
    for item in fs::read_dir(directory)? {
        if !reference.join(item?.file_name()).try_exists()? {
            return Err("unexpected investigation entry".into());
        }
    }
    Ok(())
}
