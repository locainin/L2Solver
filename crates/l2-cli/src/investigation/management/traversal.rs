//! Keep each traversal policy and its published package immutable

use super::{Limits, Result, TREE, TreeLimits, load, report, saved_limits, tree};
use serde_json::Value;
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
};

fn destination(path: &Path, workspace: Option<&Path>) -> Result<(PathBuf, PathBuf)> {
    // A trailing separator must never put a job inside its own publication
    let name = path
        .file_name()
        .ok_or("expected an investigation directory name")?;
    let output = path.with_file_name(name);
    let job = workspace.map_or_else(
        || {
            let mut sibling = name.to_owned();
            sibling.push(".job");
            output.with_file_name(sibling)
        },
        Path::to_owned,
    );
    Ok((output, job))
}

pub(super) fn start(
    input: &Path,
    output: &Path,
    workspace: Option<&Path>,
    disposable: bool,
    mapping: Option<&str>,
    options: &TreeLimits,
    out: &mut impl Write,
) -> Result<bool> {
    let (output, job) = destination(output, workspace)?;
    let job = (!disposable).then_some(job.as_path());
    let limits = Limits::resolve(options, &output, job)?;
    let result = tree::run(input, &output, mapping, false, job, None, limits)?;
    advise(&result, job, input, &output, mapping)?;
    report(result, false, out)
}

pub(super) fn extend(
    original: &Path,
    output: &Path,
    workspace: Option<&Path>,
    options: &TreeLimits,
    out: &mut impl Write,
) -> Result<bool> {
    let plan = load(original, TREE)?;
    let (output, job) = destination(output, workspace)?;
    let limits = saved_limits(&plan)?.extension(options, &output, &job)?;
    let result = tree::extend(original, &output, &job, limits)?;
    advise(
        &result,
        Some(&job),
        super::path(&plan, "capture")?,
        &output,
        None,
    )?;
    report(result, false, out)
}

use crate::publish::quote_path as quote;

// Advice is invocation-specific and stays outside the sealed result
pub(super) fn advise(
    result: &Value,
    job: Option<&Path>,
    input: &Path,
    output: &Path,
    mapping: Option<&str>,
) -> Result<()> {
    let count = result
        .pointer("/limitations/depth_limited_branches")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if count == 0 {
        return Ok(());
    }
    let limits = saved_limits(result)?;
    let depth = (limits.max_depth + 4).min(32);
    if depth == limits.max_depth {
        writeln!(
            io::stderr().lock(),
            "{count} branches reached maximum depth {depth}. Inspect their source members with l2solver unresolved {}.",
            quote(output)
        )?;
        return Ok(());
    }
    let mut next = output.as_os_str().to_owned();
    next.push(format!("-depth-{depth}"));
    let command = job.map_or_else(|| {
        let mut start = format!(
            "l2solver investigate {} --disposable --max-captures {} --max-members {} --max-manifests {} --max-child-bytes {} --max-total-bytes {}",
            quote(input),
            limits.max_captures,
            limits.max_members,
            limits.max_manifests,
            limits.max_child_bytes,
            limits.max_total_bytes
        );
        if let Some(mapping) = mapping {
            start.push_str(" --fragment-map ");
            start.push_str(&quote(Path::new(mapping)));
        }
        start
    }, |dir| format!("l2solver extend {}", quote(dir)));
    let next = quote(Path::new(&next));
    writeln!(
        io::stderr().lock(),
        "{count} branches reached depth {}. To continue in a new case, run {command} -o {next} --max-depth {depth}",
        limits.max_depth
    )?;
    Ok(())
}
