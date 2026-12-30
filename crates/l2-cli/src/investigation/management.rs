//! One command boundary for private jobs, immutable results and separate search catalogs

mod artifacts;
pub(super) mod storage;
mod traversal;
use super::{
    collection_search, collections,
    tree::{self, Limits},
};
use crate::{
    RunOutcome,
    arguments::{
        CollectionArgs, InvestigationCommand as Cmd, StorageCommand, TreeLimits, WorkspaceCommand,
    },
};
use serde_json::Value;
use std::{
    error::Error,
    io::{self, Write},
    path::Path,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const TREE: &str = "investigation-plan.json";
const SINGLE: &str = "collection-plan.json";

pub fn manage(command: &Cmd, out: &mut impl Write) -> Result<RunOutcome> {
    // Existing extract jobs and sealed generic packages retain their native verifier and lifecycle
    if let Cmd::Resume {
        workspace,
        execution_memory_limit,
    } = command
        && workspace.join("plan.json").try_exists()?
    {
        return crate::extract_capture(
            &crate::arguments::ExportOptions {
                workspace: None,
                resume: true,
                execution_memory_limit: *execution_memory_limit,
                capture: workspace.clone(),
                output: None,
                require_tshark: false,
                recovery: crate::arguments::RecoveryOptions::default(),
            },
            out,
        );
    }
    if let Cmd::Verify { directory, source } = command
        && directory.join("manifest.json").try_exists()?
    {
        return crate::result_directory::verify_extract(
            &crate::arguments::VerifyExtractOptions {
                directory: directory.clone(),
                source: Some(source.clone()),
                manifest_sha256: None,
                json: true,
            },
            out,
        )
        .map(crate::completion_outcome);
    }
    crate::workbench_outcome(run(command, out))
}

fn run(command: &Cmd, out: &mut impl Write) -> Result<bool> {
    match command {
        Cmd::Investigate {
            capture,
            output,
            workspace,
            disposable,
            fragment_map,
            limits,
        } => traversal::start(
            capture,
            output,
            workspace.as_deref(),
            *disposable,
            fragment_map.as_deref(),
            limits,
            out,
        ),
        Cmd::Extend {
            workspace,
            output,
            new_workspace,
            limits,
        } => traversal::extend(workspace, output, new_workspace.as_deref(), limits, out),
        Cmd::Resume {
            workspace,
            execution_memory_limit: None,
        } => resume(workspace, out),
        Cmd::Resume { .. } => Err("--execution-memory-limit requires an extract workspace".into()),
        Cmd::Verify { directory, source } => verify(directory, source, false, None, out),
        Cmd::Status { directory }
        | Cmd::Storage {
            command: StorageCommand::Status { directory },
        }
        | Cmd::Workspace {
            command: WorkspaceCommand::Inspect { directory },
        } => storage::inspect(directory, out),
        Cmd::Workspace {
            command: WorkspaceCommand::List { directory },
        } => storage::list(directory, out),
        Cmd::Workspace {
            command: WorkspaceCommand::Clean { directory, dry_run },
        } => scratch(directory, !dry_run, out),
        Cmd::Search {
            directory,
            query,
            unresolved,
        } => search(directory, Some(query), *unresolved, out),
        Cmd::Artifacts { directory } => search(directory, None, false, out),
        Cmd::Unresolved {
            directory,
            status,
            summary,
        } => collection_search::unresolved(directory, status.as_deref(), *summary, out),
        Cmd::Index { directory, output } => collection_search::index(directory, output, out),
        Cmd::Provenance {
            directory,
            artifact,
        } => collection_search::provenance(directory, artifact, out),
        Cmd::ExportArtifact {
            directory,
            artifact,
            output,
        } => artifacts::export(directory, artifact, output, out),
    }
}

fn search(
    path: &Path,
    query: Option<&str>,
    unresolved: bool,
    out: &mut impl Write,
) -> Result<bool> {
    if path.symlink_metadata()?.is_file() {
        collection_search::query(path, query, unresolved, out)
    } else {
        collection_search::run(path, query, unresolved, out)
    }
}

fn load(dir: &Path, name: &str) -> Result<Value> {
    if !dir.symlink_metadata()?.is_dir() {
        return Err("expected a directory".into());
    }
    let max = if name == "investigation.json" {
        tree::MAX_INDEX_BYTES
    } else {
        128 << 10
    };
    let bytes = collections::read(dir, name, max)
        .map_err(|e| format!("cannot read {}: {e}", dir.join(name).display()))?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn path<'a>(plan: &'a Value, name: &str) -> Result<&'a Path> {
    plan.get(name)
        .and_then(Value::as_str)
        .map(Path::new)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| format!("invalid saved {name} path").into())
}

fn saved_limits(record: &Value) -> Result<Limits> {
    let limits: Limits = serde_json::from_value(
        record
            .get("limits")
            .ok_or("missing frozen investigation limits")?
            .clone(),
    )?;
    limits.validate()?;
    Ok(limits)
}

fn resume(dir: &Path, out: &mut impl Write) -> Result<bool> {
    let tree = dir.join(TREE).try_exists()?;
    let plan = load(dir, if tree { TREE } else { SINGLE })?;
    let capture = path(&plan, "capture")?;
    let output = path(&plan, "output")?;
    let result = if tree {
        let result = tree::run(
            capture,
            output,
            plan.get("fragment_map").and_then(Value::as_str),
            false,
            None,
            Some(dir),
            saved_limits(&plan)?,
        )?;
        traversal::advise(&result, Some(dir), capture, output, None)?;
        result
    } else {
        collections::run(capture, output, None, Some(dir), false)?
    };
    report(result, false, out)
}

fn verify(
    dir: &Path,
    source: &Path,
    recursive: bool,
    fields: Option<&str>,
    out: &mut impl Write,
) -> Result<bool> {
    let result = if recursive || dir.join("investigation.json").try_exists()? {
        let index = load(dir, "investigation.json")?;
        let mapping = index
            .get("fragment_fields")
            .and_then(Value::as_array)
            .map(|fields| {
                fields
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            });
        tree::run(
            source,
            dir,
            fields.or(mapping.as_deref()),
            true,
            None,
            None,
            saved_limits(&index)?,
        )?
    } else {
        collections::run(source, dir, None, None, true)?
    };
    report(result, true, out)
}

fn scratch(dir: &Path, clean: bool, out: &mut impl Write) -> Result<bool> {
    if dir.join(TREE).try_exists()? {
        writeln!(out, "{}", tree::scratch(dir, clean)?)?;
        Ok(true)
    } else if dir.join(SINGLE).try_exists()? {
        let plan = load(dir, SINGLE)?;
        collections::scratch_inventory(
            path(&plan, "capture")?,
            path(&plan, "output")?,
            dir,
            clean,
            out,
        )
    } else {
        Err("no owned collection scratch record in this workspace".into())
    }
}
fn report(mut report: Value, verify: bool, output: &mut impl Write) -> Result<bool> {
    let complete = report
        .get("complete")
        .and_then(serde_json::Value::as_bool)
        .ok_or("missing collection status")?;
    if verify {
        // Keep the replay verdict separate from the frozen coverage report
        report
            .as_object_mut()
            .ok_or("invalid collection report")?
            .insert("verified".into(), true.into());
        writeln!(
            io::stderr().lock(),
            "Verification passed. Investigation coverage is {}.",
            if complete { "complete" } else { "partial" }
        )?;
    }
    writeln!(output, "{report}")?;
    Ok(complete)
}

pub fn collect(args: &CollectionArgs, out: &mut impl Write) -> Result<bool> {
    if args.inspect_scratch || args.clean_scratch {
        return collect_scratch(args, out);
    }
    let dir = &args.directory;
    let resume = args.resume.as_deref();
    let tree = args.recursive
        || args.fragment_map.is_some()
        || resume.is_some_and(|p| p.join(TREE).is_file())
        || (args.verify && dir.join("investigation.json").try_exists()?);
    if args.limits != TreeLimits::default() {
        if !tree {
            return Err("tree limits require --recursive or --fragment-map".into());
        }
        if resume.is_some() || args.verify {
            return Err("resume and verification use saved limits".into());
        }
    }
    if args.verify {
        return verify(dir, &args.capture, tree, args.fragment_map.as_deref(), out);
    }
    let result = if tree {
        let frozen = resume.map(|job| load(job, TREE)).transpose()?;
        let limits = match &frozen {
            Some(plan) => saved_limits(plan)?,
            None => Limits::resolve(&args.limits, dir, args.workspace.as_deref())?,
        };
        let saved = frozen
            .as_ref()
            .and_then(|p| p.get("fragment_map"))
            .and_then(Value::as_str);
        tree::run(
            &args.capture,
            dir,
            args.fragment_map.as_deref().or(saved),
            false,
            args.workspace.as_deref(),
            resume,
            limits,
        )?
    } else {
        collections::run(&args.capture, dir, args.workspace.as_deref(), resume, false)?
    };
    if tree {
        traversal::advise(
            &result,
            resume.or(args.workspace.as_deref()),
            &args.capture,
            dir,
            args.fragment_map.as_deref(),
        )?;
    }
    report(result, false, out)
}

fn collect_scratch(args: &CollectionArgs, out: &mut impl Write) -> Result<bool> {
    let dir = args
        .resume
        .as_deref()
        .ok_or("scratch inspection requires --resume")?;
    if dir.join(TREE).try_exists()? {
        use crate::export::workspace_files::destination;
        let plan = load(dir, TREE)?;
        if destination(&args.capture)? != path(&plan, "capture")?
            || destination(&args.directory)? != path(&plan, "output")?
        {
            return Err("scratch request does not match the saved investigation".into());
        }
        return scratch(dir, args.clean_scratch, out);
    }
    collections::scratch_inventory(&args.capture, &args.directory, dir, args.clean_scratch, out)
}
