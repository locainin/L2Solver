//! Fork a completed investigation into a new, independent plan and publication.
//! Reuse verified collection packages only. Traverse again under the larger limits

use super::super::{collection_search, parse_fields};
use super::{
    Job, Limits, MAX_INDEX_BYTES, PLAN, Plan, Result, Value, Workspace, collections, files,
    publish, sha256,
};
use l2_workbench::job::cache::SourceIdentity;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::File, io::Write, path::Path};

const RECEIPT: &str = "reuse.json";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reuse {
    parent_index_sha256: String,
    parent_plan_sha256: String,
    parent_limits: Limits,
    pub packages: BTreeMap<String, String>,
}

impl Reuse {
    pub(super) fn load(path: &Path, plan: &Plan) -> Result<Option<Self>> {
        let Some(hash) = &plan.reuse_sha256 else {
            return Ok(None);
        };
        let bytes = collections::read(path, RECEIPT, 1 << 20)?;
        if sha256(&bytes) != *hash {
            return Err("investigation reuse receipt changed".into());
        }
        let receipt: Self = serde_json::from_slice(&bytes)?;
        receipt.parent_limits.validate()?;
        receipt.parent_limits.check_extension(plan.limits)?;
        if !receipt.packages.contains_key("root")
            || receipt.packages.len() > receipt.parent_limits.max_captures
        {
            return Err("invalid reused package inventory".into());
        }
        Ok(Some(receipt))
    }

    pub(super) fn check(dir: &Path, capture: &Path, expected: &str) -> Result<Value> {
        collections::verify_package(dir)?;
        let bytes = collections::read(dir, "report.json", 64 << 10)?;
        let report: Value = serde_json::from_slice(&bytes)?;
        let SourceIdentity::Sha256(hash) = SourceIdentity::sha256_file(capture)? else {
            return Err("missing reused capture identity".into());
        };
        if sha256(&bytes) != expected
            || report.pointer("/source/source_id").and_then(Value::as_str)
                != Some(format!("sha256:{hash}").as_str())
        {
            return Err("reused collection differs from verified parent".into());
        }
        Ok(report)
    }
}

pub(in crate::investigation) fn extend(
    path: &Path,
    output: &Path,
    new_job: &Path,
    limits: Limits,
) -> Result<Value> {
    let path = files::destination(path)?;
    if !path.symlink_metadata()?.is_dir() {
        return Err("expected an investigation workspace".into());
    }
    let plan: Plan = serde_json::from_slice(&collections::read(&path, PLAN, 128 << 10)?)?;
    plan.limits.validate()?;
    plan.limits.check_extension(limits)?;
    let output = files::destination(output)?;
    let next = files::destination(new_job)?;
    files::check_paths(&next, &plan.capture, &output)?;
    for new in [&next, &output] {
        if new.starts_with(&path) || new.starts_with(&plan.output) {
            return Err("extension may not overwrite or enter its parent investigation".into());
        }
        publish::check_new_directory_destination(new)?;
    }
    collections::with_cancellation(|control| {
        let mut old = Workspace::open(
            &path,
            &plan.capture,
            &plan.output,
            plan.fragment_map.as_deref(),
            plan.limits,
            true,
        )?;
        old.inspect_only = true;
        let receipt = old.audit(&plan, control)?;
        let mut new_plan = Plan::new(&plan.capture, &output, plan.fragment_map.as_deref(), limits)?;
        if new_plan.source_sha256 != old.source {
            return Err("source changed during extension".into());
        }
        old.fork(&next, &mut new_plan, &receipt, control)?;
        // The larger traversal needs no open file or lock from the original case
        drop(old);
        let mut job = Workspace::open(
            &next,
            &plan.capture,
            &output,
            plan.fragment_map.as_deref(),
            limits,
            true,
        )?;
        let keys = plan.fragment_map.as_deref().map(parse_fields).transpose()?;
        job.run(&plan.capture, &output, keys, limits, control)
    })
}

impl Workspace {
    fn audit(&mut self, plan: &Plan, control: &Job) -> Result<Reuse> {
        let index = collections::read(&self.results, "investigation.json", MAX_INDEX_BYTES)?;
        let fields = plan.fragment_map.as_deref().map(parse_fields).transpose()?;
        self.run(&plan.capture, &plan.output, fields, plan.limits, control)?;
        let mut packages = BTreeMap::new();
        collection_search::visit_index(&index, |name, _| {
            packages.insert(
                name.to_owned(),
                sha256(&collections::read(
                    &self.results.join(name),
                    "report.json",
                    64 << 10,
                )?),
            );
            Ok(())
        })?;
        Ok(Reuse {
            parent_index_sha256: sha256(&index),
            parent_plan_sha256: sha256(&serde_json::to_vec(plan)?),
            parent_limits: plan.limits,
            packages,
        })
    }

    fn fork(&self, path: &Path, plan: &mut Plan, receipt: &Reuse, control: &Job) -> Result<()> {
        let bytes = serde_json::to_vec(receipt)?;
        plan.reuse_sha256 = Some(sha256(&bytes));
        // Install the plan, provenance receipt and independent copies atomically.
        // No hard links connect writable workspace or publication bytes
        publish::create_directory_with_precommit(
            path,
            |stage| {
                let _lock = Self::initialize(stage, plan)?;
                File::create_new(stage.join(RECEIPT))?.write_all(&bytes)?;
                let results = stage.join("results");
                for (name, digest) in &receipt.packages {
                    control.check_cancelled()?;
                    self.copy_child(&results, name, true)?;
                    if sha256(&collections::read(
                        &results.join(name),
                        "report.json",
                        64 << 10,
                    )?) != *digest
                    {
                        return Err("parent collection changed during extension".into());
                    }
                }
                Ok(())
            },
            || {
                control.check_cancelled()?;
                self.check()
            },
        )?;
        Ok(())
    }
}
