//! Immutable evidence and bounded SHA-256 verification for restartable jobs

use super::{Context, Job, Result, plan::Action};
use crate::{bounded_json, input, publish};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};

pub(super) fn digest(bytes: &[u8]) -> String {
    l2_core::hex::encode_hex(&Sha256::digest(bytes))
}

pub(super) fn destination(path: &Path, resume: bool) -> Result<bool> {
    match publish::check_new_directory_destination(path) {
        Ok(()) => Ok(false),
        Err(e) if resume && e.kind() == io::ErrorKind::AlreadyExists => {
            input::regular_no_follow(path)?;
            Ok(true)
        }
        Err(e) => Err(format!("{}: {e}", path.display()).into()),
    }
}

pub(super) fn check_size(path: &Path, limit: u64) -> Result<u64> {
    let size = input::regular_no_follow(path)?.seek(SeekFrom::End(0))?;
    if size > limit {
        return Err(format!("{} exceeds {limit} bytes", path.display()).into());
    }
    Ok(size)
}

fn hash_file(path: &Path, limit: u64) -> Result<String> {
    let mut hash = crate::io_writers::DigestWriter::new();
    let mut reader = input::regular_no_follow(path)?.take(limit + 1);
    if io::copy(&mut reader, &mut hash)? > limit {
        return Err(format!("{} exceeds {limit} bytes", path.display()).into());
    }
    Ok(hash.finish())
}

fn verify_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let limit = u64::try_from(bytes.len())?;
    let mut existing = Vec::with_capacity(bytes.len());
    let read = input::regular_no_follow(path)?
        .take(limit + 1)
        .read_to_end(&mut existing)?;
    if read != bytes.len() || existing != bytes {
        return Err(format!("{} differs from expected result", path.display()).into());
    }
    Ok(())
}

impl Context<'_> {
    pub(super) fn verify_or_publish(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let path = self.base.join(name);
        // Check mode enforces the same immutable bytes but leaves missing files absent
        if destination(&path, self.plan.resume)? {
            verify_bytes(&path, bytes)?;
        } else if !self.check {
            publish::create(&path, |file| file.write_all(bytes))?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    plan_sha256: String,
    version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    action_revision: Option<u8>,
    inputs: BTreeMap<String, String>,
    pub sha256: String,
    pub complete: bool,
    pub failed_findings: bool,
}

// Bind outcome flags and step identity to the receipt as well as hashing evidence
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint<T> {
    checksum: String,
    receipt: T,
}

impl Job<'_> {
    // Earlier builds of this package accepted inconsistent counts, dates or loss status
    // Keep the original receipt encoding for actions whose results are unchanged
    const fn action_revision(&self) -> Option<u8> {
        match self.step.action {
            Action::History { .. }
            | Action::AirHistory { .. }
            | Action::Controls {
                previous: Some(_), ..
            } => Some(2),
            // Revision 2 could reuse assessments with inconsistent forensic counts
            Action::ReportValidate { .. } | Action::Aggregate { .. } => Some(3),
            _ => None,
        }
    }

    fn checksum(&self, receipt: &Receipt) -> Result<String> {
        Ok(digest(&serde_json::to_vec(&(&self.step.id, receipt))?))
    }

    pub(super) fn output_limit(&self) -> usize {
        self.step
            .limits
            .max_output_bytes
            .unwrap_or(self.run.plan.limits.output_bytes)
    }

    pub(super) fn charge_inputs(&self, remaining: &mut u64) -> Result<()> {
        // Recount at dispatch to include generated reports and changes since preflight
        let mut bytes = 0;
        for name in self.step.action.inputs() {
            bytes += check_size(&self.resolve(name), self.run.plan.limits.input_bytes)?;
        }
        self.step.charge_inputs(bytes, remaining)
    }

    fn inputs(&self) -> Result<BTreeMap<String, String>> {
        let mut inputs = BTreeMap::new();
        if self.run.plan.resume || self.run.plan.manifest.is_some() {
            for name in self.step.action.inputs() {
                let limit = self.run.plan.limits.input_bytes;
                inputs.insert(name.clone(), hash_file(&self.resolve(name), limit)?);
            }
        }
        Ok(inputs)
    }

    fn verify(&self, inputs: &BTreeMap<String, String>, limit: u64) -> Result<Receipt> {
        let file = input::regular_no_follow(&self.run.base.join(self.step.receipt()))?;
        let Checkpoint { checksum, receipt }: Checkpoint<Receipt> =
            bounded_json::read(file, 65536)?;
        if receipt.action_revision != self.action_revision() {
            return Err("incompatible action revision in step receipt. Run the playbook in a fresh output directory".into());
        }
        if checksum != self.checksum(&receipt)? {
            return Err("invalid step receipt checksum".into());
        }
        if receipt.plan_sha256 != self.run.digest
            || receipt.version != env!("CARGO_PKG_VERSION")
            || &receipt.inputs != inputs
            || receipt.sha256 != hash_file(&self.run.base.join(&self.step.output), limit)?
        {
            return Err("resume verification failed for plan, inputs or output".into());
        }
        Ok(receipt)
    }

    pub(super) fn execute(&self) -> Result<(Receipt, bool)> {
        let limit = u64::try_from(self.output_limit())?;
        let target = self.run.base.join(&self.step.output);
        let inputs = self.inputs()?;
        let reuse = self.run.plan.resume && destination(&target, true)?;
        if reuse {
            let receipt = self.verify(&inputs, limit)?;
            if !self.run.check {
                return Ok((receipt, true));
            }
        }
        let path = self.run.stage.join(&self.step.output);
        let result = self.render(&path)?;
        // Only hash step outputs when resume checkpoints, manifests, or HTML summaries consume digests
        let sha256 = if self.run.plan.resume
            || self.run.plan.manifest.is_some()
            || self.run.plan.summary.is_some()
        {
            hash_file(&path, limit)?
        } else {
            String::new()
        };
        // A changing source cannot be committed under its old fingerprint
        if !inputs.is_empty() && self.inputs()? != inputs {
            return Err("playbook input changed during step".into());
        }
        let receipt = Receipt {
            plan_sha256: self.run.digest.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            action_revision: self.action_revision(),
            inputs,
            sha256,
            complete: result.complete,
            failed_findings: result.failed_findings,
        };
        Ok((receipt, false))
    }

    pub(super) fn finish(
        &self,
        receipt: Receipt,
        reused: bool,
        remaining: &mut u64,
    ) -> Result<(Receipt, bool)> {
        // Charge in schedule order before either a receipt or report can become visible
        let target = self.run.base.join(&self.step.output);
        let path = if reused {
            target.clone()
        } else {
            self.run.stage.join(&self.step.output)
        };
        let size = check_size(&path, u64::try_from(self.output_limit())?)?;
        *remaining = remaining
            .checked_sub(size)
            .ok_or("playbook exceeds max_total_output_bytes")?;
        if reused {
            return Ok((receipt, true));
        }
        if self.run.plan.resume {
            self.checkpoint(&receipt)?;
        }
        if !self.run.check {
            Self::publish(&path, &target)?;
        }
        Ok((receipt, false))
    }

    fn checkpoint(&self, receipt: &Receipt) -> Result<()> {
        let bytes = serde_json::to_vec(&Checkpoint {
            checksum: self.checksum(receipt)?,
            receipt,
        })?;
        // A crash can leave only the receipt, so verify replay even in check mode
        self.run.verify_or_publish(&self.step.receipt(), &bytes)
    }

    fn publish(path: &Path, target: &Path) -> Result<()> {
        let mut source = input::regular_no_follow(path)?;
        publish::create(target, |out| io::copy(&mut source, out))?;
        Ok(())
    }
}
