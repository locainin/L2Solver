//! Immutable evidence and bounded SHA-256 verification for restartable jobs

use super::{Job, Result};
use crate::{bounded_json, input, publish};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};

pub(super) fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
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

pub(super) fn check_size(path: &Path, limit: u64) -> Result<()> {
    if input::regular_no_follow(path)?.seek(SeekFrom::End(0))? > limit {
        return Err(format!("{} exceeds {limit} bytes", path.display()).into());
    }
    Ok(())
}

fn hash_file(path: &Path, limit: u64) -> Result<String> {
    let mut hash = Sha256::new();
    let mut reader = input::regular_no_follow(path)?.take(limit + 1);
    if io::copy(&mut reader, &mut hash)? > limit {
        return Err(format!("{} exceeds {limit} bytes", path.display()).into());
    }
    Ok(format!("{:x}", hash.finalize()))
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

pub(super) fn publish_bytes(path: &Path, bytes: &[u8], resume: bool) -> Result<()> {
    // A completed run may already have identical summaries, never replace different bytes
    if destination(path, resume)? {
        verify_bytes(path, bytes)?;
    } else {
        publish::create(path, |file| file.write_all(bytes))?;
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    plan_sha256: String,
    version: String,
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
    fn checksum(&self, receipt: &Receipt) -> Result<String> {
        Ok(digest(&serde_json::to_vec(&(&self.step.id, receipt))?))
    }

    fn inputs(&self) -> Result<BTreeMap<String, String>> {
        let mut inputs = BTreeMap::new();
        for name in self.step.action.inputs() {
            let path = self.resolve(name);
            let limit = self.run.plan.limits.input_bytes;
            if self.run.plan.resume || self.run.plan.manifest.is_some() {
                inputs.insert(name.clone(), hash_file(&path, limit)?);
            } else {
                check_size(&path, limit)?;
            }
        }
        Ok(inputs)
    }

    fn verify(&self, inputs: &BTreeMap<String, String>, limit: u64) -> Result<Receipt> {
        let file = input::regular_no_follow(&self.run.base.join(self.step.receipt()))?;
        let Checkpoint { checksum, receipt }: Checkpoint<Receipt> =
            bounded_json::read(file, 65536)?;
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
        let limit = u64::try_from(self.run.plan.limits.output_bytes)?;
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
            check_size(&path, limit)?;
            String::new()
        };
        // A changing source cannot be committed under its old fingerprint
        if !inputs.is_empty() && self.inputs()? != inputs {
            return Err("playbook input changed during step".into());
        }
        let receipt = Receipt {
            plan_sha256: self.run.digest.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            inputs,
            sha256,
            complete: result.complete,
            failed_findings: result.failed_findings,
        };
        if self.run.plan.resume {
            self.checkpoint(&receipt)?;
        }
        if !self.run.check {
            Self::publish(&path, &target)?;
        }
        Ok((receipt, false))
    }

    fn checkpoint(&self, receipt: &Receipt) -> Result<()> {
        let path = self.run.base.join(self.step.receipt());
        let bytes = serde_json::to_vec(&Checkpoint {
            checksum: self.checksum(receipt)?,
            receipt,
        })?;
        // A crash can leave only the receipt. Check replay against it even in dry runs
        if self.run.check {
            if destination(&path, true)? {
                verify_bytes(&path, &bytes)?;
            }
            return Ok(());
        }
        // Commit the receipt first so interruption can be recovered by deterministic replay
        publish_bytes(&path, &bytes, true)
    }

    fn publish(path: &Path, target: &Path) -> Result<()> {
        let mut source = input::regular_no_follow(path)?;
        publish::create(target, |out| io::copy(&mut source, out))?;
        Ok(())
    }
}
