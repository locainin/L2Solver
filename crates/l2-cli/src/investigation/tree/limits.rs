//! Freeze admission separately from current memory and free space on replay

use super::{MAX_CAPTURES, MAX_CHILD_BYTES, Result};
use crate::arguments::TreeLimits;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(
    clippy::struct_field_names,
    reason = "Persist the exact CLI limit names in the frozen plan"
)]
pub struct Limits {
    pub max_depth: usize,
    pub max_captures: usize,
    pub max_child_bytes: usize,
    pub max_total_bytes: usize,
    pub max_members: usize,
    pub max_manifests: usize,
}

impl Limits {
    pub fn resolve(
        options: &TreeLimits,
        directory: &Path,
        workspace: Option<&Path>,
    ) -> Result<Self> {
        let mut capacity = available(directory)?;
        if let Some(path) = workspace {
            capacity = capacity.min(available(path)?);
        }
        // A child may exist simultaneously in the job, the published package and an index
        let storage = capacity / 4;
        #[cfg(target_os = "linux")]
        let memory = l2_cli::system_memory::automatic_limit(Path::new("/proc"))?;
        #[cfg(not(target_os = "linux"))]
        let memory = 512_u64 << 20;
        // Keep a stable plan across small changes in filesystem usage
        let automatic = storage
            .min(16_u64 << 30)
            .checked_ilog2()
            .map_or(0, |n| 1_u64 << n);
        let total = options.max_total_bytes.unwrap_or(automatic);
        if total > storage {
            return Err("requested child bytes exceed workspace or publication headroom".into());
        }
        let child = options
            .max_child_bytes
            .unwrap_or_else(|| (memory / 2).min(MAX_CHILD_BYTES as u64).min(total));
        let limits = Self {
            max_depth: options.max_depth.unwrap_or(8),
            max_captures: options.max_captures.unwrap_or(256),
            max_child_bytes: usize::try_from(child)?,
            max_total_bytes: usize::try_from(total)?,
            max_members: options.max_members.unwrap_or(65_536),
            max_manifests: options.max_manifests.unwrap_or(16_384),
        };
        limits.validate()?;
        Ok(limits)
    }

    // Only explicitly changed fields may differ from the previous plan
    pub fn extension(self, requested: &TreeLimits, output: &Path, job: &Path) -> Result<Self> {
        let next = Self {
            max_depth: requested.max_depth.unwrap_or(self.max_depth),
            max_captures: requested.max_captures.unwrap_or(self.max_captures),
            max_child_bytes: requested
                .max_child_bytes
                .map(usize::try_from)
                .transpose()?
                .unwrap_or(self.max_child_bytes),
            max_total_bytes: requested
                .max_total_bytes
                .map(usize::try_from)
                .transpose()?
                .unwrap_or(self.max_total_bytes),
            max_members: requested.max_members.unwrap_or(self.max_members),
            max_manifests: requested.max_manifests.unwrap_or(self.max_manifests),
        };
        self.check_extension(next)?;
        if next.max_total_bytes > self.max_total_bytes
            && next.max_total_bytes as u64 > available(output)?.min(available(job)?) / 4
        {
            return Err("requested child bytes exceed workspace or publication headroom".into());
        }
        Ok(next)
    }

    pub(super) fn check_extension(self, next: Self) -> Result<()> {
        next.validate()?;
        if self == next
            || next.max_depth < self.max_depth
            || next.max_captures < self.max_captures
            || next.max_child_bytes < self.max_child_bytes
            || next.max_total_bytes < self.max_total_bytes
            || next.max_members < self.max_members
            || next.max_manifests < self.max_manifests
        {
            return Err("extend requires at least one larger limit and no smaller limits".into());
        }
        Ok(())
    }

    pub fn validate(self) -> Result<()> {
        if self.max_depth > 32
            || !(1..=MAX_CAPTURES).contains(&self.max_captures)
            || !(1..=MAX_CHILD_BYTES).contains(&self.max_child_bytes)
            || self.max_total_bytes < self.max_child_bytes
            || self.max_total_bytes as u64 > 64_u64 << 30
            || !(1..=262_144).contains(&self.max_members)
            || !(1..=65_536).contains(&self.max_manifests)
        {
            return Err("invalid recursive limits (depth 0–32, captures 1–1024, child up to 256 MiB, total at least child and up to 64 GiB, members 1–262144, manifests 1–65536)".into());
        }
        Ok(())
    }
}

fn available(path: &Path) -> Result<u64> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    super::super::management::storage::capacity(parent)
}
