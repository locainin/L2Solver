//! Inspect only content-addressed bytes and validated container members

use super::{Group, Job, Limits, MAX_ZIP_ENTRY_EXPANDED_BYTES, Part, Payload, Result, sha256};
use l2_workbench::{
    artifact::zip::{MAX_ZIP_DEPTH, ZipArtifactLimits, inspect_zip_at_depth_with_operation_budget},
    derivation::{Operation, StreamInput, StreamLimits, stream_transform},
    job::MemoryBudget,
};
use serde_json::{Value, json};

const fn capture(bytes: &[u8]) -> bool {
    matches!(
        bytes.first_chunk::<4>(),
        Some(
            b"\xd4\xc3\xb2\xa1"
                | b"\xa1\xb2\xc3\xd4"
                | b"\x4d\x3c\xb2\xa1"
                | b"\xa1\xb2\x3c\x4d"
                | b"\x0a\x0d\x0d\x0a"
        )
    )
}

fn tar(bytes: &[u8]) -> bool {
    bytes.get(257..262) == Some(b"ustar")
}

pub(in crate::investigation) fn download(bytes: &[u8]) -> bool {
    capture(bytes) || bytes.starts_with(b"\x1f\x8b\x08") || tar(bytes)
}

pub(super) fn candidate(bytes: &[u8]) -> bool {
    download(bytes) || bytes.starts_with(b"PK\x03\x04")
}

pub(super) struct Scan<'a> {
    control: &'a Job,
    remaining: &'a mut usize,
    members: usize,
    work: usize,
    expansion: usize,
    buffered: usize,
    child_limit: usize,
    groups: Vec<Group>,
    stopped: Option<&'static str>,
    truncated: bool,
}

impl<'a> Scan<'a> {
    pub(super) fn new(remaining: &'a mut usize, control: &'a Job, limits: Limits) -> Self {
        Self {
            control,
            remaining,
            members: limits.max_members,
            work: 2 << 30,
            expansion: limits.max_total_bytes,
            // Keep a single parent page bounded even if many nested deliveries repeat
            buffered: limits.max_total_bytes.min(super::super::MAX_CHILD_BYTES),
            child_limit: limits.max_child_bytes,
            groups: Vec::new(),
            stopped: None,
            truncated: false,
        }
    }

    pub(super) const fn exhausted(&self) -> bool {
        self.stopped.is_some()
    }

    pub(super) fn admit_member(&mut self) -> Result<bool> {
        self.control.check_cancelled()?;
        if self.members == 0 {
            self.truncated = true;
            return Ok(false);
        }
        self.members -= 1;
        Ok(true)
    }

    pub(super) const fn admit_branch(&mut self) -> bool {
        if *self.remaining == 0 {
            self.stopped = Some("manifest_limit");
            return false;
        }
        *self.remaining -= 1;
        true
    }

    pub(super) const fn charge(&mut self, bytes: usize) -> bool {
        let Some(left) = self.work.checked_sub(bytes) else {
            self.stopped = Some("member_scan_byte_limit");
            return false;
        };
        self.work = left;
        true
    }

    pub(super) fn finish(mut self) -> Vec<Group> {
        if let Some(reason) = self
            .stopped
            .or_else(|| self.truncated.then_some("member_limit"))
        {
            self.groups.push(Group {
                hash: String::new(),
                parts: Vec::new(),
                payload: Payload::Blocked(json!(reason)),
            });
        }
        self.groups
    }

    fn record(&mut self, bytes: &[u8], part: &Part, failure: Option<Value>) {
        if self.admit_branch() {
            let payload = if let Some(reason) = failure {
                Payload::Blocked(reason)
            } else if bytes.len() > self.child_limit {
                Payload::Blocked(json!("child_byte_limit"))
            } else if bytes.len() > self.buffered {
                Payload::Blocked(json!("pending_capture_byte_limit"))
            } else {
                self.buffered -= bytes.len();
                Payload::Capture(bytes.to_vec())
            };
            self.groups.push(Group {
                hash: sha256(bytes),
                parts: vec![part.clone()],
                payload,
            });
        }
    }

    pub(super) fn inspect(&mut self, bytes: &[u8], part: &Part) -> Result<()> {
        self.control.check_cancelled()?;
        if capture(bytes) {
            self.record(bytes, part, None);
        } else if part.via.len() >= MAX_ZIP_DEPTH {
            self.record(bytes, part, Some(json!("container_depth_limit")));
        } else if bytes.starts_with(b"\x1f\x8b\x08") {
            self.gzip(bytes, part)?;
        } else if tar(bytes) {
            self.tar(bytes, part)?;
        } else {
            self.zip(bytes, part)?;
        }
        Ok(())
    }

    fn child(&mut self, bytes: &[u8], parent: &Part, step: Value) -> Result<()> {
        if !self.exhausted() && self.admit_member()? && self.charge(bytes.len()) && candidate(bytes)
        {
            let mut next = parent.clone();
            next.via.push(step);
            self.inspect(bytes, &next)?;
        }
        Ok(())
    }

    fn gzip(&mut self, bytes: &[u8], part: &Part) -> Result<()> {
        let mut decoded = Vec::new();
        let limit = self.expansion.min(MAX_ZIP_ENTRY_EXPANDED_BYTES);
        if limit == 0 {
            self.record(bytes, part, Some(json!("container_expansion_limit")));
            return Ok(());
        }
        let result = stream_transform(
            &mut &bytes[..],
            &mut decoded,
            &Operation::GzipDecompress {},
            StreamInput {
                length: bytes.len(),
                sha256: &sha256(bytes),
            },
            StreamLimits {
                max_input_bytes: MAX_ZIP_ENTRY_EXPANDED_BYTES,
                max_output_bytes: limit,
                max_work_bytes: MAX_ZIP_ENTRY_EXPANDED_BYTES + limit + 4,
                max_expansion_ratio: 256,
            },
            &MemoryBudget::new(2 << 20),
        );
        // Failed attempts also consume expansion budget
        self.expansion = self.expansion.saturating_sub(decoded.len());
        match result {
            Ok(receipt) => self.child(
                &decoded,
                part,
                json!({"operation":"gzip","receipt":receipt}),
            )?,
            Err(e) => self.record(
                bytes,
                part,
                Some(json!({"kind":"gzip_decode","detail":e.to_string()})),
            ),
        }
        Ok(())
    }

    fn tar(&mut self, bytes: &[u8], part: &Part) -> Result<()> {
        let hash = sha256(bytes);
        let result = crate::tar::members(bytes, |child, meta| {
            self.child(
                child,
                part,
                json!({"operation":"tar_member","archive":hash,"member":meta,
                "sha256":sha256(child)}),
            )
        });
        if let Err(error) = result {
            if error.is::<l2_workbench::job::JobError>() {
                return Err(error);
            }
            self.record(
                bytes,
                part,
                Some(json!({"kind":"tar_validation","detail":error.to_string()})),
            );
        }
        Ok(())
    }

    fn zip(&mut self, bytes: &[u8], part: &Part) -> Result<()> {
        let result = inspect_zip_at_depth_with_operation_budget(
            bytes,
            ZipArtifactLimits::default(),
            part.via.len() + 1,
            &mut self.expansion,
        );
        let zip = match result {
            Ok(report) => report,
            Err(error) => {
                self.record(
                    bytes,
                    part,
                    Some(json!({"kind":"zip_validation","detail":error.to_string()})),
                );
                return Ok(());
            }
        };
        if zip.omitted_entry_count > 0 {
            self.record(
                bytes,
                part,
                Some(json!({"kind":"zip_incomplete","omissions":zip.omissions})),
            );
        }
        for entry in zip.entries {
            if let Some(child) = entry.content {
                self.child(
                    &child,
                    part,
                    json!({"operation":"zip_member","archive":zip.archive_sha256,
                    "member":entry.metadata.index,"method":entry.metadata.compression_method,
                    "sha256":sha256(&child)}),
                )?;
            }
        }
        Ok(())
    }
}
