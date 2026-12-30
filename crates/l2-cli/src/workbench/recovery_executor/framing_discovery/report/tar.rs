//! Select native boundaries only for a complete, independently decoded archive

use super::FramingDiscoveryContext;
use crate::tar;
use crate::workbench::{
    framing_materialize::contextual_bytes,
    recovery_executor::{
        DERIVED_REASON, Executor, RecoveryCandidateId, RecoveryExecutionError, RecoveryStage,
        RecoveryTask, evidence::add_transaction_links,
    },
};
use l2_workbench::{
    evidence::{EvidenceError, EvidenceStatus},
    job::MemoryClass,
    recovery::{RecoveryError, RecoveryResult},
};
use serde_json::json;

impl Executor<'_> {
    pub(super) fn try_tar(
        &mut self,
        candidate: RecoveryCandidateId,
        origins: &[u64],
        context: &FramingDiscoveryContext,
    ) -> Result<bool, RecoveryExecutionError> {
        // Never split a shared learning cohort or replace an explicit interpretation
        let ([origin], [Some(_)], [input]) = (
            origins,
            context.parents.as_slice(),
            context.inputs.as_slice(),
        ) else {
            return Ok(false);
        };
        if input.node_id != *origin || !self.derived_discovery.has_context(*origin) {
            return Ok(false);
        }
        let node = self
            .case
            .node(*origin)
            .ok_or(RecoveryError::InvariantFailure)?;
        let (blob, bytes) = contextual_bytes(self.case, node).map_err(|source| {
            RecoveryExecutionError::Operational {
                stage: RecoveryStage::FramingDiscovery,
                source,
            }
        })?;
        if bytes.get(257..265) != Some(b"ustar\x0000") {
            return Ok(false);
        }
        // At most one descriptor per 512-byte block plus the copied payloads
        // The bootstrap work reservation already covers both linear passes
        let scratch = self
            .case
            .memory_budget()
            .map(|budget| {
                budget.try_reserve(
                    MemoryClass::Executor,
                    (bytes.len() as u64).saturating_mul(5),
                )
            })
            .transpose()
            .map_err(EvidenceError::Memory)?;
        let mut files = Vec::new();
        let scanned = tar::members(bytes, |file, metadata| {
            files.push((file.to_vec(), metadata));
            Ok(())
        });
        // The reader validates every header, checksum, padding and terminator
        // before emitting anything. A damaged suffix leaves generic discovery intact
        if scanned.is_err() || files.is_empty() {
            return Ok(false);
        }
        let length = bytes.len();
        let id = blob.to_owned();
        if !self.check_output(candidate, &RecoveryTask::FramingDiscovery, origins, length)? {
            return Ok(true);
        }
        let committed = self.commit_tar(candidate, *origin, &id, length, files);
        // The task queue retains node IDs only. Release scratch before admitting children
        drop(scratch);
        match committed {
            Ok(children) => self.enqueue_derived_children(candidate, &children, true)?,
            Err(error) => self.finish_case_evidence_quota(
                candidate,
                RecoveryTask::FramingDiscovery,
                origins,
                error,
            )?,
        }
        Ok(true)
    }

    fn commit_tar(
        &mut self,
        candidate: RecoveryCandidateId,
        origin: u64,
        id: &str,
        length: usize,
        files: Vec<(Vec<u8>, serde_json::Value)>,
    ) -> Result<Vec<u64>, RecoveryExecutionError> {
        self.case_transaction_and_finish(candidate, |case| {
            // Reuse the exact input blob, including headers, padding and directory records
            let details = json!({
                "version": 1,
                "input_node": origin,
                "input_length": length,
                "regular_files": files.len(),
                "framing": "posix_ustar",
                "generic_framing": "excluded_by_fast_native_archive_policy",
            });
            let receipt = case.add_node("tar_framing_receipt", Some(id), Vec::new(), details)?;
            let mut children = Vec::with_capacity(files.len());
            for (file, mut metadata) in files {
                metadata
                    .as_object_mut()
                    .ok_or(RecoveryError::InvariantFailure)?
                    .insert("receipt_node".into(), json!(receipt));
                let member = case.add_bytes_node("tar_member", &file, Vec::new(), metadata)?;
                add_transaction_links(
                    case,
                    member,
                    &[receipt],
                    "derived_from",
                    EvidenceStatus::Observed,
                    DERIVED_REASON,
                )?;
                if !file.is_empty() {
                    children.push(member);
                }
            }
            Ok((
                children,
                RecoveryResult::Derived {
                    evidence_node_id: receipt,
                },
            ))
        })
    }
}
