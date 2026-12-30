use crate::workbench::recovery_executor::FirstNode;
use crate::workbench::recovery_executor::{
    case_index_memory,
    case_scan::{
        CONTENT_ID_BYTES, CaseIndexScanLedger, INDEX_RADIX_PASSES, case_index_scan_bound,
        case_index_suffix_scan_bound,
    },
    model::RecoveryExecutionError,
    policy::source_priority,
    relational,
};
use l2_workbench::{
    evidence::{Case, EvidenceStatus},
    job::{MemoryBudget, MemoryLease},
    recovery::{RecoveryError, RecoveryStage},
};

mod ranges;
mod roots;

type ContextualDecodingViewKey = [u8; 48];

pub(in crate::workbench::recovery_executor) fn contextual_view_key(
    blob_id: &str,
    receipt_node: u64,
    input_node: u64,
) -> Result<ContextualDecodingViewKey, RecoveryExecutionError> {
    let digest = blob_id
        .strip_prefix("sha256:")
        .and_then(l2_workbench::parse_sha256_digest)
        .ok_or(RecoveryError::InvariantFailure)?;
    let mut key = [0; 48];
    let (hash, pair) = key.split_at_mut(32);
    hash.copy_from_slice(&digest);
    let (receipt, input) = pair.split_at_mut(8);
    receipt.copy_from_slice(&receipt_node.to_le_bytes());
    input.copy_from_slice(&input_node.to_le_bytes());
    Ok(key)
}

#[derive(Default)]
pub(in crate::workbench::recovery_executor) struct CaseIndex {
    pub(in crate::workbench::recovery_executor) record_candidates:
        crate::workbench::records::service::CandidateIndex,
    pub(in crate::workbench::recovery_executor) decoding_outputs: FirstNode<8>,
    pub(in crate::workbench::recovery_executor) contextual_decoding_views: FirstNode<48>,
    validated_ranges_by_receipt: ranges::Ranges,
    roots: roots::Roots,
    pub(in crate::workbench::recovery_executor) has_relational_frames: bool,
    pub(in crate::workbench::recovery_executor) node_count: usize,
    pub(in crate::workbench::recovery_executor) edge_count: usize,
    pub(in crate::workbench::recovery_executor) scan_ledger: CaseIndexScanLedger,
    // Drop all index allocations before releasing their shared admission
    pub(in crate::workbench::recovery_executor) memory: Option<MemoryLease>,
}

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::workbench::recovery_executor) struct CaseIndexCursor {
    pub(in crate::workbench::recovery_executor) node_count: usize,
    pub(in crate::workbench::recovery_executor) edge_count: usize,
    pub(in crate::workbench::recovery_executor) scan_ledger: CaseIndexScanLedger,
}

impl CaseIndex {
    pub(in crate::workbench::recovery_executor) const fn checkpoint_cursor(
        &self,
    ) -> CaseIndexCursor {
        CaseIndexCursor {
            node_count: self.node_count,
            edge_count: self.edge_count,
            scan_ledger: self.scan_ledger,
        }
    }

    pub(in crate::workbench::recovery_executor) fn restore_from_checkpoint(
        case: &Case,
        cursor: CaseIndexCursor,
        memory: Option<&MemoryBudget>,
        seeding: bool,
    ) -> Result<Self, RecoveryExecutionError> {
        if cursor.node_count > case.nodes().len()
            || cursor.edge_count > case.edge_count()
            || !cursor.scan_ledger.is_valid_checkpoint()?
        {
            return Err(RecoveryError::InvalidCheckpoint.into());
        }
        let mut index = Self::with_memory(cursor.scan_ledger, memory)?;
        // Restore the derived index without billing already committed logical work twice
        index.index_new_nodes(case, seeding, cursor.node_count)?;
        index.index_new_edges(case, cursor.edge_count)?;
        index.node_count = cursor.node_count;
        index.edge_count = cursor.edge_count;
        Ok(index)
    }

    #[cfg(test)]
    pub(in crate::workbench::recovery_executor) fn with_ledger(
        scan_ledger: CaseIndexScanLedger,
    ) -> Self {
        Self {
            scan_ledger,
            ..Self::default()
        }
    }

    pub(in crate::workbench::recovery_executor) fn with_memory(
        scan_ledger: CaseIndexScanLedger,
        memory: Option<&MemoryBudget>,
    ) -> Result<Self, RecoveryExecutionError> {
        Ok(Self {
            scan_ledger,
            memory: case_index_memory::new(memory)?,
            ..Self::default()
        })
    }

    #[cfg(test)]
    pub(in crate::workbench::recovery_executor) fn new(
        case: &Case,
    ) -> Result<Self, RecoveryExecutionError> {
        let mut index = Self::with_ledger(CaseIndexScanLedger::new()?);
        index.initialize(case)?;
        Ok(index)
    }

    pub(in crate::workbench::recovery_executor) fn initialize(
        &mut self,
        case: &Case,
    ) -> Result<usize, RecoveryExecutionError> {
        let scan_bound = case_index_scan_bound(case)?;
        if scan_bound > self.scan_ledger.remaining()? {
            return Err(RecoveryError::InvariantFailure.into());
        }
        let actual_work = self.refresh_inner(case, true)?;
        if actual_work > scan_bound {
            return Err(RecoveryError::InvariantFailure.into());
        }
        self.scan_ledger.charge(scan_bound, actual_work)?;
        Ok(self.roots.count())
    }

    pub(in crate::workbench::recovery_executor) fn refresh(
        &mut self,
        case: &Case,
    ) -> Result<(), RecoveryExecutionError> {
        let scan_bound = case_index_suffix_scan_bound(self.node_count, self.edge_count, case)?;
        if scan_bound > self.scan_ledger.remaining()? {
            return Err(RecoveryError::InvariantFailure.into());
        }
        let actual_work = self.refresh_inner(case, false)?;
        if actual_work > scan_bound {
            return Err(RecoveryError::InvariantFailure.into());
        }
        self.scan_ledger.charge(scan_bound, actual_work)
    }

    pub(in crate::workbench::recovery_executor) fn validated_range_inputs(
        &self,
        validation_node_id: u64,
        after: u64,
        seen: usize,
    ) -> Result<Vec<u64>, RecoveryExecutionError> {
        self.validated_ranges_by_receipt
            .page(validation_node_id, after, seen)
    }

    pub(in crate::workbench::recovery_executor) fn validate_seed_position(
        &self,
        total: usize,
        next: usize,
        previous: Option<u64>,
    ) -> Result<(), RecoveryExecutionError> {
        self.roots.validate_position(total, next, previous)
    }

    pub(in crate::workbench::recovery_executor) fn root_at<'a>(
        &mut self,
        case: &'a Case,
        next: usize,
    ) -> Result<&'a l2_workbench::evidence::Node, RecoveryExecutionError> {
        self.roots.read(case, next)
    }

    pub(in crate::workbench::recovery_executor) fn finish_seeding(&mut self) {
        self.roots = roots::Roots::default();
    }

    fn refresh_inner(
        &mut self,
        case: &Case,
        collect_seeds: bool,
    ) -> Result<usize, RecoveryExecutionError> {
        if self.node_count > case.nodes().len() || self.edge_count > case.edge_count() {
            return Err(RecoveryError::InvariantFailure.into());
        }
        let nodes = self.index_new_nodes(case, collect_seeds, case.nodes().len())?;
        let work = nodes
            .checked_add(self.index_new_edges(case, case.edge_count())?)
            .ok_or(RecoveryError::InvariantFailure)?;
        self.node_count = case.nodes().len();
        self.edge_count = case.edge_count();
        Ok(work)
    }

    fn index_new_nodes(
        &mut self,
        case: &Case,
        collect_seeds: bool,
        end: usize,
    ) -> Result<usize, RecoveryExecutionError> {
        let mut work = 0_usize;
        let mut roots = collect_seeds
            .then(|| roots::Roots::new(self.memory.as_mut().and_then(|lease| lease.split_off(0))));
        let suffix = case
            .nodes()
            .get(self.node_count..end)
            .ok_or(RecoveryError::InvariantFailure)?;
        // Keep the scan on the frozen suffix and retain only owned lookup keys
        for page in suffix.chunks(1024) {
            for node in page {
                // Cache this marker while visiting new nodes, before validation needs lineage
                self.has_relational_frames |= node.kind == relational::DECODED_FRAME_KIND;
                work = work
                    .checked_add(std::mem::size_of::<u64>())
                    .and_then(|total| total.checked_add(std::mem::size_of::<usize>()))
                    .and_then(|total| total.checked_add(node.kind.len()))
                    .and_then(|total| total.checked_add(node.blob.as_deref().map_or(0, str::len)))
                    .ok_or(RecoveryError::InvariantFailure)?;
                // Rebuild this projection on resume from committed nodes alone
                if let Some(key) = crate::workbench::records::service::candidate_key(node) {
                    self.record_candidates
                        .insert(key, node.id, &mut self.memory)?;
                }
                if node.kind == "decoding_output"
                    && let (Some(blob_id), Some(receipt_node), Some(input_node)) = (
                        node.blob.as_ref(),
                        node.details
                            .get("shared_transform_receipt")
                            .and_then(serde_json::Value::as_u64),
                        node.details
                            .get("source_input_node")
                            .and_then(serde_json::Value::as_u64),
                    )
                {
                    work = work
                        .checked_add(blob_id.len())
                        .and_then(|total| total.checked_add(2 * std::mem::size_of::<u64>()))
                        .ok_or(RecoveryError::InvariantFailure)?;
                    let key = contextual_view_key(blob_id, receipt_node, input_node)?;
                    self.contextual_decoding_views
                        .insert(key, node.id, &mut self.memory)?;
                }
                if let Some(seeds) = &mut roots {
                    work = work
                        .checked_add(seeds.add(node)?)
                        .ok_or(RecoveryError::InvariantFailure)?;
                }
            }
        }
        if let Some(mut seeds) = roots {
            work = work
                .checked_add(seeds.finish()?)
                .ok_or(RecoveryError::InvariantFailure)?;
            self.roots = seeds;
        }
        Ok(work)
    }

    fn index_new_edges(
        &mut self,
        case: &Case,
        end: usize,
    ) -> Result<usize, RecoveryExecutionError> {
        let mut work = 0_usize;
        for page in case.edge_pages(self.edge_count, Some(end)) {
            let page = page.map_err(|source| RecoveryExecutionError::Operational {
                stage: RecoveryStage::StructuralValidation,
                source: Box::new(source),
            })?;
            for edge in page.iter() {
                work = work
                    .checked_add(edge.relation.len())
                    .and_then(|total| total.checked_add(edge.reason.len()))
                    .and_then(|total| total.checked_add(17))
                    .ok_or(RecoveryError::InvariantFailure)?;
                if edge.relation == "produced"
                    && let Some(target) = case.node(edge.to)
                {
                    work = work
                        .checked_add(target.kind.len())
                        .ok_or(RecoveryError::InvariantFailure)?;
                    if target.kind == "decoding_output" {
                        self.decoding_outputs.insert(
                            edge.from.to_le_bytes(),
                            edge.to,
                            &mut self.memory,
                        )?;
                    }
                }
                if edge.relation == "validated_range" && edge.status == EvidenceStatus::Observed {
                    let map_entry_bytes = self.validated_ranges_by_receipt.insert(
                        edge.to,
                        edge.from,
                        &mut self.memory,
                    )?;
                    work = work
                        .checked_add(map_entry_bytes)
                        .ok_or(RecoveryError::InvariantFailure)?;
                }
            }
        }
        Ok(work)
    }
}

pub(in crate::workbench::recovery_executor) fn index_allocation_error(
    source: std::collections::TryReserveError,
) -> RecoveryExecutionError {
    RecoveryExecutionError::Operational {
        stage: RecoveryStage::StructuralValidation,
        source: Box::new(source),
    }
}
