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
use std::collections::{BTreeSet, HashMap};

pub(in crate::workbench::recovery_executor) type ContextualDecodingViewKey = ([u8; 32], u64, u64);

pub(in crate::workbench::recovery_executor) fn contextual_view_key(
    blob_id: &str,
    receipt_node: u64,
    input_node: u64,
) -> Result<ContextualDecodingViewKey, RecoveryExecutionError> {
    let digest = blob_id
        .strip_prefix("sha256:")
        .and_then(l2_workbench::parse_sha256_digest)
        .ok_or(RecoveryError::InvariantFailure)?;
    Ok((digest, receipt_node, input_node))
}

#[derive(Default)]
pub(in crate::workbench::recovery_executor) struct CaseIndex {
    pub(in crate::workbench::recovery_executor) decoding_outputs: HashMap<u64, u64>,
    pub(in crate::workbench::recovery_executor) contextual_decoding_views:
        HashMap<ContextualDecodingViewKey, u64>,
    pub(in crate::workbench::recovery_executor) validated_ranges_by_receipt:
        HashMap<u64, BTreeSet<u64>>,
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
    ) -> Result<Self, RecoveryExecutionError> {
        if cursor.node_count > case.nodes().len()
            || cursor.edge_count > case.edges().len()
            || !cursor.scan_ledger.is_valid_checkpoint()?
        {
            return Err(RecoveryError::InvalidCheckpoint.into());
        }
        let mut index = Self::with_memory(cursor.scan_ledger, memory)?;
        index.index_new_nodes(case, false, &mut Vec::new(), cursor.node_count)?;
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
    ) -> Result<Vec<(u64, String)>, RecoveryExecutionError> {
        let scan_bound = case_index_scan_bound(case)?;
        if scan_bound > self.scan_ledger.remaining()? {
            return Err(RecoveryError::InvariantFailure.into());
        }
        let (actual_work, seeds) = self.refresh_inner(case, true)?;
        if actual_work > scan_bound {
            return Err(RecoveryError::InvariantFailure.into());
        }
        self.scan_ledger.charge(scan_bound, actual_work)?;
        Ok(seeds)
    }

    pub(in crate::workbench::recovery_executor) fn refresh(
        &mut self,
        case: &Case,
    ) -> Result<(), RecoveryExecutionError> {
        let scan_bound = case_index_suffix_scan_bound(self.node_count, self.edge_count, case)?;
        if scan_bound > self.scan_ledger.remaining()? {
            return Err(RecoveryError::InvariantFailure.into());
        }
        let (actual_work, _) = self.refresh_inner(case, false)?;
        if actual_work > scan_bound {
            return Err(RecoveryError::InvariantFailure.into());
        }
        self.scan_ledger.charge(scan_bound, actual_work)
    }

    pub(in crate::workbench::recovery_executor) fn validated_range_inputs(
        &self,
        validation_node_id: u64,
    ) -> Option<&BTreeSet<u64>> {
        self.validated_ranges_by_receipt.get(&validation_node_id)
    }

    fn refresh_inner(
        &mut self,
        case: &Case,
        collect_seeds: bool,
    ) -> Result<(usize, Vec<(u64, String)>), RecoveryExecutionError> {
        if self.node_count > case.nodes().len() || self.edge_count > case.edges().len() {
            return Err(RecoveryError::InvariantFailure.into());
        }

        let mut seeds = Vec::new();
        if collect_seeds {
            seeds
                .try_reserve_exact(case.nodes().len())
                .map_err(index_allocation_error)?;
        }
        let mut work = self.index_new_nodes(case, collect_seeds, &mut seeds, case.nodes().len())?;
        work = work
            .checked_add(self.index_new_edges(case, case.edges().len())?)
            .ok_or(RecoveryError::InvariantFailure)?;

        self.node_count = case.nodes().len();
        self.edge_count = case.edges().len();
        let roots = if collect_seeds {
            let (roots, sort_work) = sort_root_seeds(&seeds)?;
            work = work
                .checked_add(sort_work)
                .ok_or(RecoveryError::InvariantFailure)?;
            roots
        } else {
            Vec::new()
        };
        Ok((work, roots))
    }

    fn index_new_nodes<'case>(
        &mut self,
        case: &'case Case,
        collect_seeds: bool,
        seeds: &mut Vec<RootSeed<'case>>,
        end: usize,
    ) -> Result<usize, RecoveryExecutionError> {
        let mut work = 0_usize;
        for node in case.nodes().iter().take(end).skip(self.node_count) {
            // Cache this marker while visiting new nodes, before validation needs lineage
            self.has_relational_frames |= node.kind == relational::DECODED_FRAME_KIND;
            work = work
                .checked_add(std::mem::size_of::<u64>())
                .and_then(|total| total.checked_add(std::mem::size_of::<usize>()))
                .and_then(|total| total.checked_add(node.kind.len()))
                .and_then(|total| total.checked_add(node.blob.as_deref().map_or(0, str::len)))
                .ok_or(RecoveryError::InvariantFailure)?;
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
                if !self.contextual_decoding_views.contains_key(&key) {
                    case_index_memory::contextual_view(&mut self.memory)?;
                    self.contextual_decoding_views
                        .try_reserve(1)
                        .map_err(index_allocation_error)?;
                    self.contextual_decoding_views.insert(key, node.id);
                }
            }
            if collect_seeds
                && let (Some(priority), Some(blob_id)) =
                    (source_priority(&node.kind), node.blob.as_deref())
            {
                seeds.try_reserve(1).map_err(index_allocation_error)?;
                work = work
                    .checked_add(2)
                    .and_then(|total| total.checked_add(std::mem::size_of::<u64>()))
                    .and_then(|total| total.checked_add(node.kind.len()))
                    .and_then(|total| total.checked_add(blob_id.len()))
                    .ok_or(RecoveryError::InvariantFailure)?;
                seeds.push(RootSeed {
                    priority,
                    node_id: node.id,
                    kind: node.kind.as_str(),
                    blob_id,
                });
            }
        }
        Ok(work)
    }

    fn index_new_edges(
        &mut self,
        case: &Case,
        end: usize,
    ) -> Result<usize, RecoveryExecutionError> {
        let mut work = 0_usize;
        for edge in case.edges().iter().take(end).skip(self.edge_count) {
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
                if target.kind == "decoding_output"
                    && !self.decoding_outputs.contains_key(&edge.from)
                {
                    case_index_memory::decoding_output(&mut self.memory)?;
                    self.decoding_outputs
                        .try_reserve(1)
                        .map_err(index_allocation_error)?;
                    self.decoding_outputs.insert(edge.from, edge.to);
                }
            }
            if edge.relation == "validated_range"
                && edge.status == EvidenceStatus::Observed
                && !self
                    .validated_ranges_by_receipt
                    .get(&edge.to)
                    .is_some_and(|inputs| inputs.contains(&edge.from))
            {
                let new_receipt = !self.validated_ranges_by_receipt.contains_key(&edge.to);
                case_index_memory::validated_range(&mut self.memory, new_receipt)?;
                if new_receipt {
                    self.validated_ranges_by_receipt
                        .try_reserve(1)
                        .map_err(index_allocation_error)?;
                }
                let inputs = self.validated_ranges_by_receipt.entry(edge.to).or_default();
                inputs.insert(edge.from);
                let map_entry_bytes = if inputs.len() == 1 {
                    2 * std::mem::size_of::<u64>()
                } else {
                    std::mem::size_of::<u64>()
                };
                work = work
                    .checked_add(map_entry_bytes)
                    .ok_or(RecoveryError::InvariantFailure)?;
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

struct RootSeed<'case> {
    priority: (u8, u8),
    node_id: u64,
    kind: &'case str,
    blob_id: &'case str,
}

fn sort_root_seeds(
    seeds: &[RootSeed<'_>],
) -> Result<(Vec<(u64, String)>, usize), RecoveryExecutionError> {
    if seeds.len() <= 1 {
        return collect_root_seed_order(seeds, 0..seeds.len(), 0);
    }

    let mut order = Vec::new();
    order
        .try_reserve_exact(seeds.len())
        .map_err(index_allocation_error)?;
    order.extend(0..seeds.len());
    // Small root sets avoid 81 radix passes and 256-entry bucket scans
    if seeds.len() <= 64 {
        let mut comparisons = 0_usize;
        order.sort_unstable_by(|left, right| {
            comparisons = comparisons.saturating_add(1);
            let left = seeds.get(*left);
            let right = seeds.get(*right);
            match (left, right) {
                (Some(left), Some(right)) => left
                    .priority
                    .cmp(&right.priority)
                    .then_with(|| left.blob_id.cmp(right.blob_id))
                    .then_with(|| left.node_id.cmp(&right.node_id)),
                _ => std::cmp::Ordering::Equal,
            }
        });
        return collect_root_seed_order(seeds, order, comparisons);
    }
    let mut scratch = Vec::new();
    scratch
        .try_reserve_exact(seeds.len())
        .map_err(index_allocation_error)?;
    scratch.resize(seeds.len(), 0_usize);
    let mut work = 0_usize;
    let skip_sha256_prefix = seeds
        .iter()
        .all(|seed| seed.blob_id.as_bytes().starts_with(b"sha256:"));
    for pass in 0..INDEX_RADIX_PASSES {
        // The constant "sha256:" prefix occupies the final 7 content-id passes
        if skip_sha256_prefix
            && (std::mem::size_of::<u64>() + CONTENT_ID_BYTES - 7
                ..std::mem::size_of::<u64>() + CONTENT_ID_BYTES)
                .contains(&pass)
        {
            continue;
        }
        let mut counts = root_seed_bucket_offsets(seeds, &order, pass)?;
        distribute_root_seed_pass(seeds, &order, &mut counts, &mut scratch, pass)?;
        std::mem::swap(&mut order, &mut scratch);
        work = work
            .checked_add(
                seeds
                    .len()
                    .checked_mul(2)
                    .ok_or(RecoveryError::InvariantFailure)?,
            )
            .and_then(|total| total.checked_add(256))
            .ok_or(RecoveryError::InvariantFailure)?;
    }
    collect_root_seed_order(seeds, order, work)
}

fn root_seed_bucket_offsets(
    seeds: &[RootSeed<'_>],
    order: &[usize],
    pass: usize,
) -> Result<[usize; 256], RecoveryExecutionError> {
    let mut counts = [0_usize; 256];
    for index in order {
        let seed = seeds.get(*index).ok_or(RecoveryError::InvariantFailure)?;
        let bucket = usize::from(root_seed_sort_byte(seed, pass)?);
        let count = counts
            .get_mut(bucket)
            .ok_or(RecoveryError::InvariantFailure)?;
        *count = count
            .checked_add(1)
            .ok_or(RecoveryError::InvariantFailure)?;
    }
    let mut next_position = 0_usize;
    for count in &mut counts {
        let current = *count;
        *count = next_position;
        next_position = next_position
            .checked_add(current)
            .ok_or(RecoveryError::InvariantFailure)?;
    }
    Ok(counts)
}

fn distribute_root_seed_pass(
    seeds: &[RootSeed<'_>],
    order: &[usize],
    counts: &mut [usize; 256],
    scratch: &mut [usize],
    pass: usize,
) -> Result<(), RecoveryExecutionError> {
    for index in order {
        let seed = seeds.get(*index).ok_or(RecoveryError::InvariantFailure)?;
        let bucket = usize::from(root_seed_sort_byte(seed, pass)?);
        let position = counts
            .get_mut(bucket)
            .ok_or(RecoveryError::InvariantFailure)?;
        let destination = scratch
            .get_mut(*position)
            .ok_or(RecoveryError::InvariantFailure)?;
        *destination = *index;
        *position = position
            .checked_add(1)
            .ok_or(RecoveryError::InvariantFailure)?;
    }
    Ok(())
}

fn collect_root_seed_order(
    seeds: &[RootSeed<'_>],
    order: impl IntoIterator<Item = usize>,
    mut work: usize,
) -> Result<(Vec<(u64, String)>, usize), RecoveryExecutionError> {
    let mut roots = Vec::new();
    roots
        .try_reserve_exact(seeds.len())
        .map_err(index_allocation_error)?;
    for index in order {
        let seed = seeds.get(index).ok_or(RecoveryError::InvariantFailure)?;
        roots.push((seed.node_id, seed.kind.to_owned()));
        work = work
            .checked_add(seed.kind.len())
            .ok_or(RecoveryError::InvariantFailure)?;
    }
    Ok((roots, work))
}

fn root_seed_sort_byte(seed: &RootSeed<'_>, pass: usize) -> Result<u8, RecoveryExecutionError> {
    const NODE_ID_BYTES: usize = std::mem::size_of::<u64>();
    if pass < NODE_ID_BYTES {
        let byte = seed
            .node_id
            .to_le_bytes()
            .get(pass)
            .copied()
            .ok_or(RecoveryError::InvariantFailure)?;
        return Ok(byte);
    }
    if pass < NODE_ID_BYTES + CONTENT_ID_BYTES {
        let byte_index = CONTENT_ID_BYTES
            .checked_sub(1)
            .and_then(|last| last.checked_sub(pass - NODE_ID_BYTES))
            .ok_or(RecoveryError::InvariantFailure)?;
        let byte = seed
            .blob_id
            .as_bytes()
            .get(byte_index)
            .copied()
            .ok_or(RecoveryError::InvariantFailure)?;
        return Ok(byte);
    }
    if pass == NODE_ID_BYTES + CONTENT_ID_BYTES {
        return Ok(seed.priority.1);
    }
    if pass == NODE_ID_BYTES + CONTENT_ID_BYTES + 1 {
        return Ok(seed.priority.0);
    }
    Err(RecoveryError::InvariantFailure.into())
}
