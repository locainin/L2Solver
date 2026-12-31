//! Logical charges for retained Case allocations
//!
//! Vector charges use observed capacity. Hash indexes include spare buckets,
//! alignment, and control bytes for the current Rust hash-table layout
//! JSON objects use a conservative model of the current `serde_json` `BTreeMap` nodes
//! Neither model promises allocator overhead or future Rust layouts

#[cfg(test)]
#[path = "../../../tests/evidence/case_memory_internal.rs"]
mod tests;

use super::{Case, EdgeDescription, EvidenceError, SourceRange};
use crate::job::{
    LeaseAllocError, MemoryBudget, MemoryClass, MemoryError, MemoryLease, MemoryWorkingSet,
};
use serde_json::Value;
use std::{
    collections::HashMap,
    hash::Hash,
    mem::{align_of, size_of},
};

// Rust 1.96 uses hashbrown 0.16.1, whose supported control groups are at most 16 bytes
// Review the allocation model when changing the toolchain or hash-table implementation
const HASH_CONTROL_GROUP_BYTES: usize = 16;

#[derive(Debug)]
pub(super) struct CaseMemory {
    pub(super) blobs: MemoryLease,
    graph: MemoryLease,
}

impl CaseMemory {
    pub(super) fn new(budget: &MemoryBudget) -> Result<Self, EvidenceError> {
        Ok(Self {
            blobs: budget
                .try_reserve(MemoryClass::Case, 0)
                .map_err(EvidenceError::Memory)?,
            graph: budget
                .try_reserve(MemoryClass::Case, 0)
                .map_err(EvidenceError::Memory)?,
        })
    }

    pub(super) fn try_duplicate(&self) -> Result<Self, EvidenceError> {
        Ok(Self {
            blobs: self.blobs.try_duplicate().map_err(EvidenceError::Memory)?,
            graph: self.graph.try_duplicate().map_err(EvidenceError::Memory)?,
        })
    }

    fn use_working_set(&mut self, budget: &MemoryBudget) -> Result<(), EvidenceError> {
        // Check both owners before transferring either live charge
        for lease in [&self.blobs, &self.graph] {
            lease
                .validate_working_set(budget)
                .map_err(EvidenceError::Memory)?;
        }
        for lease in [&mut self.blobs, &mut self.graph] {
            lease
                .rebind_working_set(budget)
                .map_err(EvidenceError::Memory)?;
        }
        Ok(())
    }

    pub(super) fn try_scratch(&self, bytes: u64) -> Result<MemoryLease, EvidenceError> {
        self.graph.try_sibling(bytes).map_err(EvidenceError::Memory)
    }

    pub(super) const fn graph_bytes(&self) -> u64 {
        self.graph.bytes()
    }

    pub(super) fn budget_limit_bytes(&self) -> u64 {
        self.graph.budget_limit_bytes()
    }

    pub(super) fn reserve_graph(&mut self, bytes: usize) -> Result<(), EvidenceError> {
        self.graph
            .reserve_usize(bytes)
            .map_err(|error| map_lease_error(error, "Case graph vector"))
    }

    pub(super) fn set_graph(&mut self, bytes: usize) -> Result<(), EvidenceError> {
        self.graph
            .resize_usize(bytes)
            .map_err(|error| map_lease_error(error, "Case graph vector"))
    }

    pub(super) fn release_graph(&mut self, bytes: usize) -> Result<(), EvidenceError> {
        self.graph
            .release_usize(bytes)
            .map_err(|error| map_lease_error(error, "Case graph vector"))
    }

    pub(super) fn restore_graph(&mut self, bytes: u64) {
        let _ = self.graph.try_resize(bytes);
    }
}

const fn map_lease_error(error: LeaseAllocError, field: &'static str) -> EvidenceError {
    match error {
        LeaseAllocError::Memory(error) => EvidenceError::Memory(error),
        LeaseAllocError::Overflow => overflow(),
        LeaseAllocError::Allocation => EvidenceError::AllocationFailed { field },
    }
}

const fn overflow() -> EvidenceError {
    EvidenceError::ArithmeticOverflow {
        field: "Case memory bytes",
    }
}

fn array_bytes<T>(capacity: usize) -> Result<usize, EvidenceError> {
    capacity.checked_mul(size_of::<T>()).ok_or_else(overflow)
}

fn add(total: usize, amount: usize) -> Result<usize, EvidenceError> {
    total.checked_add(amount).ok_or_else(overflow)
}

fn add_strings<'a>(
    mut bytes: usize,
    strings: impl IntoIterator<Item = &'a String>,
) -> Result<usize, EvidenceError> {
    for text in strings {
        bytes = add(bytes, text.capacity())?;
    }
    Ok(bytes)
}

fn reserve_rows<T>(
    ledger: &mut MemoryLease,
    rows: &mut Vec<T>,
    count: usize,
    limit: usize,
) -> Result<(), EvidenceError> {
    let wanted = count.saturating_add((count / 32).min(64)).min(limit);
    ledger
        .grow_vec_exact(rows, wanted)
        .map_err(|error| map_lease_error(error, "workspace graph rows"))
}

/// Grow a Case vector while both old and new backing buffers remain charged
pub(super) fn grow_vec<T>(
    memory: &mut Option<CaseMemory>,
    values: &mut Vec<T>,
) -> Result<(), EvidenceError> {
    let Some(memory) = memory else {
        return Ok(());
    };
    let required = values.len().checked_add(1).ok_or_else(overflow)?;
    grow_vec_lease(&mut memory.graph, values, required)
}

pub(super) fn grow_vec_lease<T>(
    lease: &mut MemoryLease,
    values: &mut Vec<T>,
    required: usize,
) -> Result<(), EvidenceError> {
    lease
        .grow_vec(values, required)
        .map_err(|error| map_lease_error(error, "Case graph vector"))
}

/// Grow an index without changing it when admission or allocation fails
pub(super) fn grow_map<K: Eq + Hash, V>(
    memory: &mut Option<CaseMemory>,
    values: &mut HashMap<K, V>,
) -> Result<(), EvidenceError> {
    grow_map_for(memory, values, 1)
}

pub(super) fn grow_map_for<K: Eq + Hash, V>(
    memory: &mut Option<CaseMemory>,
    values: &mut HashMap<K, V>,
    additional: usize,
) -> Result<(), EvidenceError> {
    let Some(memory) = memory else {
        return Ok(());
    };
    let required = values.len().checked_add(additional).ok_or_else(overflow)?;
    if required <= values.capacity() {
        return Ok(());
    }
    let old_bytes = map_bytes::<K, V>(values.capacity())?;
    let wanted = values.capacity().saturating_mul(2).max(4).max(required);
    let proposed = map_bytes::<K, V>(wanted)?;
    let mut pending = memory
        .graph
        .sibling_usize(proposed)
        .map_err(|error| map_lease_error(error, "Case graph index"))?;
    let mut grown = HashMap::new();
    grown
        .try_reserve(wanted)
        .map_err(|_| EvidenceError::AllocationFailed {
            field: "Case graph index",
        })?;
    let actual = map_bytes::<K, V>(grown.capacity())?;
    pending
        .resize_usize(actual)
        .map_err(|error| map_lease_error(error, "Case graph index"))?;
    // The requested capacity can accept all existing entries and the planned additions
    grown.extend(values.drain());
    *values = grown;
    memory.graph.absorb(pending);
    memory.release_graph(old_bytes)
}

pub(super) fn map_bytes<K, V>(capacity: usize) -> Result<usize, EvidenceError> {
    if capacity == 0 {
        return Ok(0);
    }
    let entry = size_of::<(K, V)>();
    // Usable capacity excludes the buckets kept empty to terminate failed lookups
    // Small entries also need enough buckets to cover the aligned control group
    let buckets = if capacity < 15 {
        let minimum = match entry {
            0..=1 => 16,
            2..=3 => 8,
            _ => 4,
        };
        capacity
            .checked_add(1)
            .and_then(usize::checked_next_power_of_two)
            .ok_or_else(overflow)?
            .max(minimum)
    } else {
        capacity
            .checked_mul(8)
            .map(|value| value / 7)
            .and_then(usize::checked_next_power_of_two)
            .ok_or_else(overflow)?
    };
    // hashbrown::raw::TableLayout places the control array after aligned bucket storage
    let alignment = align_of::<(K, V)>().max(HASH_CONTROL_GROUP_BYTES);
    let bucket_bytes = buckets.checked_mul(entry).ok_or_else(overflow)?;
    let control_offset = add(bucket_bytes, alignment - 1)? & !(alignment - 1);
    add(add(control_offset, buckets)?, HASH_CONTROL_GROUP_BYTES)
}

pub(super) fn source_payload(source: &super::Source) -> Result<usize, EvidenceError> {
    let bytes = add(
        add(source.id.capacity(), source.label.capacity())?,
        add(
            source.kind.capacity(),
            source.blob.as_ref().map_or(0, String::capacity),
        )?,
    )?;
    let bytes = add(bytes, array_bytes::<String>(source.aliases.capacity())?)?;
    add_strings(bytes, &source.aliases)
}

pub(in crate::evidence) fn node_payload(
    kind: &str,
    blob: Option<&str>,
    ranges: &[SourceRange],
    range_capacity: usize,
    details: &Value,
) -> Result<usize, EvidenceError> {
    let mut bytes = add(kind.len(), blob.map_or(0, str::len))?;
    bytes = add(bytes, array_bytes::<SourceRange>(range_capacity)?)?;
    bytes = add_strings(bytes, ranges.iter().map(|range| &range.source))?;
    add(bytes, value_bytes(details)?)
}

pub(super) fn edge_payload(edge: &EdgeDescription) -> Result<usize, EvidenceError> {
    // The shared source has one strong and one weak Arc counter per group
    add(
        size_of::<EdgeDescription>() + 2 * size_of::<usize>(),
        add(edge.relation.capacity(), edge.reason.capacity())?,
    )
}

pub(super) fn value_bytes(value: &Value) -> Result<usize, EvidenceError> {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(0),
        Value::String(text) => Ok(text.capacity()),
        Value::Array(values) => values
            .iter()
            .try_fold(array_bytes::<Value>(values.capacity())?, |bytes, item| {
                add(bytes, value_bytes(item)?)
            }),
        Value::Object(fields) => fields
            .iter()
            .try_fold(json_object_nodes(fields.len())?, |bytes, (key, item)| {
                add(add(bytes, key.capacity())?, value_bytes(item)?)
            }),
    }
}

fn json_object_nodes(entries: usize) -> Result<usize, EvidenceError> {
    // The v1 model follows serde_json's BTreeMap and Rust 1.96 node layout
    // Rust 1.96 uses 11 key/value slots per node without preserve_order, >= 5 after rebalancing
    let nodes = if entries < 11 {
        1
    } else {
        (entries - 1) / 5 + 1
    };
    // Charge every node as an internal node with 12 child pointers and a padded header
    nodes
        .checked_mul(crate::allocation::btree_node_bytes::<String, Value>().ok_or_else(overflow)?)
        .ok_or_else(overflow)
}

pub(super) fn resident_edge_bytes(case: &Case) -> Result<usize, EvidenceError> {
    let mut bytes = [
        array_bytes::<super::RetainedEdge>(case.edges.resident.capacity())?,
        array_bytes::<super::EdgeLinks>(case.edge_links.capacity())?,
        map_bytes::<super::EdgeIndexKey, u32>(case.edge_index.capacity())?,
    ]
    .into_iter()
    .try_fold(0_usize, add)?;
    for (edge, links) in case.edges.resident.iter().zip(&case.edge_links) {
        if links.offset() == 0 {
            bytes = add(bytes, edge_payload(edge)?)?;
        }
    }
    Ok(bytes)
}

pub(super) fn graph_bytes(case: &Case) -> Result<usize, EvidenceError> {
    let containers = [
        array_bytes::<super::Source>(case.sources.capacity())?,
        map_bytes::<String, usize>(case.source_index.capacity())?,
        array_bytes::<super::Blob>(case.blobs.capacity())?,
        array_bytes::<(usize, usize)>(case.payloads.rows.capacity())?,
        map_bytes::<String, usize>(case.blob_index.capacity())?,
        array_bytes::<super::Node>(case.nodes.capacity())?,
        match case.edges.store_bytes() {
            Some(bytes) => bytes,
            None => resident_edge_bytes(case)?,
        },
        array_bytes::<String>(case.limitations.capacity())?,
        array_bytes::<super::transaction::CaseCheckpoint>(case.transaction_checkpoints.capacity())?,
    ];
    let mut bytes = containers.into_iter().try_fold(0_usize, add)?;
    for source in &case.sources {
        bytes = add(bytes, source_payload(source)?)?;
    }
    bytes = add_strings(bytes, case.source_index.keys())?;
    bytes = add_strings(bytes, case.blobs.iter().map(|blob| &blob.id))?;
    bytes = add_strings(bytes, case.blob_index.keys())?;
    for node in &case.nodes {
        bytes = add(
            bytes,
            node_payload(
                &node.kind,
                node.blob.as_deref(),
                &node.ranges,
                node.ranges.capacity(),
                &node.details,
            )?,
        )?;
    }
    bytes = add_strings(bytes, &case.limitations)?;
    for checkpoint in &case.transaction_checkpoints {
        bytes = add(bytes, checkpoint.memory_bytes()?)?;
    }
    Ok(bytes)
}

fn admit_existing_case(case: &Case, budget: &MemoryBudget) -> Result<CaseMemory, EvidenceError> {
    let bytes = case
        .blobs
        .iter()
        .try_fold(0_usize, |total, blob| add(total, blob.bytes.capacity()))?;
    let graph = graph_bytes(case)?;
    let mut memory = CaseMemory::new(budget)?;
    memory
        .blobs
        .resize_usize(bytes)
        .map_err(|error| map_lease_error(error, "blob bytes"))?;
    memory.set_graph(graph)?;
    Ok(memory)
}

impl Case {
    /// Return the aggregate budget that owns this Case's retained allocations
    #[must_use]
    pub fn memory_budget(&self) -> Option<&MemoryBudget> {
        self.memory.as_ref().map(|memory| memory.graph.budget())
    }

    /// Check that this Case is charged to the supplied aggregate ledger
    ///
    /// # Errors
    /// Returns an error if the Case is uncharged or belongs to another ledger
    pub fn validate_memory_budget(&self, budget: &MemoryBudget) -> Result<(), EvidenceError> {
        let Some(memory) = &self.memory else {
            return Err(EvidenceError::Memory(MemoryError::IncompatibleWorkingSet));
        };
        if !memory.blobs.matches_budget(Some(budget), MemoryClass::Case)
            || !memory.graph.matches_budget(Some(budget), MemoryClass::Case)
        {
            return Err(EvidenceError::Memory(MemoryError::IncompatibleWorkingSet));
        }
        Ok(())
    }

    /// Admit retained data to a shared budget or validate its existing ledger
    ///
    /// An already admitted Case keeps its current working-set owner. All later growth
    /// remains charged to that owner, while the supplied budget shares its aggregate limit
    ///
    /// # Errors
    /// Returns an error if admission fails or the Case belongs to another ledger
    pub fn admit_memory_budget(&mut self, budget: &MemoryBudget) -> Result<(), EvidenceError> {
        if self.memory.is_some() {
            return self.validate_memory_budget(budget);
        }
        // Attach the leases only after both existing allocations have been admitted
        self.memory = Some(admit_existing_case(self, budget)?);
        Ok(())
    }

    /// Bind retained allocations and later growth to an admitted Case working set
    ///
    /// Existing charges move within the same shared ledger without a second allocation
    /// An uncharged Case must first admit its retained buffers and graph metadata
    ///
    /// # Errors
    /// Returns an error for another budget, active ownership elsewhere, or insufficient memory
    pub fn use_working_set(&mut self, work: &MemoryWorkingSet) -> Result<(), EvidenceError> {
        if let Some(memory) = &mut self.memory {
            return memory.use_working_set(work.budget());
        }
        let mut memory = admit_existing_case(self, &work.budget().root())?;
        memory.use_working_set(work.budget())?;
        self.memory = Some(memory);
        Ok(())
    }

    // Called only after graph counts have passed both policy and physical row checks
    // Leave a short continuation so the first new node does not copy the whole prefix
    pub(in crate::evidence) fn reserve_workspace_rows(
        &mut self,
        nodes: usize,
        blobs: usize,
    ) -> Result<(), EvidenceError> {
        let node_limit = self.node_limit();
        let blob_limit = self.blob_count_limit();
        if let Some(memory) = &mut self.memory {
            reserve_rows(&mut memory.graph, &mut self.nodes, nodes, node_limit)?;
            reserve_rows(&mut memory.graph, &mut self.blobs, blobs, blob_limit)?;
        }
        grow_map_for(&mut self.memory, &mut self.blob_index, blobs)
    }

    pub(super) fn prepare_blob_graph(&mut self) -> Result<(), EvidenceError> {
        grow_vec(&mut self.memory, &mut self.blobs)?;
        grow_map(&mut self.memory, &mut self.blob_index)
    }

    pub(super) fn reserve_blob_graph(&mut self, id: &str) -> Result<Option<u64>, EvidenceError> {
        let Some(memory) = &mut self.memory else {
            return Ok(None);
        };
        let bytes = id.len().checked_mul(2).ok_or_else(overflow)?;
        let before = memory.graph_bytes();
        memory.reserve_graph(bytes)?;
        Ok(Some(before))
    }

    pub(super) fn restore_graph_memory(&mut self, bytes: Option<u64>) {
        if let (Some(memory), Some(bytes)) = (&mut self.memory, bytes) {
            memory.restore_graph(bytes);
        }
    }

    pub(super) fn reserve_blob_memory(&mut self, bytes: usize) -> Result<(), EvidenceError> {
        if let Some(memory) = &mut self.memory {
            memory
                .blobs
                .reserve_usize(bytes)
                .map_err(|error| map_lease_error(error, "blob bytes"))?;
        }
        Ok(())
    }

    pub(super) fn copy_admitted_blob(&mut self, bytes: &[u8]) -> Result<Vec<u8>, EvidenceError> {
        self.reserve_blob_memory(bytes.len())?;
        match super::copy_blob_bytes(bytes) {
            Ok(retained) => {
                // The allocator may grant more capacity than the requested byte count
                let extra = retained.capacity() - bytes.len();
                if let Err(error) = self.reserve_blob_memory(extra) {
                    drop(retained);
                    self.release_blob_memory(bytes.len());
                    return Err(error);
                }
                Ok(retained)
            }
            Err(error) => {
                self.release_blob_memory(bytes.len());
                Err(error)
            }
        }
    }

    pub(super) fn release_blob_memory(&mut self, bytes: usize) {
        if let Some(memory) = &mut self.memory {
            // A poisoned shared budget cannot admit more work and is left unusable
            let _ = memory.blobs.release_usize(bytes);
        }
    }

    pub(super) fn admit_node_memory(
        &mut self,
        kind: &str,
        blob: Option<&str>,
        ranges: &[SourceRange],
        range_capacity: usize,
        details: &Value,
    ) -> Result<Option<u64>, EvidenceError> {
        if self.memory.is_none() {
            return Ok(None);
        }
        let payload = node_payload(kind, blob, ranges, range_capacity, details)?;
        grow_vec(&mut self.memory, &mut self.nodes)?;
        let Some(memory) = &mut self.memory else {
            return Ok(None);
        };
        let before = memory.graph_bytes();
        memory.reserve_graph(payload)?;
        Ok(Some(before))
    }
}
