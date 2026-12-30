//! Bind checkpoint state to the immutable prefix of its original evidence Case

use super::{Blob, Case, CaseResourceLimits, EvidenceError, Node, Source, codec::EdgePrefix};
use crate::{job::MemoryLease, serialization::Sha256Writer};
use serde::{Serialize, Serializer, ser::SerializeSeq};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

const PREFIX_VERSION: u32 = 1;

/// Compact binding to the original records that later recovery may extend
#[derive(Debug)]
pub struct CasePrefixBinding {
    nodes: usize,
    blobs: usize,
    edges: usize,
    limitations: usize,
    complete: bool,
    sources: Vec<SourceBinding>,
    graph_digest: [u8; 32],
    // The source bindings must be dropped before their shared admission
    memory: Option<MemoryLease>,
}

#[derive(Debug)]
struct SourceBinding {
    core_digest: [u8; 32],
    aliases: Vec<[u8; 32]>,
    had_blob: bool,
}

#[derive(Serialize)]
struct SourceCore<'a> {
    id: &'a str,
    label: &'a str,
    kind: &'a str,
    length: u64,
}

#[derive(Serialize)]
struct GraphPrefix<'a> {
    version: u32,
    schema_version: u32,
    resource_limits: CaseResourceLimits,
    nodes: &'a [Node],
    blobs: BlobDescriptors<'a>,
    edges: EdgePrefix<'a>,
    limitations: &'a [String],
}

struct BlobDescriptors<'a>(&'a [Blob]);

impl Serialize for BlobDescriptors<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for blob in self.0 {
            // Blob contents are immutable and snapshot loading checks their content IDs
            sequence.serialize_element(&(&blob.id, blob.bytes.len()))?;
        }
        sequence.end()
    }
}

impl Case {
    // A coordinator checkpoint binds the entire Case, including blob bytes,
    // source aliases in their original order and the current collection flag
    pub(crate) fn recovery_checkpoint_digest(&self) -> serde_json::Result<String> {
        let mut writer = Sha256Writer::new();
        if self.requires_disk_graph() {
            // These Cases have no legacy encoding. Domain-separate the ordered
            // fields and page the full relationship sequence into the same hash
            writer.update(b"L2Solver recovery Case v1\0");
            serde_json::to_writer(
                &mut writer,
                &(
                    self.schema_version,
                    self.collection_complete,
                    self.resource_limits,
                    &self.sources,
                    &self.blobs,
                    &self.nodes,
                    EdgePrefix(&self.edges, self.edge_count()),
                    &self.limitations,
                ),
            )?;
        } else {
            // Existing checkpoints used the exact Case JSON, including grouped links
            serde_json::to_writer(&mut writer, self)?;
        }
        Ok(writer.finalize_hex())
    }

    /// Capture the ordered original graph prefix without copying retained blob bytes
    ///
    /// # Errors
    /// Returns an error if bounded metadata cannot be allocated or hashed
    pub fn checkpoint_prefix(&self) -> Result<CasePrefixBinding, EvidenceError> {
        let (sources, memory) = checkpoint_source_bindings(self)?;
        let mut binding = CasePrefixBinding {
            nodes: self.nodes.len(),
            blobs: self.blobs.len(),
            edges: self.edges.len(),
            limitations: self.limitations.len(),
            complete: self.collection_complete,
            sources,
            graph_digest: [0; 32],
            memory,
        };
        binding.graph_digest = binding
            .graph_digest_for(self)?
            .ok_or(EvidenceError::InvalidJson)?;
        Ok(binding)
    }
}

const fn prefix_overflow() -> EvidenceError {
    EvidenceError::ArithmeticOverflow {
        field: "checkpoint prefix memory",
    }
}

fn checkpoint_source_bindings(
    case: &Case,
) -> Result<(Vec<SourceBinding>, Option<MemoryLease>), EvidenceError> {
    let source_bytes = case
        .sources
        .len()
        .checked_mul(size_of::<SourceBinding>())
        .ok_or_else(prefix_overflow)?;
    let expected = case
        .sources
        .iter()
        .try_fold(source_bytes, |total, source| {
            total.checked_add(source.aliases.len().checked_mul(size_of::<[u8; 32]>())?)
        })
        .ok_or_else(prefix_overflow)?;
    let mut memory = case
        .memory
        .as_ref()
        .map(|memory| {
            u64::try_from(expected)
                .map_err(|_| prefix_overflow())
                .and_then(|bytes| memory.try_scratch(bytes))
        })
        .transpose()?;
    let mut sources = Vec::new();
    sources
        .try_reserve_exact(case.sources.len())
        .map_err(|_| EvidenceError::AllocationFailed {
            field: "checkpoint source bindings",
        })?;
    for source in &case.sources {
        sources.push(checkpoint_source_binding(source)?);
    }
    let base = sources
        .capacity()
        .checked_mul(size_of::<SourceBinding>())
        .ok_or_else(prefix_overflow)?;
    let actual = sources
        .iter()
        .try_fold(base, |total, source| {
            total.checked_add(
                source
                    .aliases
                    .capacity()
                    .checked_mul(size_of::<[u8; 32]>())?,
            )
        })
        .ok_or_else(prefix_overflow)?;
    if let Some(memory) = &mut memory {
        memory
            .try_resize(u64::try_from(actual).map_err(|_| prefix_overflow())?)
            .map_err(EvidenceError::Memory)?;
    }
    Ok((sources, memory))
}

fn checkpoint_source_binding(source: &Source) -> Result<SourceBinding, EvidenceError> {
    let mut aliases = Vec::new();
    aliases
        .try_reserve_exact(source.aliases.len())
        .map_err(|_| EvidenceError::AllocationFailed {
            field: "checkpoint source aliases",
        })?;
    aliases.extend(
        source
            .aliases
            .iter()
            .map(|alias| <[u8; 32]>::from(Sha256::digest(alias.as_bytes()))),
    );
    Ok(SourceBinding {
        core_digest: source_digest(source)?,
        aliases,
        had_blob: source.blob.is_some(),
    })
}

impl CasePrefixBinding {
    /// Check the original graph, source identities, and monotonic additions before rebinding
    ///
    /// # Errors
    /// Returns an error if bounded metadata cannot be allocated or hashed
    pub fn matches(&self, case: &Case) -> Result<bool, EvidenceError> {
        if !self.complete && case.collection_complete {
            return Ok(false);
        }
        if case.sources.len() < self.sources.len() {
            return Ok(false);
        }
        for (saved, source) in self.sources.iter().zip(&case.sources) {
            if saved.core_digest != source_digest(source)?
                || (saved.had_blob && source.blob.is_none())
            {
                return Ok(false);
            }
            // Skip allocating and hashing current aliases when no prefix aliases must be preserved
            if saved.aliases.is_empty() {
                continue;
            }
            let bytes = super::memory::map_bytes::<[u8; 32], ()>(source.aliases.len())?;
            let _scratch = self
                .memory
                .as_ref()
                .map(|memory| {
                    let bytes =
                        u64::try_from(bytes).map_err(|_| EvidenceError::ArithmeticOverflow {
                            field: "checkpoint prefix aliases",
                        })?;
                    memory.try_sibling(bytes).map_err(EvidenceError::Memory)
                })
                .transpose()?;
            let mut aliases = HashSet::new();
            aliases.try_reserve(source.aliases.len()).map_err(|_| {
                EvidenceError::AllocationFailed {
                    field: "checkpoint source aliases",
                }
            })?;
            aliases.extend(
                source
                    .aliases
                    .iter()
                    .map(|alias| <[u8; 32]>::from(Sha256::digest(alias.as_bytes()))),
            );
            if saved.aliases.iter().any(|alias| !aliases.contains(alias)) {
                return Ok(false);
            }
        }
        Ok(self.graph_digest_for(case)? == Some(self.graph_digest))
    }

    fn graph_digest_for(&self, case: &Case) -> Result<Option<[u8; 32]>, EvidenceError> {
        if self.edges > case.edge_count() {
            return Ok(None);
        }
        let (Some(nodes), Some(blobs), Some(limitations)) = (
            case.nodes.get(..self.nodes),
            case.blobs.get(..self.blobs),
            case.limitations.get(..self.limitations),
        ) else {
            return Ok(None);
        };
        hash_json(&GraphPrefix {
            version: PREFIX_VERSION,
            schema_version: case.schema_version,
            resource_limits: case.resource_limits,
            nodes,
            blobs: BlobDescriptors(blobs),
            edges: EdgePrefix(&case.edges, self.edges),
            limitations,
        })
        .map(Some)
    }
}

fn source_digest(source: &Source) -> Result<[u8; 32], EvidenceError> {
    hash_json(&SourceCore {
        id: &source.id,
        label: &source.label,
        kind: &source.kind,
        length: source.length,
    })
}

fn hash_json(value: &impl Serialize) -> Result<[u8; 32], EvidenceError> {
    let mut output = Sha256Writer::new();
    serde_json::to_writer(&mut output, value).map_err(|_| EvidenceError::InvalidJson)?;
    Ok(output.finalize())
}
