//! Resolve exact capture source ranges for validated artifact bytes

use super::super::collection::CaseArtifactIndex;
use crate::workbench;
use l2_workbench::{
    evidence::{
        Blob, ByteMapping, Node, SourceRange, clip_byte_mappings, clip_byte_mappings_with_memory,
    },
    job::{JsonMemoryAdmission, MemoryBudget, MemoryClass, MemoryLease, admit_json},
};
use std::{collections::HashSet, error::Error};

struct ArtifactInput<'a> {
    same_blob: bool,
    input_node: &'a Node,
    input_blob: &'a Blob,
    offset: usize,
    length: usize,
    end: usize,
}

pub(in crate::export) struct SelectedSourceRanges {
    pub(in crate::export) ranges: Vec<SourceRange>,
    // The source ranges drop before their shared charge
    _memory: Option<MemoryLease>,
}

pub(in crate::export) struct ArtifactSelection {
    pub(in crate::export) details: serde_json::Value,
    pub(in crate::export) source_ranges: Vec<SourceRange>,
}

pub(in crate::export) fn selected_artifact_source_ranges(
    selected_origin: &workbench::artifact_export::ArtifactProvenance,
    index: &CaseArtifactIndex<'_>,
    budget: Option<&MemoryBudget>,
) -> Result<SelectedSourceRanges, Box<dyn Error>> {
    let mut memory = budget
        .map(|budget| budget.try_reserve(MemoryClass::Publication, 0))
        .transpose()?;
    let ranges = selected_source_ranges(selected_origin, index, budget, &mut memory)?;
    Ok(SelectedSourceRanges {
        ranges,
        _memory: memory,
    })
}

fn selected_source_ranges(
    selected_origin: &workbench::artifact_export::ArtifactProvenance,
    index: &CaseArtifactIndex<'_>,
    budget: Option<&MemoryBudget>,
    memory: &mut Option<MemoryLease>,
) -> Result<Vec<SourceRange>, Box<dyn Error>> {
    let Some(input) = validated_artifact_input(selected_origin, index)? else {
        return Ok(Vec::new());
    };
    let selected_node = index
        .case
        .node(selected_origin.id)
        .ok_or("selected artifact source node is missing")?;
    let Some(selected_blob_id) = selected_node.blob.as_deref() else {
        return Ok(Vec::new());
    };
    let selected_blob = index
        .case
        .blob(selected_blob_id)
        .ok_or("selected artifact bytes are missing")?;
    let validated_bytes = input
        .input_blob
        .bytes
        .get(input.offset..input.end)
        .ok_or("artifact object range exceeds its validation input")?;
    if selected_blob.bytes.as_slice() != validated_bytes {
        return Ok(Vec::new());
    }
    project_ranges(&input, index, budget, memory)
}

/// Project an in-place slice from a reconstructed node using the same receipts as validated files
pub(in crate::export) fn carved_source_ranges(
    node: &Node,
    blob: &Blob,
    range: std::ops::Range<usize>,
    index: &CaseArtifactIndex<'_>,
    budget: Option<&MemoryBudget>,
) -> Result<SelectedSourceRanges, Box<dyn Error>> {
    let mut memory = budget
        .map(|budget| budget.try_reserve(MemoryClass::Publication, 0))
        .transpose()?;
    let input = ArtifactInput {
        input_node: node,
        input_blob: blob,
        same_blob: true,
        offset: range.start,
        length: range.len(),
        end: range.end,
    };
    let ranges = project_ranges(&input, index, budget, &mut memory)?;
    Ok(SelectedSourceRanges {
        ranges,
        _memory: memory,
    })
}

fn project_ranges(
    input: &ArtifactInput<'_>,
    index: &CaseArtifactIndex<'_>,
    budget: Option<&MemoryBudget>,
    memory: &mut Option<MemoryLease>,
) -> Result<Vec<SourceRange>, Box<dyn Error>> {
    let Some(receipt_node) = index.mapping_receipt(input.input_node.id) else {
        return exact_direct_input_ranges(input, memory);
    };
    source_ranges_from_mapping_receipt(receipt_node, input, index, budget, memory)
}

fn validated_artifact_input<'a>(
    selected_origin: &workbench::artifact_export::ArtifactProvenance,
    index: &'a CaseArtifactIndex<'a>,
) -> Result<Option<ArtifactInput<'a>>, Box<dyn Error>> {
    let Some(validation_node_id) = selected_origin.validation_evidence_node() else {
        return Ok(None);
    };
    let validation_node = index
        .case
        .node(validation_node_id)
        .ok_or("artifact validation evidence references a missing node")?;
    let Some(input_node_id) = validation_node
        .details
        .get("input_node")
        .and_then(serde_json::Value::as_u64)
    else {
        return Ok(None);
    };
    let input_node = index
        .case
        .node(input_node_id)
        .ok_or("artifact validation input references a missing node")?;
    let Some(input_blob_id) = input_node.blob.as_deref() else {
        return Ok(None);
    };
    let input_blob = index
        .case
        .blob(input_blob_id)
        .ok_or("artifact validation input bytes are missing")?;
    let Some(object_range) = validation_node.details.get("object_range") else {
        return Ok(None);
    };
    let Some(offset) = object_range
        .get("offset")
        .and_then(serde_json::Value::as_u64)
    else {
        return Ok(None);
    };
    let Some(length) = object_range
        .get("length")
        .and_then(serde_json::Value::as_u64)
    else {
        return Ok(None);
    };
    let offset = usize::try_from(offset)?;
    let length = usize::try_from(length)?;
    let end = offset
        .checked_add(length)
        .ok_or("artifact object range exceeds the supported size")?;
    if end > input_blob.bytes.len() {
        return Err("artifact object range exceeds its validation input".into());
    }
    Ok(Some(ArtifactInput {
        same_blob: validation_node.blob.as_deref() == Some(input_blob_id),
        input_node,
        input_blob,
        offset,
        length,
        end,
    }))
}

fn source_ranges_from_mapping_receipt(
    receipt_node: &Node,
    input: &ArtifactInput<'_>,
    index: &CaseArtifactIndex<'_>,
    budget: Option<&MemoryBudget>,
    memory: &mut Option<MemoryLease>,
) -> Result<Vec<SourceRange>, Box<dyn Error>> {
    let receipt_blob_id = receipt_node
        .blob
        .as_deref()
        .ok_or("byte mapping receipt has no retained bytes")?;
    let receipt_blob = index
        .case
        .blob(receipt_blob_id)
        .ok_or("byte mapping receipt bytes are missing")?;
    let decoded = decode_mapping_receipt(&receipt_blob.bytes, budget)?;
    validate_mapping_receipt(&decoded.mappings, input)?;
    let before_clip = memory.as_ref().map(MemoryLease::bytes);
    let clipped = if let Some(lease) = memory.as_mut() {
        clip_byte_mappings_with_memory(&decoded.mappings, input.offset..input.end, lease)?
    } else {
        clip_byte_mappings(&decoded.mappings, input.offset..input.end)?
    };
    if !mappings_cover_object(&clipped, input.length, memory)? {
        drop(clipped);
        if let (Some(lease), Some(before)) = (memory.as_mut(), before_clip) {
            lease.try_resize(before)?;
        }
        return Ok(Vec::new());
    }
    let clipped_vector_bytes = clipped
        .capacity()
        .checked_mul(std::mem::size_of::<ByteMapping>())
        .ok_or("clipped mapping vector size overflows")?;
    let mut ranges = Vec::new();
    crate::retained_memory::grow_vec_exact_optional(&mut ranges, memory, clipped.len())?;
    for mapping in clipped {
        ranges.push(mapping.range);
    }
    if let Some(lease) = memory {
        // Source names moved into the output, but the clipped vector has dropped
        let remaining = lease
            .bytes()
            .checked_sub(u64::try_from(clipped_vector_bytes)?)
            .ok_or("clipped mapping vector charge is inconsistent")?;
        lease.try_resize(remaining)?;
    }
    Ok(ranges)
}

struct DecodedMappings {
    mappings: Vec<ByteMapping>,
    // The typed mappings drop before their decoded JSON allowance
    _memory: Option<MemoryLease>,
}

fn decode_mapping_receipt(
    bytes: &[u8],
    budget: Option<&MemoryBudget>,
) -> Result<DecodedMappings, Box<dyn Error>> {
    // ByteMapping numeric fields do not size any allocations during decoding
    let admission = budget
        .map(|budget| admit_json(bytes, budget, MemoryClass::Publication))
        .transpose()?;
    let mappings = serde_json::from_slice(bytes)?;
    Ok(DecodedMappings {
        mappings,
        _memory: admission.map(JsonMemoryAdmission::into_retained),
    })
}

fn validate_mapping_receipt(
    mappings: &[ByteMapping],
    input: &ArtifactInput<'_>,
) -> Result<(), Box<dyn Error>> {
    const fn range_key(range: &SourceRange) -> (&str, Option<u64>, u64, u64) {
        (
            range.source.as_str(),
            range.packet,
            range.offset,
            range.length,
        )
    }
    let valid_ranges: HashSet<(&str, Option<u64>, u64, u64)> =
        input.input_node.ranges.iter().map(range_key).collect();
    for mapping in mappings {
        let length = usize::try_from(mapping.range.length)?;
        let end = mapping
            .offset
            .checked_add(length)
            .ok_or("byte mapping output range overflowed")?;
        if end > input.input_blob.bytes.len() || !valid_ranges.contains(&range_key(&mapping.range))
        {
            return Err("byte mapping receipt disagrees with its output node ranges".into());
        }
    }
    Ok(())
}

fn exact_direct_input_ranges(
    input: &ArtifactInput<'_>,
    memory: &mut Option<MemoryLease>,
) -> Result<Vec<SourceRange>, Box<dyn Error>> {
    if input.length == 0 {
        return Ok(Vec::new());
    }
    if input.same_blob && input.offset == 0 && input.end == input.input_blob.bytes.len() {
        let mut ranges = Vec::new();
        crate::retained_memory::grow_vec_exact_optional(
            &mut ranges,
            memory,
            input.input_node.ranges.len(),
        )?;
        for range in &input.input_node.ranges {
            ranges.push(copy_source_range(range, memory)?);
        }
        return Ok(ranges);
    }
    let [input_range] = input.input_node.ranges.as_slice() else {
        return Ok(Vec::new());
    };
    if usize::try_from(input_range.length)? != input.input_blob.bytes.len() {
        return Ok(Vec::new());
    }
    let source_offset = input_range
        .offset
        .checked_add(u64::try_from(input.offset)?)
        .ok_or("clipped source range offset overflowed")?;
    source_offset
        .checked_add(u64::try_from(input.length)?)
        .ok_or("clipped source range end overflowed")?;
    let mut ranges = Vec::new();
    crate::retained_memory::grow_vec_exact_optional(&mut ranges, memory, 1)?;
    let mut range = copy_source_range(input_range, memory)?;
    range.offset = source_offset;
    range.length = u64::try_from(input.length)?;
    ranges.push(range);
    Ok(ranges)
}

fn copy_source_range(
    range: &SourceRange,
    memory: &mut Option<MemoryLease>,
) -> Result<SourceRange, Box<dyn Error>> {
    Ok(SourceRange {
        source: crate::retained_memory::copy_optional(&range.source, memory)?,
        packet: range.packet,
        offset: range.offset,
        length: range.length,
    })
}

fn mappings_cover_object(
    mappings: &[ByteMapping],
    object_length: usize,
    memory: &mut Option<MemoryLease>,
) -> Result<bool, Box<dyn Error>> {
    let before = memory.as_ref().map(MemoryLease::bytes);
    let mut intervals = Vec::new();
    crate::retained_memory::grow_vec_exact_optional(&mut intervals, memory, mappings.len())?;
    for mapping in mappings {
        let length = usize::try_from(mapping.range.length)?;
        let end = mapping
            .offset
            .checked_add(length)
            .ok_or("clipped object mapping range overflowed")?;
        intervals.push((mapping.offset, end));
    }
    intervals.sort_unstable();
    let mut covered_end = 0_usize;
    let mut complete = true;
    for (start, end) in intervals {
        if start > covered_end {
            complete = false;
            break;
        }
        covered_end = covered_end.max(end);
    }
    if let (Some(lease), Some(before)) = (memory, before) {
        // The sorted interval vector has dropped
        lease.try_resize(before)?;
    }
    Ok(complete && covered_end >= object_length)
}
