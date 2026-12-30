//! Index per-Case nodes and extract native and recovered byte artifacts

use super::super::{
    artifact_collection::ArtifactCollection,
    media,
    provenance::{
        ArtifactPublication, ArtifactSelection, ArtifactSourceContext, CohortArtifactContextIndex,
        artifact_provenance, carved_source_ranges, selected_artifact_source_ranges,
    },
};
use crate::workbench;
use l2_workbench::{
    evidence::{Case, EvidenceStatus, Node},
    job::{MemoryBudget, MemoryClass, MemoryError, MemoryLease},
};
use std::{
    collections::{HashMap, HashSet},
    error::Error,
    path::Path,
};

pub(super) fn collect_case_artifacts(
    collection: &mut ArtifactCollection,
    case: &Case,
    flow: &l2_workbench::store::Flow,
    case_id: Option<&str>,
    case_scope: &serde_json::Value,
    memory: Option<&MemoryBudget>,
) -> Result<(), Box<dyn Error>> {
    let flow_context = serde_json::to_value(flow)?;
    let context = ArtifactSourceContext {
        flow: Some(flow_context.clone()),
        supporting_flows: vec![flow_context],
        cohort_scope: None,
        case_id: case_id.map(str::to_owned),
        case_scope: case_scope.clone(),
    };
    collect_case_artifacts_with_context(collection, case, memory, |_, _| Ok(context.clone()))
}

pub(in crate::export) fn collect_cohort_artifacts(
    collection: &mut ArtifactCollection,
    cohort: &workbench::full_source::CohortAnalysis,
    case_id: Option<&str>,
    case_scope: &serde_json::Value,
    memory: Option<&MemoryBudget>,
) -> Result<(), Box<dyn Error>> {
    // Native and recovered artifacts share this collection-scoped lookup
    let context_index = CohortArtifactContextIndex::new(cohort, memory)?;
    collect_case_artifacts_with_context(collection, &cohort.result.case, memory, |node, case| {
        context_index.for_node(node, case, case_id, case_scope)
    })
}

pub(in crate::export) fn collect_case_artifacts_with_context(
    collection: &mut ArtifactCollection,
    case: &Case,
    memory: Option<&MemoryBudget>,
    mut context_for_node: impl FnMut(&Node, &Case) -> Result<ArtifactSourceContext, Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    let mut index = CaseArtifactIndex::new(case, memory)?;
    collect_native_case_artifacts(collection, &mut index, memory, &mut context_for_node)?;
    collect_embedded_files(collection, &index, memory, &mut context_for_node)?;
    collect_selected_case_artifacts(collection, &mut index, memory, &mut context_for_node)
}

fn collect_embedded_files(
    collection: &mut ArtifactCollection,
    index: &CaseArtifactIndex<'_>,
    memory: Option<&MemoryBudget>,
    context_for_node: &mut impl FnMut(&Node, &Case) -> Result<ArtifactSourceContext, Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    let case = index.case;
    for node in case.nodes() {
        // Only scan contiguous data and already assembled objects, never adjacent packets
        if !matches!(
            node.kind.as_str(),
            "tcp_byte_run" | "udp_payload" | "http_body" | "ftp_data_candidate" | "record_object"
        ) {
            continue;
        }
        collect_node_files(collection, index, node, None, memory, context_for_node)?;
    }
    Ok(())
}

fn collect_node_files(
    collection: &mut ArtifactCollection,
    index: &CaseArtifactIndex<'_>,
    node: &Node,
    archive: Option<&serde_json::Value>,
    memory: Option<&MemoryBudget>,
    context_for_node: &mut impl FnMut(&Node, &Case) -> Result<ArtifactSourceContext, Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    let case = index.case;
    let Some(blob) = node.blob.as_deref().and_then(|id| case.blob(id)) else {
        return Ok(());
    };
    for media::Candidate {
        range,
        extension,
        boundary,
    } in media::candidates(&blob.bytes)
    {
        // Complete bodies and members already have their own publication and provenance
        if range == (0..blob.bytes.len())
            && (archive.is_some() || export_description(node).is_some())
        {
            continue;
        }
        let bytes = blob
            .bytes
            .get(range.clone())
            .ok_or("file boundary exceeds input")?;
        let context = context_for_node(node, case)?;
        let name = format!(
            "{:06}-recovered.{extension}",
            collection.next_file_number()?
        );
        let mut details = serde_json::json!({
            "object_range": {"offset":range.start, "length":range.len()},
            "boundary":boundary
        });
        // A decompressed member has its own coordinate space. The ZIP validation
        // belongs to the member, and its packet offsets cannot describe this slice
        let mut source = if let Some(parent) = archive {
            let fields = details.as_object_mut().ok_or("invalid file selection")?;
            for field in ["archive_path", "archive_parent"] {
                if let Some(value) = parent.get(field) {
                    fields.insert(field.to_owned(), value.clone());
                }
            }
            None
        } else {
            Some(carved_source_ranges(
                node,
                blob,
                range.clone(),
                index,
                memory,
            )?)
        };
        let selection = ArtifactSelection {
            details,
            source_ranges: source
                .as_mut()
                .map_or_else(Vec::new, |s| std::mem::take(&mut s.ranges)),
        };
        let origin = artifact_provenance(
            "recovered_artifact",
            &context,
            Some(node),
            Some(format!(
                "{} candidate at offset {} in {}",
                extension.to_ascii_uppercase(),
                range.start,
                node.kind
            )),
            Some(selection),
            std::iter::empty(),
            ArtifactPublication { case, memory },
        )?;
        collection.add_bytes(bytes, &name, &origin, memory)?;
    }
    Ok(())
}

pub(in crate::export) struct CaseArtifactIndex<'a> {
    pub(in crate::export) case: &'a Case,
    signature_candidates: Option<Vec<(u64, &'a Node)>>,
    mapping_receipts_by_output: Vec<(u64, &'a Node)>,
    // Index storage drops before its shared charge
    memory: Option<MemoryLease>,
}

impl<'a> CaseArtifactIndex<'a> {
    pub(in crate::export) fn new(
        case: &'a Case,
        budget: Option<&MemoryBudget>,
    ) -> Result<Self, Box<dyn Error>> {
        let mut memory = budget
            .map(|budget| budget.try_reserve(MemoryClass::Publication, 0))
            .transpose()?;
        let mut mapping_receipts_by_output = Vec::new();
        // Imported receipt details are provenance only when their link is observed
        for node in case
            .nodes()
            .iter()
            .filter(|node| node.kind == "byte_mapping_receipt")
        {
            let Some(output_node) = node
                .details
                .get("output_node")
                .and_then(serde_json::Value::as_u64)
            else {
                continue;
            };
            if node
                .details
                .get("representation")
                .and_then(serde_json::Value::as_str)
                != Some("json_blob")
                || !case.has_edge(output_node, node.id, "mapped_by", EvidenceStatus::Observed)?
            {
                continue;
            }
            crate::retained_memory::grow_vec_optional(
                &mut mapping_receipts_by_output,
                &mut memory,
                1,
            )?;
            mapping_receipts_by_output.push((output_node, node));
        }
        mapping_receipts_by_output.sort_unstable_by_key(|(output, node)| (*output, node.id));
        let mut previous = None;
        for (output, _) in &mapping_receipts_by_output {
            if previous == Some(*output) {
                return Err("multiple byte mapping receipts reference one output node".into());
            }
            previous = Some(*output);
        }

        Ok(Self {
            case,
            signature_candidates: None,
            mapping_receipts_by_output,
            memory,
        })
    }

    fn signatures_for(
        &mut self,
        input: u64,
        retained: bool,
    ) -> Result<impl Iterator<Item = &'a Node> + '_, Box<dyn Error>> {
        if retained && self.signature_candidates.is_none() {
            let before = self.memory.as_ref().map_or(0, MemoryLease::bytes);
            match signature_candidates(self.case, &mut self.memory) {
                Ok(candidates) => self.signature_candidates = Some(candidates),
                Err(error) => {
                    if let Some(memory) = &mut self.memory {
                        memory.try_resize(before)?;
                    }
                    return Err(error);
                }
            }
        }
        let candidates = if retained {
            self.signature_candidates.as_deref().unwrap_or_default()
        } else {
            &[]
        };
        let start = candidates.partition_point(|(candidate, _)| *candidate < input);
        let end = candidates.partition_point(|(candidate, _)| *candidate <= input);
        Ok(candidates
            .iter()
            .skip(start)
            .take(end - start)
            .map(|(_, node)| *node))
    }

    pub(in crate::export) fn mapping_receipt(&self, output: u64) -> Option<&'a Node> {
        let position = self
            .mapping_receipts_by_output
            .binary_search_by_key(&output, |(candidate, _)| *candidate)
            .ok()?;
        self.mapping_receipts_by_output
            .get(position)
            .map(|(_, node)| *node)
    }
}

fn signature_candidates<'a>(
    case: &'a Case,
    memory: &mut Option<MemoryLease>,
) -> Result<Vec<(u64, &'a Node)>, Box<dyn Error>> {
    let mut candidates = Vec::new();
    for node in case
        .nodes()
        .iter()
        .filter(|node| node.kind == "file_signature_match")
    {
        let Some(input_node) = node
            .details
            .get("input_node")
            .and_then(serde_json::Value::as_u64)
        else {
            continue;
        };
        crate::retained_memory::grow_vec_optional(&mut candidates, memory, 1)?;
        candidates.push((input_node, node));
    }
    // Case node IDs follow insertion order, preserving candidate order within each input
    candidates.sort_unstable_by_key(|(input, node)| (*input, node.id));
    Ok(candidates)
}

fn collect_native_case_artifacts(
    collection: &mut ArtifactCollection,
    index: &mut CaseArtifactIndex<'_>,
    memory: Option<&MemoryBudget>,
    context_for_node: &mut impl FnMut(&Node, &Case) -> Result<ArtifactSourceContext, Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    let case = index.case;
    for node in case.nodes() {
        let Some(description) = export_description(node) else {
            continue;
        };
        let Some(blob_id) = node.blob.as_deref() else {
            continue;
        };
        let blob = case
            .blob(blob_id)
            .ok_or("exportable node references a missing byte object")?;
        let context = context_for_node(node, case)?;
        let number = collection.next_file_number()?;
        let format = media::whole(&blob.bytes);
        let note = media::note(&blob.bytes, format, None);
        let origin = artifact_provenance(
            native_category(node),
            &context,
            Some(node),
            Some(note.map_or_else(
                || description.to_owned(),
                |text| format!("{description}, {text}"),
            )),
            None,
            index.signatures_for(node.id, context.case_id.is_some())?,
            ArtifactPublication { case, memory },
        )?;
        let name = file_name(number, node, &blob.bytes, format, memory)?;
        collection.add_bytes(&blob.bytes, &name, &origin, memory)?;
    }
    Ok(())
}

fn collect_selected_case_artifacts(
    collection: &mut ArtifactCollection,
    index: &mut CaseArtifactIndex<'_>,
    memory: Option<&MemoryBudget>,
    context_for_node: &mut impl FnMut(&Node, &Case) -> Result<ArtifactSourceContext, Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    let case = index.case;
    let selected_artifacts = workbench::artifact_export::select_artifacts(case, memory)?;
    let archive_member_paths = selected_artifacts
        .iter()
        .flat_map(workbench::artifact_export::SelectedArtifact::provenance)
        .filter_map(|provenance| {
            provenance
                .archive_path
                .as_ref()
                .map(|path| (provenance.id, path.as_str()))
        })
        .collect::<HashMap<_, _>>();
    for artifact in selected_artifacts.iter() {
        let format = media::whole(artifact.bytes());
        for selected_origin in artifact.provenance() {
            let node = case
                .node(selected_origin.id)
                .ok_or("recovered artifact provenance references a missing node")?;
            let selection = selection_details(
                selected_origin,
                artifact.file_name(),
                node,
                case,
                &archive_member_paths,
            )?;
            // Scan only selected archive members so unvalidated member nodes stay private
            if format.is_none() && selected_origin.archive_path.is_some() {
                collect_node_files(
                    collection,
                    index,
                    node,
                    Some(&selection),
                    memory,
                    context_for_node,
                )?;
            }
            let number = collection.next_file_number()?;
            let context = context_for_node(node, case)?;
            let mut source_ranges =
                selected_artifact_source_ranges(selected_origin, index, memory)?;
            let selection = ArtifactSelection {
                details: selection,
                source_ranges: std::mem::take(&mut source_ranges.ranges),
            };
            let origin = artifact_provenance(
                "recovered_artifact",
                &context,
                Some(node),
                media::note(
                    artifact.bytes(),
                    format,
                    selected_origin.archive_path.as_deref(),
                ),
                Some(selection),
                index.signatures_for(node.id, context.case_id.is_some())?,
                ArtifactPublication { case, memory },
            )?;
            let name = format.map_or_else(
                || recovered_file_name(number, artifact.file_name()),
                |extension| format!("{number:06}-recovered.{extension}"),
            );
            collection.add_bytes(artifact.bytes(), &name, &origin, memory)?;
        }
    }
    Ok(())
}

fn selection_details(
    origin: &workbench::artifact_export::ArtifactProvenance,
    selected_name: &str,
    node: &Node,
    case: &Case,
    member_paths: &HashMap<u64, &str>,
) -> Result<serde_json::Value, Box<dyn Error>> {
    let mut details = serde_json::to_value(origin)?;
    let fields = details
        .as_object_mut()
        .ok_or("invalid artifact selection")?;
    fields.insert("selected_file_name".to_owned(), selected_name.into());
    if origin.archive_path.is_some()
        && let Some(parent_id) = node
            .details
            .get("archive_node")
            .and_then(serde_json::Value::as_u64)
        && let Some(parent) = case.node(parent_id)
    {
        fields.insert(
            "archive_parent".to_owned(),
            serde_json::json!({
                "node_id": parent_id,
                "kind": parent.kind,
                "member_path": archive_member_ancestor_path(parent_id, case, member_paths),
            }),
        );
    }
    Ok(details)
}

pub(super) fn archive_member_ancestor_path<'a>(
    node_id: u64,
    case: &Case,
    archive_member_paths: &HashMap<u64, &'a str>,
) -> Option<&'a str> {
    let mut current_id = node_id;
    let mut visited = HashSet::new();
    loop {
        if !visited.insert(current_id) {
            return None;
        }
        if let Some(path) = archive_member_paths.get(&current_id) {
            return Some(*path);
        }
        let node = case.node(current_id)?;
        current_id = node
            .details
            .get("input_node")
            .and_then(serde_json::Value::as_u64)?;
    }
}

fn native_category(node: &Node) -> &'static str {
    match node.kind.as_str() {
        "http_body" => "native_http_body",
        "ftp_data_candidate" => "native_ftp_candidate",
        _ => "native_artifact",
    }
}

fn export_description(node: &Node) -> Option<&'static str> {
    match node.kind.as_str() {
        "http_body"
            if node
                .details
                .get("status")
                .and_then(serde_json::Value::as_str)
                == Some("complete")
                && node
                    .details
                    .get("framing_complete")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true) =>
        {
            Some("complete HTTP body")
        }
        // FTP control and endpoint matching identify useful bytes, not a proven file boundary
        "ftp_data_candidate" => Some("FTP transfer candidate; file boundary unresolved"),
        _ => None,
    }
}

fn file_name(
    number: u64,
    node: &Node,
    bytes: &[u8],
    format: Option<&str>,
    memory: Option<&MemoryBudget>,
) -> Result<String, MemoryError> {
    let prefix = match node.kind.as_str() {
        "http_body" => "http",
        "ftp_data_candidate" => "ftp",
        _ => "file",
    };
    let extension = if let Some(extension) = format {
        extension
    } else {
        workbench::artifact_export::validated_extension(bytes, memory)?.unwrap_or("bin")
    };
    Ok(format!("{number:06}-{prefix}.{extension}"))
}

fn recovered_file_name(number: u64, selected_name: &str) -> String {
    let extension = Path::new(selected_name)
        .extension()
        .and_then(|extension| extension.to_str())
        .filter(|extension| {
            !extension.is_empty()
                && extension.len() <= 16
                && extension.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
        .unwrap_or("bin");
    format!("{number:06}-recovered.{extension}")
}
