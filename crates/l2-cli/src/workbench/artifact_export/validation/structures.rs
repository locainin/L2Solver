//! Verify retained DER and PNG structure nodes against canonical parsers

use super::super::selection::{ExportSpec, node_bytes};
use super::{
    SelectionValidation, StructuralValidation, StructuralValidationStatus, complete_range,
    non_validated_structural_outcome, retain_validation_attempt,
};
use crate::workbench::artifact_export::ArtifactGraph;
use l2_workbench::{
    artifact::{
        ArtifactBoundaryEvidence, ArtifactStructure, ArtifactValidationFormat,
        ArtifactValidationOutcome, DerReport, FileRange,
    },
    evidence::{EvidenceStatus, Node},
    job::MemoryError,
};
use std::{collections::HashMap, error::Error, io};

pub(in crate::workbench::artifact_export) fn add_validated_inputs<'a>(
    case: &'a dyn ArtifactGraph,
    validation: &mut SelectionValidation<'_, 'a>,
    specs: &mut HashMap<u64, ExportSpec>,
) -> Result<(), Box<dyn Error>> {
    for structure in case
        .nodes()
        .iter()
        .filter(|node| node.kind == "der_structure")
    {
        let Some(input_id) = structure
            .details
            .get("input_node")
            .and_then(serde_json::Value::as_u64)
        else {
            continue;
        };
        if !case.has_edge(
            input_id,
            structure.id,
            "parsed_as",
            EvidenceStatus::Observed,
        )? {
            continue;
        }
        let Some(input) = case.node(input_id) else {
            continue;
        };
        if structure.blob != input.blob {
            continue;
        }
        let Some(bytes) = node_bytes(case, input) else {
            continue;
        };
        let Some(blob_id) = input.blob.as_deref() else {
            continue;
        };
        let report = match validated_der_report(validation, blob_id, bytes)? {
            Ok(report) => {
                retain_validation_attempt(
                    specs,
                    input.id,
                    StructuralValidation::validated("der_structure", None),
                );
                report
            }
            Err(validation) => {
                retain_validation_attempt(specs, input.id, validation);
                continue;
            }
        };
        if !has_der_structure_evidence(structure, report) {
            continue;
        }
        let spec = specs.entry(input.id).or_insert_with(|| ExportSpec {
            file_name: format!("artifact-{}-der-input.der", input.id),
            archive_path: None,
            structural_validation: StructuralValidation::not_checked(),
            extension_evidence_node: None,
        });
        spec.structural_validation =
            StructuralValidation::validated("der_structure", Some(structure.id));
    }
    Ok(())
}

fn validated_der_report<'cache, 'case>(
    validation: &'cache mut SelectionValidation<'_, 'case>,
    blob_id: &'case str,
    bytes: &'case [u8],
) -> Result<Result<&'cache DerReport, StructuralValidation>, MemoryError> {
    Ok(
        match validation.validate_as(blob_id, ArtifactValidationFormat::Der, bytes)? {
            ArtifactValidationOutcome::Validated {
                format: ArtifactValidationFormat::Der,
                range,
                boundary: ArtifactBoundaryEvidence::DerEncodedLength,
                structure: ArtifactStructure::Der(report),
            } if *range == complete_range(bytes) => Ok(report),
            other => Err(non_validated_structural_outcome(other, "der_structure")),
        },
    )
}

fn has_der_structure_evidence(structure: &Node, report: &DerReport) -> bool {
    let details = &structure.details;
    let Ok(value_count) = u64::try_from(report.nodes.len()) else {
        return false;
    };

    details
        .get("depth")
        .and_then(serde_json::Value::as_u64)
        .is_some()
        && details
            .get("value_count")
            .and_then(serde_json::Value::as_u64)
            == Some(value_count)
        && detail_range_matches(details, "boundary_range", report.boundary_range)
}

fn detail_range_matches(details: &serde_json::Value, field: &str, expected: FileRange) -> bool {
    let Ok(offset) = u64::try_from(expected.offset) else {
        return false;
    };
    let Ok(length) = u64::try_from(expected.length) else {
        return false;
    };
    details
        .get(field)
        .and_then(serde_json::Value::as_object)
        .is_some_and(|range| {
            range.get("offset").and_then(serde_json::Value::as_u64) == Some(offset)
                && range.get("length").and_then(serde_json::Value::as_u64) == Some(length)
        })
}

pub(in crate::workbench::artifact_export) fn add_validated_png_structures<'a>(
    case: &'a dyn ArtifactGraph,
    validation: &mut SelectionValidation<'_, 'a>,
    specs: &mut HashMap<u64, ExportSpec>,
) -> Result<(), Box<dyn Error>> {
    let trailers_by_structure = png_trailers(case);
    for structure in case
        .nodes()
        .iter()
        .filter(|node| node.kind == "png_structure")
    {
        let Some(input_id) = structure
            .details
            .get("input_node")
            .and_then(serde_json::Value::as_u64)
        else {
            continue;
        };
        if !case.has_edge(
            input_id,
            structure.id,
            "parsed_as",
            EvidenceStatus::Observed,
        )? || specs.contains_key(&structure.id)
        {
            continue;
        }
        let Some(input) = case.node(input_id) else {
            continue;
        };
        let Some(input_bytes) = node_bytes(case, input) else {
            continue;
        };
        let Some(structure_bytes) = node_bytes(case, structure) else {
            continue;
        };
        let Some(blob_id) = structure.blob.as_deref() else {
            continue;
        };
        let parsed_chunk_count =
            match validated_png_chunk_count(validation, blob_id, structure_bytes)? {
                Ok(chunk_count) => {
                    let validation = if structure_bytes == input_bytes {
                        StructuralValidation::validated("png_structure", None)
                    } else {
                        StructuralValidation::outcome(
                            StructuralValidationStatus::Unknown,
                            Some("png_structure"),
                            None,
                        )
                    };
                    retain_validation_attempt(specs, input.id, validation);
                    chunk_count
                }
                Err(validation) => {
                    retain_validation_attempt(specs, input.id, validation);
                    continue;
                }
            };
        if !has_png_structure_evidence(structure, structure_bytes, input_bytes, parsed_chunk_count)
        {
            continue;
        }

        specs.insert(
            structure.id,
            ExportSpec {
                file_name: format!("artifact-{}-png.png", structure.id),
                archive_path: None,
                structural_validation: StructuralValidation::validated(
                    "png_structure",
                    Some(structure.id),
                ),
                extension_evidence_node: None,
            },
        );
        if let Some(trailers) = trailers_by_structure.get(&structure.id) {
            add_validated_png_trailers(case, structure, input, input_bytes, trailers, specs)?;
        }
    }
    Ok(())
}

fn png_trailers(case: &dyn ArtifactGraph) -> HashMap<u64, Vec<&Node>> {
    let mut trailers_by_structure: HashMap<u64, Vec<&Node>> = HashMap::new();
    for trailer in case
        .nodes()
        .iter()
        .filter(|node| node.kind == "png_trailing_data")
    {
        if let Some(structure_id) = trailer
            .details
            .get("structure_node")
            .and_then(serde_json::Value::as_u64)
        {
            trailers_by_structure
                .entry(structure_id)
                .or_default()
                .push(trailer);
        }
    }
    trailers_by_structure
}

fn add_validated_png_trailers(
    case: &dyn ArtifactGraph,
    structure: &Node,
    input: &Node,
    input_bytes: &[u8],
    trailers: &[&Node],
    specs: &mut HashMap<u64, ExportSpec>,
) -> io::Result<()> {
    let Some(structure_bytes) = node_bytes(case, structure) else {
        return Ok(());
    };
    for trailer in trailers {
        if !case.has_edge(
            structure.id,
            trailer.id,
            "followed_by",
            EvidenceStatus::Observed,
        )? {
            continue;
        }
        let Some(trailer_bytes) = node_bytes(case, trailer) else {
            continue;
        };
        if !has_png_trailing_data_evidence(
            trailer,
            structure.id,
            input.id,
            structure_bytes,
            input_bytes,
            trailer_bytes,
        ) {
            continue;
        }
        specs.insert(
            trailer.id,
            ExportSpec {
                file_name: format!("artifact-{}-png-trailing-data.bin", trailer.id),
                archive_path: None,
                structural_validation: StructuralValidation::validated(
                    "png_trailing_data",
                    Some(structure.id),
                ),
                extension_evidence_node: None,
            },
        );
    }
    Ok(())
}

fn has_png_trailing_data_evidence(
    trailer: &Node,
    structure_id: u64,
    input_id: u64,
    structure_bytes: &[u8],
    input_bytes: &[u8],
    trailer_bytes: &[u8],
) -> bool {
    let Ok(offset) = u64::try_from(structure_bytes.len()) else {
        return false;
    };
    let Ok(length) = u64::try_from(trailer_bytes.len()) else {
        return false;
    };

    !trailer_bytes.is_empty()
        && input_bytes.get(structure_bytes.len()..) == Some(trailer_bytes)
        && trailer
            .details
            .get("png_node")
            .and_then(serde_json::Value::as_u64)
            == Some(input_id)
        && trailer
            .details
            .get("structure_node")
            .and_then(serde_json::Value::as_u64)
            == Some(structure_id)
        && trailer
            .details
            .get("length")
            .and_then(serde_json::Value::as_u64)
            == Some(length)
        && trailer
            .details
            .pointer("/range/offset")
            .and_then(serde_json::Value::as_u64)
            == Some(offset)
        && trailer
            .details
            .pointer("/range/length")
            .and_then(serde_json::Value::as_u64)
            == Some(length)
}

fn has_png_structure_evidence(
    structure: &Node,
    bytes: &[u8],
    input_bytes: &[u8],
    parsed_chunk_count: usize,
) -> bool {
    let Ok(byte_length) = u64::try_from(bytes.len()) else {
        return false;
    };
    let Some(trailer_length) = input_bytes.len().checked_sub(bytes.len()) else {
        return false;
    };
    let Ok(trailer_length) = u64::try_from(trailer_length) else {
        return false;
    };
    let chunk_count = structure
        .details
        .get("chunk_count")
        .and_then(serde_json::Value::as_u64);
    let input_trailer_length = structure
        .details
        .get("bytes_after_iend")
        .and_then(serde_json::Value::as_u64);
    let Ok(parsed_chunk_count) = u64::try_from(parsed_chunk_count) else {
        return false;
    };

    input_bytes.starts_with(bytes)
        && chunk_count == Some(parsed_chunk_count)
        && input_trailer_length == Some(trailer_length)
        && structure
            .details
            .get("iend_end_offset")
            .and_then(serde_json::Value::as_u64)
            == Some(byte_length)
        && structure
            .details
            .pointer("/object_range/offset")
            .and_then(serde_json::Value::as_u64)
            == Some(0)
        && structure
            .details
            .pointer("/object_range/length")
            .and_then(serde_json::Value::as_u64)
            == Some(byte_length)
}

fn validated_png_chunk_count<'a>(
    validation: &mut SelectionValidation<'_, 'a>,
    blob_id: &'a str,
    bytes: &'a [u8],
) -> Result<Result<usize, StructuralValidation>, MemoryError> {
    Ok(
        match validation.validate_as(blob_id, ArtifactValidationFormat::Png, bytes)? {
            ArtifactValidationOutcome::Validated {
                format: ArtifactValidationFormat::Png,
                range,
                boundary: ArtifactBoundaryEvidence::PngIend,
                structure: ArtifactStructure::Png(report),
            } if *range == complete_range(bytes) => Ok(report.chunks.len()),
            other => Err(non_validated_structural_outcome(other, "png_structure")),
        },
    )
}
