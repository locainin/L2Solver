use super::support::{fail, require};
use l2_workbench::artifact::{
    self, EmbeddedDiscoveryLimits, EmbeddedFormat, EmbeddedValidationEvidence, PngLimits,
};

pub(super) fn exercise(input: &[u8]) {
    let scan_limit = input.len().max(1);
    let png_input_limit = input.len().max(1);
    let zip_input_limit = input.len().max(1);
    let limits = EmbeddedDiscoveryLimits {
        max_scan_bytes: scan_limit,
        max_validation_attempts: 4,
        max_candidates: 4,
        png_limits: PngLimits {
            max_input_bytes: png_input_limit,
            max_chunks: 8,
        },
        zip_limits: artifact::zip::ZipArtifactLimits {
            max_archive_bytes: zip_input_limit,
            max_entries: 4,
            max_entry_expanded_bytes: 32,
            max_total_expanded_bytes: 64,
            max_depth: 1,
        },
        max_zip_operation_expanded_bytes: 64,
    };
    let work_limit = input.len().saturating_mul(4).saturating_add(16);
    let Ok(report) = artifact::discover_embedded_objects_with_work(input, limits, work_limit)
    else {
        return;
    };
    let Ok(repeated) = artifact::discover_embedded_objects_with_work(input, limits, work_limit)
    else {
        return;
    };
    require(report == repeated);

    require(report.scanned_range.offset == 0);
    require(report.scanned_range.length <= input.len());
    require(report.scanned_range.length <= limits.max_scan_bytes);
    require(report.candidates.len() <= limits.max_candidates);
    require(report.validation_attempt_count <= limits.max_validation_attempts);
    require(
        report
            .validation_input_bytes
            .saturating_add(report.zip_work_bytes)
            <= work_limit,
    );
    require(report.zip_work_bytes <= limits.max_zip_operation_expanded_bytes.min(work_limit));
    require(report.omissions.unvalidated_candidate_count <= report.candidates.len());
    require(report.omissions.output_candidate_count <= report.scanned_range.length);
    if let Some(unscanned) = report.omissions.unscanned_range {
        require(unscanned.offset == report.scanned_range.length);
        require(unscanned.length == input.len().saturating_sub(report.scanned_range.length));
    }

    let mut previous_offset = 0;
    for candidate in &report.candidates {
        require(candidate.offset >= previous_offset);
        previous_offset = candidate.offset;
        require(candidate.range.offset == candidate.offset);
        let Some(end) = candidate.range.offset.checked_add(candidate.range.length) else {
            fail();
        };
        require(end <= input.len());
        if let Ok(evidence) = &candidate.validation {
            check_embedded_evidence(candidate.format, candidate.range, evidence, input, limits);
        }
    }
}

fn check_embedded_evidence(
    format: EmbeddedFormat,
    range: l2_workbench::artifact::FileRange,
    evidence: &EmbeddedValidationEvidence,
    input: &[u8],
    limits: EmbeddedDiscoveryLimits,
) {
    let Some(end) = range.offset.checked_add(range.length) else {
        fail();
    };
    let Some(object) = input.get(range.offset..end) else {
        fail();
    };
    match (format, evidence) {
        (
            EmbeddedFormat::Png,
            EmbeddedValidationEvidence::Png {
                chunk_count,
                iend_range,
                trailing_range,
            },
        ) => {
            let png_limits = PngLimits {
                max_input_bytes: object.len().max(1),
                max_chunks: limits.png_limits.max_chunks,
            };
            let Ok(report) = artifact::parse_png(object, png_limits) else {
                fail();
            };
            require(report.chunks.len() == *chunk_count);
            let Some(iend_end) = iend_range.offset.checked_add(iend_range.length) else {
                fail();
            };
            require(iend_range.offset >= range.offset);
            require(iend_end == end);
            if let Some(trailing) = trailing_range {
                require(trailing.offset == end);
                require(trailing.offset.checked_add(trailing.length) == Some(input.len()));
            } else {
                require(end == input.len());
            }
        }
        (EmbeddedFormat::Zip, EmbeddedValidationEvidence::Zip { archive_sha256, .. }) => {
            require(*archive_sha256 == l2_workbench::sha256(object));
        }
        _ => fail(),
    }
}
