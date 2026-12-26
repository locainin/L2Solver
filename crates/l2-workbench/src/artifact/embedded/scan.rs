//! Single-pass SIMD marker and ZIP end-boundary scanner

use super::model::{
    DiscoveryAdmission, EmbeddedDiscoveryLimits, EmbeddedDiscoveryMemoryError,
    EmbeddedDiscoveryOmissions, EmbeddedFormat, MarkerCandidate, MarkerScan, ZipBoundary,
    reserve_next,
};
use crate::artifact::{FileRange, PNG_SIGNATURE};

const ZIP_LOCAL_FILE_SIGNATURE: &[u8; 4] = b"PK\x03\x04";
const ZIP_END_SIGNATURE: &[u8; 4] = b"PK\x05\x06";
const ZIP_END_FIXED_SIZE: usize = 22;

pub(super) fn scan_markers(
    bytes: &[u8],
    limits: EmbeddedDiscoveryLimits,
    skip_start_format: Option<EmbeddedFormat>,
    mut memory: Option<&mut DiscoveryAdmission<'_>>,
) -> Result<MarkerScan, EmbeddedDiscoveryMemoryError> {
    let scan_length = bytes.len().min(limits.max_scan_bytes);
    let mut markers = Vec::new();
    let mut boundaries = Vec::new();
    let boundary_limit = limits
        .max_validation_attempts
        .min(scan_length / ZIP_END_SIGNATURE.len());

    let mut omissions = EmbeddedDiscoveryOmissions {
        unscanned_range: (scan_length < bytes.len()).then_some(FileRange {
            offset: scan_length,
            length: bytes.len() - scan_length,
        }),
        ..EmbeddedDiscoveryOmissions::default()
    };
    let mut last_omitted_boundary_offset = None;

    // Jump directly to PNG (0x89) and ZIP ('P') prefix positions using SIMD memchr2
    let scan_slice = bytes.get(..scan_length).unwrap_or(&[]);
    for offset in memchr::memchr2_iter(0x89, b'P', scan_slice) {
        if bytes.get(offset) == Some(&0x89) {
            if !(offset == 0 && skip_start_format == Some(EmbeddedFormat::Png))
                && marker_matches(bytes, offset, &PNG_SIGNATURE, scan_length)
            {
                retain_marker(
                    &mut markers,
                    &mut omissions,
                    limits.max_candidates,
                    MarkerCandidate {
                        format: EmbeddedFormat::Png,
                        offset,
                    },
                    memory.as_deref_mut(),
                )?;
            }
            continue;
        }

        if !(offset == 0 && skip_start_format == Some(EmbeddedFormat::Zip))
            && marker_matches(bytes, offset, ZIP_LOCAL_FILE_SIGNATURE, scan_length)
        {
            retain_marker(
                &mut markers,
                &mut omissions,
                limits.max_candidates,
                MarkerCandidate {
                    format: EmbeddedFormat::Zip,
                    offset,
                },
                memory.as_deref_mut(),
            )?;
        } else if marker_matches(bytes, offset, ZIP_END_SIGNATURE, scan_length)
            && let Some(end) = zip_end_boundary(bytes, offset, scan_length)
        {
            if !(offset == 0 && skip_start_format == Some(EmbeddedFormat::Zip))
                && empty_zip_fields(bytes, offset, scan_length)
            {
                retain_marker(
                    &mut markers,
                    &mut omissions,
                    limits.max_candidates,
                    MarkerCandidate {
                        format: EmbeddedFormat::Zip,
                        offset,
                    },
                    memory.as_deref_mut(),
                )?;
            }
            retain_zip_boundary(
                &mut boundaries,
                boundary_limit,
                ZipBoundary { offset, end },
                &mut last_omitted_boundary_offset,
                memory.as_deref_mut(),
            )?;
        }
    }

    Ok(MarkerScan {
        markers,
        boundaries,
        last_omitted_boundary_offset,
        scan_length,
        omissions,
    })
}

fn retain_zip_boundary(
    boundaries: &mut Vec<ZipBoundary>,
    maximum: usize,
    boundary: ZipBoundary,
    last_omitted: &mut Option<usize>,
    memory: Option<&mut DiscoveryAdmission<'_>>,
) -> Result<(), EmbeddedDiscoveryMemoryError> {
    if boundaries.len() < maximum {
        reserve_next(
            boundaries,
            maximum,
            memory.map(|admission| &mut *admission.scratch),
        )?;
        boundaries.push(boundary);
    } else {
        *last_omitted = Some(boundary.offset);
    }
    Ok(())
}

fn marker_matches(bytes: &[u8], offset: usize, marker: &[u8], scan_length: usize) -> bool {
    offset
        .checked_add(marker.len())
        .filter(|end| *end <= scan_length)
        .and_then(|end| bytes.get(offset..end))
        .is_some_and(|candidate| candidate == marker)
}

fn retain_marker(
    markers: &mut Vec<MarkerCandidate>,
    omissions: &mut EmbeddedDiscoveryOmissions,
    maximum: usize,
    candidate: MarkerCandidate,
    memory: Option<&mut DiscoveryAdmission<'_>>,
) -> Result<(), EmbeddedDiscoveryMemoryError> {
    if markers.len() >= maximum {
        omissions.output_candidate_count += 1;
        return Ok(());
    }
    // One recognized marker can occur at each scanned source position
    reserve_next(
        markers,
        maximum,
        memory.map(|admission| &mut *admission.scratch),
    )?;
    markers.push(candidate);
    Ok(())
}

fn zip_end_boundary(bytes: &[u8], offset: usize, scan_length: usize) -> Option<usize> {
    let comment_length_offset = offset.checked_add(20)?;
    let comment_length_end = comment_length_offset.checked_add(2)?;
    if comment_length_end > scan_length {
        return None;
    }
    let comment_length_bytes = bytes.get(comment_length_offset..comment_length_end)?;
    let comment_length = usize::from(u16::from_le_bytes([
        *comment_length_bytes.first()?,
        *comment_length_bytes.get(1)?,
    ]));
    let end = offset
        .checked_add(ZIP_END_FIXED_SIZE)?
        .checked_add(comment_length)?;
    (end <= scan_length).then_some(end)
}

fn empty_zip_fields(bytes: &[u8], offset: usize, scan_length: usize) -> bool {
    let Some(fields_start) = offset.checked_add(4) else {
        return false;
    };
    let Some(fields_end) = offset.checked_add(20) else {
        return false;
    };
    fields_end <= scan_length
        && bytes
            .get(fields_start..fields_end)
            .is_some_and(|fields| fields.iter().all(|byte| *byte == 0))
}
