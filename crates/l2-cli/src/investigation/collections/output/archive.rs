//! Separate intact container bytes from validation of individual member contents

use l2_workbench::{
    artifact::zip::{
        ZipArtifactEntry, ZipArtifactError, ZipArtifactLimits, ZipArtifactOmissionReason,
        has_zip_end_record, inspect_zip_at_depth_with_operation_budget,
    },
    sha256,
};
use serde_json::{Value, json};

pub(in crate::investigation::collections) struct Inspection {
    pub ext: &'static str,
    pub receipt: Value,
    pub digest: String,
    pub entries: Vec<ZipArtifactEntry>,
}

pub(in crate::investigation::collections) fn inspect(
    bytes: &[u8],
    source: &Value,
    remaining: &mut usize,
) -> Inspection {
    let before = *remaining;
    let result = inspect_zip_at_depth_with_operation_budget(
        bytes,
        ZipArtifactLimits::default(),
        0,
        remaining,
    );
    let expanded = before - *remaining;
    // A successful structural parse already hashed all compressed bytes
    let digest = result
        .as_ref()
        .map_or_else(|_| sha256(bytes), |zip| zip.archive_sha256.clone());
    let (reason, count, entries) = match result {
        Ok(zip) if zip.omitted_entry_count == 0 => {
            // Zero-entry archives have a valid directory and no member receipts
            return Inspection {
                ext: "zip",
                receipt: json!({"stage":"zip","expanded_work_bytes":expanded,"status":"completed","source":source,"sha256":digest,
                    "entries":zip.entry_count,"length":bytes.len()}),
                digest,
                entries: zip.entries,
            };
        }
        Ok(zip) => {
            let reason = match zip.omissions.first().map(|item| item.reason) {
                Some(ZipArtifactOmissionReason::EntryCountLimit) => "entry_count_limit",
                _ => "member_checks_incomplete",
            };
            (reason, Some(zip.entry_count), zip.entries)
        }
        Err(error) => {
            let reason = match error {
                ZipArtifactError::AmbiguousEndRecords => "ambiguous_end_records",
                ZipArtifactError::InvalidArchive if !has_zip_end_record(bytes) => {
                    "missing_or_invalid_end_record"
                }
                ZipArtifactError::InvalidArchive => "invalid_archive_structure",
                ZipArtifactError::ArchiveTooLarge { .. } => "archive_size_limit",
                ZipArtifactError::EntryCountOutOfRange { .. } => "entry_count_limit",
                ZipArtifactError::InvalidLimits { .. } => "invalid_parser_limits",
                ZipArtifactError::AllocationFailure => "allocation_failure",
            };
            (reason, None, Vec::new())
        }
    };
    // Do not assign the validated .zip extension to an unchecked byte stream
    Inspection {
        ext: "body",
        receipt: json!({"stage":"zip","expanded_work_bytes":expanded,"status":"blocked","detail":{"reason":reason,
            "source":source,"sha256":digest,"entries":count,"length":bytes.len(),
            "filename":format!("{digest}.body")}}),
        digest,
        entries,
    }
}

// Keep each payload paired with the digest computed for its receipt. Verification
// calls this on independently expanded bytes, never a digest from the saved log
pub(in crate::investigation::collections) struct Member {
    pub receipt: Value,
    pub payload: Option<(String, Vec<u8>)>,
}

pub(in crate::investigation::collections) fn member(
    digest: &str,
    entry: ZipArtifactEntry,
) -> Option<Member> {
    let meta = entry.metadata;
    if let Some(reason) = entry.omission {
        return Some(Member {
            receipt: json!({"stage":"zip_member","status":"blocked","detail":{
                "archive":digest,"member":meta.index,"name_bytes":meta.raw_name,
                "method":meta.compression_method,"reason":reason,
                "compressed_length":meta.compressed_size,"declared_length":meta.expanded_size,
            }}),
            payload: None,
        });
    }
    if meta.is_directory {
        return None;
    }
    let content = entry.content?;
    let hash = sha256(&content);
    Some(Member {
        receipt: json!({"stage":"zip_member","status":"completed","archive":digest,
            "member":meta.index,"name_bytes":meta.raw_name,"method":meta.compression_method,
            "length":content.len(),"sha256":hash}),
        payload: Some((hash, content)),
    })
}
