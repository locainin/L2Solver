use std::ops::ControlFlow;

use super::catalogue::{
    CATALOGUE_REVIEWED_ON, CATALOGUE_SOURCE, CATALOGUE_VERSION, Pattern, SignatureOffsets,
    SignatureRule, rule_count, rules,
};
use super::model::{
    FileSignatureCatalogue, FileSignatureMatch, FileSignatureMatchKind, FileSignatureReport,
};
use crate::artifact::FileRange;

const EXACT_INTERPRETATION: &str = "The bytes match a published signature at its declared offset and support a format candidate; this does not prove a complete object, structural validity, delivery, execution, or malicious intent";
const AMBIGUOUS_INTERPRETATION: &str = "The bytes match a shared or container signature at its declared offset and support a candidate; this does not prove an application subtype, complete object, structural validity, delivery, execution, or malicious intent";
const ISO_9660_LOGICAL_SECTOR_SIZE: usize = 2_048;
const LIMITATIONS: &[&str] = &[
    "A signature match is a byte-pattern observation; it does not establish a complete or valid file, a container subtype, delivery, execution, or malicious intent",
    "The checked-in catalogue covers supported high-value signatures and declared offsets; no match does not establish that bytes lack a file format",
    "Automatic evaluation does not search arbitrary interior offsets because short signatures can occur incidentally in unrelated payloads",
];

/// Evaluate every built-in rule at its format-defined offset
///
/// The operation is deterministic and examines the complete supplied slice. It does not
/// infer an extension, carve interior objects, or choose one meaning for shared signatures.
#[must_use]
pub fn scan_file_signatures(bytes: &[u8]) -> FileSignatureReport {
    let matches = file_signature_matches(bytes);
    FileSignatureReport {
        schema_version: 1,
        source_sha256: crate::sha256(bytes),
        source_length: bytes.len(),
        catalogue: FileSignatureCatalogue {
            version: CATALOGUE_VERSION,
            name: "l2solver-file-signatures",
            source: CATALOGUE_SOURCE,
            reviewed_on: CATALOGUE_REVIEWED_ON,
            rules_evaluated: rule_count(),
        },
        matches,
        limitations: LIMITATIONS,
    }
}

fn file_signature_matches(bytes: &[u8]) -> Vec<FileSignatureMatch> {
    let mut matches = Vec::new();
    visit_file_signature_matches(bytes, |rule, offset, observed| {
        matches.push(observation(rule, offset, observed));
    });
    // Offset order makes the evidence easy to read while the stable ID breaks ties
    matches.sort_by(|left, right| {
        left.range
            .offset
            .cmp(&right.range.offset)
            .then_with(|| left.rule_id.cmp(right.rule_id))
    });
    matches
}

/// Report whether the supplied bytes match at least one built-in signature rule
#[must_use]
pub fn has_file_signature_match(bytes: &[u8]) -> bool {
    try_visit_signatures(bytes, false, |_, _, _| ControlFlow::Break(())).is_break()
}

pub(in crate::artifact) fn count_file_signature_matches(bytes: &[u8]) -> usize {
    let mut count = 0;
    visit_file_signature_matches(bytes, |_, _, _| count += 1);
    count
}

pub(in crate::artifact) fn matches_zip_signature(bytes: &[u8]) -> bool {
    matches!(
        bytes.get(..4),
        Some(b"PK\x03\x04" | b"PK\x05\x06" | b"PK\x07\x08")
    )
}

fn visit_file_signature_matches(
    bytes: &[u8],
    visit: impl FnMut(&'static SignatureRule, usize, &[u8]),
) {
    visit_signatures(bytes, false, visit);
}

pub(super) fn visit_start_matches(
    bytes: &[u8],
    visit: impl FnMut(&'static SignatureRule, usize, &[u8]),
) {
    visit_signatures(bytes, true, visit);
}

fn visit_signatures(
    bytes: &[u8],
    start_only: bool,
    mut visit: impl FnMut(&'static SignatureRule, usize, &[u8]),
) {
    let _ = try_visit_signatures(bytes, start_only, |rule, offset, observed| {
        visit(rule, offset, observed);
        ControlFlow::Continue(())
    });
}

fn try_visit_signatures(
    bytes: &[u8],
    start_only: bool,
    mut visit: impl FnMut(&'static SignatureRule, usize, &[u8]) -> ControlFlow<()>,
) -> ControlFlow<()> {
    for rule in rules() {
        match rule.offsets {
            SignatureOffsets::Declared(offsets) => {
                for &offset in offsets {
                    if (!start_only || offset == 0)
                        && let Some(observed) = matching_bytes(bytes, offset, &rule.pattern)
                    {
                        visit(rule, offset, observed)?;
                    }
                }
            }
            SignatureOffsets::Hdf5Superblocks => {
                visit_hdf5_superblocks(bytes, rule, start_only, &mut visit)?;
            }
            SignatureOffsets::Iso9660VolumeDescriptors if !start_only => {
                visit_iso9660_descriptors(bytes, rule, &mut visit)?;
            }
            SignatureOffsets::Iso9660VolumeDescriptors => {}
        }
    }
    ControlFlow::Continue(())
}

fn visit_hdf5_superblocks(
    bytes: &[u8],
    rule: &'static SignatureRule,
    start_only: bool,
    visit: &mut impl FnMut(&'static SignatureRule, usize, &[u8]) -> ControlFlow<()>,
) -> ControlFlow<()> {
    if let Some(observed) = matching_bytes(bytes, 0, &rule.pattern) {
        visit(rule, 0, observed)?;
    }
    if start_only {
        return ControlFlow::Continue(());
    }
    let Some(last_start) = bytes.len().checked_sub(rule.pattern.length()) else {
        return ControlFlow::Continue(());
    };
    let mut offset = 512_usize;
    while offset <= last_start {
        if let Some(observed) = matching_bytes(bytes, offset, &rule.pattern) {
            visit(rule, offset, observed)?;
        }
        let Some(next) = offset.checked_mul(2) else {
            break;
        };
        offset = next;
    }
    ControlFlow::Continue(())
}

fn visit_iso9660_descriptors(
    bytes: &[u8],
    rule: &'static SignatureRule,
    visit: &mut impl FnMut(&'static SignatureRule, usize, &[u8]) -> ControlFlow<()>,
) -> ControlFlow<()> {
    // This strategy uses 2048-byte logical sectors, beginning at sector 16
    let Some(mut descriptor_start) = 16_usize.checked_mul(ISO_9660_LOGICAL_SECTOR_SIZE) else {
        return ControlFlow::Continue(());
    };
    while let Some(identifier_offset) = descriptor_start.checked_add(1) {
        let Some(observed) = matching_bytes(bytes, identifier_offset, &rule.pattern) else {
            break;
        };
        visit(rule, identifier_offset, observed)?;

        // Type 255 marks the end of this descriptor set
        if bytes.get(descriptor_start) == Some(&u8::MAX) {
            break;
        }
        let Some(next_descriptor_start) =
            descriptor_start.checked_add(ISO_9660_LOGICAL_SECTOR_SIZE)
        else {
            break;
        };
        descriptor_start = next_descriptor_start;
    }
    ControlFlow::Continue(())
}

fn matching_bytes<'a>(bytes: &'a [u8], offset: usize, pattern: &Pattern) -> Option<&'a [u8]> {
    let end = offset.checked_add(pattern.length())?;
    let observed = bytes.get(offset..end)?;
    let matched = match pattern {
        Pattern::Exact(expected) => observed == *expected,
        Pattern::Masked(expected) => expected
            .iter()
            .zip(observed)
            .all(|(candidate, actual)| candidate.is_none_or(|byte| byte == *actual)),
    };
    matched.then_some(observed)
}

fn observation(rule: &'static SignatureRule, offset: usize, observed: &[u8]) -> FileSignatureMatch {
    FileSignatureMatch {
        rule_id: rule.id,
        description: rule.description,
        possible_formats: rule.formats,
        extensions: rule.extensions,
        media_types: rule.media_types,
        reference: rule.reference,
        range: FileRange {
            offset,
            length: observed.len(),
        },
        pattern_hex: pattern_hex(&rule.pattern),
        observed_hex: bytes_hex(observed),
        match_kind: match_kind(&rule.pattern),
        ambiguous: rule.ambiguous,
        interpretation: interpretation(rule.ambiguous),
    }
}

pub(super) const fn match_kind(pattern: &Pattern) -> FileSignatureMatchKind {
    match pattern {
        Pattern::Exact(_) => FileSignatureMatchKind::Exact,
        Pattern::Masked(_) => FileSignatureMatchKind::Masked,
    }
}

pub(super) const fn interpretation(ambiguous: bool) -> &'static str {
    if ambiguous {
        AMBIGUOUS_INTERPRETATION
    } else {
        EXACT_INTERPRETATION
    }
}

fn pattern_hex(pattern: &Pattern) -> String {
    match pattern {
        Pattern::Exact(bytes) => bytes_hex(bytes),
        Pattern::Masked(bytes) => {
            let mut output = String::with_capacity(bytes.len().saturating_mul(3));
            output.extend(hex_bytes(bytes.iter().copied()).map(char::from));
            output
        }
    }
}

fn bytes_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().saturating_mul(3));
    output.extend(hex_bytes(bytes.iter().copied().map(Some)).map(char::from));
    output
}

pub(super) fn pattern_hex_matches(pattern: &Pattern, expected: &str) -> bool {
    match pattern {
        Pattern::Exact(bytes) => bytes_hex_matches(bytes, expected),
        Pattern::Masked(bytes) => expected.bytes().eq(hex_bytes(bytes.iter().copied())),
    }
}

pub(super) fn bytes_hex_matches(bytes: &[u8], expected: &str) -> bool {
    expected
        .bytes()
        .eq(hex_bytes(bytes.iter().copied().map(Some)))
}

fn hex_bytes(bytes: impl Iterator<Item = Option<u8>>) -> impl Iterator<Item = u8> {
    bytes.enumerate().flat_map(|(index, byte)| {
        let (high, low) = byte.map_or((b'?', b'?'), |byte| {
            (hex_digit(byte >> 4), hex_digit(byte & 0x0f))
        });
        [(index != 0).then_some(b' '), Some(high), Some(low)]
            .into_iter()
            .flatten()
    })
}

const fn hex_digit(nibble: u8) -> u8 {
    match nibble {
        0..=9 => b'0' + nibble,
        _ => b'a' + nibble - 10,
    }
}
