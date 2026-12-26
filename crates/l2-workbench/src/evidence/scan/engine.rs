//! Literal address, ASCII string, and file-signature byte scanners

use super::model::{
    CandidateScan, Finding, ImportScanMode, ImportScanOptions, MAX_ASCII_PREVIEW_BYTES,
    MIN_ASCII_STRING_BYTES,
};
use crate::{artifact, evidence::EvidenceError};
use serde_json::json;
use std::net::IpAddr;

const MAX_IP_TOKEN_BYTES: usize = 64;

pub(super) fn scan_import_bytes(
    bytes: &[u8],
    options: ImportScanOptions,
) -> Result<(usize, usize, CandidateScan), EvidenceError> {
    let scanned_bytes = match options.mode {
        ImportScanMode::None => 0,
        ImportScanMode::LiteralsAndSignatures => bytes.len().min(options.max_scan_bytes),
    };
    let scan_window = bytes
        .get(..scanned_bytes)
        .ok_or(EvidenceError::InvalidSourceRange)?;
    let candidates = if options.mode == ImportScanMode::None {
        CandidateScan::empty()
    } else {
        scan_bytes(
            scan_window,
            bytes.len() == scanned_bytes,
            options.max_findings,
        )?
    };
    Ok((scanned_bytes, bytes.len() - scanned_bytes, candidates))
}

fn scan_bytes(
    bytes: &[u8],
    source_end_is_scanned: bool,
    finding_budget: usize,
) -> Result<CandidateScan, EvidenceError> {
    let (signature_findings, signatures) = scan_signatures(bytes, finding_budget)?;
    let mut address_findings = Vec::new();
    let mut ascii_findings = Vec::new();
    let mut ipv4 = 0_u64;
    let mut ipv6 = 0_u64;
    let mut ascii = 0_u64;
    scan_addresses(
        bytes,
        source_end_is_scanned,
        &mut address_findings,
        finding_budget,
        &mut ipv4,
        &mut ipv6,
    )?;
    scan_ascii(
        bytes,
        source_end_is_scanned,
        &mut ascii_findings,
        finding_budget,
        &mut ascii,
    )?;
    let findings = merge_findings(
        signature_findings,
        address_findings,
        ascii_findings,
        finding_budget,
    )?;
    let total_findings = signatures
        .checked_add(ipv4)
        .and_then(|count| count.checked_add(ipv6))
        .and_then(|count| count.checked_add(ascii))
        .ok_or(EvidenceError::QuotaExceeded {
            field: "scan findings",
            maximum: finding_budget,
        })?;
    let omitted = omitted_count(total_findings, findings.len(), finding_budget)?;
    Ok(CandidateScan {
        findings,
        omitted,
        ipv4,
        ipv6,
        ascii,
        signatures,
    })
}

fn scan_signatures(
    bytes: &[u8],
    finding_budget: usize,
) -> Result<(Vec<Finding>, u64), EvidenceError> {
    let report = artifact::scan_file_signatures(bytes);
    let count = u64::try_from(report.matches.len()).map_err(|_| EvidenceError::QuotaExceeded {
        field: "scan findings",
        maximum: finding_budget,
    })?;
    let mut findings = Vec::new();
    for evidence in report.evidence_matches().take(finding_budget) {
        let signature = evidence.signature();
        try_push_finding(
            &mut findings,
            Finding {
                kind: "file_signature_match",
                offset: signature.range.offset,
                length: signature.range.length,
                details: json!(evidence),
            },
        )?;
    }
    Ok((findings, count))
}

fn merge_findings(
    signature_findings: Vec<Finding>,
    address_findings: Vec<Finding>,
    ascii_findings: Vec<Finding>,
    finding_budget: usize,
) -> Result<Vec<Finding>, EvidenceError> {
    let mut findings = Vec::new();
    let reserve = signature_findings
        .len()
        .checked_add(address_findings.len())
        .and_then(|count| count.checked_add(ascii_findings.len()))
        .ok_or(EvidenceError::AllocationFailed {
            field: "import scan findings",
        })?;
    findings
        .try_reserve(reserve)
        .map_err(|_| EvidenceError::AllocationFailed {
            field: "import scan findings",
        })?;
    findings.extend(signature_findings);
    findings.extend(address_findings);
    findings.extend(ascii_findings);
    findings.sort_by_key(|finding| (finding.offset, finding.kind));
    findings.truncate(finding_budget);
    Ok(findings)
}

fn omitted_count(
    total_findings: u64,
    retained_count: usize,
    finding_budget: usize,
) -> Result<u64, EvidenceError> {
    total_findings
        .checked_sub(
            u64::try_from(retained_count).map_err(|_| EvidenceError::QuotaExceeded {
                field: "scan findings",
                maximum: finding_budget,
            })?,
        )
        .ok_or(EvidenceError::QuotaExceeded {
            field: "scan findings",
            maximum: finding_budget,
        })
}

fn scan_addresses(
    bytes: &[u8],
    source_end_is_scanned: bool,
    findings: &mut Vec<Finding>,
    finding_budget: usize,
    ipv4_count: &mut u64,
    ipv6_count: &mut u64,
) -> Result<(), EvidenceError> {
    let mut start = 0_usize;
    while start < bytes.len() {
        if !is_address_byte(bytes.get(start).copied()) {
            start += 1;
            continue;
        }
        let token_start = start;
        while is_address_byte(bytes.get(start).copied()) {
            start += 1;
        }
        if !source_end_is_scanned && start == bytes.len() {
            continue;
        }
        let Some(token) = bytes.get(token_start..start) else {
            continue;
        };
        if token.len() > MAX_IP_TOKEN_BYTES || !address_boundary(bytes, token_start, start) {
            continue;
        }
        let Some((literal, offset, address)) = parse_address_token(token, token_start) else {
            continue;
        };
        let kind = match &address {
            IpAddr::V4(_) => {
                *ipv4_count = increment_count(*ipv4_count)?;
                "ipv4_literal"
            }
            IpAddr::V6(_) => {
                *ipv6_count = increment_count(*ipv6_count)?;
                "ipv6_literal"
            }
        };
        let literal = std::str::from_utf8(literal).map_err(|_| EvidenceError::InvalidText {
            field: "address literal",
        })?;
        if findings.len() < finding_budget {
            try_push_finding(
                findings,
                Finding {
                    kind,
                    offset,
                    length: literal.len(),
                    details: json!({
                        "literal": literal,
                        "parsed": address.to_string(),
                    }),
                },
            )?;
        }
    }
    Ok(())
}

fn parse_address_token(token: &[u8], token_offset: usize) -> Option<(&[u8], usize, IpAddr)> {
    if let Ok(text) = std::str::from_utf8(token)
        && let Ok(address) = text.parse::<IpAddr>()
    {
        return Some((token, token_offset, address));
    }
    let separator = token.iter().rposition(|byte| *byte == b':')?;
    let (host, colon_and_port) = token.split_at_checked(separator)?;
    let port = colon_and_port.get(1..)?;
    if host.is_empty() || port.is_empty() || !port.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let text = std::str::from_utf8(host).ok()?;
    let address = text.parse::<IpAddr>().ok()?;
    matches!(address, IpAddr::V4(_)).then_some((host, token_offset, address))
}

fn scan_ascii(
    bytes: &[u8],
    source_end_is_scanned: bool,
    findings: &mut Vec<Finding>,
    finding_budget: usize,
    count: &mut u64,
) -> Result<(), EvidenceError> {
    let mut offset = 0_usize;
    while offset < bytes.len() {
        if !bytes
            .get(offset)
            .is_some_and(|byte| (0x20..=0x7e).contains(byte))
        {
            offset += 1;
            continue;
        }
        let start = offset;
        while bytes
            .get(offset)
            .is_some_and(|byte| (0x20..=0x7e).contains(byte))
        {
            offset += 1;
        }
        let length = offset - start;
        if length < MIN_ASCII_STRING_BYTES {
            continue;
        }
        let run = bytes
            .get(start..offset)
            .ok_or(EvidenceError::InvalidSourceRange)?;
        let preview = run
            .get(..run.len().min(MAX_ASCII_PREVIEW_BYTES))
            .ok_or(EvidenceError::InvalidSourceRange)?;
        let preview_text =
            std::str::from_utf8(preview).map_err(|_| EvidenceError::InvalidText {
                field: "ASCII string",
            })?;
        *count = increment_count(*count)?;
        let ends_at_scan_boundary = !source_end_is_scanned && offset == bytes.len();
        if findings.len() < finding_budget {
            try_push_finding(
                findings,
                Finding {
                    kind: "ascii_string",
                    offset: start,
                    length,
                    details: json!({
                        "preview": preview_text,
                        "preview_truncated": length > preview.len(),
                        "length": length,
                        "ends_at_scan_boundary": ends_at_scan_boundary,
                    }),
                },
            )?;
        }
    }
    Ok(())
}

fn try_push_finding(findings: &mut Vec<Finding>, finding: Finding) -> Result<(), EvidenceError> {
    if findings.len() == findings.capacity() {
        findings
            .try_reserve(1)
            .map_err(|_| EvidenceError::AllocationFailed {
                field: "import scan findings",
            })?;
    }
    findings.push(finding);
    Ok(())
}

fn increment_count(count: u64) -> Result<u64, EvidenceError> {
    count.checked_add(1).ok_or(EvidenceError::QuotaExceeded {
        field: "scan observation count",
        maximum: usize::MAX,
    })
}

fn is_address_byte(byte: Option<u8>) -> bool {
    byte.is_some_and(|value| value.is_ascii_hexdigit() || matches!(value, b'.' | b':'))
}

fn address_boundary(bytes: &[u8], start: usize, end: usize) -> bool {
    let is_word =
        |byte: Option<u8>| byte.is_some_and(|value| value.is_ascii_alphanumeric() || value == b'_');
    !is_word(
        start
            .checked_sub(1)
            .and_then(|index| bytes.get(index).copied()),
    ) && !is_word(bytes.get(end).copied())
}
