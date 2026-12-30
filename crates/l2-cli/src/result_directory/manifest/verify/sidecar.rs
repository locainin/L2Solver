//! Stream physical and logical evidence through the published graph verifier

#[cfg(test)]
#[path = "../../../../tests/result_directory/manifest/verify/sidecar.rs"]
mod tests;

use super::{
    PreparedDirectoryReplacement, Result,
    coverage::{Links, PackageMetadata},
    frames::{Ledger, Scope, Totals},
    invalid_result, stamp,
};
use crate::result_directory::{bounded, manifest::GZIP_EVIDENCE_FILE};
use flate2::read::MultiGzDecoder;
use l2_workbench::evidence::{PublishedEvent, PublishedEvidenceLimits, visit_published_evidence};
use serde::{Deserialize, de::IgnoredAny};
use std::io::{self, BufRead, BufReader, Read};

// A DEFLATE back-reference can emit up to 258 bytes from two code bits
// Anchor inflation to the observed file length, never the manifest's storage policy
const MAX_GZIP_EXPANSION: u64 = 258 * 4;
const BASE_STREAM_LIMIT: u64 = 64 * 1024 * 1024 * 1024;
const MAX_RECORD_BYTES: usize = 64 * 1024 * 1024;

struct VerificationBudget {
    logical_probe: u64,
    canonical: u64,
}

fn verification_budget(
    physical: u64,
    logical: u64,
    version: u32,
) -> io::Result<VerificationBudget> {
    let inflated = physical.saturating_mul(MAX_GZIP_EXPANSION);
    // Normalized records can expand further when reconstructing canonical edges
    // and node details. Keep the original allowance for compact legacy graphs
    let canonical = if version >= 8 {
        BASE_STREAM_LIMIT.max(inflated)
    } else {
        BASE_STREAM_LIMIT
    };
    if logical > inflated || logical > canonical {
        return Err(invalid_result("excessive sidecar logical length"));
    }
    let logical_probe = logical
        .checked_add(1)
        .ok_or_else(|| invalid_result("sidecar logical length overflow"))?;
    Ok(VerificationBudget {
        logical_probe,
        canonical,
    })
}

pub(super) fn verify(
    directory: &PreparedDirectoryReplacement,
    package: &PackageMetadata,
    links: Links,
    source: &str,
    recovery_stage: u32,
) -> Result<(bool, crate::export::RecoveryCoverage)> {
    let evidence = &package.evidence;
    let file = directory.open_file(&evidence.file)?;
    let before = file.metadata()?;
    stamp::verify_reuse_file_permissions(directory, &file, &before, &evidence.file)?;
    let counts = evidence.coverage;
    if before.len() != counts.retained_bytes {
        return Err(invalid_result("incorrect sidecar length").into());
    }
    let budget = verification_budget(before.len(), counts.logical_bytes(), counts.version())?;
    let physical = file.take(before.len());
    // The publisher writes a 20-byte empty member whenever its budget permits
    if evidence.file == GZIP_EVIDENCE_FILE && before.len() == 0 && counts.budget_bytes >= 20 {
        return Err(invalid_result("missing gzip evidence member").into());
    }
    let input: Box<dyn Read> = if evidence.file == GZIP_EVIDENCE_FILE && before.len() != 0 {
        Box::new(MultiGzDecoder::new(physical))
    } else {
        Box::new(physical)
    };
    // Probe one byte beyond the advertised data to force gzip trailer and EOF validation
    let mut raw = input.take(budget.logical_probe);
    let mut cases = Cases {
        links,
        source,
        selected: counts.selected_cases,
        retained: 0,
    };
    let mut exact = false;
    let mut ledger = crate::export::RecoveryCoverage::default();
    let mut reader = BufReader::new(&mut raw);
    if counts.version() == 2 {
        verify_legacy(&mut reader, &mut cases)?;
    } else {
        exact = verify_records(
            reader,
            package,
            &mut cases,
            &mut ledger,
            budget.canonical,
            recovery_stage,
        )?;
    }
    if raw.limit() != 1 || cases.retained != counts.retained_cases {
        return Err(
            invalid_result("logical length or retained Case count differs from coverage").into(),
        );
    }
    if !cases.links.case_nodes.is_empty() {
        return Err(invalid_result("artifact references an absent evidence Case").into());
    }
    stamp::verify_named_file(directory, &evidence.file, &before)?;
    Ok((exact, ledger))
}

fn verify_records(
    reader: impl BufRead,
    package: &PackageMetadata,
    cases: &mut Cases<'_>,
    ledger: &mut crate::export::RecoveryCoverage,
    canonical_limit: u64,
    recovery_stage: u32,
) -> Result<bool> {
    let counts = package.evidence.coverage;
    let mut frames = Ledger::default();
    let mut totals = Totals::default();
    let mut case_counts = None;
    // Earlier encodings predate paged receipts and their disposition counters
    let paged = counts.version() >= 7;
    visit_published_evidence(
        counts.version(),
        reader,
        PublishedEvidenceLimits::new(canonical_limit, MAX_RECORD_BYTES),
        |event| match event {
            PublishedEvent::Header {
                ordinal,
                case_id,
                scope,
                node_count,
            } => {
                if ordinal > cases.selected {
                    return Err(invalid_result("Case ordinal exceeds selected coverage"));
                }
                let scope: Scope = serde_json::from_str(scope)?;
                cases.observe(case_id, &scope, Some(node_count))?;
                if counts.version() >= 8 {
                    let entry = scope
                        .recovery_ledger
                        .as_ref()
                        .filter(|entry| entry.matches_case(scope.kind.as_deref()))
                        .ok_or_else(|| invalid_result("missing or invalid Case recovery ledger"))?;
                    if !scope
                        .task_dispositions
                        .as_deref()
                        .map_or(recovery_stage < 47, |text| entry.matches_dispositions(text))
                    {
                        return Err(invalid_result(
                            "Case recovery ledger task dispositions disagree",
                        ));
                    }
                    if scope.blocked_frames.is_none() {
                        return Err(invalid_result("missing frame coverage intervals"));
                    }
                    case_counts = Some((
                        entry.frame_counts(),
                        entry.record_applications,
                        entry.grouped_frame_negatives,
                    ));
                    ledger
                        .merge(entry)
                        .map_err(|_| invalid_result("recovery ledger overflow"))?;
                }
                if paged {
                    frames.begin(scope.blocked_frames)?;
                }
                Ok(())
            }
            PublishedEvent::Node(node, length) if paged => frames.node(node, length),
            PublishedEvent::Edge(edge) if paged => frames.edge(edge),
            PublishedEvent::End if paged => {
                let current = std::mem::take(&mut frames);
                if let Some((expected, records, grouped)) = case_counts.take() {
                    current.check_records(records)?;
                    let mut local = Totals::default();
                    current.finish(&mut local)?;
                    local.check(expected, 0)?;
                    local.check_grouped(grouped, recovery_stage)?;
                    totals.merge(&local)
                } else {
                    current.finish(&mut totals)
                }
            }
            _ => Ok(()),
        },
    )?;
    if paged {
        totals.check(package.frame_counts(), counts.omitted_cases)?;
        return Ok(!totals.estimated && counts.omitted_cases == 0);
    }
    Ok(false)
}

struct Cases<'a> {
    links: Links,
    source: &'a str,
    selected: u64,
    retained: u64,
}

impl Cases<'_> {
    fn observe(
        &mut self,
        case_id: &str,
        scope: &Scope,
        node_count: Option<usize>,
    ) -> io::Result<()> {
        if scope.source_id.strip_prefix("sha256:") != Some(self.source)
            || !case_id
                .strip_prefix("case-")
                .is_some_and(bounded::is_lowercase_sha256)
        {
            return Err(invalid_result("incorrect Case identity or source"));
        }
        if let (Some(largest), Some(count)) = (self.links.case_nodes.remove(case_id), node_count)
            && usize::try_from(largest).map_or(true, |id| id > count)
        {
            return Err(invalid_result("artifact references an absent Case node"));
        }
        self.retained = self
            .retained
            .checked_add(1)
            .ok_or_else(|| invalid_result("retained Case count overflow"))?;
        Ok(())
    }
}

// The v2 decoder only passes through JSON. Require one canonical Case per line and
// read its envelope directly, skipping large array contents without a whole-Case buffer
#[derive(Deserialize)]
struct LegacyCase {
    #[serde(deserialize_with = "bounded::deserialize_limited_string::<_, 69>")]
    case_id: String,
    scope: Scope,
    #[serde(rename = "metadata")]
    _metadata: IgnoredAny,
    #[serde(rename = "sources")]
    _sources: IgnoredAny,
    #[serde(rename = "blobs")]
    _blobs: IgnoredAny,
    #[serde(rename = "nodes")]
    _nodes: IgnoredAny,
    #[serde(rename = "edges")]
    _edges: IgnoredAny,
    #[serde(rename = "limitations")]
    _limitations: IgnoredAny,
}

fn verify_legacy(reader: &mut impl BufRead, cases: &mut Cases<'_>) -> Result<()> {
    while !reader.fill_buf()?.is_empty() {
        let record =
            LegacyCase::deserialize(&mut serde_json::Deserializer::from_reader(&mut *reader))?;
        if reader.fill_buf()?.first() != Some(&b'\n') {
            return Err(invalid_result("incomplete legacy Case record").into());
        }
        reader.consume(1);
        cases.observe(&record.case_id, &record.scope, None)?;
    }
    Ok(())
}
