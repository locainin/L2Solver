//! Reconcile the two evidence declarations, recovery totals and artifact inventory

use super::{OwnedManifest, Result, ResultReceipt, invalid_result};
use crate::result_directory::{
    bounded,
    manifest::{EVIDENCE_FILE, GZIP_EVIDENCE_FILE},
};
use l2_workbench::job::cache::SourceIdentity;
use serde::{
    Deserialize, Deserializer,
    de::{self, SeqAccess, Visitor},
};
use std::{collections::BTreeMap, fmt};

// Matches the extraction provenance ceiling, independent of untrusted manifest limits
const MAX_REFERENCES: usize = 65_536;

#[derive(Deserialize)]
pub(super) struct PackageMetadata {
    #[serde(deserialize_with = "bounded::deserialize_limited_string::<_, 4096>")]
    capture: String,
    full_source_coverage: FullSource,
    discovery_coverage: Discovery,
    pub(super) evidence: Evidence,
    artifacts: Links,
}

#[derive(Deserialize)]
struct FullSource {
    source: Source,
}

#[derive(Deserialize)]
struct Source {
    bytes: u64,
}

#[derive(Deserialize)]
struct Discovery {
    evidence: Counts,
    recovery: Recovery,
    artifacts: Artifacts,
    limits: Limits,
}

#[derive(Deserialize)]
struct Limits {
    evidence_bytes: u64,
}

// Legacy packages predate the separate application and frame coverage counters
// Project only completion facts so the verifier remains independent of job budgets
#[derive(Deserialize)]
struct Recovery {
    flow_cases: u64,
    cohort_cases: u64,
    #[serde(default)]
    flow_cases_with_incomplete_case_evidence_collection: u64,
    #[serde(default)]
    flow_cases_with_incomplete_discovery_input_coverage: u64,
    #[serde(default)]
    flow_cases_with_non_exhaustive_search: u64,
    #[serde(default)]
    flow_cases_with_incomplete_application: u64,
    #[serde(default)]
    flow_cases_with_incomplete_report_details: u64,
    #[serde(default)]
    cohort_cases_with_incomplete_case_evidence_collection: u64,
    #[serde(default)]
    cohort_cases_with_incomplete_discovery_input_coverage: u64,
    #[serde(default)]
    cohort_cases_with_non_exhaustive_search: u64,
    #[serde(default)]
    cohort_cases_with_incomplete_application: u64,
    #[serde(default)]
    cohort_cases_with_incomplete_report_details: u64,
    #[serde(default)]
    unexamined_frame_occurrences: u64,
    #[serde(default)]
    inconclusive_frame_transforms: u64,
    #[serde(default)]
    omitted_framing_input_runs: u64,
    #[serde(default)]
    omitted_record_input_frames: u64,
    #[serde(default)]
    record_learning_frames_not_sampled: u64,
    #[serde(default)]
    omissions: u64,
    #[serde(default)]
    memory_limited_cases: u64,
}

impl Recovery {
    fn consistent(&self, selected: u64, complete: bool) -> bool {
        // A Case can fail several steps. Bound each population separately
        let flow = [
            self.flow_cases_with_incomplete_case_evidence_collection,
            self.flow_cases_with_incomplete_discovery_input_coverage,
            self.flow_cases_with_non_exhaustive_search,
            self.flow_cases_with_incomplete_application,
            self.flow_cases_with_incomplete_report_details,
        ];
        let cohort = [
            self.cohort_cases_with_incomplete_case_evidence_collection,
            self.cohort_cases_with_incomplete_discovery_input_coverage,
            self.cohort_cases_with_non_exhaustive_search,
            self.cohort_cases_with_incomplete_application,
            self.cohort_cases_with_incomplete_report_details,
        ];
        let limit = |count| if complete { 0 } else { count };
        self.flow_cases.checked_add(self.cohort_cases) == Some(selected)
            && self.memory_limited_cases <= limit(selected)
            && flow.into_iter().all(|n| n <= limit(self.flow_cases))
            && cohort.into_iter().all(|n| n <= limit(self.cohort_cases))
            && (!complete
                || [
                    self.unexamined_frame_occurrences,
                    self.inconclusive_frame_transforms,
                    self.omitted_framing_input_runs,
                    self.omitted_record_input_frames,
                    self.record_learning_frames_not_sampled,
                    self.omissions,
                ]
                .iter()
                .all(|&n| n == 0))
    }
}

#[derive(Deserialize)]
struct Artifacts {
    unique_artifacts_retained: usize,
    artifact_bytes_retained: u64,
    references_selected: u64,
    references_retained: u64,
    references_omitted: u64,
    same_origin_references_suppressed: u64,
    duplicate_byte_references_grouped: u64,
}

#[derive(Deserialize)]
pub(super) struct Evidence {
    #[serde(deserialize_with = "bounded::deserialize_file_name")]
    pub(super) file: String,
    #[serde(
        default,
        deserialize_with = "bounded::deserialize_optional_limited_string::<_, 16>"
    )]
    encoding: Option<String>,
    pub(super) coverage: Counts,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
pub(super) struct Counts {
    encoding_version: Option<u32>,
    pub(super) selected_cases: u64,
    pub(super) retained_cases: u64,
    pub(super) omitted_cases: u64,
    pub(super) retained_bytes: u64,
    omitted_bytes: u64,
    raw_retained_bytes: Option<u64>,
    raw_omitted_bytes: Option<u64>,
    pub(super) budget_bytes: u64,
}

impl Counts {
    pub(super) fn version(self) -> u32 {
        // Original uncompressed JSONL predates the explicit encoding_version field
        self.encoding_version.unwrap_or(2)
    }

    pub(super) fn logical_bytes(self) -> u64 {
        self.raw_retained_bytes.unwrap_or(self.retained_bytes)
    }

    fn check(self, discovery: &Discovery, complete: bool) -> Result<()> {
        let recovery = &discovery.recovery;
        if self != discovery.evidence
            || self.retained_cases.checked_add(self.omitted_cases) != Some(self.selected_cases)
            || !recovery.consistent(self.selected_cases, complete)
            || self.budget_bytes != discovery.limits.evidence_bytes
            || !self.valid_lengths()
            || (complete && self.omitted_cases != 0)
        {
            return Err(invalid_result("inconsistent evidence coverage").into());
        }
        Ok(())
    }

    fn valid_lengths(self) -> bool {
        !(self.retained_bytes > self.budget_bytes
            || (self.retained_cases == 0) != (self.logical_bytes() == 0)
            || (self.omitted_cases == 0) != (self.omitted_bytes == 0)
            || self
                .raw_omitted_bytes
                .is_some_and(|raw| (raw == 0) != (self.omitted_cases == 0)))
    }
}

impl Evidence {
    fn check_encoding(&self) -> Result<()> {
        let counts = self.coverage;
        let valid = match (self.file.as_str(), self.encoding.as_deref()) {
            (GZIP_EVIDENCE_FILE, Some("gzip")) => {
                counts.encoding_version.is_some()
                    && counts.raw_retained_bytes.is_some()
                    && counts.raw_omitted_bytes.is_some()
            }
            (EVIDENCE_FILE, None) => {
                counts.version() == 2
                    && counts.raw_retained_bytes.is_none()
                    && counts.raw_omitted_bytes.is_none()
            }
            _ => false,
        };
        if !valid {
            return Err(invalid_result("incorrect evidence file or encoding declaration").into());
        }
        Ok(())
    }
}

impl PackageMetadata {
    pub(super) const fn frame_counts(&self) -> (u64, u64) {
        let recovery = &self.discovery_coverage.recovery;
        (
            recovery.unexamined_frame_occurrences,
            recovery.inconclusive_frame_transforms,
        )
    }

    pub(super) fn reconcile(
        &self,
        file: &mut std::fs::File,
        bytes: u64,
        job: &l2_workbench::job::Job,
        complete: bool,
        retained: &crate::export::RecoveryCoverage,
    ) -> Result<()> {
        use std::io::Seek;
        #[derive(Deserialize)]
        struct Current {
            discovery_coverage: Ledger,
        }
        #[derive(Deserialize)]
        struct Ledger {
            recovery: crate::export::RecoveryCoverage,
        }

        // Use the strict schema only for current packages. A separate streaming
        // projection avoids retaining arbitrary legacy metadata or untrusted JSON
        let counts = self.evidence.coverage;
        if counts.version() < 8 {
            return Ok(());
        }
        file.rewind()?;
        let current: Current = super::deserialize_manifest_value(file, bytes, job)
            .map_err(|error| invalid_result(&format!("invalid recovery ledger: {error}")))?;
        let declared = current.discovery_coverage.recovery;
        if !declared.matches_total(counts.selected_cases)
            || (complete && !declared.is_complete())
            || if counts.omitted_cases == 0 {
                &declared != retained
            } else {
                // Only a lower bound is knowable when entire Cases were omitted
                !declared.accounts_for_omitted(retained)
                    || !includes_retained(
                        &serde_json::to_value(declared)?,
                        &serde_json::to_value(retained)?,
                    )
            }
        {
            return Err(invalid_result("recovery ledger disagrees with retained Cases").into());
        }
        Ok(())
    }

    pub(super) const fn source_bytes(&self) -> u64 {
        self.full_source_coverage.source.bytes
    }

    pub(super) fn check(
        &mut self,
        manifest: &OwnedManifest,
        receipt: Option<&ResultReceipt>,
    ) -> Result<Links> {
        self.evidence.check_encoding()?;
        let counts = self.evidence.coverage;
        counts.check(&self.discovery_coverage, manifest.complete)?;
        self.check_receipt(receipt, counts.version())?;
        self.check_artifacts(manifest)?;
        Ok(std::mem::take(&mut self.artifacts))
    }

    fn check_receipt(&self, receipt: Option<&ResultReceipt>, encoding_version: u32) -> Result<()> {
        if let Some(receipt) = receipt {
            if let SourceIdentity::Fast(hint) = &receipt.identity.source
                && hint.size_bytes != self.source_bytes()
            {
                return Err(invalid_result("source length differs from result receipt").into());
            }
            if let Some(version) = receipt.identity.settings.get("evidence_encoding_version")
                && version.as_u64() != Some(u64::from(encoding_version))
            {
                return Err(invalid_result("evidence encoding differs from result receipt").into());
            }
            let counts = self.evidence.coverage;
            let retention = receipt.identity.settings.get("evidence_retention");
            if (retention.is_some() || counts.budget_bytes == u64::MAX)
                && (retention.and_then(serde_json::Value::as_str) != Some("all_cases")
                    || counts.budget_bytes != u64::MAX
                    || counts.omitted_cases != 0
                    || !matches!(receipt.identity.source, SourceIdentity::Sha256(_)))
            {
                return Err(
                    invalid_result("evidence retention differs from result receipt").into(),
                );
            }
        } else if self.capture != "-" && encoding_version != 2 {
            return Err(invalid_result("missing extraction result receipt").into());
        }
        Ok(())
    }

    fn check_artifacts(&self, manifest: &OwnedManifest) -> Result<()> {
        let totals = &self.discovery_coverage.artifacts;
        // Equal bytes from a new origin keep a provenance entry. A repeated
        // origin counts only as a selection and must not inflate the inventory
        let retained = u64::try_from(self.artifacts.count)?;
        let selected = retained
            .checked_add(totals.references_omitted)
            .and_then(|n| n.checked_add(totals.same_origin_references_suppressed));
        let duplicates = retained.checked_sub(u64::try_from(manifest.artifacts.len())?);
        let bytes = manifest
            .artifacts
            .iter()
            .try_fold(0u64, |sum, item| sum.checked_add(item.byte_length));
        if bytes != Some(totals.artifact_bytes_retained)
            || manifest.artifacts.len() != totals.unique_artifacts_retained
            || retained != totals.references_retained
            || selected != Some(totals.references_selected)
            || duplicates != Some(totals.duplicate_byte_references_grouped)
            || (manifest.complete && totals.references_omitted != 0)
            || (self.evidence.coverage.omitted_cases == 0 && self.artifacts.missing_native_case)
        {
            return Err(
                invalid_result("inconsistent artifact coverage or missing Case reference").into(),
            );
        }
        Ok(())
    }
}

// Both operands are serialized from the fixed ledger schema, never arbitrary JSON
fn includes_retained(total: &serde_json::Value, retained: &serde_json::Value) -> bool {
    match retained {
        serde_json::Value::Object(fields) => fields.iter().all(|(key, part)| {
            total.get(key).is_some_and(|all| {
                // Adding a Case may decrease the minimum and increase the maximum
                if key == "minimum" && !part.is_null() {
                    includes_retained(part, all) && !all.is_null()
                } else {
                    includes_retained(all, part)
                }
            })
        }),
        serde_json::Value::Null => true,
        _ => total
            .as_u64()
            .zip(retained.as_u64())
            .is_some_and(|(a, b)| a >= b),
    }
}

#[derive(Default)]
pub(super) struct Links {
    count: usize,
    pub(super) case_nodes: BTreeMap<String, u64>,
    missing_native_case: bool,
}

#[derive(Deserialize)]
struct Artifact {
    #[serde(deserialize_with = "bounded::deserialize_limited_seq::<_, Reference, MAX_REFERENCES>")]
    provenance: Vec<Reference>,
}

#[derive(Deserialize)]
struct Reference {
    #[serde(deserialize_with = "bounded::deserialize_optional_limited_string::<_, 69>")]
    case_id: Option<String>,
    #[serde(deserialize_with = "bounded::deserialize_limited_string::<_, 64>")]
    category: String,
    selected_node_id: Option<u64>,
    validation_node_id: Option<u64>,
    extension_node_id: Option<u64>,
}

struct LinkVisitor;

impl<'de> Deserialize<'de> for Links {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserializer.deserialize_seq(LinkVisitor)
    }
}

impl<'de> Visitor<'de> for LinkVisitor {
    type Value = Links;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("bounded artifact provenance")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Links, A::Error> {
        let mut links = Links::default();
        // Nodes are canonical and contiguous from 1. Retain only the largest reference
        // per Case instead of building a second node index for the entire publication
        while let Some(artifact) = seq.next_element::<Artifact>()? {
            links.count += artifact.provenance.len();
            if artifact.provenance.is_empty() || links.count > MAX_REFERENCES {
                return Err(de::Error::custom("invalid artifact provenance count"));
            }
            for reference in artifact.provenance {
                let nodes = [
                    reference.selected_node_id,
                    reference.validation_node_id,
                    reference.extension_node_id,
                ];
                if nodes.contains(&Some(0)) {
                    return Err(de::Error::custom("invalid artifact Case node ID"));
                }
                let largest = nodes.into_iter().flatten().max().unwrap_or(0);
                if let Some(id) = reference.case_id {
                    let upper = links.case_nodes.entry(id).or_default();
                    *upper = (*upper).max(largest);
                } else if largest != 0 {
                    return Err(de::Error::custom("artifact Case node has no retained Case"));
                } else if reference.category != "tshark_object" {
                    links.missing_native_case = true;
                }
            }
        }
        Ok(links)
    }
}
