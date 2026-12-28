//! Wired JSON projections share the same collection and loss semantics

use crate::{output::Destination, source_collection::AcquisitionQuality};
use l2_audit::{Protocol, Quality, Report, ResourceLimitStatus, Severity, Verdict};
use serde::{Deserialize, Serialize};
use std::{error::Error, io::Write};

pub const SUMMARY_SCHEMA: u32 = 9;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportKind {
    WiredSummary,
}

#[derive(Serialize)]
#[serde(untagged)]
enum View<'a> {
    Full(&'a Report),
    Summary(Summary<'a>),
}

#[derive(Serialize)]
struct AssessmentJson<'a> {
    #[serde(flatten)]
    report: View<'a>,
    analysis_complete: bool,
    acquisition_quality: AcquisitionQuality,
    dropped_count_semantics: &'static str,
}

#[derive(Serialize)]
struct Summary<'a> {
    schema_version: u32,
    report_kind: ReportKind,
    omitted: &'static [&'static str],
    tool_version: &'a str,
    assessment_profile: l2_audit::AssessmentProfile,
    quality: &'a Quality,
    resource_limits: &'a ResourceLimitStatus,
    interfaces: Vec<Interface>,
    forensics: Counters,
    findings: Vec<CheckResult<'a>>,
    exposures: Vec<CheckResult<'a>>,
}

#[derive(Serialize)]
struct Interface {
    section: u32,
    index: u32,
    frames: u64,
    protocols: Vec<Observation>,
    stp_frames: u64,
}

#[derive(Serialize)]
struct Observation {
    protocol: Protocol,
    frames: u64,
}

#[derive(Serialize)]
struct Counters {
    ip_frames_seen: u64,
    ip_frames_parsed: u64,
    dns_candidates_seen: u64,
    dns_messages_parsed: u64,
}

#[derive(Serialize)]
struct CheckResult<'a> {
    check_id: &'a str,
    severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    verdict: Option<Verdict>,
}

impl<'a> From<&'a Report> for Summary<'a> {
    fn from(report: &'a Report) -> Self {
        // Project only the counters and identifiers consumed by report readers
        let forensic = &report.forensics;
        Self {
            schema_version: SUMMARY_SCHEMA,
            report_kind: ReportKind::WiredSummary,
            omitted: &[
                "policy",
                "interface_inventory",
                "network_model",
                "port_roles",
                "forensic_records",
                "check_details",
                "coverage",
                "coverage_summary",
                "plan",
                "evidence_refs",
                "evidence",
            ],
            tool_version: &report.tool_version,
            assessment_profile: report.assessment_profile,
            quality: &report.quality,
            resource_limits: &report.resource_limits,
            interfaces: report
                .interfaces
                .iter()
                .map(|interface| Interface {
                    section: interface.section,
                    index: interface.index,
                    frames: interface.frames,
                    protocols: interface
                        .protocols
                        .iter()
                        .map(|entry| Observation {
                            protocol: entry.protocol,
                            frames: entry.frames,
                        })
                        .collect(),
                    stp_frames: interface.stp_frames,
                })
                .collect(),
            forensics: Counters {
                ip_frames_seen: forensic.ip_frames_seen,
                ip_frames_parsed: forensic.ip_frames_parsed,
                dns_candidates_seen: forensic.dns_candidates_seen,
                dns_messages_parsed: forensic.dns_messages_parsed,
            },
            findings: report
                .findings
                .iter()
                .map(|entry| CheckResult {
                    check_id: &entry.check_id,
                    severity: entry.severity,
                    verdict: Some(entry.verdict),
                })
                .collect(),
            exposures: report
                .exposures
                .iter()
                .map(|entry| CheckResult {
                    check_id: &entry.check_id,
                    severity: entry.severity,
                    verdict: None,
                })
                .collect(),
        }
    }
}

pub(super) fn render(
    report: &Report,
    summary_only: bool,
    output: &mut impl Write,
    destination: Destination,
) -> Result<(), Box<dyn Error>> {
    let view = if summary_only {
        View::Summary(report.into())
    } else {
        View::Full(report)
    };
    let document = AssessmentJson {
        report: view,
        analysis_complete: report.collection_complete(),
        acquisition_quality: AcquisitionQuality::unverified(report.quality.acquisition_authority),
        dropped_count_semantics: "conservative_lower_bound",
    };
    destination.write_assessment(&document, output)
}
