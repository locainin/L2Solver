//! Wired JSON projections share the same collection and loss semantics

use crate::{output::Destination, source_collection::AcquisitionQuality};
use l2_audit::{Quality, SurveySummary};
use serde::{Deserialize, Serialize};
use std::{error::Error, io::Write};

pub const SUMMARY_SCHEMA: u32 = 9;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportKind {
    WiredSummary,
}

#[derive(Serialize)]
struct AssessmentJson<T> {
    #[serde(flatten)]
    report: T,
    analysis_complete: bool,
    acquisition_quality: AcquisitionQuality,
    dropped_count_semantics: &'static str,
}

#[derive(Serialize)]
struct Summary<'a> {
    schema_version: u32,
    report_kind: ReportKind,
    omitted: &'static [&'static str],
    #[serde(flatten)]
    data: &'a SurveySummary,
}

pub(super) fn summary(data: &SurveySummary) -> impl Serialize + '_ {
    Summary {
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
        data,
    }
}

pub(super) fn render(
    report: impl Serialize,
    quality: &Quality,
    analysis_complete: bool,
    output: &mut impl Write,
    destination: Destination,
) -> Result<(), Box<dyn Error>> {
    let document = AssessmentJson {
        report,
        analysis_complete,
        acquisition_quality: AcquisitionQuality::unverified(quality.acquisition_authority),
        dropped_count_semantics: "conservative_lower_bound",
    };
    destination.write_assessment(&document, output)
}
