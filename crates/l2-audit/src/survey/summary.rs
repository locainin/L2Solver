//! Summary output retains coverage and verdicts without individual packet records

use super::Survey;
use crate::{
    AssessmentProfile, AuditError, Policy, Protocol, Quality, ResourceLimitStatus, Severity,
    SourceLabelMap, Verdict, forensics::ForensicCounts,
};
use serde::Serialize;

/// Compact assessment data with the same completeness semantics as a full report
#[derive(Serialize)]
pub struct SurveySummary {
    tool_version: &'static str,
    assessment_profile: AssessmentProfile,
    pub quality: Quality,
    pub resource_limits: ResourceLimitStatus,
    interfaces: Vec<Interface>,
    forensics: ForensicCounts,
    findings: Vec<CheckResult>,
    exposures: Vec<CheckResult>,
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
struct CheckResult {
    check_id: String,
    severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    verdict: Option<Verdict>,
}

impl SurveySummary {
    /// Whether collection and parsing completed without known omissions
    #[must_use]
    pub fn collection_complete(&self) -> bool {
        self.quality
            .collection_complete(&self.resource_limits, &self.forensics)
    }

    /// Whether any policy finding failed
    #[must_use]
    pub fn failed_findings(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.verdict == Some(Verdict::Fail))
    }
}

impl Survey<true> {
    /// Evaluate the same policy and retain only summary fields
    ///
    /// # Errors
    /// Rejects invalid policy, missing source mappings and failed collections
    pub fn finish_summary(
        self,
        policy: &Policy,
        profile: AssessmentProfile,
        labels: &SourceLabelMap,
    ) -> Result<SurveySummary, AuditError> {
        let evaluated = self.evaluate(policy, profile, Some(labels))?;
        let assessment = evaluated.assessment;
        Ok(SurveySummary {
            tool_version: env!("CARGO_PKG_VERSION"),
            assessment_profile: profile,
            quality: evaluated.quality,
            resource_limits: evaluated.resource_limits,
            interfaces: evaluated
                .interfaces
                .into_iter()
                .map(|interface| Interface {
                    section: interface.section,
                    index: interface.index,
                    frames: interface.frames,
                    protocols: interface
                        .protocols
                        .into_iter()
                        .map(|entry| Observation {
                            protocol: entry.protocol,
                            frames: entry.frames,
                        })
                        .collect(),
                    stp_frames: interface.stp_frames,
                })
                .collect(),
            forensics: evaluated.forensics.counters(),
            findings: assessment
                .findings
                .into_iter()
                .map(|entry| CheckResult {
                    check_id: entry.check_id,
                    severity: entry.severity,
                    verdict: Some(entry.verdict),
                })
                .collect(),
            exposures: assessment
                .exposures
                .into_iter()
                .map(|entry| CheckResult {
                    check_id: entry.check_id,
                    severity: entry.severity,
                    verdict: None,
                })
                .collect(),
        })
    }
}
