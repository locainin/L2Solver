//! Closed dispatch to offline handlers with bounded, privately staged output

use super::{
    Job, Result,
    plan::{Action, Profile},
};
use crate::{
    aggregate,
    arguments::{
        CaptureFieldsOptions, ColorChoice, OutputFormat, ReportOptions, SurveyInput, SurveyOptions,
        WifiOptions,
    },
    baseline, field_compare, inspect_capture,
    outcome::{AssessmentOutcome, RunOutcome},
    output::BoundedWriter,
    survey, wifi,
};
use l2_audit::AssessmentProfile;
use std::{
    fs::File,
    io::{self, BufWriter, Write},
    path::Path,
};

const fn report_options() -> ReportOptions {
    ReportOptions {
        output: None,
        color: ColorChoice::Never,
        verbosity: 1,
        evidence: true,
        fail_on_findings: false,
    }
}

impl Job<'_> {
    fn sensors(&self, sensors: &std::collections::BTreeMap<String, String>) -> Result<Vec<String>> {
        sensors
            .iter()
            .map(|(label, name)| {
                let path = self.resolve(name);
                Ok(format!(
                    "{label}={}",
                    path.to_str().ok_or("aggregate requires UTF-8 paths")?
                ))
            })
            .collect()
    }

    pub(super) fn render(&self, path: &Path) -> Result<AssessmentOutcome> {
        if let Action::BaselineCreate { capture } = &self.step.action {
            // Baseline creation owns its bounded publisher, so check its size before promotion
            let complete = baseline::create(&self.resolve(capture), path, &[], &mut io::sink())?;
            return Ok(AssessmentOutcome {
                complete,
                failed_findings: false,
            });
        }
        let mut writer = BoundedWriter::named(
            BufWriter::new(File::create_new(path)?),
            self.output_limit(),
            "playbook report",
        );
        let result = self.write(&mut writer)?;
        writer.flush()?;
        Ok(result)
    }

    fn wired(
        &self,
        capture: &str,
        policy: Option<&str>,
        profile: Profile,
        writer: &mut impl Write,
    ) -> Result<AssessmentOutcome> {
        let options = SurveyOptions {
            summary_only: false,
            input: SurveyInput::File(self.resolve(capture)),
            policy: policy.map(|p| self.resolve(p)),
            format: self.step.format(),
            report: report_options(),
            sources: Vec::new(),
            source_label: None,
            profile: match profile {
                Profile::Opportunistic => AssessmentProfile::Opportunistic,
                Profile::Standard => AssessmentProfile::Standard,
                Profile::Full => AssessmentProfile::Full,
            },
        };
        let assessment = survey::assess(&options)?;
        survey::render(
            &options,
            &assessment,
            writer,
            crate::output::Destination::Staged,
        )?;
        Ok(assessment.outcome)
    }

    fn write(&self, writer: &mut impl Write) -> Result<AssessmentOutcome> {
        let format = self.step.format();
        let mut outcome = AssessmentOutcome {
            complete: true,
            failed_findings: false,
        };
        match &self.step.action {
            Action::Wired {
                capture,
                policy,
                profile,
            } => {
                return self.wired(capture, policy.as_deref(), *profile, writer);
            }
            Action::Wifi { capture, policy } => {
                outcome = wifi::run(
                    &WifiOptions {
                        input: SurveyInput::File(self.resolve(capture)),
                        policy: policy.as_ref().map(|p| self.resolve(p)),
                        format,
                        report: report_options(),
                    },
                    writer,
                )?;
            }
            Action::Inspect { capture } => {
                outcome.complete =
                    inspect_capture(&self.resolve(capture), writer)? == RunOutcome::Completed;
            }
            Action::History { capture, window_ms } => {
                outcome.complete =
                    crate::history::run(&self.resolve(capture), window_ms.get(), writer)?;
            }
            Action::AirHistory { capture, window_ms } => {
                outcome.complete =
                    crate::air_history::run(&self.resolve(capture), window_ms.get(), writer)?;
            }
            Action::Controls { file, previous } => {
                let previous = previous.as_ref().map(|name| self.resolve(name));
                crate::controls::run(&self.resolve(file), previous.as_deref(), format, writer)?;
            }
            Action::Fields {
                capture,
                packet,
                compare,
                compare_capture,
                also,
                fields,
            } => field_compare::run(
                &CaptureFieldsOptions {
                    redaction: crate::arguments::FieldRedaction::Diagnostic,
                    capture: self.resolve(capture),
                    packet: *packet,
                    compare: *compare,
                    format: format.into(),
                    compare_capture: compare_capture.as_ref().map(|name| self.resolve(name)),
                    also: also.clone(),
                    fields: fields.clone(),
                    output: None,
                },
                writer,
            )?,
            Action::BaselineCompare { capture, baseline } => {
                let result =
                    baseline::compare(&self.resolve(baseline), &self.resolve(capture), &[])?;
                baseline::render_comparison(&result, writer)?;
                outcome.complete = result.status == baseline::BaselineCollectionStatus::Complete;
                outcome.failed_findings = !result.changes.is_empty();
            }
            Action::ReportValidate { report } => {
                aggregate::validate(&self.resolve(report), writer)?;
            }
            Action::Aggregate { sensors } => {
                let sources = self.sensors(sensors)?;
                outcome.complete = aggregate::run(&sources, writer)?;
            }
            Action::BaselineCreate { .. } => {
                return Err("baseline creation requires a destination".into());
            }
        }
        Ok(outcome)
    }
}

impl super::Step {
    fn format(&self) -> OutputFormat {
        match Path::new(&self.output).extension().and_then(|s| s.to_str()) {
            Some("json") => OutputFormat::Json,
            Some("html") => OutputFormat::Html,
            _ => OutputFormat::Text,
        }
    }
}
