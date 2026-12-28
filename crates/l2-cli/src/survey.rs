//! Survey orchestration for saved captures and live receive events

#[cfg(feature = "live")]
use crate::survey_stats;
use crate::{
    arguments::{ColorChoice, OutputFormat, SurveyInput, SurveyOptions},
    bounded_json, input,
    outcome::AssessmentOutcome,
    output as output_limits, survey_report,
};
use l2_audit::{AssessmentProfile, Policy, Report, SourceLabelMap, Survey, SurveyLimits, Verdict};
#[cfg(feature = "live")]
use l2_io::{LinkEvent, LinkIo};
use std::{error::Error, io::Write, path::Path};

mod json;
pub use json::{ReportKind, SUMMARY_SCHEMA};

pub fn from_file(path: &Path, policy: &Policy) -> Result<Report, Box<dyn Error>> {
    read_file(path, Survey::new())?
        .finish_with_profile_and_source_labels(
            policy,
            AssessmentProfile::Opportunistic,
            &SourceLabelMap::default(),
        )
        .map_err(Into::into)
}

fn read_file<const SUMMARY: bool>(
    path: &Path,
    mut survey: Survey<SUMMARY>,
) -> Result<Survey<SUMMARY>, Box<dyn Error>> {
    let mut source = input::streaming_capture(path)?;
    while let Some(packet) = source
        .next_packet_ref()
        .map_err(|error| input::capture_error(path, error))?
    {
        survey.observe(packet)?;
    }
    // PCAPNG statistics may follow the last packet
    finish_collection(survey, source.collection_summary())
}

#[cfg(feature = "live")]
fn collect<L: LinkIo, const SUMMARY: bool>(
    link: &mut L,
    mut survey: Survey<SUMMARY>,
) -> Result<Survey<SUMMARY>, Box<dyn Error>> {
    loop {
        match link.next_event()? {
            Some(LinkEvent::Frame(packet)) => survey.observe(&packet)?,
            Some(LinkEvent::CaptureGap(gap)) => survey.record_quality(gap.dropped, false)?,
            Some(LinkEvent::InterfaceDown(_)) => survey.record_quality(0, true)?,
            Some(LinkEvent::InterfaceUp(_)) => {}
            Some(LinkEvent::Shutdown) => {
                survey.record_quality(0, true)?;
                return Ok(survey);
            }
            None => return finish_collection(survey, link.collection_summary()),
        }
    }
}

fn finish_collection<const SUMMARY: bool>(
    mut survey: Survey<SUMMARY>,
    quality: l2_pcap::CollectionSummary,
) -> Result<Survey<SUMMARY>, Box<dyn Error>> {
    survey.record_acquisition_authority(quality.authority())?;
    let section_drops = quality
        .capture_dropped
        .checked_add(quality.interface_dropped)
        .ok_or("source loss counters exceed survey accounting range")?;
    let statistics_drops = quality
        .interface_statistics_interface_dropped
        .unwrap_or(0)
        .checked_add(quality.interface_statistics_os_dropped.unwrap_or(0))
        .ok_or("interface loss statistics exceed survey accounting range")?;
    // Different declarations may cover the same lost packets
    let drops = [
        section_drops,
        quality.packet_block_packets_dropped,
        quality.enhanced_packet_packets_dropped.unwrap_or(0),
        statistics_drops,
    ]
    .into_iter()
    .max()
    .unwrap_or(0);
    survey.record_quality(
        drops,
        l2_audit::capture_collection::reports_incomplete_collection(quality),
    )?;
    Ok(survey)
}

fn collect_input<const SUMMARY: bool>(
    input: &SurveyInput,
    survey: Survey<SUMMARY>,
) -> Result<Survey<SUMMARY>, Box<dyn Error>> {
    match input {
        SurveyInput::File(path) => read_file(path, survey),
        SurveyInput::Live { interface, limit } => live(interface, *limit, survey),
    }
}

pub fn assess(
    options: &SurveyOptions,
    output: &mut impl Write,
    destination: output_limits::Destination,
) -> Result<AssessmentOutcome, Box<dyn Error>> {
    let labels = options.source_labels()?;
    // Policy input is bounded before deserialization and validated before capture
    let policy: Policy = match &options.policy {
        Some(path) => bounded_json::read(input::regular(path)?, 65_536)?,
        None => Policy::default(),
    };
    policy.validate()?;

    // Select retention before reading the first frame, including for non-seekable input
    if options.summary_only {
        let survey = Survey::summary_with_limits(SurveyLimits::default());
        let summary = collect_input(&options.input, survey)?.finish_summary(
            &policy,
            options.profile,
            &labels,
        )?;
        let outcome = AssessmentOutcome {
            complete: summary.collection_complete(),
            failed_findings: summary.failed_findings(),
        };
        json::render(
            json::summary(&summary),
            &summary.quality,
            outcome.complete,
            output,
            destination,
        )?;
        return Ok(outcome);
    }

    let report = collect_input(&options.input, Survey::new())?
        .finish_with_profile_and_source_labels(&policy, options.profile, &labels)?;
    let outcome = AssessmentOutcome {
        complete: report.collection_complete(),
        failed_findings: report
            .findings
            .iter()
            .any(|finding| finding.verdict == Verdict::Fail),
    };
    let source = options.display_source();
    match options.format {
        OutputFormat::Text => {
            survey_report::text_with_interface(
                &report,
                &options.report,
                &source.label,
                source.interface.as_deref(),
                output,
            )?;
        }
        OutputFormat::Json => {
            json::render(
                &report,
                &report.quality,
                outcome.complete,
                output,
                destination,
            )?;
        }
        OutputFormat::Html => {
            let mut report_options = options.report.clone();
            report_options.color = ColorChoice::Never;
            write_html_from_text(output, |text| {
                survey_report::text_with_interface(
                    &report,
                    &report_options,
                    &source.label,
                    source.interface.as_deref(),
                    text,
                )?;
                Ok(())
            })?;
        }
    }
    Ok(outcome)
}

pub fn write_html_from_text(
    output: &mut impl Write,
    render_text: impl FnOnce(&mut Vec<u8>) -> Result<(), Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    let mut text = Vec::new();
    render_text(&mut text)?;
    crate::html_report::write(output, &String::from_utf8(text)?)?;
    Ok(())
}

fn live<const SUMMARY: bool>(
    interface: &str,
    limit: crate::arguments::LiveLimit,
    survey: Survey<SUMMARY>,
) -> Result<Survey<SUMMARY>, Box<dyn Error>> {
    #[cfg(feature = "live")]
    {
        let packets = limit.packet_ceiling();
        let duration = limit.duration_ceiling();
        // Live capture stays bounded and receive-only in the backend
        let mut link = crate::passive_session::open(interface, packets, duration)?;
        writeln!(
            std::io::stderr().lock(),
            "Surveying {} (receive-only, inbound filter requested, non-promiscuous; at most {packets} frames / {} seconds)",
            interface.escape_debug(),
            duration.as_secs()
        )?;
        let mut survey = collect(&mut link, survey)?;
        let stats = link.statistics()?;
        let quality = crate::completion::LiveCaptureQuality::from_statistics(
            link.stop_reason(),
            limit.duration_is_goal(),
            stats,
        );
        survey.record_acquisition_authority(l2_capture::CollectionAuthority::SourceDeclared)?;
        // Deadline completion and packet-limit interruption have different meanings
        let incomplete = !quality.supports_complete_collection();
        survey.record_quality(
            survey_stats::total_drops(stats.capture_dropped(), stats.interface_dropped()),
            incomplete,
        )?;
        Ok(survey)
    }

    #[cfg(not(feature = "live"))]
    {
        let _ = (interface, limit, survey);
        Err("live survey is optional; build with cargo build -p l2-cli --features live".into())
    }
}
