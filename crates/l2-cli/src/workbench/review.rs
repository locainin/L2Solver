mod collection;
mod presentation;

use crate::{
    arguments::{OutputFormat, ReviewArgs},
    output::write_bounded,
};
use std::{error::Error, io::Write};

pub(super) fn run(args: &ReviewArgs, output: &mut impl Write) -> Result<bool, Box<dyn Error>> {
    let report = collection::collect(args)?;
    render_report(
        &report,
        args.format,
        args.limit.get(),
        args.max_report_bytes.get(),
        output,
    )?;
    Ok(if args.format == OutputFormat::Html {
        presentation::html_view_complete(&report, args.limit.get())
    } else {
        report.complete
    })
}

fn render_report(
    report: &collection::ReviewReport,
    format: OutputFormat,
    limit: usize,
    max_report_bytes: usize,
    output: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    // Buffer before writing to output so budget overflow never emits truncated JSON or HTML
    write_bounded(
        output,
        max_report_bytes,
        "investigation review",
        |bounded| {
            match format {
                OutputFormat::Html => presentation::html(report, limit, bounded)?,
                OutputFormat::Json => serde_json::to_writer(bounded, report)?,
                OutputFormat::Text => presentation::text(report, bounded)?,
            }
            Ok(())
        },
    )
}

#[cfg(test)]
mod regression_tests {
    use super::*;
    use l2_workbench::{identity::CorrelationReport, journal::Overview};

    #[test]
    fn budget_overflow_emits_no_truncated_output() {
        let report = collection::ReviewReport {
            journal: Overview {
                hypotheses: 0,
                checks: 0,
                events: 0,
                tool_receipts: 0,
                base_case_sha256: String::new(),
                limitations: Vec::new(),
            },
            hypotheses: Vec::new(),
            omitted_hypotheses: 0,
            tools: Vec::new(),
            omitted_tools: 0,
            carrier_results: Vec::new(),
            correlation: CorrelationReport {
                plan_sha256: String::new(),
                events: Vec::new(),
                omitted_events: 0,
                work_items: 0,
                complete: true,
                bindings: Vec::new(),
                groups: Vec::new(),
                header_associations: Vec::new(),
                calibrations: Vec::new(),
                comparisons: Vec::new(),
                limitations: Vec::new(),
            },
            complete: true,
        };
        for format in [OutputFormat::Json, OutputFormat::Html, OutputFormat::Text] {
            let mut sink = Vec::new();
            let result = render_report(&report, format, 10, 8, &mut sink);
            assert!(result.is_err(), "expected budget overflow for {format:?}");
            assert!(
                sink.is_empty(),
                "overflow wrote truncated output for {format:?}: {:?}",
                String::from_utf8_lossy(&sink)
            );
        }
    }
}
