use crate::{
    html_report,
    workbench::presentation::{event_label, write_html_event, write_html_pre_json},
};
use l2_workbench::identity::CorrelationReport;
use std::{error::Error, io::Write};

pub(super) fn text(
    report: &CorrelationReport,
    output: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    writeln!(
        output,
        "events={} omitted={} identity_groups={} clock_comparisons={} complete={}",
        report.events.len(),
        report.omitted_events,
        report.groups.len(),
        report.comparisons.len(),
        report.complete
    )?;
    for group in &report.groups {
        writeln!(
            output,
            "identity={} event_indices={:?}",
            group.identity.escape_debug(),
            group.event_indices
        )?;
    }
    for comparison in &report.comparisons {
        writeln!(
            output,
            "clock={} left={} right={} relation={:?}",
            comparison.request.clock.escape_debug(),
            comparison.request.left_event.escape_debug(),
            comparison.request.right_event.escape_debug(),
            comparison.relation
        )?;
    }
    for limitation in &report.limitations {
        writeln!(output, "Scope: {limitation}")?;
    }
    Ok(())
}

pub(super) fn html(
    report: &CorrelationReport,
    output: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    html_report::begin(output, "Identity and clock evidence")?;
    output.write_all(b"<p>Supplied identity and clock mappings retain their evidence and uncertainty. Equal labels do not establish physical ownership or causation.</p>")?;
    html_report::write_pre_from(output, |summary| text(report, summary))?;
    output.write_all(b"<h2>Identity groups</h2>")?;
    for group in &report.groups {
        output.write_all(b"<details><summary>")?;
        html_report::escaped(
            output,
            &format!(
                "{} — {} observations",
                group.identity,
                group.event_indices.len()
            ),
        )?;
        output.write_all(b"</summary><ul>")?;
        for index in &group.event_indices {
            if let Some(event) = report.events.get(*index) {
                output.write_all(b"<li><a href=\"#event-")?;
                html_report::escaped(output, &event.identity)?;
                output.write_all(b"\">")?;
                html_report::escaped(output, &event_label(event))?;
                output.write_all(b"</a></li>")?;
            }
        }
        output.write_all(b"</ul></details>")?;
    }
    output.write_all(b"<h2>Mappings and time comparisons</h2>")?;
    write_html_pre_json(
        output,
        &serde_json::json!({"bindings":report.bindings,"calibrations":report.calibrations,"comparisons":report.comparisons}),
    )?;
    output.write_all(b"<h2>Source observations</h2>")?;
    for event in &report.events {
        write_html_event(event, Some(&event.identity), output)?;
    }
    html_report::end(output)?;
    Ok(())
}
