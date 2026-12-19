//! Shared directory summaries and HTML fragments for offline reports

use crate::{arguments::OutputFormat, html_report};
use l2_workbench::identity::ResolvedEvent;
use std::{error::Error, io::Write, path::Path};

pub(super) fn write_directory_summary(
    output: &mut impl Write,
    format: OutputFormat,
    kind: &str,
    directory: &Path,
    receipt: &impl serde::Serialize,
    details: std::fmt::Arguments<'_>,
) -> Result<(), Box<dyn Error>> {
    match format {
        OutputFormat::Json => serde_json::to_writer(output, receipt)?,
        OutputFormat::Text => {
            let path = directory.display().to_string();
            writeln!(output, "Created {kind} directory: {}", path.escape_debug())?;
            writeln!(output, "{details}")?;
        }
        OutputFormat::Html => return Err("directory summaries support only text or JSON".into()),
    }
    Ok(())
}

pub(super) fn write_html_pre_json(
    output: &mut impl Write,
    value: &impl serde::Serialize,
) -> Result<(), Box<dyn Error>> {
    html_report::write_pre(output, &serde_json::to_string_pretty(value)?)?;
    Ok(())
}

pub(super) fn event_label(event: &ResolvedEvent) -> String {
    format!(
        "{} record {} {}",
        event.event.source, event.event.packet, event.event.kind
    )
}

pub(super) fn write_html_event(
    event: &ResolvedEvent,
    anchor: Option<&str>,
    output: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    if let Some(id) = anchor {
        write!(output, "<details id=\"event-{id}\"><summary>")?;
    } else {
        output.write_all(b"<details><summary>")?;
    }
    html_report::escaped(output, &event_label(event))?;
    output.write_all(b"</summary>")?;
    write_html_pre_json(output, event)?;
    output.write_all(b"</details>")?;
    Ok(())
}
