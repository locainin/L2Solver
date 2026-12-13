//! Reconcile saved administrative claims without opening their referenced sources

mod history;
mod policy;
mod snapshot;

use crate::{arguments::OutputFormat, html_report};
use serde::Serialize;
use snapshot::{Entry, Metadata, Snapshot};
use std::{
    error::Error,
    io::{self, Write},
    path::Path,
};

const NOTICE: &str = "Verified means an operator supplied a review. Source digests are references only. This report makes no enforcement determination.";

#[derive(Serialize)]
struct Report<'a> {
    schema: &'static str,
    notice: &'static str,
    current: &'a Metadata,
    previous: Option<&'a Metadata>,
    controls: Vec<&'a Entry>,
    history: Option<Vec<Revision<'a>>>,
}

#[derive(Serialize)]
struct Revision<'a> {
    change: &'static str,
    scope: &'a str,
    control: &'a str,
    regressions: Vec<&'static str>,
    before: Option<&'a Entry>,
}

fn stage_regressions(before: &Entry, after: Option<&Entry>) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    for (role, lost, conflict) in [
        ("declared", "declared_lost", "declared_conflict"),
        ("observed", "observed_lost", "observed_conflict"),
        ("verified", "verified_lost", "verified_conflict"),
    ] {
        let old = before.quality.get(role).copied();
        let new = after
            .and_then(|row| row.quality.get(role))
            .copied()
            .unwrap_or("missing");
        if old != Some("missing") && new == "missing" {
            reasons.push(lost);
        }
        if old != Some("conflicting") && new == "conflicting" {
            reasons.push(conflict);
        }
    }
    reasons
}

fn regressions(before: &Entry, after: Option<&Entry>) -> Vec<&'static str> {
    let mut reasons = stage_regressions(before, after);
    if before.status == "agreement" && after.is_none_or(|row| row.status != "agreement") {
        reasons.push("agreement_lost");
    }
    if after.is_some_and(|row| row.status == "conflict") && before.status != "conflict" {
        reasons.push("new_conflict");
    }
    if before.disposition == "excepted"
        && after.is_some_and(|row| {
            row.disposition == "incomplete" && row.exception.as_ref().is_some_and(|e| e.expired)
        })
    {
        reasons.push("exception_expired");
    }
    reasons
}

fn changes<'a>(current: &'a Snapshot, previous: &'a Snapshot) -> Vec<Revision<'a>> {
    // The current list already holds the after image, including every source
    let mut history = Vec::new();
    for (key, before) in previous {
        let change = match current.get(key) {
            None => "removed",
            Some(after) if after == before => continue,
            Some(_) => "changed",
        };
        history.push(Revision {
            change,
            scope: &before.scope,
            control: &before.control,
            regressions: regressions(before, current.get(key)),
            before: Some(before),
        });
    }
    for (key, after) in current {
        if !previous.contains_key(key) {
            history.push(Revision {
                change: "added",
                scope: &after.scope,
                control: &after.control,
                regressions: Vec::new(),
                before: None,
            });
        }
    }
    history.sort_unstable_by_key(|row| (row.scope, row.control));
    history
}

pub fn run(
    path: &Path,
    previous: Option<&Path>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    let (metadata, current) = history::read(path)?;
    let previous = previous.map(history::previous).transpose()?;
    let report = Report {
        schema: if metadata.as_of.is_some() {
            "control-report-v2"
        } else {
            "control-report-v1"
        },
        current: &metadata,
        previous: previous.as_ref().map(|(meta, _)| meta),
        notice: NOTICE,
        controls: current.values().collect(),
        history: previous.as_ref().map(|(_, old)| changes(&current, old)),
    };
    match format {
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *output, &report)?;
            writeln!(output).map_err(Into::into)
        }
        OutputFormat::Text => render(&report, output).map_err(Into::into),
        OutputFormat::Html => render_html(&report, output),
    }
}

fn render(report: &Report<'_>, output: &mut impl Write) -> io::Result<()> {
    writeln!(
        output,
        "{}\n\nCurrent controls ({})",
        report.notice,
        report.controls.len()
    )?;
    render_metadata("current", report.current, output)?;
    if let Some(previous) = report.previous {
        render_metadata("previous", previous, output)?;
    }
    for control in &report.controls {
        render_control(control, output)?;
    }
    if let Some(history) = &report.history {
        render_history(history, output)?;
    }
    Ok(())
}

fn render_metadata(label: &str, meta: &Metadata, output: &mut impl Write) -> io::Result<()> {
    write!(output, "{label} {}", meta.schema)?;
    if let Some(time) = meta.as_of {
        write!(output, " as_of={time}")?;
    }
    for profile in &meta.lineage {
        write!(output, " {}@{}", profile.id, profile.version)?;
    }
    writeln!(output)
}

fn render_history(history: &[Revision<'_>], output: &mut impl Write) -> io::Result<()> {
    writeln!(output, "\nChanges ({})", history.len())?;
    for row in history {
        writeln!(output, "{} {}/{}", row.change, row.scope, row.control)?;
        if !row.regressions.is_empty() {
            writeln!(output, "  regressions={}", row.regressions.join(","))?;
        }
        if let Some(before) = row.before {
            write!(output, "  previous ")?;
            render_control(before, output)?;
        }
    }
    Ok(())
}

fn render_control(row: &Entry, output: &mut impl Write) -> io::Result<()> {
    writeln!(
        output,
        "{}/{}  {}  declared={} observed={} verified={}",
        row.scope, row.control, row.status, row.declared, row.observed, row.verified
    )?;
    render_quality(row, output)?;
    for claim in &row.claims {
        writeln!(
            output,
            "    {} {}  {} sha256={}",
            claim.role, claim.state, claim.source, claim.sha256
        )?;
        if let Some((origin, at)) = claim.provenance() {
            writeln!(output, "      origin={origin} at={at}")?;
        }
    }
    Ok(())
}

fn render_quality(row: &Entry, output: &mut impl Write) -> io::Result<()> {
    write!(output, "    quality")?;
    for (stage, value) in &row.quality {
        write!(output, " {stage}={value}")?;
    }
    writeln!(
        output,
        "  {} required={} missing={}",
        row.disposition,
        row.required.join(","),
        row.missing.join(",")
    )?;
    if let Some(exception) = &row.exception {
        writeln!(
            output,
            "    exception {} expires={} expired={}",
            exception.reason(),
            exception.expires(),
            exception.expired
        )?;
    }
    Ok(())
}

fn render_html(report: &Report<'_>, output: &mut impl Write) -> Result<(), Box<dyn Error>> {
    let mut body = Vec::new();
    render(report, &mut body)?;
    html_report::begin(output, "Control evidence")?;
    render_requirements(report, output)?;
    output.write_all(b"<h2>Evidence and change history</h2><pre>")?;
    html_report::escaped(output, std::str::from_utf8(&body)?)?;
    output.write_all(b"</pre>")?;
    html_report::end(output)?;
    Ok(())
}

fn render_requirements(report: &Report<'_>, output: &mut impl Write) -> io::Result<()> {
    output.write_all(b"<p>Completeness covers required records only. A complete row may still contain conflicting evidence.</p><table><caption>Evidence requirements</caption><thead><tr><th>Scope</th><th>Control</th><th>Required</th><th>Missing</th><th>Disposition</th><th>Agreement status</th><th>Review</th></tr></thead><tbody>")?;
    for row in &report.controls {
        output.write_all(b"<tr>")?;
        for value in [
            row.scope.as_str(),
            row.control.as_str(),
            &row.required.join(", "),
            &row.missing.join(", "),
            row.disposition,
            row.status,
            row.verified,
        ] {
            output.write_all(b"<td>")?;
            html_report::escaped(output, value)?;
            output.write_all(b"</td>")?;
        }
        output.write_all(b"</tr>")?;
    }
    output.write_all(b"</tbody></table>")
}
