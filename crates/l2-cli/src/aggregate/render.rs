//! Present per-sensor counts separately from pairwise timing evidence
use super::{Aggregate, history::History};
use crate::html_report;
use std::io::{self, Write};

pub(super) fn html(report: &Aggregate<'_>, out: &mut impl Write) -> io::Result<()> {
    html_report::begin(out, "Sensor observations")?;
    writeln!(
        out,
        "<p>Analysis complete: {}. Observations may overlap. Time windows are operator declarations.</p>",
        report.analysis_complete
    )?;
    out.write_all(b"<table><tr><th>Sensor<th>Kind<th>Complete<th>Frames<th>Findings<th>Exposures")?;
    for s in report.sensors {
        out.write_all(b"<tr><th>")?;
        html_report::escaped(out, s.label)?;
        writeln!(
            out,
            "<td>{}<td>{}<td>{}<td>{}<td>{}",
            s.kind, s.analysis_complete, s.counts.frames, s.counts.findings, s.counts.exposures
        )?;
    }
    out.write_all(b"</table><h2>Report digests</h2><ul>")?;
    for s in report.sensors {
        out.write_all(b"<li>")?;
        html_report::escaped(out, s.label)?;
        write!(out, " <code>{}</code>", s.sha256)?;
        if s.digest_verified.is_some() {
            out.write_all(b" (digest verified)")?;
        }
        out.write_all(b"</li>")?;
    }
    out.write_all(b"</ul><h2>Pairwise evidence</h2><ul>")?;
    for p in &report.pairs {
        out.write_all(b"<li>")?;
        html_report::escaped(out, p.left)?;
        out.write_all(b" / ")?;
        html_report::escaped(out, p.right)?;
        write!(
            out,
            " &#8212; {}, identical report bytes: {}",
            p.relation, p.identical_report
        )?;
        write!(
            out,
            ", frame difference {}, finding difference {}, exposure difference {}, analysis agrees {}, acquisition agrees {}",
            p.frame_difference,
            p.finding_difference,
            p.exposure_difference,
            p.analysis_agrees,
            p.acquisition_agrees
        )?;
        if let (Some(min), Some(max)) = (p.min_overlap_ms, p.max_overlap_ms) {
            write!(out, ", overlap {min} to {max} ms")?;
        }
        if let (Some(min), Some(max)) = (p.min_gap_ms, p.max_gap_ms)
            && max > 0
        {
            write!(out, ", gap {min} to {max} ms")?;
        }
        out.write_all(b"</li>")?;
    }
    out.write_all(b"</ul>")?;
    if let Some(history) = &report.history {
        html_history(history, out)?;
    }
    html_report::end(out)
}

fn html_history(history: &History<'_>, out: &mut impl Write) -> io::Result<()> {
    out.write_all(b"<h2>Sensor health</h2><ul>")?;
    for (id, h) in &history.health {
        out.write_all(b"<li>")?;
        html_report::escaped(out, id)?;
        write!(
            out,
            " {} of {} complete, {}</li>",
            h.complete_reports,
            h.labels.len(),
            h.trend
        )?;
    }
    out.write_all(b"</ul><h2>Declared timeline (ms)</h2><ul>")?;
    for row in &history.timeline {
        out.write_all(b"<li>")?;
        html_report::escaped(out, row.clock)?;
        write!(out, " {} to {} (", row.start_ms, row.end_ms)?;
        html_report::escaped(out, &row.labels.join(", "))?;
        write!(
            out,
            ") {} frames, {} findings, {} exposures</li>",
            row.totals.frames, row.totals.findings, row.totals.exposures
        )?;
    }
    out.write_all(b"</ul>")?;
    if let Some(a) = &history.duplicate_accounting {
        write!(
            out,
            "<p>Duplicate reports {}, unique reports contribute {} frames, {} findings, {} exposures.</p>",
            a.duplicate_reports,
            a.unique_totals.frames,
            a.unique_totals.findings,
            a.unique_totals.exposures
        )?;
    }
    Ok(())
}

pub(super) fn csv(report: &Aggregate<'_>, out: &mut impl Write) -> io::Result<()> {
    write!(
        out,
        "sensor,kind,complete,frames,findings,exposures,sha256,peer,relation,identical_report,min_overlap_ms,max_overlap_ms"
    )?;
    if report.history.is_some() {
        write!(
            out,
            ",sensor_id,clock,start_ms,end_ms,digest_verified,complete_reports,trend,frame_difference,finding_difference,exposure_difference,analysis_agrees,acquisition_agrees,duplicate_reports,unique_frames,unique_findings,unique_exposures"
        )?;
    }
    writeln!(out)?;
    for s in report.sensors {
        write!(
            out,
            "{},{},{},{},{},{},{},,,,,",
            safe(s.label),
            s.kind,
            s.analysis_complete,
            s.counts.frames,
            s.counts.findings,
            s.counts.exposures,
            s.sha256
        )?;
        if let (Some(history), Some(w)) = (&report.history, &s.declared_window) {
            let health = history
                .health
                .get(w.id())
                .ok_or_else(|| io::Error::other("missing sensor history"))?;
            write!(
                out,
                ",{},{},{},{},{},{},{},,,,,,,,,",
                safe(w.id()),
                safe(&w.clock),
                w.start_ms,
                w.end_ms,
                if s.digest_verified.is_some() {
                    "true"
                } else {
                    ""
                },
                health.complete_reports,
                health.trend
            )?;
        }
        writeln!(out)?;
    }
    csv_pairs(report, out)?;
    if let Some(a) = report
        .history
        .as_ref()
        .and_then(|h| h.duplicate_accounting.as_ref())
    {
        writeln!(
            out,
            ",,,,,,,,,,,,,,,,,,,,,,,,{},{},{},{}",
            a.duplicate_reports,
            a.unique_totals.frames,
            a.unique_totals.findings,
            a.unique_totals.exposures
        )?;
    }
    Ok(())
}

// Valid labels exclude commas, quotes and whitespace. Guard leading minus for spreadsheet readers
fn safe(label: &str) -> String {
    if label.starts_with('-') {
        format!("'{label}")
    } else {
        label.to_owned()
    }
}

fn csv_pairs(report: &Aggregate<'_>, out: &mut impl Write) -> io::Result<()> {
    for p in &report.pairs {
        let display = |v: Option<i128>| v.map(|n| n.to_string()).unwrap_or_default();
        write!(
            out,
            "{},,,,,,,{},{},{},{},{}",
            safe(p.left),
            safe(p.right),
            p.relation,
            p.identical_report,
            display(p.min_overlap_ms),
            display(p.max_overlap_ms)
        )?;
        if report.history.is_some() {
            write!(
                out,
                ",,,,,,,,{},{},{},{},{},,,,",
                p.frame_difference,
                p.finding_difference,
                p.exposure_difference,
                p.analysis_agrees,
                p.acquisition_agrees
            )?;
        }
        writeln!(out)?;
    }
    Ok(())
}
