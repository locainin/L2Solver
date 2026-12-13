//! Present per-sensor counts separately from pairwise timing evidence
use super::Aggregate;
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
    for s in &report.sensors {
        out.write_all(b"<tr><th>")?;
        html_report::escaped(out, s.label)?;
        writeln!(
            out,
            "<td>{}<td>{}<td>{}<td>{}<td>{}",
            s.kind, s.analysis_complete, s.counts.frames, s.counts.findings, s.counts.exposures
        )?;
    }
    out.write_all(b"</table><h2>Report digests</h2><ul>")?;
    for s in &report.sensors {
        out.write_all(b"<li>")?;
        html_report::escaped(out, s.label)?;
        write!(out, " <code>{}</code></li>", s.sha256)?;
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
    html_report::end(out)
}

pub(super) fn csv(report: &Aggregate<'_>, out: &mut impl Write) -> io::Result<()> {
    // Valid labels exclude commas, quotes and whitespace. Guard leading minus for spreadsheet readers
    let safe = |label: &str| {
        if label.starts_with('-') {
            format!("'{label}")
        } else {
            label.to_owned()
        }
    };
    writeln!(
        out,
        "sensor,kind,complete,frames,findings,exposures,sha256,peer,relation,identical_report,min_overlap_ms,max_overlap_ms"
    )?;
    for s in &report.sensors {
        writeln!(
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
    }
    for p in &report.pairs {
        let display = |v: Option<i128>| v.map(|n| n.to_string()).unwrap_or_default();
        writeln!(
            out,
            "{},,,,,,,{},{},{},{},{}",
            safe(p.left),
            safe(p.right),
            p.relation,
            p.identical_report,
            display(p.min_overlap_ms),
            display(p.max_overlap_ms)
        )?;
    }
    Ok(())
}
