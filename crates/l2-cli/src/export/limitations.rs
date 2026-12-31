//! Aggregate extraction limitations and render retained omission reports

use super::{
    coverage::{
        cohort_analysis_complete, coverage_add, flow_analysis_complete,
        flow_reconstruction_coverage, tshark_is_complete,
    },
    evidence::EvidenceCoverage,
    summary::{Summary, summary_text, write_reconstruction_omissions, write_recovery_coverage},
};
use crate::workbench;
use rusqlite::{Connection, params};
use std::{
    error::Error,
    fs::{self, File},
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
};

#[derive(Clone, Copy)]
pub(super) enum CaseLimitationOrigin<'a> {
    Flow(i64),
    Cohort(&'a str),
}

pub(super) struct LimitationSpool {
    path: PathBuf,
    db: Connection,
    pub(super) count: u64,
    pub(super) blocking_count: u64,
}

impl LimitationSpool {
    pub(super) fn new(staging: &Path) -> Result<Self, Box<dyn Error>> {
        // Keep the disposable index in the staging directory. Only the published
        // report and original evidence records survive a successful export
        let path = staging.join(".l2solver-limitations.sqlite");
        File::create_new(&path)?;
        let db = Connection::open(&path)?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF;
             PRAGMA cache_size=-512;
             PRAGMA journal_mode=OFF;
             PRAGMA synchronous=OFF;
             CREATE TABLE issues(blocking INTEGER, flow INTEGER, message TEXT) STRICT;
             CREATE TABLE reasons(id INTEGER PRIMARY KEY, message TEXT UNIQUE) STRICT;
             CREATE TABLE affected(
                reason INTEGER, ordinal INTEGER, flow INTEGER, cohort TEXT, seen INTEGER DEFAULT 1,
                PRIMARY KEY(reason, ordinal)
             ) WITHOUT ROWID, STRICT;
             BEGIN;",
        )?;
        Ok(Self {
            path,
            db,
            count: 0,
            blocking_count: 0,
        })
    }

    pub(super) fn push_case_limitation(
        &mut self,
        ordinal: u64,
        origin: CaseLimitationOrigin<'_>,
        message: &str,
    ) -> Result<(), Box<dyn Error>> {
        let (flow, cohort) = match origin {
            CaseLimitationOrigin::Flow(id) => (Some(id), None),
            CaseLimitationOrigin::Cohort(label) => (None, Some(label)),
        };
        // Match the full reason, never its escaped display or a truncated prefix
        self.db
            .prepare_cached("INSERT INTO reasons(message) VALUES (?) ON CONFLICT DO NOTHING")?
            .execute([message])?;
        self.db
            .prepare_cached(
                "INSERT INTO affected(reason, ordinal, flow, cohort)
             SELECT id, ?2, ?3, ?4 FROM reasons WHERE message=?1
             ON CONFLICT(reason, ordinal) DO UPDATE SET seen=seen+1",
            )?
            .execute(params![message, ordinal, flow, cohort])?;
        self.count = coverage_add(self.count, 1)?;
        Ok(())
    }

    pub(super) fn push(
        &mut self,
        flow_id: Option<i64>,
        message: String,
    ) -> Result<(), Box<dyn Error>> {
        self.push_with_impact(flow_id, message, true)
    }

    pub(super) fn push_with_impact(
        &mut self,
        flow_id: Option<i64>,
        message: String,
        discovery_incomplete: bool,
    ) -> Result<(), Box<dyn Error>> {
        self.db
            .prepare_cached("INSERT INTO issues VALUES (?, ?, ?)")?
            .execute((discovery_incomplete, flow_id, message))?;
        self.count = coverage_add(self.count, 1)?;
        if discovery_incomplete {
            self.blocking_count = coverage_add(self.blocking_count, 1)?;
        }
        Ok(())
    }

    pub(super) fn write_to(&self, output: &mut impl Write) -> Result<(), Box<dyn Error>> {
        // Two sequential scans avoid sorting arbitrarily large diagnostics
        let mut issues = self
            .db
            .prepare("SELECT flow, message FROM issues WHERE blocking=? ORDER BY rowid")?;
        for (blocking, heading) in [
            (true, "Blocking limitations"),
            (false, "Scope and analysis notes"),
        ] {
            let mut rows = issues.query([blocking])?;
            let mut first = true;
            while let Some(row) = rows.next()? {
                if first {
                    writeln!(output, "\n{heading}")?;
                    first = false;
                }
                write_issue(output, row.get(0)?, None, row.get_ref(1)?.as_str()?)?;
            }
        }
        self.write_cases(output)
    }

    fn write_cases(&self, output: &mut impl Write) -> Result<(), Box<dyn Error>> {
        let mut reasons = self
            .db
            .prepare("SELECT id, message FROM reasons ORDER BY id")?;
        let mut stats = self.db.prepare(
            "SELECT count(*), count(flow), sum(seen), min(flow), min(cohort)
             FROM affected WHERE reason=?",
        )?;
        let mut affected = self
            .db
            .prepare("SELECT ordinal FROM affected WHERE reason=? ORDER BY ordinal")?;
        let mut rows = reasons.query([])?;
        let mut first = true;
        while let Some(row) = rows.next()? {
            if first {
                writeln!(output, "\nCase observations by reason")?;
                writeln!(
                    output,
                    "Case ordinals match the header ordinal in {} for retained Cases.",
                    super::evidence::SIDECAR_FILE_NAME
                )?;
                first = false;
            }
            let id: i64 = row.get(0)?;
            let message = row.get_ref(1)?.as_str()?;
            let mut counts = stats.query([id])?;
            let stats = counts.next()?.ok_or("missing Case limitation counts")?;
            let cases: u64 = stats.get(0)?;
            let flows: u64 = stats.get(1)?;
            let seen: u64 = stats.get(2)?;
            if cases == 1 {
                let cohort: Option<String> = stats.get(4)?;
                write_issue(output, stats.get(3)?, cohort.as_deref(), message)?;
            } else {
                write!(output, "- {seen} observations: ")?;
                write_escaped(output, message)?;
                writeln!(output)?;
            }
            write_ordinals(output, affected.query([id])?)?;
            if cases > 1 {
                write!(output, " ({flows} flow, {} cohort)", cases - flows)?;
            }
            if cases == 1 && seen > cases {
                write!(output, " [{seen} observations]")?;
            }
            writeln!(output)?;
        }
        Ok(())
    }

    pub(super) fn remove(self) -> io::Result<()> {
        drop(self.db);
        fs::remove_file(self.path)
    }
}

fn write_escaped(output: &mut impl Write, text: &str) -> io::Result<()> {
    // Printable ASCII without quotes or backslashes matches `escape_default` byte-for-byte
    if text
        .bytes()
        .all(|b| (0x20..=0x7e).contains(&b) && !matches!(b, b'\\' | b'\'' | b'"'))
    {
        return output.write_all(text.as_bytes());
    }
    write!(output, "{}", text.escape_default())
}

fn write_issue(
    output: &mut impl Write,
    flow: Option<i64>,
    cohort: Option<&str>,
    message: &str,
) -> io::Result<()> {
    write!(output, "- ")?;
    if let Some(id) = flow {
        write!(output, "Flow {id}: ")?;
    } else if let Some(label) = cohort {
        write_escaped(output, label)?;
        output.write_all(b": ")?;
    }
    write_escaped(output, message)?;
    output.write_all(b"\n")
}

// Keep only the active run in memory and wrap sparse sets at range boundaries
fn write_ordinals(
    output: &mut impl Write,
    mut rows: rusqlite::Rows<'_>,
) -> Result<(), Box<dyn Error>> {
    let mut start: u64 = rows.next()?.ok_or("missing Case ordinal")?.get(0)?;
    let mut end = start;
    let mut column = 0;
    write!(output, "  Case ordinals: ")?;
    loop {
        let next = rows.next()?.map(|row| row.get::<_, u64>(0)).transpose()?;
        if next == Some(end + 1) {
            end += 1;
            continue;
        }
        write!(output, "{start}")?;
        if end != start {
            write!(output, "-{end}")?;
        }
        let Some(next) = next else { break };
        column += 1;
        if column == 10 {
            write!(output, ",\n    ")?;
            column = 0;
        } else {
            write!(output, ", ")?;
        }
        start = next;
        end = next;
    }
    Ok(())
}

pub(super) fn add_source_limitations(
    limitations: &mut LimitationSpool,
    source: &workbench::full_source::SourceCoverage,
) -> Result<(), Box<dyn Error>> {
    limitations.push_with_impact(
        None,
        String::from(
            "Source acquisition quality is unverified; analysis is scoped to captured bytes",
        ),
        false,
    )?;
    let collection = source.collection_summary;
    if l2_workbench::capture_collection::reports_incomplete_collection(collection) {
        for (count, _, prefix, suffix) in super::coverage::source_collection_drop_counts(collection)
        {
            if count != 0 {
                limitations.push(None, format!("{prefix}{count}{suffix}"))?;
            }
        }
    }
    if source.packets_without_supported_transport != 0 {
        // Scope exclusions remain visible without implying that native work failed
        limitations.push_with_impact(
            None,
            format!(
                "Artifact discovery is scoped to supported-transport flow Cases; {} packets without supported transport are outside that scope, including fragments not assigned to an indexed flow",
                source.packets_without_supported_transport
            ),
            false,
        )?;
    }
    Ok(())
}

pub(super) fn write_limitations(
    directory: &Path,
    summary: &Summary<'_>,
) -> Result<(), Box<dyn Error>> {
    if !limitations_required(summary) {
        return Ok(());
    }
    let mut output = BufWriter::new(File::create_new(directory.join("limitations.txt"))?);
    writeln!(output, "L2Solver capture export limitations")?;
    writeln!(
        output,
        "Recovery omission entries: {}. Blocking limitations: {}.",
        summary.discovery.recovery.omissions, summary.limitations.blocking_count
    )?;
    write_recovery_coverage(&mut output, &summary.discovery.recovery)?;
    write_flow_limitations(&mut output, summary)?;
    write_cohort_limitations(&mut output, summary)?;
    write_evidence_limitations(&mut output, summary.evidence)?;
    write_artifact_limitations(&mut output, summary)?;
    for issue in summary
        .tshark_error
        .into_iter()
        .chain(summary.tshark.issues.iter().map(String::as_str))
    {
        writeln!(output, "TShark: {}", summary_text(issue))?;
    }
    summary.limitations.write_to(&mut output)?;
    output
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?
        .sync_all()?;
    Ok(())
}

pub(super) fn limitations_required(summary: &Summary<'_>) -> bool {
    limitations_required_for(
        summary.limitations.count,
        summary.coverage,
        summary.discovery.artifacts.references_omitted,
        summary.evidence.omitted_cases,
        summary.discovery.recovery.is_complete(),
        tshark_is_complete(summary.tshark, summary.tshark_error),
    )
}

pub(super) const fn limitations_required_for(
    limitation_count: u64,
    coverage: &workbench::full_source::FullSourceCoverage,
    references_omitted: u64,
    omitted_cases: u64,
    recovery_complete: bool,
    tshark_complete: bool,
) -> bool {
    limitation_count != 0
        || !flow_analysis_complete(coverage)
        || !cohort_analysis_complete(coverage)
        || references_omitted != 0
        || omitted_cases != 0
        || !recovery_complete
        || !tshark_complete
}

fn write_evidence_limitations(
    output: &mut impl Write,
    evidence: EvidenceCoverage,
) -> io::Result<()> {
    if evidence.omitted_cases != 0 {
        writeln!(
            output,
            "Evidence sidecar retained {} of {} Cases; {} complete Case records ({} compressed bytes) exceeded the {} byte aggregate evidence budget",
            evidence.retained_cases,
            evidence.selected_cases,
            evidence.omitted_cases,
            evidence.omitted_bytes,
            evidence.budget_bytes
        )?;
    }
    Ok(())
}

fn write_flow_limitations(output: &mut impl Write, summary: &Summary<'_>) -> io::Result<()> {
    let analysis = &summary.coverage.analysis;
    if analysis.incomplete_flows != 0 || analysis.omitted_flow_records != 0 {
        writeln!(
            output,
            "Flow analysis selected {} records, retained {}, and omitted {}",
            analysis.selected_flow_records,
            analysis.retained_flow_records,
            analysis.omitted_flow_records
        )?;
    }
    let pages = analysis.supplementary_pages;
    if pages.pages != 0 {
        writeln!(
            output,
            "Supplementary flow pages: {} across {} flows; selected records {}; retained records {}; omitted records {}; each page was analyzed independently and state was not joined across page boundaries",
            pages.pages,
            pages.flows,
            pages.selected_records,
            pages.retained_records,
            pages.omitted_records
        )?;
    }
    if analysis.selection_truncated_flows != 0 {
        writeln!(
            output,
            "Flow retention limits: {} prefix-truncated flows ({} frame-limited, {} byte-limited, {} unit-limited)",
            analysis.selection_truncated_flows,
            analysis.frame_limited_flows,
            analysis.byte_limited_flows,
            analysis.unit_limited_flows
        )?;
    }
    write_reconstruction_omissions(
        output,
        "Flow",
        flow_reconstruction_coverage(summary.coverage),
        false,
    )?;
    write_reconstruction_omissions(
        output,
        "Supplementary page",
        pages.reconstruction_omissions,
        false,
    )
}

fn write_cohort_limitations(output: &mut impl Write, summary: &Summary<'_>) -> io::Result<()> {
    if !cohort_analysis_complete(summary.coverage) {
        if let Some(cohorts) = summary.coverage.cohort_analysis {
            writeln!(
                output,
                "Unordered source/scope/IP-pair cohort analysis was partial: {} multi-flow groups ({} complete, {} incomplete), {} split groups, {} chunks ({} complete, {} incomplete), {} records selected, {} retained, {} omitted, {} flows reanalyzed, {} singleton chunks skipped, {} oversized flows skipped",
                cohorts.multi_flow_groups,
                cohorts.complete_groups,
                cohorts.incomplete_groups,
                cohorts.split_groups,
                cohorts.analysis_chunks,
                cohorts.complete_chunks,
                cohorts.incomplete_chunks,
                cohorts.selected_records,
                cohorts.retained_records,
                cohorts.omitted_records,
                cohorts.reanalyzed_flows,
                cohorts.singleton_chunks_skipped,
                cohorts.oversized_flows_skipped,
            )?;
        } else {
            writeln!(
                output,
                "Unordered source/scope/IP-pair cohort analysis was not run"
            )?;
        }
    }
    write_reconstruction_omissions(
        output,
        "Cohort",
        summary.coverage.cohort_reconstruction,
        false,
    )
}

pub(super) fn write_artifact_limitations(
    output: &mut impl Write,
    summary: &Summary<'_>,
) -> io::Result<()> {
    let coverage = summary.discovery.artifacts;
    if coverage.references_omitted != 0 {
        writeln!(
            output,
            "Artifact references selected {}, retained {}, and omitted {}",
            coverage.references_selected, coverage.references_retained, coverage.references_omitted
        )?;
        for (label, count) in [
            ("artifact count limit", coverage.count_limit_omissions),
            (
                "artifact byte limit",
                coverage.artifact_byte_limit_omissions,
            ),
            (
                "provenance count limit",
                coverage.provenance_count_limit_omissions,
            ),
            (
                "provenance byte limit",
                coverage.provenance_byte_limit_omissions,
            ),
            (
                "unreadable TShark object",
                coverage.unreadable_object_omissions,
            ),
        ] {
            if count != 0 {
                writeln!(output, "- {label}: {count} omitted references")?;
            }
        }
        writeln!(
            output,
            "Omission details: {} retained in manifest; {} exceeded the detail bound; {} unidentified TShark omissions",
            coverage.omission_details_retained,
            coverage.omission_details_not_retained,
            coverage.unidentified_omissions
        )?;
    }
    Ok(())
}
