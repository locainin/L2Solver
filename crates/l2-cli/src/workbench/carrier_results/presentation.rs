//! Text, JSON, and escaped HTML views over verified carrier result pages

use crate::{
    arguments::OutputFormat, html_report, workbench::presentation::write_directory_summary,
};
use l2_workbench::carrier::discovery::{
    DiscoveryCandidate, DiscoverySampleReceipt, PartitionSummary, PrintableRun, ResultPage,
    StoredDiscoverySummary,
};
use serde::Serialize;
use std::{
    error::Error,
    fmt::{Arguments, Display},
    io::{self, Write},
    path::Path,
};

#[derive(Serialize)]
struct Listing<'a, T, C> {
    summary: &'a StoredDiscoverySummary,
    page: PageView<'a, T, C>,
}

#[derive(Serialize)]
struct CandidateView<'a> {
    candidate: &'a DiscoveryCandidate,
    runs: PageView<'a, PrintableRun, usize>,
}

#[derive(Serialize)]
struct PageView<'a, T, C> {
    rows: &'a [T],
    next_after: Option<C>,
}

impl<'a, T, C: Copy> PageView<'a, T, C> {
    fn new(page: &'a ResultPage<T, C>) -> Self {
        Self {
            rows: &page.rows,
            next_after: page.next_after,
        }
    }
}

pub(super) fn created(
    output: &mut impl Write,
    format: OutputFormat,
    directory: &Path,
    summary: &StoredDiscoverySummary,
) -> Result<(), Box<dyn Error>> {
    write_directory_summary(
        output,
        format,
        "carrier results",
        directory,
        summary,
        format_args!(
            "Candidates: {}; printable runs: {}; enumeration: {}",
            summary.candidate_count,
            summary.printable_run_count,
            if summary.enumeration_complete {
                "complete"
            } else {
                "incomplete"
            }
        ),
    )
}

pub(super) fn list(
    output: &mut impl Write,
    format: OutputFormat,
    summary: &StoredDiscoverySummary,
    page: &ResultPage<DiscoveryCandidate>,
) -> Result<(), Box<dyn Error>> {
    PageWriter::write(
        output,
        format,
        "Carrier discovery candidates",
        &Listing {
            summary,
            page: PageView::new(page),
        },
        page.next_after,
        "candidate",
        |writer| {
            writer.summary(summary)?;
            for candidate in &page.rows {
                writer.candidate_header(candidate)?;
                writer.partitions(candidate)?;
            }
            Ok(())
        },
    )
}

pub(super) fn candidate(
    output: &mut impl Write,
    format: OutputFormat,
    candidate: &DiscoveryCandidate,
    runs: &ResultPage<PrintableRun>,
) -> Result<(), Box<dyn Error>> {
    PageWriter::write(
        output,
        format,
        "Carrier discovery candidate",
        &CandidateView {
            candidate,
            runs: PageView::new(runs),
        },
        runs.next_after,
        "printable-run",
        |writer| {
            writer.candidate_header(candidate)?;
            writer.line(format_args!(
                "bit mapping: start_bit={} stride_bits={} bits_per_byte={} remainder={:?}",
                candidate.bit_mapping.start_bit,
                candidate.bit_mapping.stride_bits,
                candidate.bit_mapping.bits_per_byte,
                candidate.bit_mapping.remainder
            ))?;
            writer.partitions(candidate)?;
            for run in &runs.rows {
                writer.line(format_args!(
                    "printable run {}: partition={:?} unit={} samples={:?} output_byte={} text={:?}",
                    run.run_id,
                    run.partition,
                    run.unit_index,
                    run.sample_ids,
                    run.output_offset,
                    run.text
                ))?;
                for mapping in &run.source_bit_mappings {
                    writer.line(format_args!(
                        "  source-bit map: output_bit_start={} bit_count={} source={:?} packet={:?} offset={} length={} source_bit={} stride_bits={}",
                        mapping.output_bit_start,
                        mapping.bit_count,
                        mapping.source.source,
                        mapping.source.packet,
                        mapping.source.offset,
                        mapping.source.length,
                        mapping.source_bit_offset,
                        mapping.source_stride_bits
                    ))?;
                }
            }
            Ok(())
        },
    )
}

pub(super) fn sources(
    output: &mut impl Write,
    format: OutputFormat,
    summary: &StoredDiscoverySummary,
    page: &ResultPage<DiscoverySampleReceipt, u64>,
) -> Result<(), Box<dyn Error>> {
    PageWriter::write(
        output,
        format,
        "Carrier discovery source mappings",
        &Listing {
            summary,
            page: PageView::new(page),
        },
        page.next_after,
        "source sample",
        |writer| {
            for receipt in &page.rows {
                writer.source_receipt(receipt)?;
            }
            Ok(())
        },
    )
}

// Keep text and escaped-HTML page framing in one place for every paginated view
struct PageWriter<'a, W> {
    output: &'a mut W,
    html: bool,
}

impl<W: Write> PageWriter<'_, W> {
    fn write<T: Display>(
        output: &mut W,
        format: OutputFormat,
        title: &str,
        json: &impl Serialize,
        cursor: Option<T>,
        row_kind: &str,
        body: impl FnOnce(&mut PageWriter<'_, W>) -> io::Result<()>,
    ) -> Result<(), Box<dyn Error>> {
        match format {
            OutputFormat::Json => return Ok(serde_json::to_writer(output, json)?),
            OutputFormat::Text => writeln!(output, "{title}")?,
            OutputFormat::Html => {
                html_report::begin(output, title)?;
                output.write_all(b"<pre>")?;
            }
        }
        let mut writer = PageWriter {
            output,
            html: format == OutputFormat::Html,
        };
        body(&mut writer)?;
        if let Some(cursor) = cursor {
            writer.line(format_args!(
                "more {row_kind}s available; use cursor {cursor} for the next page"
            ))?;
        }
        if writer.html {
            writer.output.write_all(b"</pre>")?;
            html_report::end(writer.output)?;
        }
        Ok(())
    }

    fn line(&mut self, content: Arguments<'_>) -> io::Result<()> {
        if self.html {
            html_report::escaped(self.output, &content.to_string())?;
            self.output.write_all(b"\n")
        } else {
            writeln!(self.output, "{content}")
        }
    }

    fn summary(&mut self, summary: &StoredDiscoverySummary) -> io::Result<()> {
        self.line(format_args!(
            "{} of {} parameter combinations attempted; enumeration complete: {}",
            summary.attempted_parameters,
            summary.parameter_space_size,
            summary.enumeration_complete
        ))?;
        self.line(format_args!(
            "source receipts: {}; printable-run receipts: {}; transformed output bytes: {}",
            summary.sample_receipt_count, summary.printable_run_count, summary.output_bytes
        ))?;
        self.line(format_args!(
            "budgets: input={} work={} candidates={} output={} disk={}",
            summary.input_budget_bytes,
            summary.work_budget_bytes,
            summary.candidate_budget,
            summary.output_budget_bytes,
            summary.disk_budget_bytes
        ))?;
        if !summary.omitted_empty_sample_ids.is_empty() {
            self.line(format_args!(
                "empty source samples omitted from transforms: {:?}",
                summary.omitted_empty_sample_ids
            ))?;
        }
        for reason in &summary.limits {
            self.line(format_args!(
                "search stopped at its declared limit: {reason:?}"
            ))?;
        }
        Ok(())
    }

    fn candidate_header(&mut self, candidate: &DiscoveryCandidate) -> io::Result<()> {
        self.line(format_args!(
            "candidate {}: width={} phase={} byte_offset={} reset={:?} order={:?} competitors={} work={}",
            candidate.id,
            candidate.width,
            candidate.phase,
            candidate.source_byte_offset,
            candidate.reset_mode,
            candidate.sample_order,
            candidate.competitor_count,
            candidate.work_bytes
        ))
    }

    fn partitions(&mut self, candidate: &DiscoveryCandidate) -> io::Result<()> {
        self.partition("discovery", candidate.discovery.as_ref())?;
        self.partition("control", candidate.control.as_ref())
    }

    fn partition(&mut self, name: &str, summary: Option<&PartitionSummary>) -> io::Result<()> {
        let Some(summary) = summary else {
            return self.line(format_args!("{name} partition: absent"));
        };
        self.line(format_args!(
            "{name} partition: units={} failed_units={} output_bytes={} printable_runs_omitted={}",
            summary.unit_count,
            summary.failed_units,
            summary.output_length,
            summary.printable_runs_omitted
        ))?;
        for constraint in &summary.constraints {
            self.line(format_args!(
                "  constraint {} {:?}: satisfied={} violated={} invalid={} not_evaluated={}",
                constraint.constraint_index,
                constraint.kind,
                constraint.satisfied,
                constraint.violated,
                constraint.invalid,
                constraint.not_evaluated
            ))?;
        }
        Ok(())
    }

    fn source_receipt(&mut self, receipt: &DiscoverySampleReceipt) -> io::Result<()> {
        self.line(format_args!(
            "source receipt sample {}: session={} sequence={} partition={:?} bytes={}",
            receipt.sample_id,
            receipt.session_id,
            receipt.sequence,
            receipt.partition,
            receipt.input_length
        ))?;
        self.line(format_args!(
            "  source identity: scope={:?} direction={:?} local_endpoint={:?}",
            receipt.source_scope, receipt.direction, receipt.local_identity
        ))?;
        self.line(format_args!(
            "  selected source bits: start={} count={}",
            receipt.source_bit_start, receipt.source_bit_count
        ))?;
        for mapping in &receipt.mappings {
            self.line(format_args!(
                "  byte mapping: output_offset={} source={:?} packet={:?} offset={} length={}",
                mapping.offset,
                mapping.range.source,
                mapping.range.packet,
                mapping.range.offset,
                mapping.range.length
            ))?;
        }
        Ok(())
    }
}
