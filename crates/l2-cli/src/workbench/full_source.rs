//! Full-source disk acquisition followed by bounded per-flow analysis

mod cache;
mod coverage;

pub use cache::NATIVE_CASE_VERSION;
pub use cache::{
    AcquisitionOptions, IndexedAnalysisContext, IndexedSource, acquire_indexed_source,
};
pub use coverage::{
    FlowAnalysisCoverage, FullSourceCoverage, PerFlowCoverage, ReconstructionOmissionCoverage,
    SourceCoverage,
};
#[cfg(test)]
pub use coverage::{ReconstructionCaseOmissions, SupplementaryPageCoverage};

use super::{input, label};
use coverage::{
    add_flow_coverage, add_supplementary_page_coverage, per_flow_coverage,
    reconstruction_case_omissions, source_coverage,
};
use l2_workbench::{
    investigation::BuildResult,
    reconstruction::{Limits, Reconstructor},
    store::{Flow, IngestReceipt, Store},
};
use std::{error::Error, io, path::Path};

#[cfg(test)]
use l2_workbench::store::Options;

const FLOW_PAGE_SIZE: usize = 256;

/// Return the bounded basename associated with the current capture request
pub fn source_label(path: &Path) -> &str {
    label(path, "capture")
}

/// Controls bounded analysis of one source already present in a disk index
#[derive(Clone, Copy, Debug)]
pub struct IndexedAnalysisOptions {
    /// Retention budgets applied to each flow and cohort analysis
    pub limits: Limits,
    /// Whether cross-flow IP-pair cohorts are analyzed after individual flows
    pub include_cohorts: bool,
}

impl Default for IndexedAnalysisOptions {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            include_cohorts: true,
        }
    }
}

/// One analyzed flow delivered to a caller without retaining earlier results
pub struct FlowAnalysis<R = BuildResult> {
    pub flow: Flow,
    pub result: R,
    pub coverage: PerFlowCoverage,
}

/// One bounded cross-flow analysis delivered without retaining earlier results
pub struct CohortAnalysis<R = BuildResult> {
    pub member_flows: Vec<Flow>,
    pub packet_flow_ids: Vec<(u32, i64)>,
    pub result: R,
    pub split: bool,
}

/// One event from a capture analysis pass
pub enum FullSourceItem<R = BuildResult> {
    Flow(Box<FlowAnalysis<R>>),
    FlowPage(Box<SupplementaryFlowPage<R>>),
    Cohort(Box<CohortAnalysis<R>>),
}

impl<R> FullSourceItem<R> {
    /// Move analysis metadata unchanged while replacing its Case storage
    ///
    /// # Errors
    /// Propagates the storage conversion error and drops the consumed input on failure
    pub(crate) fn try_map_result<S, E>(
        self,
        map: impl FnOnce(R) -> Result<S, E>,
    ) -> Result<FullSourceItem<S>, E> {
        Ok(match self {
            Self::Flow(analysis) => {
                let FlowAnalysis {
                    flow,
                    result,
                    coverage,
                } = *analysis;
                FullSourceItem::Flow(Box::new(FlowAnalysis {
                    flow,
                    result: map(result)?,
                    coverage,
                }))
            }
            Self::FlowPage(page) => {
                let SupplementaryFlowPage {
                    flow,
                    page_index,
                    first_packet,
                    last_packet,
                    selected_records,
                    retained_records,
                    omitted_records,
                    result,
                } = *page;
                FullSourceItem::FlowPage(Box::new(SupplementaryFlowPage {
                    flow,
                    page_index,
                    first_packet,
                    last_packet,
                    selected_records,
                    retained_records,
                    omitted_records,
                    result: map(result)?,
                }))
            }
            Self::Cohort(cohort) => {
                let CohortAnalysis {
                    member_flows,
                    packet_flow_ids,
                    result,
                    split,
                } = *cohort;
                FullSourceItem::Cohort(Box::new(CohortAnalysis {
                    member_flows,
                    packet_flow_ids,
                    result: map(result)?,
                    split,
                }))
            }
        })
    }
}

/// One independent bounded analysis page for an indexed flow
pub struct SupplementaryFlowPage<R = BuildResult> {
    pub flow: Flow,
    pub page_index: u64,
    pub first_packet: u32,
    pub last_packet: u32,
    pub selected_records: u64,
    pub retained_records: u64,
    pub omitted_records: u64,
    pub result: R,
}

/// Index a full capture on disk and visit every indexed flow as a bounded analysis result
///
/// Flow ID pages bound working memory but do not limit the number of analyzed flows
///
/// # Errors
/// Returns source parsing, disk-indexing, analysis, visitor, or counter failures
#[cfg(test)]
fn acquire_full_source(
    path: &Path,
    limits: Limits,
    visitor: impl FnMut(FlowAnalysis) -> Result<(), Box<dyn Error>>,
) -> Result<FullSourceCoverage, Box<dyn Error>> {
    let temporary_parent = std::env::temp_dir();
    let mut flow_visitor = visitor;
    acquire_full_source_inner(
        path,
        &temporary_parent,
        IndexedAnalysisOptions {
            limits,
            include_cohorts: false,
        },
        |item| match item {
            FullSourceItem::Flow(analysis) => flow_visitor(*analysis),
            FullSourceItem::FlowPage(_) => Ok(()),
            FullSourceItem::Cohort(_) => Err(invalid("flow-only acquisition emitted a cohort")),
        },
    )
}

/// Index a full capture in a caller-selected directory and visit every indexed flow
///
/// # Errors
/// Returns source parsing, disk-indexing, analysis, visitor, or counter failures
#[cfg(test)]
pub fn acquire_full_source_in(
    path: &Path,
    temporary_parent: &Path,
    limits: Limits,
    visitor: impl FnMut(FlowAnalysis) -> Result<(), Box<dyn Error>>,
) -> Result<FullSourceCoverage, Box<dyn Error>> {
    let mut flow_visitor = visitor;
    acquire_full_source_inner(
        path,
        temporary_parent,
        IndexedAnalysisOptions {
            limits,
            include_cohorts: false,
        },
        |item| match item {
            FullSourceItem::Flow(analysis) => flow_visitor(*analysis),
            FullSourceItem::FlowPage(_) => Ok(()),
            FullSourceItem::Cohort(_) => Err(invalid("flow-only acquisition emitted a cohort")),
        },
    )
}

/// Index a full capture, then analyze bounded flows and IP-pair cohorts
///
/// # Errors
/// Returns source parsing, disk-indexing, analysis, visitor, or counter failures
#[cfg(test)]
pub fn acquire_full_source_with_cohorts_in(
    path: &Path,
    temporary_parent: &Path,
    limits: Limits,
    visitor: impl FnMut(FullSourceItem) -> Result<(), Box<dyn Error>>,
) -> Result<FullSourceCoverage, Box<dyn Error>> {
    acquire_full_source_inner(
        path,
        temporary_parent,
        IndexedAnalysisOptions {
            limits,
            include_cohorts: true,
        },
        visitor,
    )
}

#[cfg(test)]
fn acquire_full_source_inner(
    path: &Path,
    temporary_parent: &Path,
    options: IndexedAnalysisOptions,
    visitor: impl FnMut(FullSourceItem) -> Result<(), Box<dyn Error>>,
) -> Result<FullSourceCoverage, Box<dyn Error>> {
    // Reject invalid budgets before reading a capture into the temporary index
    Reconstructor::with_limits(options.limits)?;

    // Keep the full source and SQLite index on the caller-selected filesystem
    let temporary_directory = tempfile::tempdir_in(temporary_parent)?;
    let mut store = Store::create(temporary_directory.path(), Options::default())?;
    let receipt = store
        .ingest(label(path, "capture"), input::capture(path)?)
        .map_err(|error| input::boxed_capture_error(path, error))?;
    analyze_indexed_source(&store, &receipt, options, visitor)
}

/// Analyze one validated source from an existing disk index with bounded working memory
///
/// The receipt must identify exactly one indexed source with matching byte and packet counts,
/// including when the source has no supported flows.
///
/// # Errors
/// Returns invalid receipt, source/indexing, analysis, visitor, or coverage counter failures
#[cfg(test)]
pub fn analyze_indexed_source(
    store: &Store,
    receipt: &IngestReceipt,
    options: IndexedAnalysisOptions,
    visitor: impl FnMut(FullSourceItem) -> Result<(), Box<dyn Error>>,
) -> Result<FullSourceCoverage, Box<dyn Error>> {
    analyze_indexed_source_with_context(
        store,
        receipt,
        options,
        IndexedAnalysisContext::default(),
        visitor,
    )
}

/// Analyze one validated indexed source with optional persistent case caching
pub fn analyze_indexed_source_with_context(
    store: &Store,
    receipt: &IngestReceipt,
    options: IndexedAnalysisOptions,
    context: IndexedAnalysisContext<'_>,
    visitor: impl FnMut(FullSourceItem) -> Result<(), Box<dyn Error>>,
) -> Result<FullSourceCoverage, Box<dyn Error>> {
    // Validate before visiting flows so empty sources receive the same budget checks
    Reconstructor::with_limits(options.limits)?;
    let source = validate_indexed_receipt(store, receipt)?;
    analyze_indexed_source_flows(store, receipt, source, options, context, visitor)
}

fn validate_indexed_receipt(
    store: &Store,
    receipt: &IngestReceipt,
) -> Result<SourceCoverage, Box<dyn Error>> {
    store.validate_ingest_receipt(receipt)?;
    Ok(source_coverage(receipt))
}

fn analyze_indexed_source_flows(
    store: &Store,
    receipt: &IngestReceipt,
    source: SourceCoverage,
    options: IndexedAnalysisOptions,
    context: IndexedAnalysisContext<'_>,
    mut visitor: impl FnMut(FullSourceItem) -> Result<(), Box<dyn Error>>,
) -> Result<FullSourceCoverage, Box<dyn Error>> {
    let mut analysis = FlowAnalysisCoverage::default();
    analyze_indexed_flows(
        store,
        receipt,
        options,
        context,
        &mut analysis,
        &mut visitor,
    )?;

    let mut cohort_reconstruction = ReconstructionOmissionCoverage::default();
    let cohort_analysis = if options.include_cohorts {
        Some(
            store.visit_ip_pair_cohort_analyses(options.limits, |analysis| {
                cohort_reconstruction
                    .record(reconstruction_case_omissions(&analysis.result.case)?)?;
                visitor(FullSourceItem::Cohort(Box::new(CohortAnalysis {
                    member_flows: analysis.member_flows,
                    packet_flow_ids: analysis.packet_flow_ids,
                    result: analysis.result,
                    split: analysis.split,
                })))
            })?,
        )
    } else {
        None
    };
    Ok(FullSourceCoverage {
        source,
        analysis,
        cohort_reconstruction,
        cohort_analysis,
    })
}

fn analyze_indexed_flows(
    store: &Store,
    receipt: &IngestReceipt,
    options: IndexedAnalysisOptions,
    context: IndexedAnalysisContext<'_>,
    analysis: &mut FlowAnalysisCoverage,
    visitor: &mut impl FnMut(FullSourceItem) -> Result<(), Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    let mut after = 0_i64;

    loop {
        // Close the SQLite row cursor before investigating flows on the same connection
        let mut page = Vec::with_capacity(FLOW_PAGE_SIZE);
        let mut page_end = after;
        store.visit_flows(after, Some(u64::try_from(FLOW_PAGE_SIZE)?), |flow| {
            page_end = flow.id;
            page.push(flow);
            Ok(())
        })?;
        if page.is_empty() {
            break;
        }

        for flow in page {
            if flow.source_id != receipt.source_id {
                return Err(invalid("indexed flow belongs to a different source"));
            }
            let result = cache::investigate_flow(
                store,
                &receipt.source_id,
                flow.id,
                options.limits,
                context,
            )?;
            let flow_coverage = per_flow_coverage(&flow, &result)?;
            add_flow_coverage(analysis, &flow_coverage)?;
            let flow_id = flow.id;
            let retained_prefix_records = flow_coverage.retained_records;
            let has_post_prefix = flow_coverage.omitted_records != 0;
            let page_flow = has_post_prefix.then(|| flow.clone());
            visitor(FullSourceItem::Flow(Box::new(FlowAnalysis {
                flow,
                result,
                coverage: flow_coverage,
            })))?;
            if let Some(page_flow) = page_flow {
                let page_reconstruction =
                    &mut analysis.supplementary_pages.reconstruction_omissions;
                let page_coverage = store.visit_flow_pages_after_prefix(
                    flow_id,
                    retained_prefix_records,
                    options.limits,
                    |page| {
                        page_reconstruction
                            .record(reconstruction_case_omissions(&page.result.case)?)?;
                        visitor(FullSourceItem::FlowPage(Box::new(SupplementaryFlowPage {
                            flow: page_flow.clone(),
                            page_index: page.page_index,
                            first_packet: page.first_packet,
                            last_packet: page.last_packet,
                            selected_records: page.selected_records,
                            retained_records: page.retained_records,
                            omitted_records: page.omitted_records,
                            result: page.result,
                        })))
                    },
                )?;
                add_supplementary_page_coverage(&mut analysis.supplementary_pages, page_coverage)?;
            }
        }
        after = page_end;
    }

    Ok(())
}

fn invalid(message: &'static str) -> Box<dyn Error> {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}

#[cfg(test)]
#[path = "../../tests/workbench/full_source.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/workbench/full_source_index.rs"]
mod index_tests;
