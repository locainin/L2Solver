//! Full-source disk acquisition followed by bounded per-flow analysis

mod cache;
mod coverage;

pub use cache::NATIVE_CASE_VERSION;
pub use cache::{
    AcquisitionOptions, IndexedAnalysisContext, IndexedSource, acquire_indexed_source,
};
pub use coverage::{
    FlowAnalysisCoverage, FullSourceCoverage, PerFlowCoverage, ReconstructionOmissionCoverage,
    SourceCoverage, sealed_selection_coverage,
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
#[cfg(test)]
pub fn analyze_indexed_source_with_context(
    store: &Store,
    receipt: &IngestReceipt,
    options: IndexedAnalysisOptions,
    context: IndexedAnalysisContext<'_>,
    mut visitor: impl FnMut(FullSourceItem) -> Result<(), Box<dyn Error>>,
) -> Result<FullSourceCoverage, Box<dyn Error>> {
    analyze_indexed_source_with_replay(
        store,
        receipt,
        options,
        context,
        |_| Ok(None::<SelectionReplay<()>>),
        |item, _| visitor(item),
    )
}

fn validate_indexed_receipt(
    store: &Store,
    receipt: &IngestReceipt,
) -> Result<SourceCoverage, Box<dyn Error>> {
    store.validate_ingest_receipt(receipt)?;
    Ok(source_coverage(receipt))
}

/// Exact capture-index inputs known before any native reconstruction
#[derive(Clone, Copy)]
pub enum IndexedSelection<'a> {
    Flow(&'a Flow),
    Page {
        flow: &'a Flow,
        page_index: u64,
        first_packet: u32,
        last_packet: u32,
        selected_records: u64,
    },
    Cohort {
        members: &'a [Flow],
        split: bool,
        selected_records: u64,
    },
}

impl IndexedSelection<'_> {
    pub const fn selected_records(self) -> u64 {
        match self {
            Self::Flow(flow) => flow.packets,
            Self::Page {
                selected_records, ..
            }
            | Self::Cohort {
                selected_records, ..
            } => selected_records,
        }
    }
}

/// A sealed selection can supply coverage without a native Case restore
pub struct SelectionReplay<R> {
    pub result: BuildResult,
    pub coverage: PerFlowCoverage,
    pub recovered: R,
}

/// Consult a validated recovery generation before reconstructing each selection
pub fn analyze_indexed_source_with_replay<R>(
    store: &Store,
    receipt: &IngestReceipt,
    options: IndexedAnalysisOptions,
    context: IndexedAnalysisContext<'_>,
    mut replay: impl FnMut(IndexedSelection<'_>) -> Result<Option<SelectionReplay<R>>, Box<dyn Error>>,
    mut visitor: impl FnMut(FullSourceItem, Option<R>) -> Result<(), Box<dyn Error>>,
) -> Result<FullSourceCoverage, Box<dyn Error>> {
    // Validate before visiting flows so empty sources receive the same budget checks
    Reconstructor::with_limits(options.limits)?;
    let source = validate_indexed_receipt(store, receipt)?;
    let mut analysis = FlowAnalysisCoverage::default();
    analyze_indexed_flows(
        store,
        receipt,
        options,
        context,
        &mut analysis,
        &mut replay,
        &mut visitor,
    )?;

    let mut cohort_reconstruction = ReconstructionOmissionCoverage::default();
    let cohort_analysis = if options.include_cohorts {
        Some(store.visit_ip_pair_cohort_analyses_with_replay(
            options.limits,
            |members, split, selected_records| {
                Ok(replay(IndexedSelection::Cohort {
                    members,
                    split,
                    selected_records,
                })?
                .map(|hit| {
                    (
                        hit.result,
                        hit.coverage.retained_records,
                        (hit.coverage.reconstruction_omissions, hit.recovered),
                    )
                }))
            },
            |analysis, replayed| {
                let state =
                    record_reconstruction(&mut cohort_reconstruction, &analysis.result, replayed)?;
                visitor(
                    FullSourceItem::Cohort(Box::new(CohortAnalysis {
                        member_flows: analysis.member_flows,
                        packet_flow_ids: analysis.packet_flow_ids,
                        result: analysis.result,
                        split: analysis.split,
                    })),
                    state,
                )
            },
        )?)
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

fn analyze_indexed_flows<R>(
    store: &Store,
    receipt: &IngestReceipt,
    options: IndexedAnalysisOptions,
    context: IndexedAnalysisContext<'_>,
    analysis: &mut FlowAnalysisCoverage,
    replay: &mut impl FnMut(IndexedSelection<'_>) -> Result<Option<SelectionReplay<R>>, Box<dyn Error>>,
    visitor: &mut impl FnMut(FullSourceItem, Option<R>) -> Result<(), Box<dyn Error>>,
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
            let (result, flow_coverage, recovered) =
                if let Some(hit) = replay(IndexedSelection::Flow(&flow))? {
                    (hit.result, hit.coverage, Some(hit.recovered))
                } else {
                    let result = cache::investigate_flow(
                        store,
                        &receipt.source_id,
                        flow.id,
                        options.limits,
                        context,
                    )?;
                    let coverage = per_flow_coverage(&flow, &result)?;
                    (result, coverage, None)
                };
            add_flow_coverage(analysis, &flow_coverage)?;
            let retained_prefix_records = flow_coverage.retained_records;
            let has_post_prefix = flow_coverage.omitted_records != 0;
            let page_flow = has_post_prefix.then(|| flow.clone());
            visitor(
                FullSourceItem::Flow(Box::new(FlowAnalysis {
                    flow,
                    result,
                    coverage: flow_coverage,
                })),
                recovered,
            )?;
            if let Some(page_flow) = page_flow {
                analyze_supplementary_pages(
                    store,
                    &page_flow,
                    retained_prefix_records,
                    options.limits,
                    &mut analysis.supplementary_pages,
                    replay,
                    visitor,
                )?;
            }
        }
        after = page_end;
    }

    Ok(())
}

fn analyze_supplementary_pages<R>(
    store: &Store,
    flow: &Flow,
    retained: u64,
    limits: Limits,
    coverage: &mut coverage::SupplementaryPageCoverage,
    replay: &mut impl FnMut(IndexedSelection<'_>) -> Result<Option<SelectionReplay<R>>, Box<dyn Error>>,
    visitor: &mut impl FnMut(FullSourceItem, Option<R>) -> Result<(), Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    let page_coverage = store.visit_flow_pages_after_prefix_with_replay(
        flow.id,
        retained,
        limits,
        |page_index, first_packet, last_packet, selected_records| {
            let selection = IndexedSelection::Page {
                flow,
                page_index,
                first_packet,
                last_packet,
                selected_records,
            };
            let Some(hit) = replay(selection)? else {
                return Ok(None);
            };
            // Every admitted supplementary page retains its entire bounded selection
            if hit.coverage.retained_records != selected_records || hit.result.complete {
                return Err(invalid(
                    "sealed flow page contradicts its independent selection",
                ));
            }
            Ok(Some((
                hit.result,
                (hit.coverage.reconstruction_omissions, hit.recovered),
            )))
        },
        |page, replayed| {
            let state = record_reconstruction(
                &mut coverage.reconstruction_omissions,
                &page.result,
                replayed,
            )?;
            visitor(
                FullSourceItem::FlowPage(Box::new(SupplementaryFlowPage {
                    flow: flow.clone(),
                    page_index: page.page_index,
                    first_packet: page.first_packet,
                    last_packet: page.last_packet,
                    selected_records: page.selected_records,
                    retained_records: page.retained_records,
                    omitted_records: page.omitted_records,
                    result: page.result,
                })),
                state,
            )
        },
    )?;
    add_supplementary_page_coverage(coverage, page_coverage)
}

fn record_reconstruction<R>(
    coverage: &mut ReconstructionOmissionCoverage,
    result: &BuildResult,
    replayed: Option<(coverage::ReconstructionCaseOmissions, R)>,
) -> Result<Option<R>, Box<dyn Error>> {
    if let Some((omissions, state)) = replayed {
        coverage.record(omissions)?;
        Ok(Some(state))
    } else {
        coverage.record(reconstruction_case_omissions(&result.case)?)?;
        Ok(None)
    }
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
