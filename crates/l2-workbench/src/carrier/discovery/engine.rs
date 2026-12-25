//! Deterministic candidate enumeration and report assembly

mod competitors;
mod execution;
mod printable;
mod receipts;

use self::{
    competitors::{apply_competitor_counts, competing_outputs},
    execution::{CandidateCoordinates, evaluate_parameter},
    printable::PrintableRunBudget,
    receipts::{retained_source_receipts, sample_receipt},
};
use super::{
    model::{DiscoveryError, DiscoveryLimit, DiscoveryPlan, DiscoveryReport, DiscoverySample},
    plan::{WorkUnit, make_units, partition_samples, validate_plan, validate_samples},
};

pub(super) trait DiscoveryResultSink {
    fn records_receipts(&self) -> bool {
        true
    }

    fn begin(
        &mut self,
        plan: &DiscoveryPlan,
        identity: &super::model::DiscoveryIdentity,
        omitted: &[u64],
        input_bytes: usize,
        parameter_space_size: usize,
    ) -> Result<(), DiscoveryError>;
    fn sample_receipt(
        &mut self,
        receipt: &super::model::DiscoverySampleReceipt,
    ) -> Result<(), DiscoveryError>;
    fn output(
        &mut self,
        candidate_id: usize,
        partition: super::model::Partition,
        unit_index: usize,
        bytes: &[u8],
    ) -> Result<(), DiscoveryError>;
    fn printable_run(&mut self, run: &super::model::PrintableRun) -> Result<(), DiscoveryError>;
    fn candidate(
        &mut self,
        candidate: &super::model::DiscoveryCandidate,
    ) -> Result<(), DiscoveryError>;
}

/// Enumerate selected bit planes, byte offsets, reset behavior, and sample orders
///
/// Sample mappings must cover every byte exactly once; mixed identities and ambiguous input
/// fail before any candidate is attempted. The later control partition is transformed
/// independently, so checks describe consistency with that partition rather than acceptance
///
/// # Errors
/// Rejects invalid plans, ambiguous or unmapped samples, mixed evidence identities, or invalid checks
pub fn discover(
    samples: &[DiscoverySample<'_>],
    requested_plan: &DiscoveryPlan,
) -> Result<DiscoveryReport, DiscoveryError> {
    discover_with_identity(samples, requested_plan, None, Vec::new(), None)
}

pub(super) fn discover_with_identity(
    samples: &[DiscoverySample<'_>],
    requested_plan: &DiscoveryPlan,
    cohort_identity: Option<&super::model::DiscoveryIdentity>,
    omitted_empty_sample_ids: Vec<u64>,
    mut sink: Option<&mut dyn DiscoveryResultSink>,
) -> Result<DiscoveryReport, DiscoveryError> {
    let plan = validate_plan(requested_plan)?;
    let (identity, input_bytes) = validate_samples(samples, plan.max_input_bytes, cohort_identity)?;
    let partitions = partition_samples(samples);
    let (sample_receipts, retained_bytes) = if sink.is_some() {
        (Vec::new(), 0)
    } else {
        retained_source_receipts(
            samples,
            &partitions,
            &omitted_empty_sample_ids,
            plan.max_report_bytes,
        )?
    };
    let mut report = initial_report(
        identity,
        omitted_empty_sample_ids,
        sample_receipts,
        input_bytes,
        &plan,
    );
    let mut run_budget = PrintableRunBudget {
        maximum: if sink.is_some() {
            usize::MAX
        } else {
            plan.max_report_bytes
        },
        used: retained_bytes,
        next_id: 0,
        attempted: 0,
        complete: true,
        retain_runs: sink.is_none(),
    };

    if let Some(observer) = sink.as_mut() {
        emit_source_receipts(
            &mut **observer,
            requested_plan,
            &report,
            samples,
            &partitions,
            input_bytes,
            plan.parameter_space_size,
        )?;
    }

    enumerate_candidates(
        samples,
        &partitions,
        &plan,
        &mut report,
        &mut run_budget,
        &mut sink,
    )?;
    finish_report(&mut report, &run_budget, sink.is_none());
    Ok(report)
}

fn enumerate_candidates(
    samples: &[DiscoverySample<'_>],
    partitions: &super::plan::Partitions,
    plan: &super::plan::ValidatedPlan,
    report: &mut DiscoveryReport,
    run_budget: &mut PrintableRunBudget,
    sink: &mut Option<&mut dyn DiscoveryResultSink>,
) -> Result<(), DiscoveryError> {
    // Work units depend only on (reset_mode, sample_order), at most 9 combinations
    let order_count = plan.sample_orders.len();
    let mut unit_cache: Vec<Option<(Vec<WorkUnit>, Vec<WorkUnit>)>> =
        (0..plan.reset_modes.len().saturating_mul(order_count))
            .map(|_| None)
            .collect();

    for width in &plan.widths {
        for phase in &plan.phases {
            for start_offset in &plan.start_offsets {
                for (reset_index, reset_mode) in plan.reset_modes.iter().enumerate() {
                    for (order_index, sample_order) in plan.sample_orders.iter().enumerate() {
                        let (discovery_units, control_units) = cached_units(
                            &mut unit_cache,
                            reset_index * order_count + order_index,
                            samples,
                            partitions,
                            *reset_mode,
                            *sample_order,
                        )?;
                        let coordinates = CandidateCoordinates {
                            width: *width,
                            phase: *phase,
                            start_offset: *start_offset,
                            reset_mode: *reset_mode,
                            sample_order: *sample_order,
                        };
                        if !evaluate_parameter(
                            samples,
                            discovery_units,
                            control_units,
                            plan,
                            coordinates,
                            report,
                            run_budget,
                            sink,
                        )? {
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn cached_units<'a>(
    cache: &'a mut [Option<(Vec<WorkUnit>, Vec<WorkUnit>)>],
    slot_index: usize,
    samples: &[DiscoverySample<'_>],
    partitions: &super::plan::Partitions,
    reset_mode: super::model::ResetMode,
    sample_order: super::model::SampleOrder,
) -> Result<(&'a [WorkUnit], &'a [WorkUnit]), DiscoveryError> {
    let slot = cache
        .get_mut(slot_index)
        .ok_or(DiscoveryError::InvalidSelection)?;
    if slot.is_none() {
        let discovery = make_units(samples, &partitions.discovery, reset_mode, sample_order)?;
        let control = make_units(samples, &partitions.control, reset_mode, sample_order)?;
        *slot = Some((discovery, control));
    }
    let (discovery, control) = slot.as_ref().ok_or(DiscoveryError::InvalidSelection)?;
    Ok((discovery.as_slice(), control.as_slice()))
}

fn finish_report(
    report: &mut DiscoveryReport,
    run_budget: &PrintableRunBudget,
    include_competing_outputs: bool,
) {
    report.report_bytes = run_budget.used;
    report.attempted_printable_runs = run_budget.attempted;
    report.printable_runs_complete = run_budget.complete;
    if !run_budget.complete {
        report.limits.push(DiscoveryLimit::PrintableRunReportBytes);
    }
    if include_competing_outputs {
        report.competing_outputs = competing_outputs(&report.candidates);
        apply_competitor_counts(&mut report.candidates, &report.competing_outputs);
    }
}

fn initial_report(
    identity: super::model::DiscoveryIdentity,
    omitted_empty_sample_ids: Vec<u64>,
    sample_receipts: Vec<super::model::DiscoverySampleReceipt>,
    input_bytes: usize,
    plan: &super::plan::ValidatedPlan,
) -> DiscoveryReport {
    DiscoveryReport {
        identity,
        sample_receipts,
        omitted_empty_sample_ids,
        parameter_space_size: plan.parameter_space_size,
        input_bytes,
        input_budget_bytes: plan.max_input_bytes,
        attempted_parameters: 0,
        attempted_transforms: 0,
        work_bytes: 0,
        work_budget_bytes: plan.max_work_bytes,
        candidate_budget: plan.max_candidates,
        report_bytes: 0,
        report_budget_bytes: plan.max_report_bytes,
        printable_runs_complete: true,
        attempted_printable_runs: 0,
        enumeration_complete: true,
        limits: Vec::new(),
        candidates: Vec::new(),
        competing_outputs: Vec::new(),
        limitations: vec![
            "Every mapping receipt identifies source bytes; bit positions follow the recorded selection parameters",
            "Length and ASCII values are measurements, and supplied constraints test only their stated predicates",
            "Discovery and control outputs do not establish covert communication, protocol validity, peer acceptance, or credential acceptance",
            "The parameter space is limited to the listed widths, phases, byte offsets, reset modes, sample orders, and checks",
        ],
    }
}

fn emit_source_receipts(
    sink: &mut dyn DiscoveryResultSink,
    requested_plan: &DiscoveryPlan,
    report: &DiscoveryReport,
    samples: &[DiscoverySample<'_>],
    partitions: &super::plan::Partitions,
    input_bytes: usize,
    parameter_space_size: usize,
) -> Result<(), DiscoveryError> {
    sink.begin(
        requested_plan,
        &report.identity,
        &report.omitted_empty_sample_ids,
        input_bytes,
        parameter_space_size,
    )?;
    if !sink.records_receipts() {
        return Ok(());
    }
    let mut control_indexes = std::collections::HashSet::new();
    control_indexes
        .try_reserve(partitions.control.len())
        .map_err(|_| DiscoveryError::AllocationFailed)?;
    control_indexes.extend(partitions.control.iter().copied());
    for (index, sample) in samples.iter().enumerate() {
        let partition = if control_indexes.contains(&index) {
            super::model::Partition::Control
        } else {
            super::model::Partition::Discovery
        };
        sink.sample_receipt(&sample_receipt(sample, partition)?)?;
    }
    Ok(())
}
