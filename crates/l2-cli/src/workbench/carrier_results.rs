//! Durable carrier result creation, retrieval, export, and replay

mod presentation;

use super::{carrier_plan::parse_view, input, load, read_json};
use crate::{
    arguments::{CarrierResultsArgs, CarrierResultsCommand},
    publish,
};
use l2_workbench::carrier::discovery::{
    DEFAULT_MAX_RESULT_PAGE_BYTES, DiscoveryResultStore, Partition, ResultReadOptions,
    StoreOptions, discover_case_to_store, replay_case_candidate,
};
use std::{error::Error, fs::File, io::Write, path::Path};

/// Run one durable result operation
pub(super) fn run(
    args: &CarrierResultsArgs,
    output: &mut impl Write,
) -> Result<bool, Box<dyn Error>> {
    match &args.operation {
        CarrierResultsCommand::Discover {
            case,
            nodes,
            view,
            plan,
            directory,
            format,
            max_plan_bytes,
            max_output_bytes,
            max_disk_bytes,
        } => {
            super::validate_directory_format(*format)?;
            let store_options = StoreOptions {
                max_output_bytes: *max_output_bytes,
                max_disk_bytes: *max_disk_bytes,
            };
            let (case, view, plan) = load_case_inputs(case, view, plan, *max_plan_bytes)?;
            let summary = publish::create_directory(directory, |staging| {
                let summary =
                    discover_case_to_store(&case, nodes, view, &plan, staging, store_options)?;
                let mut manifest = File::create_new(staging.join("manifest.json"))?;
                serde_json::to_writer(&mut manifest, &summary)?;
                manifest.sync_all()?;
                File::open(staging)?.sync_all()?;
                Ok(summary)
            })?;
            presentation::created(output, *format, directory, &summary)?;
            Ok(case.collection_complete() && summary.enumeration_complete)
        }
        CarrierResultsCommand::Replay {
            case,
            nodes,
            view,
            plan,
            directory,
            candidate,
            max_plan_bytes,
            max_disk_bytes,
            max_record_bytes,
        } => {
            let (case, view, plan) = load_case_inputs(case, view, plan, *max_plan_bytes)?;
            let store = open_store(
                directory,
                read_options(
                    *max_disk_bytes,
                    *max_record_bytes,
                    DEFAULT_MAX_RESULT_PAGE_BYTES,
                ),
            )?;
            let receipt = replay_case_candidate(&case, nodes, view, &plan, &store, *candidate)?;
            serde_json::to_writer(output, &receipt)?;
            Ok(receipt.matches_stored_output && case.collection_complete())
        }
        CarrierResultsCommand::List {
            directory,
            after,
            limit,
            format,
            max_disk_bytes,
            max_record_bytes,
            max_page_bytes,
        } => {
            let store = open_store(
                directory,
                read_options(*max_disk_bytes, *max_record_bytes, *max_page_bytes),
            )?;
            let page = store.list_candidates(*after, *limit)?;
            presentation::list(output, *format, store.summary(), &page)?;
            Ok(true)
        }
        other => run_item_query(other, output),
    }
}

fn run_item_query(
    operation: &CarrierResultsCommand,
    output: &mut impl Write,
) -> Result<bool, Box<dyn Error>> {
    match operation {
        CarrierResultsCommand::Show {
            directory,
            candidate,
            after_run_id,
            limit,
            partition,
            format,
            max_disk_bytes,
            max_record_bytes,
            max_page_bytes,
        } => {
            let store = open_store(
                directory,
                read_options(*max_disk_bytes, *max_record_bytes, *max_page_bytes),
            )?;
            let candidate_row = store.candidate(*candidate)?;
            let runs = store.printable_runs(
                *candidate,
                parse_partition(partition)?,
                *after_run_id,
                *limit,
            )?;
            presentation::candidate(output, *format, &candidate_row, &runs)?;
            Ok(true)
        }
        CarrierResultsCommand::Sources {
            directory,
            after_sample_id,
            limit,
            format,
            max_disk_bytes,
            max_record_bytes,
            max_page_bytes,
        } => {
            let store = open_store(
                directory,
                read_options(*max_disk_bytes, *max_record_bytes, *max_page_bytes),
            )?;
            let page = store.sample_receipts(*after_sample_id, *limit)?;
            presentation::sources(output, *format, store.summary(), &page)?;
            Ok(true)
        }
        CarrierResultsCommand::Export {
            directory,
            candidate,
            partition,
            max_disk_bytes,
            max_record_bytes,
        } => {
            let store = open_store(
                directory,
                read_options(
                    *max_disk_bytes,
                    *max_record_bytes,
                    DEFAULT_MAX_RESULT_PAGE_BYTES,
                ),
            )?;
            store.export_output(*candidate, parse_partition(partition)?, output)?;
            Ok(true)
        }
        CarrierResultsCommand::Discover { .. }
        | CarrierResultsCommand::Replay { .. }
        | CarrierResultsCommand::List { .. } => Err("unexpected carrier result operation".into()),
    }
}

fn load_case_inputs(
    case_path: &Path,
    view: &str,
    plan_path: &Path,
    max_plan_bytes: usize,
) -> Result<
    (
        l2_workbench::evidence::Case,
        l2_workbench::carrier::discovery::DiscoveryView,
        l2_workbench::carrier::discovery::DiscoveryPlan,
    ),
    Box<dyn Error>,
> {
    let view = parse_view(view)?;
    let plan = read_plan(plan_path, max_plan_bytes)?;
    let case = load(case_path)?;
    Ok((case, view, plan))
}

const fn read_options(
    max_disk_bytes: u64,
    max_record_bytes: u64,
    max_page_bytes: u64,
) -> ResultReadOptions {
    ResultReadOptions {
        max_disk_bytes,
        max_record_bytes,
        max_page_bytes,
    }
}

fn open_store(
    directory: &Path,
    options: ResultReadOptions,
) -> Result<DiscoveryResultStore, Box<dyn Error>> {
    DiscoveryResultStore::open_with_options(directory, options)
}

fn read_plan(
    path: &Path,
    maximum: usize,
) -> Result<l2_workbench::carrier::discovery::DiscoveryPlan, Box<dyn Error>> {
    if maximum == 0 || maximum.checked_add(1).is_none() {
        return Err("max-plan-bytes must be positive and allow oversize detection".into());
    }
    read_json(input::regular_no_follow(path)?, maximum)
}

fn parse_partition(value: &str) -> Result<Partition, Box<dyn Error>> {
    match value {
        "discovery" => Ok(Partition::Discovery),
        "control" => Ok(Partition::Control),
        _ => Err("partition must be discovery or control".into()),
    }
}
