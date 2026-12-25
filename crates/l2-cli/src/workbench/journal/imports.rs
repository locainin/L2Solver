//! Bound external files before adding source-scoped journal observations

use l2_workbench::{
    journal::Journal,
    store::{Options, Store},
};
use std::{error::Error, io, path::Path};

pub(super) fn events(
    journal: &mut Journal,
    case: Option<&Path>,
    index: Option<&Path>,
    cache_mib: u32,
) -> Result<u64, Box<dyn Error>> {
    if let Some(index) = index {
        journal.import_index_events(&Store::open(index, Options { cache_mib })?)
    } else if let Some(case) = case {
        journal.import_case_events(&super::super::load(case)?)
    } else {
        journal.import_base_events()
    }
}

pub(super) fn tshark_report(
    journal: &mut Journal,
    report_path: &Path,
    source_path: &Path,
    max_report_mib: u64,
    max_source_mib: u64,
) -> Result<String, Box<dyn Error>> {
    let report_budget = usize::try_from(mib_bytes(max_report_mib)?)?;
    let report =
        super::super::read_bounded(crate::input::regular_no_follow(report_path)?, report_budget)?;
    let (source_sha256, source_length) = hash_source(source_path, mib_bytes(max_source_mib)?)?;
    journal.import_tshark_report(&report, &source_sha256, source_length)
}

fn hash_source(path: &Path, maximum: u64) -> Result<(String, u64), Box<dyn Error>> {
    let mut input = crate::input::regular_no_follow(path)?;
    let expected_length = input.metadata()?.len();
    if expected_length > maximum {
        return Err(format!("capture exceeds the configured {maximum}-byte source limit").into());
    }
    let (length, digest) = super::hash_reader(
        &mut input,
        maximum,
        || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("capture exceeds the configured {maximum}-byte source limit"),
            )
        },
        || Ok(()),
    )?;
    if length != expected_length || input.metadata()?.len() != expected_length {
        return Err("capture changed while its source identity was being checked".into());
    }
    Ok((digest, length))
}

fn mib_bytes(mib: u64) -> Result<u64, Box<dyn Error>> {
    mib.checked_mul(1024 * 1024)
        .ok_or_else(|| "MiB budget exceeds the supported range".into())
}
