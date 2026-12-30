//! Offline case operations stage valid documents before publication

pub mod artifact_export;
mod binary;
mod bundle_budget;
mod capture;
mod carrier_discovery;
mod carrier_plan;
mod carrier_results;
mod carriers;
mod code_links;
mod concatenate;
mod correlation;
mod decode;
mod dispatch;
mod endpoints;
mod expand;
mod export;
mod extract_all;
mod file_signatures;
mod framing_materialize;
pub mod full_source;
#[cfg(feature = "image-analysis")]
mod image_reachability;
mod imports;
mod indexed;
mod journal;
mod messages;
mod patterns;
mod presentation;
mod protocol;
mod query;
mod receipt_verification;
mod records;
pub use records::service::RecordRun;
mod recovery_executor;
mod review;
mod searches;
mod selected;
mod stream;
mod tshark;
mod visit;

use crate::input::{self, hash_reader, read_regular_exact};
pub use dispatch::run;
use dispatch::{
    label, load, load_with_limit, read_bounded, read_json, try_admit_json_bytes,
    validate_directory_format,
};
#[cfg(test)]
pub use recovery_executor::record_discovery_tests::build_session_relative_fixture_named;
#[cfg(test)]
pub use recovery_executor::recover_case;
pub use recovery_executor::{
    RecoveryOmission, RecoveryResourceSummary, RecoveryResume, RecoveryRunSummary,
    recover_case_with_job,
};
#[cfg(test)]
pub use tshark::Workspace;
pub use tshark::export_objects_with_job as export_tshark_objects_with_job;
pub use tshark::tshark_cache_identity;
pub use tshark::{ExportObjectSet, ObjectExportBudget, ObjectExportStatus, ObjectExportUsage};
