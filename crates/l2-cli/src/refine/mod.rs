//! Refine standalone byte files and manifest-listed artifact directories

mod analysis;
mod analysis_memory;
mod file_artifact;
mod hash;
mod input;
mod output;
mod policy;
mod publication_memory;
mod range_members;
mod range_transform;
mod range_zip;
mod read_budget;
mod run;

#[cfg(test)]
use analysis::analyze_source_cached;
#[cfg(test)]
use input::{LoadedSource, prepare_input_set, read_sources_with_test_budget as read_sources};
pub use output::refine_source_identity_sha256;
#[cfg(test)]
use output::{default_output_path, result_identity};
#[cfg(test)]
use policy::analyzer_options;
use run::invalid_input;
pub use run::run_with_job;
#[cfg(test)]
use run::{ensure_input_unchanged, run_with_memory_budget};

#[cfg(test)]
#[path = "../../tests/refine/mod.rs"]
mod tests;
