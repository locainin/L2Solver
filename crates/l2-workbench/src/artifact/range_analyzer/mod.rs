//! Stream bounded source windows through the existing embedded-object validators

#[cfg(test)]
use super::{AnalysisOmission, ArtifactAnalysisOptions, ZipEndScanLimits};
#[cfg(test)]
use std::io::{self, Read};

mod state;
mod stream;
#[cfg(test)]
#[path = "../../../tests/artifact/range_analyzer_unit.rs"]
mod tests;

pub use stream::{
    StreamMemory, StreamPngBoundary, StreamSourceAnalysis, analyze_artifacts_from_reader,
    analyze_artifacts_observing_zip_ends,
};
