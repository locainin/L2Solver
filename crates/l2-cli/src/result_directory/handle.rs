//! Owned result directory identity and lifecycle handle

use super::{bounded, manifest, publish, reuse};
use l2_workbench::job::{Job, cache::SourceIdentity};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{error::Error, path::Path};

/// The result workflow that owns a directory
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultKind {
    /// Capture extraction output
    Extract,
    /// Artifact refinement output
    Refine,
}

/// Stable identity for the algorithm and settings that produced one result
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResultIdentity {
    /// The workflow that produced the result
    pub kind: ResultKind,
    /// Version of the result-producing algorithm
    pub algorithm_version: u32,
    /// Strong or fast identity for the source inputs
    #[serde(deserialize_with = "bounded::deserialize_source_identity")]
    pub source: SourceIdentity,
    /// Canonically encoded algorithm settings
    #[serde(deserialize_with = "bounded::deserialize_settings")]
    pub settings: Value,
}

/// Reusable output from an owned result directory
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReusedResult {
    /// Whether the stored run completed every requested component
    pub complete: bool,
    /// Recovery work blocked on memory remains eligible for workspace retry
    pub(crate) memory_limited: bool,
    /// Number of declared artifacts whose receipts were verified
    pub artifact_count: usize,
}

/// A safely inspected result destination held until reuse or publication
pub struct ResultDirectory {
    pub(super) path: std::path::PathBuf,
    pub(super) kind: ResultKind,
    pub(super) state: manifest::DirectoryState,
}

impl ResultDirectory {
    /// Safely inspect an absent or owned result destination
    ///
    /// Existing unrelated directories, unsafe entries, and incompatible owned results fail
    /// during inspection so callers can decide before reading their inputs
    ///
    /// # Errors
    /// Returns an error when the destination is unsafe, unrelated, corrupt, or owned by another
    /// result workflow
    pub fn inspect(path: &Path, kind: ResultKind, job: &Job) -> Result<Self, Box<dyn Error>> {
        manifest::inspect(path, kind, job)
    }

    /// Return a matching owned result after checking its identity and file receipts
    ///
    /// Only a destination that was absent during inspection returns `None`. Partial results are
    /// reported with `complete == false`, so they cannot be mistaken for complete negative work
    ///
    /// # Errors
    /// Returns an actionable conflict for a legacy or incompatible result and an error when the
    /// directory, source, or one of its output files changed after inspection
    pub fn reuse(
        &self,
        identity: &ResultIdentity,
        current_input: Option<&Path>,
        strict: bool,
        job: &Job,
    ) -> Result<Option<ReusedResult>, Box<dyn Error>> {
        reuse::reuse(self, identity, current_input, strict, job)
    }

    pub(crate) fn reuse_refinement(
        &self,
        identity: &ResultIdentity,
        labels: &[String],
        strict: bool,
        job: &Job,
        strong_source: impl FnOnce() -> Result<SourceIdentity, Box<dyn Error>>,
    ) -> Result<Option<ReusedResult>, Box<dyn Error>> {
        reuse::reuse_refinement(self, identity, labels, strict, job, strong_source)
    }

    /// Write a result into a private staging directory and atomically publish it
    ///
    /// The callback builds all user-visible files. A receipt is appended to the staged manifest
    /// only after the callback succeeds; publication then creates a new destination or atomically
    /// replaces the inspected directory. A replacement returns the retained previous directory
    ///
    /// # Errors
    /// Returns an error if the job is cancelled, the writer fails, the result is malformed, or
    /// atomic publication cannot be completed
    pub fn publish<T>(
        self,
        identity: &ResultIdentity,
        job: &l2_workbench::job::Job,
        writer: impl FnOnce(&Path) -> Result<T, Box<dyn Error>>,
    ) -> Result<(T, Option<std::path::PathBuf>), Box<dyn Error>> {
        self.publish_with_receipt(identity, job, writer, |_, _| Ok(()))
    }

    // Run the job's durability hook after sealing the manifest but before installation
    pub(crate) fn publish_with_receipt<T>(
        self,
        identity: &ResultIdentity,
        job: &l2_workbench::job::Job,
        writer: impl FnOnce(&Path) -> Result<T, Box<dyn Error>>,
        sealed: impl FnOnce(&Path, &T) -> Result<(), Box<dyn Error>>,
    ) -> Result<(T, Option<std::path::PathBuf>), Box<dyn Error>> {
        publish::publish(self, identity, job, writer, sealed)
    }
}
