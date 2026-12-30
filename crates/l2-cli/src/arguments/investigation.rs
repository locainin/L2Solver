//! Typed offline investigation and local evidence management commands

use clap::{Args, Subcommand};
use std::path::PathBuf;

/// Options shared by single-capture and recursive collection recovery
#[derive(Clone, Debug, PartialEq, Eq, clap::Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Clap enforces conflicts and dependencies between these command-line switches"
)]
pub struct CollectionArgs {
    pub capture: PathBuf,
    #[arg(long, short = 'o')]
    pub directory: PathBuf,
    /// Retain checked flow pages and derived objects in a new private job
    #[arg(long, conflicts_with_all = ["resume", "verify"])]
    pub workspace: Option<PathBuf>,
    /// Continue a private job with the original capture and destination
    #[arg(long, conflicts_with = "verify")]
    pub resume: Option<PathBuf>,
    /// Check the receipts, replay the capture and compare every published byte
    #[arg(long)]
    pub verify: bool,
    /// Follow JSON fragment manifests using four field names for whole SHA-256, part SHA-256, offset and total bytes
    #[arg(long, value_name = "WHOLE,PART,OFFSET,TOTAL")]
    pub fragment_map: Option<String>,
    /// Discover nested captures, with optional JSON fragment mapping
    #[arg(long)]
    pub recursive: bool,
    #[command(flatten)]
    pub limits: TreeLimits,
    /// Inventory the disposable staging data recorded by the specified job
    #[arg(long, requires = "resume", conflicts_with = "clean_scratch")]
    pub inspect_scratch: bool,
    /// Remove only verified disposable staging data for the specified job
    #[arg(long, requires = "resume")]
    pub clean_scratch: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Args)]
pub struct TreeLimits {
    /// Maximum number of child levels below the original capture
    #[arg(long)]
    pub max_depth: Option<usize>,
    /// Maximum distinct captures including the original
    #[arg(long)]
    pub max_captures: Option<usize>,
    /// Maximum individual reconstructed capture, up to 256 MiB
    #[arg(long,value_parser=super::value::parse_byte_size)]
    pub max_child_bytes: Option<u64>,
    /// Total attempted capture bytes across child levels
    #[arg(long,value_parser=super::value::parse_byte_size)]
    pub max_total_bytes: Option<u64>,
    /// Maximum fragment declarations across the investigation
    #[arg(long)]
    pub max_manifests: Option<usize>,
    /// Maximum member references per capture
    #[arg(long)]
    pub max_members: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Subcommand)]
pub enum InvestigationCommand {
    /// Recover collections and follow nested captures with a resumable workspace
    Investigate {
        capture: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        /// New private workspace (default OUTPUT.job)
        #[arg(long, conflicts_with = "disposable")]
        workspace: Option<PathBuf>,
        /// Publish a result without retaining a resumable job
        #[arg(long)]
        disposable: bool,
        /// Map four JSON keys for whole hash, part hash, byte offset and total length
        #[arg(long, value_name = "WHOLE,PART,OFFSET,TOTAL")]
        fragment_map: Option<String>,
        #[command(flatten)]
        limits: TreeLimits,
    },
    /// Extend a completed investigation into a new result and sibling OUTPUT.job
    Extend {
        /// Original private investigation workspace
        workspace: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        /// New private workspace (default OUTPUT.job)
        #[arg(long)]
        new_workspace: Option<PathBuf>,
        #[command(flatten)]
        limits: TreeLimits,
    },
    /// Resume an investigation, collection or extract workspace with its saved plan
    Resume {
        workspace: PathBuf,
        /// Override working memory for an extract job while preserving its frozen plan
        #[arg(long, value_name = "SIZE", value_parser = super::value::memory_limit)]
        execution_memory_limit: Option<u64>,
    },
    /// Report the state and storage inventory of a job or result
    Status { directory: PathBuf },
    /// Replay an investigation or collection, or verify an extract package
    Verify {
        directory: PathBuf,
        #[arg(long)]
        source: PathBuf,
    },
    /// Search a collection directory or a separate SQLite index using text or indexed JSON filters
    Search {
        directory: PathBuf,
        query: String,
        #[arg(long)]
        unresolved: bool,
    },
    /// Build a separate search database containing sensitive member bytes
    Index {
        directory: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// List archive and member observations and their origins
    Artifacts { directory: PathBuf },
    /// Prioritize blocked child captures and upstream failures before routine exclusions
    Unresolved {
        /// Investigation directory, collection directory or separate SQLite search index
        directory: PathBuf,
        /// Select a single unresolved status, including skipped HTTP bodies with negative
        #[arg(long, value_parser = ["blocked", "failed", "pending", "inconclusive", "excluded", "negative"])]
        status: Option<String>,
        /// Print counts by stage and status instead of individual JSON lines
        #[arg(long)]
        summary: bool,
    },
    /// Trace a SHA-256 identity through member and capture relationships
    Provenance {
        directory: PathBuf,
        #[arg(long)]
        artifact: String,
    },
    /// Copy a digest-addressed artifact to a new file after checking its bytes
    ExportArtifact {
        directory: PathBuf,
        #[arg(long)]
        artifact: String,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Inspect disk usage and available capacity
    Storage {
        #[command(subcommand)]
        command: StorageCommand,
    },
    /// List jobs, inspect a job, or reclaim verified disposable scratch
    Workspace {
        #[command(subcommand)]
        command: WorkspaceCommand,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Subcommand)]
pub enum WorkspaceCommand {
    /// Discover jobs in the immediate children of a directory
    List {
        #[arg(default_value = ".")]
        directory: PathBuf,
    },
    /// Inspect one job without changing any files
    Inspect { directory: PathBuf },
    /// Remove only owned temporary capture indexes, keeping all evidence and checkpoints
    Clean {
        directory: PathBuf,
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Subcommand)]
pub enum StorageCommand {
    /// Count logical bytes without following symlinks
    Status {
        #[arg(default_value = ".")]
        directory: PathBuf,
    },
}
