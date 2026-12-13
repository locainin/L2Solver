//! Read-only publication and retrieval of saved reports

use std::path::PathBuf;

#[derive(clap::Args, Clone, Debug, PartialEq, Eq)]
pub struct ReportsArgs {
    /// Private Linux socket for registry operations
    #[arg(long, global = true)]
    pub socket: Option<PathBuf>,
    #[command(subcommand)]
    pub command: ReportsCommand,
}

#[derive(clap::Subcommand, Clone, Debug, PartialEq, Eq)]
pub enum ReportsCommand {
    /// Publish up to 32 saved reports (64 MiB total) until expiry
    Serve {
        #[arg(long, required = true, value_name = "FILE")]
        report: Vec<PathBuf>,
        /// Maximum number of accepted connections, including rejected requests
        #[arg(long, default_value_t=128, value_parser=clap::value_parser!(u32).range(1..=128))]
        max_clients: u32,
        /// Expire the registry after this many seconds
        #[arg(long, default_value_t=60, value_parser=clap::value_parser!(u64).range(1..=3600))]
        duration: u64,
    },
    /// Check service availability
    Health,
    /// Show protocol limits and operations
    Capabilities,
    /// List published SHA-256 IDs and metadata
    List,
    /// Show one report's metadata
    Summary { id: String },
    /// Show analysis completeness and quality counts
    Quality { id: String },
    /// Compare published report summaries
    Compare { left: String, right: String },
    /// Verify a retrieved report before saving to a new local file
    Download { id: String, path: PathBuf },
    /// Browse published reports with a limited command vocabulary
    Shell,
    /// Verify a saved report against an expected SHA-256 ID
    Verify { id: String, path: PathBuf },
    /// Verify a fixed report from SSH standard input before saving to a new file
    Receive { id: String, path: PathBuf },
}
