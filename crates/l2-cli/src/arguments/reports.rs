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
    Serve(Publication),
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
    Shell {
        /// Emit one JSON record per command without terminal prompts
        #[arg(long)]
        json: bool,
    },
    /// Verify a saved report against an expected SHA-256 ID
    Verify { id: String, path: PathBuf },
    /// Verify a fixed report from SSH standard input before saving to a new file
    Receive { id: String, path: PathBuf },
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Only health and capabilities
    Health,
    /// Also allow listing and metadata queries
    Metadata,
    /// Also allow verified downloads
    Full,
}

#[derive(clap::Args, Clone, Debug, PartialEq, Eq)]
pub struct Publication {
    #[arg(long, required = true, value_name = "FILE")]
    pub report: Vec<PathBuf>,
    /// Maximum number of accepted connections, including rejected requests
    #[arg(long, default_value_t=128, value_parser=clap::value_parser!(u32).range(1..=128))]
    pub max_clients: u32,
    /// Expire the registry after this many seconds
    #[arg(long, default_value_t=60, value_parser=clap::value_parser!(u64).range(1..=3600))]
    pub duration: u64,

    /// Restrict operations for all same-UID peers
    #[arg(long, value_enum, default_value = "full")]
    pub access: Access,
    /// Lifetime connection budget per peer process, including invalid requests
    #[arg(long, default_value_t=128, value_parser=clap::value_parser!(u32).range(1..=128))]
    pub max_requests_per_pid: u32,
    /// Combined request and response time limit in milliseconds
    #[arg(long, default_value_t=2000, value_parser=clap::value_parser!(u64).range(1..=2000))]
    pub timeout_ms: u64,
    /// Earlier publication cutoff in Unix seconds
    #[arg(long)]
    pub expires_unix: Option<u64>,
}
