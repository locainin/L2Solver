#[cfg(feature = "workbench")]
pub(super) const ABOUT: &str = "Network forensics and artifact recovery";
#[cfg(not(feature = "workbench"))]
pub(super) const ABOUT: &str = "Network forensics";

#[cfg(feature = "workbench")]
const EXAMPLES: &str = r"Examples:
  l2solver extract traffic.pcapng -o recovered/
  l2solver refine unknown.bin --dry-run
  l2solver cache stats
  l2solver completions bash
  l2solver capture inspect traffic.pcapng
  l2solver workbench --help";
#[cfg(not(feature = "workbench"))]
const EXAMPLES: &str = r"Examples:
  l2solver completions bash
  l2solver capture inspect traffic.pcapng";

#[cfg(feature = "workbench")]
const INCOMPLETE: &str = "Assessment, collection, export, or workbench result is incomplete";
#[cfg(not(feature = "workbench"))]
const INCOMPLETE: &str = "Assessment or collection result is incomplete";

pub(super) fn root_help() -> String {
    let findings = if cfg!(any(feature = "workbench", feature = "live")) {
        "Active findings, findings"
    } else {
        "Findings"
    };
    format!(
        r"{EXAMPLES}

Use -- before a capture filename starting with -, for example l2solver capture inspect -- -trace.pcap
Run l2solver version --features to see which optional features this binary includes.

Exit status:
  0  Command completed within its declared scope
  1  Runtime, I/O, or internal failure
  2  Usage error
  3  {INCOMPLETE}
  4  {findings} with --fail-on-findings/--ci, or baseline changes with --fail-on-change
130  Command interrupted"
    )
}

#[cfg(feature = "dev-tools")]
pub(super) fn dev_help() -> String {
    let description = if cfg!(feature = "dev-fixtures") {
        "Internal diagnostics and fixture tooling"
    } else {
        "Internal diagnostics"
    };
    format!(
        "{}\n\nDeveloper:\n  l2solver dev --help       {description}",
        root_help()
    )
}

#[cfg(feature = "workbench")]
pub(super) const EXTRACT_HELP: &str = r"Reuse verifies SHA-256 digests of the complete source and outputs. --refresh atomically replaces owned output, including results from another input. Unrelated destinations are refused. Standard input requires --output. Use -- before a filename starting with -.

Rebuild at a trusted destination if untrusted users could previously write the result.

Progress defaults to automatic terminal detection.

TShark enrichment is optional. If TShark is missing or object export fails, available artifacts are still published. Incomplete native analysis or a required TShark failure returns status 3. Packets outside discovery scope are reported without failing extraction. summary.txt shows native and TShark status separately.

TShark object limits: L2SOLVER_TSHARK_OBJECT_MIB (MiB); L2SOLVER_TSHARK_OBJECT_FILES (count).

Examples:
  l2solver extract traffic.pcapng -o recovered/
  l2solver extract traffic.pcapng --profile deep --progress json";
