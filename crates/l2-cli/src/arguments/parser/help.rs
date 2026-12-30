#[cfg(feature = "workbench")]
pub(super) const ABOUT: &str = "Network forensics and artifact recovery";
#[cfg(not(feature = "workbench"))]
pub(super) const ABOUT: &str = "Network forensics";

#[cfg(feature = "workbench")]
const EXAMPLES: &str = r"Examples:
  l2solver investigate traffic.pcapng -o investigation
  l2solver resume investigation.job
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

Progress defaults to automatic terminal detection. After HTTP chunk exhaustion, use --profile normal for speculative framing.

TShark enrichment is optional. If TShark is missing or object export fails, available artifacts are still published. Incomplete native analysis or a required TShark failure returns status 3. Packets outside discovery scope are reported without failing extraction. summary.txt shows native and TShark status separately.

TShark limits: L2SOLVER_TSHARK_OBJECT_MIB, L2SOLVER_TSHARK_OBJECT_FILES.

Examples:
  l2solver extract traffic.pcapng -o recovered/";

// Show the main entry points with descriptions and group related tools by task.
// Build from the enabled grammar so feature flags, aliases and completions stay aligned
pub(super) fn grouped(command: clap::Command) -> clap::Command {
    use std::fmt::Write;
    const HEADER: &str = "{about}\n\n{usage-heading} {usage}\n";

    let root = command.get_name() == "l2solver";
    let mut sections = std::collections::BTreeMap::new();
    let mut text = HEADER.to_owned();
    for sub in command.get_subcommands().filter(|c| !c.is_hide_set()) {
        let name = sub.get_name();
        let group = if root {
            match name {
                "extract" | "investigate" | "refine" | "workbench" => "Recovery and investigation",
                "resume" | "extend" | "status" | "verify" | "verify-extract" | "workspace"
                | "storage" | "cache" => "Jobs and verification",
                "search" | "artifacts" | "provenance" | "export-artifact" | "unresolved"
                | "index" | "evidence" => "Evidence review",
                "doctor" | "version" | "completions" | "daemon" => "Setup",
                _ => "Capture and assessment",
            }
        } else {
            match name {
                "build" | "stream" | "index" | "recover-collections" => "Build a case",
                "inspect" | "review" | "query" | "verify-receipt" | "extract-node"
                | "extract-all" | "search-collections" | "indexed" => "Inspect and export",
                "decode" | "expand" | "concatenate" | "records" | "protocol"
                | "materialize-frames" | "search" => "Decode and reconstruct",
                "carrier" | "carrier-discover" | "carrier-results" | "carrier-plan" => "Carriers",
                _ => "Analysis and imports",
            }
        };
        let detailed = matches!(
            group,
            "Recovery and investigation" | "Build a case" | "Capture and assessment"
        );
        sections
            .entry((!detailed, group))
            .or_insert_with(Vec::new)
            .push(sub);
    }
    for ((compact, title), commands) in sections {
        let _ = writeln!(text, "\n{title}");
        if !compact {
            for sub in commands {
                let name = sub.get_name();
                let about = sub.get_about().cloned().unwrap_or_default();
                let _ = writeln!(text, "  {name:20} {about}");
            }
            continue;
        }
        let mut column = 0;
        for sub in commands {
            let name = sub.get_name();
            if column + name.len() + 2 > 78 {
                text.push('\n');
                column = 0;
            }
            let _ = write!(text, "  {name}");
            column += name.len() + 2;
        }
        text.push('\n');
    }
    text.push_str("\nOptions:\n{options}\n\nRun l2solver ");
    if !root {
        text.push_str("workbench ");
    }
    text.push_str("<COMMAND> --help for details.{after-help}\n");
    command.help_template(text)
}
