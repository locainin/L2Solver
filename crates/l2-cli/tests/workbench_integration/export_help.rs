use crate::help_support::render_help;

#[test]
fn extract_help_describes_recovery_and_optional_enrichment()
-> Result<(), Box<dyn std::error::Error>> {
    let text = render_help(&["extract", "--help"])?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for detail in [
        "complete native HTTP bodies",
        "FTP transfer candidates",
        "Recursively validated archive members",
        "published with their parent archives",
        "TShark",
        "PATH",
        "safe generated names",
        "TShark objects do not include packet provenance; native provenance is retained in the export reports",
        "--workspace <DIRECTORY>",
        "--execution-memory-limit <SIZE> Change working memory while preserving the search plan",
        "--resume",
        "CAPTURE.export",
        "--output",
        "Reuse verifies SHA-256 digests of the complete source and outputs",
        "Rebuild at a trusted destination if untrusted users could previously write the result",
        "--refresh atomically replaces owned output, including results from another input",
        "Standard input",
        "Use -- before a filename starting with -",
        "Incomplete native analysis",
        "TShark is missing",
        "object export fails",
        "available artifacts are still published",
        "summary.txt shows native and TShark status separately",
        "TShark enrichment is optional",
        "L2SOLVER_TSHARK_OBJECT_MIB",
        "L2SOLVER_TSHARK_OBJECT_FILES",
        "--require-tshark",
        "Packets outside discovery scope are reported without failing extraction",
        "Select the search effort: fast, normal, or deep",
        "default: normal",
        "Progress defaults to automatic terminal detection",
        "Choose progress output: auto, always, never, or json",
        "--no-cache Skip shared recovery cache",
        "--strict-cache Verify cached content in full before reuse",
        "--memory-limit",
        "--cache-max-bytes",
        "KB/MB/GB/TB",
        "KiB/MiB/GiB/TiB",
        "auto uses available memory",
        "default: auto",
        "default: 2GiB",
        "--jobs",
        "Limit extraction workers",
        "--quiet",
        "--verbose",
        "--progress",
        "Examples:",
        "status 3",
    ] {
        assert!(text.contains(detail), "missing {detail}: {text}");
    }
    assert!(
        text.split_whitespace().count() <= 320,
        "help is too long: {text}"
    );
    assert!(!text.contains("must not already exist"));
    Ok(())
}

#[test]
fn root_help_lists_extract_and_keeps_export_alias_hidden() -> Result<(), Box<dyn std::error::Error>>
{
    let root_text = render_help(&["--help"])?;
    let extract_line = root_text
        .lines()
        .find(|line| line.trim_start().starts_with("extract "))
        .ok_or("root help does not list extract")?;
    assert!(extract_line.contains("Recover artifacts from a PCAP/PCAPNG capture"));
    assert!(!extract_line.contains('`'));
    assert!(
        !root_text
            .lines()
            .any(|line| line.trim_start().starts_with("export "))
    );
    assert!(root_text.contains("l2solver extract traffic.pcapng -o recovered/"));
    assert!(!root_text.contains("[aliases: export]"));
    let legacy = render_help(&["export", "--help"])?;
    assert!(legacy.contains("--require-tshark"));
    Ok(())
}
