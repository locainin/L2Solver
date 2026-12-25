use super::*;

struct CarrierResultsFixture {
    case_path: PathBuf,
    node_id: u64,
    plan_path: PathBuf,
    result_directory: PathBuf,
}

fn write_durable_plan(
    path: &std::path::Path,
    widths: &[u8],
    phases: &[u8],
    max_candidates: usize,
) -> Result<(), Box<dyn Error>> {
    fs::write(
        path,
        serde_json::to_vec(&json!({
            "widths": widths,
            "phases": phases,
            "start_offsets": [0],
            "reset_modes": ["per_sample"],
            "sample_orders": ["input_order"],
            "remainder": "reject",
            "max_input_bytes": 1024,
            "max_work_bytes": 4096,
            "max_candidates": max_candidates,
            "minimum_printable_run_bytes": 4,
            "max_report_bytes": 1,
            "constraints": []
        }))?,
    )?;
    Ok(())
}

fn carrier_results_fixture(
    directory: &std::path::Path,
) -> Result<CarrierResultsFixture, Box<dyn Error>> {
    let payload = printable_bit_planes()?;
    let packet_fixture = save_case_with_packets(directory, &[&payload])?;
    let node_id = *packet_fixture
        .node_ids
        .first()
        .ok_or("packet fixture has no selected node")?;
    let plan_path = directory.join("durable-discovery-plan.json");
    write_durable_plan(&plan_path, &[8], &[0, 7], 2)?;
    let result_directory = directory.join("carrier-results");
    let plan_arg = path_arg(&plan_path)?;
    let case_arg = path_arg(&packet_fixture.case_path)?;
    let results_arg = path_arg(&result_directory)?;
    let node_arg = node_id.to_string();
    let discovered = run(
        &[
            "carrier-results",
            "discover",
            case_arg,
            "--node",
            &node_arg,
            "--view",
            "payload",
            "--plan",
            plan_arg,
            "--directory",
            results_arg,
            "--max-output-bytes",
            "1024",
            "--max-disk-bytes",
            "1048576",
            "--format",
            "json",
        ],
        b"",
    )?;
    assert!(
        discovered.status.success(),
        "{}",
        String::from_utf8_lossy(&discovered.stderr)
    );
    let summary: Value = serde_json::from_slice(&discovered.stdout)?;
    assert_eq!(summary.pointer("/candidate_count"), Some(&json!(2)));
    assert_eq!(summary.pointer("/printable_run_count"), Some(&json!(2)));
    Ok(CarrierResultsFixture {
        case_path: packet_fixture.case_path,
        node_id,
        plan_path,
        result_directory,
    })
}

#[test]
fn carrier_discover_defaults_text() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let payload = printable_bit_planes()?;
    let packet_fixture = save_case_with_packets(directory.path(), &[&payload])?;
    let node_id = *packet_fixture
        .node_ids
        .first()
        .ok_or("packet fixture has no selected node")?;
    let plan_path = directory.path().join("durable-discovery-plan.json");
    write_durable_plan(&plan_path, &[8], &[0, 7], 2)?;
    let result_directory = directory.path().join("carrier-results");

    let output = run(
        &[
            "carrier-results",
            "discover",
            path_arg(&packet_fixture.case_path)?,
            "--node",
            &node_id.to_string(),
            "--view",
            "payload",
            "--plan",
            path_arg(&plan_path)?,
            "--directory",
            path_arg(&result_directory)?,
            "--max-output-bytes",
            "1024",
            "--max-disk-bytes",
            "1048576",
        ],
        b"",
    )?;

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout)?;
    assert!(text.contains(&format!(
        "Created carrier results directory: {}",
        result_directory.display()
    )));
    assert!(text.contains("Candidates: 2; printable runs: 2; enumeration: complete"));
    assert!(result_directory.join("manifest.json").is_file());
    Ok(())
}

fn result_views(args: &[&str]) -> Result<(String, Value, String), Box<dyn Error>> {
    let read = |flags: &[&str]| -> Result<_, Box<dyn Error>> {
        let output = run(&[args, flags].concat(), b"")?;
        assert!(output.status.success(), "{args:?} {flags:?}: {output:?}");
        Ok(output.stdout)
    };
    // Omitting the format exercises the default text view for each page
    let text = String::from_utf8(read(&[])?)?;
    let json = serde_json::from_slice(&read(&["--format", "json"])?)?;
    let html = String::from_utf8(read(&["--format", "html"])?)?;
    assert!(html.starts_with("<!doctype html>"));
    assert!(html.contains("<pre>"));
    assert!(html.ends_with("</pre></body></html>\n"));
    Ok((text, json, html))
}

#[test]
fn carrier_results_publish_list_candidates() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let fixture = carrier_results_fixture(directory.path())?;
    let results_arg = path_arg(&fixture.result_directory)?;
    let (listing_text, listing, listed_html) =
        result_views(&["carrier-results", "list", results_arg, "--limit", "1"])?;
    assert!(listing_text.contains("candidate 0"));
    assert!(listing_text.contains("parameter combinations"));
    assert!(!listing_text.contains("SHA-256"));
    assert!(!listing_text.contains("SHA-256="));

    assert_eq!(listing.pointer("/page/rows/0/id"), Some(&json!(0)));
    assert_eq!(listing.pointer("/page/next_after"), Some(&json!(0)));
    assert!(listing.pointer("/summary/plan_sha256").is_some());
    assert!(listing.pointer("/summary/result_sha256").is_some());
    assert!(
        listing
            .pointer("/page/rows/0/discovery/output_sha256")
            .is_some()
    );

    assert!(listed_html.contains("<title>Carrier discovery candidates</title>"));
    assert!(listed_html.contains("candidate 0:"));
    assert!(listed_html.contains("use cursor 0 for the next page"));
    Ok(())
}

#[test]
fn carrier_results_sources_exact_mappings() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let fixture = carrier_results_fixture(directory.path())?;
    let results_arg = path_arg(&fixture.result_directory)?;
    assert_carrier_result_detail_formats(results_arg)?;
    assert_carrier_result_source_receipt(results_arg)?;
    assert_carrier_result_export(directory.path(), results_arg)?;
    Ok(())
}

fn assert_carrier_result_detail_formats(results_arg: &str) -> Result<(), Box<dyn Error>> {
    let (shown_text, detail, shown_html) = result_views(&[
        "carrier-results",
        "show",
        results_arg,
        "0",
        "--partition",
        "discovery",
    ])?;
    assert_eq!(detail.pointer("/runs/rows/0/text"), Some(&json!("EARLY")));

    assert!(shown_html.contains("candidate 0"));
    assert!(shown_html.contains("source-bit map"));
    assert!(!shown_html.contains("SHA-256"));

    assert!(shown_text.contains("candidate 0"));
    assert!(shown_text.contains("printable run"));

    Ok(())
}

fn assert_carrier_result_source_receipt(results_arg: &str) -> Result<(), Box<dyn Error>> {
    let (sources, source_report, sources_html) = result_views(&[
        "carrier-results",
        "sources",
        results_arg,
        "--after-sample-id",
        "0",
        "--limit",
        "1",
    ])?;
    assert!(sources.contains("source receipt"));
    assert!(sources.contains("partition=Discovery"));
    assert!(sources.contains("offset=54"));
    assert!(!sources.contains("SHA-256="));

    assert!(source_report.pointer("/page/rows/0/input_sha256").is_some());

    assert!(sources_html.contains("<title>Carrier discovery source mappings</title>"));
    assert!(sources_html.contains("<pre>source receipt sample "));

    Ok(())
}

fn assert_carrier_result_export(
    directory: &std::path::Path,
    results_arg: &str,
) -> Result<(), Box<dyn Error>> {
    let exported_path = directory.join("candidate.bin");
    let exported = run(
        &[
            "carrier-results",
            "export",
            results_arg,
            "1",
            "--partition",
            "discovery",
            "--output",
            path_arg(&exported_path)?,
        ],
        b"",
    )?;
    assert!(exported.status.success());
    assert_eq!(fs::read(exported_path)?, b"LATER");
    Ok(())
}

#[test]
fn carrier_results_identity_no_overwrite() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let fixture = carrier_results_fixture(directory.path())?;
    let case_arg = path_arg(&fixture.case_path)?;
    let results_arg = path_arg(&fixture.result_directory)?;
    let plan_arg = path_arg(&fixture.plan_path)?;
    let node_arg = fixture.node_id.to_string();
    let replayed = run(
        &[
            "carrier-results",
            "replay",
            case_arg,
            "--node",
            &node_arg,
            "--view",
            "payload",
            "--plan",
            plan_arg,
            "--directory",
            results_arg,
            "0",
        ],
        b"",
    )?;
    assert!(replayed.status.success());

    write_durable_plan(&fixture.plan_path, &[7], &[0], 1)?;
    let changed_plan = run(
        &[
            "carrier-results",
            "replay",
            case_arg,
            "--node",
            &node_arg,
            "--view",
            "payload",
            "--plan",
            plan_arg,
            "--directory",
            results_arg,
            "0",
        ],
        b"",
    )?;
    assert!(!changed_plan.status.success());
    assert_ne!(changed_plan.stderr, b"");

    let duplicate_destination = run(
        &[
            "carrier-results",
            "discover",
            case_arg,
            "--node",
            &node_arg,
            "--view",
            "payload",
            "--plan",
            plan_arg,
            "--directory",
            results_arg,
        ],
        b"",
    )?;
    assert!(!duplicate_destination.status.success());
    assert_ne!(duplicate_destination.stderr, b"");
    Ok(())
}
