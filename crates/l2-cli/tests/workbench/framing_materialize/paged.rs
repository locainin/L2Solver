use super::super::{PreparedInput, commit_recovery, prepare_recovery_with_basis};
use super::{FramingKind, FramingSelectionBasis, PAGE_BYTES, Seek, Write};
use crate::workbench::framing_materialize::service_tests::{add_discovery_report, tcp_run};
use std::error::Error;

#[test]
fn damaged_second_page_rolls_back_first_page_and_receipt() -> Result<(), Box<dyn Error>> {
    for truncated in [true, false] {
        let (mut case, run) = tcp_run(&vec![42; PAGE_BYTES + 1])?;
        let rule = FramingKind::FixedSize { bytes: 1 };
        let report_node = add_discovery_report(&mut case, &rule)?;
        let basis = FramingSelectionBasis::Discovered { report_node };
        let mut prepared =
            prepare_recovery_with_basis(&case, run, &rule, basis, Some(&std::env::temp_dir()))?;
        let PreparedInput::Paged(pages) = &mut prepared.selection else {
            return Err("dense discovery did not use disk-backed pages".into());
        };
        let file = pages
            .file
            .as_mut()
            .ok_or("missing scratch file for multiple pages")?;
        if truncated {
            file.set_len(u64::try_from(PAGE_BYTES)?)?;
        } else {
            file.seek(std::io::SeekFrom::End(-1))?;
            file.write_all(&[0])?;
            file.rewind()?;
        }
        let original = case.try_clone()?;
        let Err(error) = commit_recovery(&mut case, prepared) else {
            return Err("damaged page accepted".into());
        };
        if truncated {
            assert_eq!(
                error
                    .downcast_ref::<std::io::Error>()
                    .map(std::io::Error::kind),
                Some(std::io::ErrorKind::UnexpectedEof)
            );
        } else {
            assert!(error.to_string().contains("differs from its source"));
        }
        assert_eq!(case, original);
    }
    Ok(())
}

#[test]
fn partial_delimiter_and_contextual_plans_keep_individual_frames() -> Result<(), Box<dyn Error>> {
    let mut data = vec![42; PAGE_BYTES + 1];
    *data.last_mut().ok_or("empty data")? = 11;
    let (mut case, run) = tcp_run(&data)?;
    for (rule, allow_grouping) in [
        (FramingKind::Delimiter { byte: 42 }, true),
        (FramingKind::FixedSize { bytes: 1 }, false),
    ] {
        let report_node = add_discovery_report(&mut case, &rule)?;
        let basis = FramingSelectionBasis::Discovered { report_node };
        let prepared = prepare_recovery_with_basis(
            &case,
            run,
            &rule,
            basis,
            allow_grouping.then_some(std::env::temp_dir().as_path()),
        )?;
        assert!(matches!(prepared.selection, PreparedInput::Individual(_)));
        assert_eq!(prepared.required_nodes, data.len() + 1);
    }
    Ok(())
}

#[test]
fn published_pages_retain_the_final_range_and_input_digest() -> Result<(), Box<dyn Error>> {
    use l2_workbench::evidence::{
        PUBLISHED_EVIDENCE_ENCODING_VERSION, PublishedEvidenceLimits, decode_published_evidence,
        write_published_case,
    };
    use serde_json::{Value, json};
    let bytes = vec![73; PAGE_BYTES + 3];
    let (mut case, run) = tcp_run(&bytes)?;
    let rule = FramingKind::FixedSize { bytes: 1 };
    let report_node = add_discovery_report(&mut case, &rule)?;
    let basis = FramingSelectionBasis::Discovered { report_node };
    let dir = tempfile::tempdir()?;
    let prepared = prepare_recovery_with_basis(&case, run, &rule, basis, Some(dir.path()))?;
    let outcome = commit_recovery(&mut case, prepared)?;
    assert_eq!(dir.path().read_dir()?.count(), 0);
    dir.close()?;
    let mut encoded = Vec::new();
    write_published_case(&case, &json!({"kind":"test"}), 1, &mut encoded, None)?;
    let mut decoded = Vec::new();
    decode_published_evidence(
        PUBLISHED_EVIDENCE_ENCODING_VERSION,
        std::io::Cursor::new(encoded),
        &mut decoded,
        PublishedEvidenceLimits::new(1_000_000, 100_000),
    )?;
    let published: Value = serde_json::from_slice(&decoded)?;
    let nodes = published
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or("missing nodes")?;
    let receipt = nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(outcome.receipt_node))
        .ok_or("missing receipt")?;
    assert_eq!(
        receipt.pointer("/details/input_sha256"),
        Some(&json!(l2_workbench::sha256(&bytes)))
    );
    let last = nodes
        .iter()
        .rev()
        .find(|n| n.get("kind").and_then(Value::as_str) == Some("framing_evidence_page"))
        .ok_or("missing page")?;
    assert_eq!(
        last.pointer("/details/first_frame"),
        Some(&json!(PAGE_BYTES))
    );
    assert_eq!(last.pointer("/details/frame_count"), Some(&json!(3)));
    assert_eq!(
        last.pointer("/details/sha256"),
        Some(&json!(l2_workbench::sha256(&[73; 3])))
    );
    Ok(())
}

#[test]
fn projected_link_demand_cannot_starve_a_partition_that_still_fits() -> Result<(), Box<dyn Error>> {
    use l2_workbench::evidence::{MAX_EDGES, MAX_NODE_RANGES};
    use serde_json::json;
    let (mut case, run) = tcp_run(&vec![42; PAGE_BYTES])?;
    let rule = FramingKind::FixedSize { bytes: 2 };
    let report_node = add_discovery_report(&mut case, &rule)?;
    let basis = FramingSelectionBasis::Discovered { report_node };
    // Source mappings can outnumber future discovery jobs, particularly in cohorts
    let range = case
        .node(run)
        .and_then(|node| node.ranges.first())
        .ok_or("missing mapping")?
        .clone();
    for _ in 0..(MAX_EDGES / 2).div_ceil(MAX_NODE_RANGES) {
        case.add_node(
            "mapped_source",
            None,
            vec![range.clone(); MAX_NODE_RANGES],
            json!({}),
        )?;
    }
    let prepared =
        prepare_recovery_with_basis(&case, run, &rule, basis, Some(&std::env::temp_dir()))?;
    let result = commit_recovery(&mut case, prepared)?;
    assert_eq!(result.frame_nodes.len(), 1);
    case.validate()?;
    Ok(())
}

#[test]
fn paged_case_preserves_one_record_seed_after_the_eager_limit() -> Result<(), Box<dyn Error>> {
    use l2_workbench::evidence::MAX_NODES;
    let (mut case, run) = tcp_run(&vec![42; PAGE_BYTES])?;
    case.enable_paged_relationships();
    let rule = FramingKind::FixedSize { bytes: 2 };
    let report_node = add_discovery_report(&mut case, &rule)?;
    let basis = FramingSelectionBasis::Discovered { report_node };
    while case.nodes().len() < MAX_NODES {
        case.add_node(
            "unrelated_evidence",
            None,
            Vec::new(),
            serde_json::json!({}),
        )?;
    }
    // The eager allocation is exhausted. The paged graph still has space
    // for a mapped record seed and the original ordered suffix
    assert_eq!(super::individual_capacity(&case, 0), 0);
    let prepared =
        prepare_recovery_with_basis(&case, run, &rule, basis, Some(&std::env::temp_dir()))?;
    assert_eq!(prepared.deferred_partition(), Some((2, PAGE_BYTES / 2 - 1)));
    let result = commit_recovery(&mut case, prepared)?;
    assert_eq!(result.frame_nodes.len(), 1);
    case.validate()?;
    Ok(())
}

#[test]
fn cohorts_cannot_each_claim_the_whole_graph() -> Result<(), Box<dyn Error>> {
    let (case, _) = tcp_run(&[1, 2, 3, 4])?;
    let rules = [FramingKind::FixedSize { bytes: 2 }];
    let lengths = std::iter::once(32_000);
    let share = super::super::PreparedFraming::cohort_limit(&case, &lengths, &rules, 4, 0)
        .ok_or("four simultaneous cohorts reserved the same available graph")?;
    assert!(share > 0 && share * 4 <= super::individual_capacity(&case, 0) / 2);
    Ok(())
}

#[test]
fn small_runs_keep_every_learning_input_when_transforms_are_enabled() -> Result<(), Box<dyn Error>>
{
    use l2_workbench::recovery::proposals::TRANSFORM_PROPOSAL_OPERATION_COUNT;
    let (case, _) = tcp_run(&[1, 2])?;
    let lengths = std::iter::repeat_n(134, 100);
    let rules = [
        FramingKind::FixedSize { bytes: 2 },
        FramingKind::FixedSize { bytes: 67 },
    ];
    assert_eq!(
        super::super::PreparedFraming::cohort_limit(
            &case,
            &lengths,
            &rules,
            1,
            TRANSFORM_PROPOSAL_OPERATION_COUNT
        ),
        None
    );
    Ok(())
}

#[test]
fn competing_short_directions_keep_their_record_learning_frames() -> Result<(), Box<dyn Error>> {
    use l2_workbench::recovery::proposals::TRANSFORM_PROPOSAL_OPERATION_COUNT;
    let (mut case, _) = tcp_run(&[1, 2])?;
    case.enable_paged_relationships();
    // Each direction has a separate discovery report. Across all of them
    // the three partitions use fewer than half the available graph slots
    let rules = [1, 2, 67].map(|bytes| FramingKind::FixedSize { bytes });
    let share = super::super::PreparedFraming::cohort_limit(
        &case,
        &std::iter::once(134),
        &rules,
        100,
        TRANSFORM_PROPOSAL_OPERATION_COUNT,
    );
    assert_eq!(share, None);
    Ok(())
}

#[test]
fn multi_page_prefix_accounts_for_transform_children() -> Result<(), Box<dyn Error>> {
    use l2_workbench::{
        evidence::MAX_NODES, recovery::proposals::TRANSFORM_PROPOSAL_OPERATION_COUNT,
    };
    let (mut case, _) = tcp_run(&[1, 2])?;
    case.enable_paged_relationships();
    let lengths = std::iter::once(2 * PAGE_BYTES);
    let rules = [FramingKind::FixedSize { bytes: 8 }];
    let cohorts = 8;
    let limit = |operations| {
        super::super::PreparedFraming::cohort_limit(&case, &lengths, &rules, cohorts, operations)
    };
    assert_eq!(limit(0), None);
    let operations = TRANSFORM_PROPOSAL_OPERATION_COUNT;
    let share = limit(operations).ok_or("eager transform receipts exhaust the graph")?;
    assert!(share > 0);
    // Each selected frame and proposal report can yield a receipt and an
    // output for every operation before the first indexed page runs
    assert!(cohorts * share * (2 + 2 * operations) <= MAX_NODES - case.nodes().len());
    Ok(())
}

#[test]
fn delimiter_paging_rejects_late_changes_or_oversized_tails() -> Result<(), Box<dyn Error>> {
    let rule = FramingKind::Delimiter { byte: b'\n' };
    for (suffix, expected) in [
        (b"z\n".as_slice(), 4099),
        (b"abc", 4099),
        (b"a\nbb\n", 4100),
    ] {
        let mut bytes = b"aa\n".repeat(4097);
        bytes.extend_from_slice(suffix);
        let (mut case, input) = tcp_run(&bytes)?;
        let report_node = add_discovery_report(&mut case, &rule)?;
        let basis = FramingSelectionBasis::Discovered { report_node };
        let prepared =
            prepare_recovery_with_basis(&case, input, &rule, basis, Some(&std::env::temp_dir()))?;
        assert!(matches!(prepared.selection, PreparedInput::Individual(_)));
        assert_eq!(prepared.required_nodes, expected);
    }
    Ok(())
}

#[test]
fn short_byte_runs_share_the_indexed_budget() -> Result<(), Box<dyn Error>> {
    use serde_json::json;
    let bytes = (0_u8..200).collect::<Vec<_>>();
    let (mut case, input) = tcp_run(&bytes)?;
    case.enable_paged_relationships();
    let rules = [
        FramingKind::FixedSize { bytes: 1 },
        FramingKind::FixedSize { bytes: 2 },
    ];
    // Each competing cohort can afford 255 individual nodes, not 300
    let share = super::super::PreparedFraming::cohort_limit(
        &case,
        &std::iter::once(bytes.len()),
        &rules,
        256,
        0,
    )
    .ok_or("short one-byte runs consumed the entire graph")?;
    let rule = rules.first().ok_or("missing rule")?;
    let report = add_discovery_report(&mut case, rule)?;
    let blob = case.node(report).ok_or("missing report")?.blob.clone();
    let report_node = case.add_node(
        "recovery_framing_discovery_report",
        blob.as_deref(),
        Vec::new(),
        json!({"report_schema_version":1, "fixed_frame_share":share}),
    )?;
    let basis = FramingSelectionBasis::Discovered { report_node };
    let prepared =
        prepare_recovery_with_basis(&case, input, rule, basis, Some(&std::env::temp_dir()))?;
    assert_eq!(prepared.deferred_partition(), Some((1, bytes.len())));
    let outcome = commit_recovery(&mut case, prepared)?;
    assert_eq!(outcome.frame_nodes, Vec::<u64>::new());
    let receipt = case.node(outcome.receipt_node).ok_or("receipt")?;
    assert_eq!(
        receipt.details.get("input_sha256"),
        Some(&json!(l2_workbench::sha256(&bytes)))
    );
    assert_eq!(
        receipt.details.get("individually_materialized"),
        Some(&json!(0))
    );
    case.validate()?;
    Ok(())
}

#[test]
fn independent_short_runs_reserve_space_for_followup_tasks() -> Result<(), Box<dyn Error>> {
    use l2_workbench::recovery::proposals::TRANSFORM_PROPOSAL_OPERATION_COUNT;
    let (mut case, _) = tcp_run(&[1, 2])?;
    case.enable_paged_relationships();
    let rule = [FramingKind::FixedSize { bytes: 1 }];
    // Each report sees a single short TCP direction. Combined, they would
    // otherwise occupy 52,000 nodes before other hypotheses and their outputs
    let limit = |cohorts| {
        super::super::PreparedFraming::cohort_limit(
            &case,
            &std::iter::once(200),
            &rule,
            cohorts,
            TRANSFORM_PROPOSAL_OPERATION_COUNT,
        )
    };
    assert_eq!(limit(1), None);
    let share = limit(260).ok_or("short directions monopolized the shared graph")?;
    assert!(share * 260 <= super::individual_capacity(&case, 0) / 2);
    Ok(())
}

#[test]
fn decoded_pages_keep_logical_offsets_and_verified_receipts() -> Result<(), Box<dyn Error>> {
    use serde_json::json;
    let data = [vec![0x81; PAGE_BYTES * 2], vec![0x99, 0xaa, 0xbb]].concat();
    let (mut case, input, forged) = decoded_inputs(&data)?;
    for width in [1, 2] {
        let rule = FramingKind::FixedSize { bytes: width };
        let report = add_discovery_report(&mut case, &rule)?;
        let blob = case.node(report).ok_or("report")?.blob.clone();
        let report_node = case.add_node(
            "recovery_framing_discovery_report",
            blob.as_deref(),
            Vec::new(),
            json!({"report_schema_version":1, "fixed_frame_share":2}),
        )?;
        let basis = FramingSelectionBasis::Discovered { report_node };
        let temp = std::env::temp_dir();
        assert!(prepare_recovery_with_basis(&case, forged, &rule, basis, Some(&temp)).is_err());
        let prepared = prepare_recovery_with_basis(&case, input, &rule, basis, Some(&temp))?;
        let prefix = if width == 1 { 0 } else { 2 };
        let count = data.len() / width;
        assert_eq!(prepared.deferred_partition(), Some((width, count - prefix)));
        assert!(prepared.required_nodes <= 7);
        let outcome = commit_recovery(&mut case, prepared)?;
        assert_eq!(outcome.frame_nodes.len(), prefix);
        let body = case
            .node(outcome.receipt_node)
            .and_then(|n| n.blob.as_deref())
            .and_then(|id| case.blob(id))
            .ok_or("missing receipt bytes")?;
        let body: serde_json::Value = serde_json::from_slice(&body.bytes)?;
        assert_eq!(body.get("input_kind"), Some(&json!("decoding_output")));
        if width == 2 {
            let promoted = super::retain_selected(
                &mut case,
                input,
                outcome.receipt_node,
                width,
                &[count - 1],
            )?;
            let last = promoted
                .first()
                .and_then(|&id| case.node(id))
                .ok_or("missing promoted frame")?;
            assert_eq!(last.details.get("frame_index"), Some(&json!(count - 1)));
            assert_eq!(
                last.details.get("stream_start"),
                Some(&json!(PAGE_BYTES * 2))
            );
            assert_eq!(
                last.blob
                    .as_deref()
                    .and_then(|id| case.blob(id))
                    .ok_or("missing frame bytes")?
                    .bytes,
                [0x99, 0xaa]
            );
            assert!(outcome.tail_node.is_some());
        }
    }
    for node in case.nodes().iter().filter(|node| {
        node.kind.starts_with("custom_protocol_") || node.kind == "framing_evidence_page"
    }) {
        assert_eq!(node.ranges, &[]);
        assert_eq!(node.details.get("input_node"), Some(&json!(input)));
    }
    case.validate()?;
    Ok(())
}

fn decoded_inputs(data: &[u8]) -> Result<(super::Case, u64, u64), Box<dyn Error>> {
    use serde_json::json;
    let raw = b"compressed";
    let (mut case, source) = tcp_run(raw)?;
    let recipe = json!({
        "input_length":raw.len(),"input_sha256":l2_workbench::sha256(raw),
        "output_length":data.len(),"output_sha256":l2_workbench::sha256(data)
    });
    let receipt = case.add_bytes_node(
        "decoding_receipt",
        &serde_json::to_vec(&recipe)?,
        Vec::new(),
        json!({"operation_completed":true,"constraints_satisfied":true}),
    )?;
    let origin = json!({"source_input_node":source,"shared_transform_receipt":receipt});
    let input = case.add_bytes_node("decoding_output", data, Vec::new(), origin.clone())?;
    let forged = case.add_bytes_node(
        "decoding_output",
        &vec![0x21; data.len()],
        Vec::new(),
        origin,
    )?;
    Ok((case, input, forged))
}

#[test]
fn decoded_single_page_needs_no_scratch_file() -> Result<(), Box<dyn Error>> {
    use serde_json::json;
    let data = b"abcde";
    let (mut case, input, forged) = decoded_inputs(data)?;
    let rule = FramingKind::FixedSize { bytes: 2 };
    let report = add_discovery_report(&mut case, &rule)?;
    let blob = case.node(report).ok_or("report")?.blob.clone();
    let report_node = case.add_node(
        "recovery_framing_discovery_report",
        blob.as_deref(),
        Vec::new(),
        json!({"fixed_frame_share":1}),
    )?;
    let basis = FramingSelectionBasis::Discovered { report_node };
    let directory = tempfile::tempdir()?;
    let missing = directory.path().join("does-not-exist");
    assert!(prepare_recovery_with_basis(&case, forged, &rule, basis, Some(&missing)).is_err());
    let prepared = prepare_recovery_with_basis(&case, input, &rule, basis, Some(&missing))?;
    assert_eq!(prepared.deferred_partition(), Some((2, 1)));
    let outcome = commit_recovery(&mut case, prepared)?;
    assert_eq!(outcome.frame_nodes.len(), 1);
    let page = case
        .nodes()
        .iter()
        .find(|node| node.kind == "framing_evidence_page")
        .ok_or("missing page")?;
    assert_eq!(
        page.details.get("sha256"),
        Some(&json!(l2_workbench::sha256(b"abcd")))
    );
    let tail = outcome
        .tail_node
        .and_then(|id| case.node(id))
        .and_then(|node| node.blob.as_deref())
        .and_then(|id| case.blob(id))
        .ok_or("missing tail")?;
    assert_eq!(tail.bytes, b"e");
    assert!(!missing.exists());
    Ok(())
}
