use super::support::{path_arg, run, save_case, stored_zip, stored_zip_entries};
use crc32fast::hash as crc32;
use l2_workbench::evidence::{Case, EvidenceStatus, Node};
use serde_json::{Value, json};
use std::{collections::HashMap, error::Error, fs, process::Output};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn expand_raw(bytes: &[u8], extra_args: &[&str]) -> TestResult<(u64, Output)> {
    let mut case = Case::new();
    let input = case.add_bytes_node("candidate_object", bytes, Vec::new(), json!({}))?;
    let input_arg = input.to_string();
    let mut args = vec!["expand", "-", "--node", &input_arg];
    args.extend_from_slice(extra_args);
    Ok((input, run(&args, &case.to_json()?)?))
}

fn expand_ok(bytes: &[u8], extra_args: &[&str]) -> TestResult<(u64, Case)> {
    let (input, output) = expand_raw(bytes, extra_args)?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok((input, Case::from_json(&output.stdout)?))
}

fn expand_code(bytes: &[u8], extra_args: &[&str], code: i32) -> TestResult<(u64, Case)> {
    let (input, output) = expand_raw(bytes, extra_args)?;
    assert_eq!(output.status.code(), Some(code));
    Ok((input, Case::from_json(&output.stdout)?))
}

fn parsed_edge_reason<'a>(case: &'a Case, input: u64, kind: &str) -> TestResult<&'a str> {
    let structure = find_node(case, kind)?;
    Ok(case
        .edges()
        .iter()
        .find(|e| e.from == input && e.to == structure.id && e.relation == "parsed_as")
        .ok_or("structure parsed_as edge is missing")?
        .reason
        .as_str())
}

fn has_omission(case: &Case, kind: &str, key: &str, expected: &Value) -> bool {
    case.nodes()
        .iter()
        .any(|n| n.kind == kind && n.details.get(key) == Some(expected))
}

#[test]
fn expand_recovers_trailer_der_values() -> TestResult {
    let der = [
        0x30, 0x09, 0x06, 0x02, 0x2a, 0x03, 0x04, 0x03, b'a', b'b', b'c',
    ];
    let mut nested_png = png(&[]);
    nested_png.extend_from_slice(&der);
    let outer_png = png(&[(*b"thMb", nested_png.as_slice())]);
    let archive = stored_zip(b"media/sample.png", &outer_png)?;
    let (input, result) = expand_ok(&archive, &[])?;

    let member = find_node(&result, "archive_member")?;
    assert_eq!(
        member.details.get("raw_name_hex"),
        Some(&json!("6d656469612f73616d706c652e706e67"))
    );
    assert_eq!(
        result
            .nodes()
            .iter()
            .filter(|n| n.kind == "png_structure")
            .count(),
        2
    );
    let embedded_png = result
        .nodes()
        .iter()
        .find(|n| {
            n.kind == "png_structure"
                && n.details.get("bytes_after_iend") == Some(&json!(der.len()))
        })
        .ok_or("missing embedded PNG structure")?;
    assert_eq!(blob_bytes(&result, embedded_png)?, png(&[]));
    assert_eq!(
        embedded_png.details.get("iend_end_offset"),
        Some(&json!(blob_bytes(&result, embedded_png)?.len()))
    );
    assert_eq!(
        blob_bytes(&result, find_node(&result, "png_trailing_data")?)?,
        der
    );
    assert!(
        result
            .nodes()
            .iter()
            .any(|n| n.kind == "der_value" && n.details.get("oid") == Some(&json!("1.2.3")))
    );
    let octets = result
        .nodes()
        .iter()
        .find(|n| n.kind == "der_value" && n.details.get("tag_number") == Some(&json!(4)))
        .ok_or("missing DER octet string")?;
    assert_eq!(blob_bytes(&result, octets)?, b"abc");
    assert_contains_member_edge(&result, input, member.id);
    Ok(())
}

#[test]
fn expand_scopes_png_evidence_performed() -> TestResult {
    // A structural scan deliberately accepts this signature-to-IEND envelope without image data
    let (input, result) = expand_ok(&png(&[]), &[])?;
    let reason = parsed_edge_reason(&result, input, "png_structure")?;
    assert_eq!(
        reason,
        "The retained bytes have the PNG signature, checked chunk boundaries and type-code bits, matching chunk CRCs, one leading 13-byte IHDR, and an empty IEND; image-data validity was not tested"
    );
    assert!(!reason.contains("valid PNG"));
    assert!(!reason.contains("valid chunk sequence"));
    Ok(())
}

#[test]
fn expand_not_real_canonical_der() -> TestResult {
    let (_, result) = expand_ok(&[0x09, 0x01, 0xff], &[])?;
    assert!(result.nodes().iter().all(|n| n.kind != "der_structure"));
    Ok(())
}

#[test]
fn expand_depth_malformed_anchored_formats() -> TestResult {
    let inner = stored_zip(b"payload.bin", b"payload")?;
    let outer = stored_zip(b"nested.zip", &inner)?;
    let (_, result) = expand_code(&outer, &["--max-depth", "0"], 3)?;
    assert!(!result.collection_complete());
    assert!(has_omission(
        &result,
        "artifact_expansion_omission",
        "reason",
        &json!("depth_limit")
    ));

    let (_, rejected) = expand_raw(b"\x89PNG\r\n\x1a\ntruncated", &[])?;
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("PNG"));
    Ok(())
}

#[test]
fn nested_zip_budget_completes() -> TestResult {
    let payload = b"ordinary nested member";
    let outer = stored_zip(b"nested.zip", &stored_zip(b"payload.bin", payload)?)?;
    let (_, expanded) = expand_ok(&outer, &[])?;
    assert!(expanded.collection_complete());
    let member = find_byte_node(&expanded, "archive_member", payload)
        .ok_or("nested ZIP member bytes are missing")?;
    assert_eq!(blob_bytes(&expanded, member)?, payload);
    Ok(())
}

struct NestedArchiveFixture {
    name: Vec<u8>,
    payload_name: Vec<u8>,
    payload: Vec<u8>,
    archive: Vec<u8>,
}

#[test]
fn nested_outputs_keep_order_and_provenance() -> TestResult {
    let fixtures: Vec<_> = (0..48_usize)
        .map(|i| {
            let name = format!("nested-{i:02}.zip").into_bytes();
            let payload_name = format!("payload-{i:02}.bin").into_bytes();
            let payload = format!("nested payload {i:02}").into_bytes();
            let archive = stored_zip(&payload_name, &payload)?;
            Ok(NestedArchiveFixture {
                name,
                payload_name,
                payload,
                archive,
            })
        })
        .collect::<TestResult<_>>()?;
    let entries: Vec<_> = fixtures
        .iter()
        .map(|f| (f.name.as_slice(), f.archive.as_slice()))
        .collect();
    let (root, expanded) = expand_ok(&stored_zip_entries(&entries)?, &[])?;
    assert!(expanded.collection_complete());
    assert_nested_outputs(&expanded, root, &fixtures)
}

#[track_caller]
fn assert_nested_outputs(
    expanded: &Case,
    root: u64,
    fixtures: &[NestedArchiveFixture],
) -> TestResult {
    let root_json = json!(root);
    let outer_members: Vec<_> = expanded
        .nodes()
        .iter()
        .filter(|n| n.kind == "archive_member" && n.details.get("archive_node") == Some(&root_json))
        .collect();
    let structures: HashMap<_, _> = expanded
        .nodes()
        .iter()
        .filter(|n| n.kind == "archive_structure")
        .filter_map(|n| Some((n.details.get("input_node")?.as_u64()?, n)))
        .collect();
    let leaves: HashMap<_, _> = expanded
        .nodes()
        .iter()
        .filter(|n| n.kind == "archive_member" && n.details.get("archive_node") != Some(&root_json))
        .filter_map(|n| Some((n.details.get("archive_node")?.as_u64()?, n)))
        .collect();
    let edges: HashMap<_, _> = expanded
        .edges()
        .iter()
        .map(|e| ((e.from, e.to, e.relation.as_str()), e.status))
        .collect();
    assert_eq!(outer_members.len(), fixtures.len());
    assert_eq!(structures.len(), fixtures.len() + 1);
    assert_eq!(leaves.len(), fixtures.len());

    for (member, f) in outer_members.iter().zip(fixtures) {
        assert_eq!(
            member.details.get("utf8_name"),
            Some(&json!(String::from_utf8_lossy(&f.name)))
        );
        assert_eq!(blob_bytes(expanded, member)?, f.archive);
        assert_eq!(
            edges.get(&(root, member.id, "contains_member")),
            Some(&EvidenceStatus::Observed)
        );
        let nested_struct = structures
            .get(&member.id)
            .ok_or("missing nested structure")?;
        assert_eq!(
            edges.get(&(member.id, nested_struct.id, "parsed_as")),
            Some(&EvidenceStatus::Observed)
        );
        let leaf = leaves.get(&member.id).ok_or("missing nested member")?;
        assert_eq!(
            leaf.details.get("utf8_name"),
            Some(&json!(String::from_utf8_lossy(&f.payload_name)))
        );
        assert_eq!(blob_bytes(expanded, leaf)?, f.payload);
        assert_eq!(
            edges.get(&(member.id, leaf.id, "contains_member")),
            Some(&EvidenceStatus::Observed)
        );
    }
    Ok(())
}

#[test]
fn duplicate_paths_keep_provenance() -> TestResult {
    let payload = b"identical nested member bytes";
    let left_zip = stored_zip(b"left/leaf.txt", payload)?;
    let right_zip = stored_zip(b"right/leaf.txt", payload)?;
    let outer = stored_zip_entries(&[(b"left.zip", &left_zip), (b"right.zip", &right_zip)])?;
    let (root, expanded) = expand_ok(&outer, &[])?;
    assert!(expanded.collection_complete());

    let left = archive_member_named(&expanded, "left.zip")?;
    let right = archive_member_named(&expanded, "right.zip")?;
    assert_ne!(left.id, right.id);
    for (node, bytes) in [(left, &left_zip), (right, &right_zip)] {
        assert_eq!(blob_bytes(&expanded, node)?, bytes.as_slice());
        assert_contains_member_edge(&expanded, root, node.id);
    }
    let leaf_ids = assert_nested_duplicate_paths(&expanded, [left.id, right.id], payload)?;
    assert_exported_duplicate_payload(
        &expanded,
        payload,
        &leaf_ids,
        &["left/leaf.txt", "right/leaf.txt"],
    )
}

fn archive_member_named<'a>(case: &'a Case, name: &str) -> TestResult<&'a Node> {
    let mut matching = case.nodes().iter().filter(|n| {
        n.kind == "archive_member"
            && n.details.get("utf8_name").and_then(Value::as_str) == Some(name)
    });
    let member = matching.next().ok_or("nested archive member is missing")?;
    assert!(matching.next().is_none());
    Ok(member)
}

fn assert_nested_duplicate_paths(
    case: &Case,
    parents: [u64; 2],
    payload: &[u8],
) -> TestResult<Vec<u64>> {
    let blob_id = format!("sha256:{}", l2_workbench::sha256(payload));
    let leaves: Vec<_> = case
        .nodes()
        .iter()
        .filter(|n| n.kind == "archive_member" && n.blob.as_deref() == Some(blob_id.as_str()))
        .collect();
    assert_eq!(leaves.len(), 2);

    let mut ids = Vec::new();
    let mut paths = Vec::new();
    for leaf in leaves {
        let parent = leaf
            .details
            .get("archive_node")
            .and_then(Value::as_u64)
            .ok_or("nested leaf archive parent is missing")?;
        assert!(parents.contains(&parent));
        assert_eq!(blob_bytes(case, leaf)?, payload);
        assert_contains_member_edge(case, parent, leaf.id);
        paths.push(
            leaf.details
                .get("utf8_name")
                .and_then(Value::as_str)
                .ok_or("nested leaf archive path is missing")?,
        );
        ids.push(leaf.id);
    }
    paths.sort_unstable();
    assert_eq!(paths, ["left/leaf.txt", "right/leaf.txt"]);
    ids.sort_unstable();
    Ok(ids)
}

fn assert_contains_member_edge(case: &Case, parent: u64, member: u64) {
    assert!(
        case.edges()
            .iter()
            .any(|e| e.from == parent && e.to == member && e.relation == "contains_member")
    );
}

fn assert_exported_duplicate_payload(
    expanded: &Case,
    payload: &[u8],
    expected_leaf_ids: &[u64],
    expected_leaf_paths: &[&str],
) -> TestResult {
    let temp = tempfile::tempdir()?;
    let case_path = save_case(temp.path(), "expanded.json", expanded)?;
    let dest = temp.path().join("artifacts");
    let export = run(
        &[
            "extract-all",
            path_arg(&case_path)?,
            "--directory",
            path_arg(&dest)?,
        ],
        &[],
    )?;
    assert!(
        export.status.success(),
        "{}",
        String::from_utf8_lossy(&export.stderr)
    );

    let mut payload_file = None;
    for entry in fs::read_dir(&dest)? {
        let path = entry?.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("artifact-"))
            && fs::read(&path)? == payload
        {
            assert!(payload_file.replace(path).is_none());
        }
    }
    let payload_file = payload_file.ok_or("shared payload artifact file is missing")?;
    assert_eq!(fs::read(&payload_file)?, payload);

    let manifest: Value = serde_json::from_slice(&fs::read(dest.join("manifest.json"))?)?;
    let artifact = manifest
        .get("artifacts")
        .and_then(Value::as_array)
        .ok_or("artifact manifest entries are missing")?
        .iter()
        .find(|a| {
            a.get("nodes")
                .and_then(Value::as_array)
                .is_some_and(|nodes| {
                    let mut ids: Vec<_> = nodes
                        .iter()
                        .filter_map(|n| n.get("id").and_then(Value::as_u64))
                        .collect();
                    ids.sort_unstable();
                    ids == expected_leaf_ids
                })
        })
        .ok_or("shared payload artifact is missing from the manifest")?;
    assert_eq!(
        artifact.get("file").and_then(Value::as_str),
        payload_file.file_name().and_then(|n| n.to_str())
    );
    assert_eq!(artifact.get("byte_length"), Some(&json!(payload.len())));
    let provenance = artifact
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or("shared payload provenance is missing")?;
    assert_eq!(provenance.len(), 2);
    let mut paths: Vec<_> = provenance
        .iter()
        .filter_map(|n| n.get("archive_path").and_then(Value::as_str))
        .collect();
    paths.sort_unstable();
    assert_eq!(paths, expected_leaf_paths);
    Ok(())
}

#[test]
fn duplicate_content_consumes_budget() -> TestResult {
    let payload = b"same bytes from both nested archives";
    let first = stored_zip(b"first.bin", payload)?;
    let second = stored_zip(b"other.bin", payload)?;
    let root = stored_zip_entries(&[(b"first.zip", &first), (b"other.zip", &second)])?;
    let budget = first
        .len()
        .checked_add(second.len())
        .and_then(|t| t.checked_add(payload.len()))
        .ok_or("ZIP work budget overflowed")?;
    let budget_arg = budget.to_string();
    let (_, expanded) = expand_code(&root, &["--max-zip-work-bytes", &budget_arg], 3)?;
    assert!(!expanded.collection_complete());

    let mut retained = 0;
    for node in expanded
        .nodes()
        .iter()
        .filter(|n| n.kind == "archive_member")
    {
        if blob_bytes(&expanded, node)? == payload {
            retained += 1;
        }
    }
    assert_eq!(retained, 1);
    let omissions: Vec<_> = expanded
        .nodes()
        .iter()
        .filter(|n| n.kind == "archive_member_omission")
        .collect();
    assert_eq!(omissions.len(), 1);
    assert_eq!(
        omissions
            .first()
            .ok_or("missing omission")?
            .details
            .get("zip_reason"),
        Some(&json!("operation_expanded_byte_limit"))
    );
    assert!(expanded.limitations().iter().any(|l| {
        l.contains(&format!(
            "operation-wide ZIP work limit of {budget} declared byte(s)"
        ))
    }));
    Ok(())
}

#[test]
fn zip_budget_exact_boundary() -> TestResult {
    let payload = b"boundary";
    let inner = stored_zip(b"payload.bin", payload)?;
    let outer = stored_zip(b"nested.zip", &inner)?;
    let exact = inner
        .len()
        .checked_add(payload.len())
        .ok_or("ZIP work budget overflowed")?;

    let (_, ok_case) = expand_ok(&outer, &["--max-zip-work-bytes", &exact.to_string()])?;
    assert!(ok_case.collection_complete());
    let member = find_byte_node(&ok_case, "archive_member", payload)
        .ok_or("exact-boundary ZIP member is missing")?;
    assert_eq!(blob_bytes(&ok_case, member)?, payload);

    let (_, below) = expand_code(
        &outer,
        &["--max-zip-work-bytes", &(exact - 1).to_string()],
        3,
    )?;
    assert!(!below.collection_complete());
    assert!(has_omission(
        &below,
        "archive_member_omission",
        "zip_reason",
        &json!("operation_expanded_byte_limit")
    ));
    Ok(())
}

#[test]
fn expand_incomplete_object_budgets_exhausted() -> TestResult {
    for (bytes, reason) in [
        (png(&[]), "png_chunk_limit"),
        (vec![0x30, 0x03, 0x04, 0x01, b'A'], "der_node_limit"),
    ] {
        let (_, result) = expand_code(&bytes, &["--max-objects", "1"], 3)?;
        assert!(!result.collection_complete());
        assert!(has_omission(
            &result,
            "artifact_expansion_omission",
            "reason",
            &json!(reason)
        ));
    }
    Ok(())
}

#[test]
fn expand_counts_budget_prioritizes_structure() -> TestResult {
    let archive = stored_zip(b"payload.bin", b"payload")?;
    let (input, result) = expand_code(&archive, &["--max-objects", "1"], 3)?;
    assert_eq!(result.nodes().len(), 2);
    assert!(result.nodes().iter().any(|n| n.kind == "archive_structure"));
    assert!(!result.nodes().iter().any(|n| {
        n.kind == "file_signature_match"
            && n.details.get("input_node").and_then(Value::as_u64) == Some(input)
    }));
    assert!(
        result
            .limitations()
            .iter()
            .any(|l| l.contains("signature observations were omitted"))
    );
    Ok(())
}

#[test]
fn expand_recovers_arbitrary_prepended_bytes() -> TestResult {
    let archive = stored_zip(b"member.dat", b"member bytes")?;
    // The prefix intentionally has no file signature so dispatch cannot depend on its format
    let mut prefixed = vec![0xa5; 17];
    prefixed.extend_from_slice(&archive);
    let (_, result) = expand_ok(&prefixed, &[])?;
    let member = find_node(&result, "archive_member")?;
    assert_eq!(blob_bytes(&result, member)?, b"member bytes");
    assert_eq!(member.details.get("utf8_name"), Some(&json!("member.dat")));
    Ok(())
}

#[test]
fn expand_corrupt_and_bad_descriptor_members_report_incomplete_evidence() -> TestResult {
    let name = b"corrupt.bin";
    let mut corrupt = stored_zip(name, b"payload")?;
    let data_offset = 30_usize
        .checked_add(name.len())
        .ok_or("ZIP member data offset overflowed")?;
    *corrupt
        .get_mut(data_offset)
        .ok_or("ZIP member data missing")? ^= 1;
    let (input, result) = expand_code(&corrupt, &[], 3)?;
    assert!(!result.collection_complete());
    let omissions: Vec<_> = result
        .nodes()
        .iter()
        .filter(|n| n.kind == "archive_member_omission")
        .collect();
    assert_eq!(omissions.len(), 1);
    let omission = omissions.first().ok_or("member omission missing")?;
    assert_eq!(
        omission.details.pointer("/entry/entry_index"),
        Some(&json!(0))
    );
    assert_eq!(
        omission.details.get("zip_reason"),
        Some(&json!({"entry_data_failure": {"index": 0, "failure": "crc_mismatch"}}))
    );
    let aggregates: Vec<_> = result
        .nodes()
        .iter()
        .filter(|n| n.kind == "zip_aggregate_omission")
        .collect();
    assert_eq!(aggregates.len(), 1);
    let agg = aggregates.first().ok_or("aggregate omission missing")?;
    assert_eq!(agg.details.get("omitted_entry_count"), Some(&json!(1)));
    assert_eq!(
        agg.details.pointer("/omission_counts/member_data_failure"),
        Some(&json!(1))
    );
    let reason = parsed_edge_reason(&result, input, "archive_structure")?;
    assert!(reason.contains(
        "0 member(s) passed local-header, descriptor when present, size, boundary, and CRC checks"
    ));
    assert!(reason.contains("1 failed or could not complete per-member checks"));
    assert!(!reason.contains("all 1 member(s) passed"));

    let bad_desc = stored_zip_with_bad_descriptor(b"descriptor.bin", b"payload")?;
    let (desc_in, desc_res) = expand_code(&bad_desc, &[], 3)?;
    assert!(!desc_res.collection_complete());
    assert!(has_omission(
        &desc_res,
        "archive_member_omission",
        "zip_reason",
        &json!({"entry_data_failure": {"index": 0, "failure": "data_descriptor_mismatch"}})
    ));
    let desc_reason = parsed_edge_reason(&desc_res, desc_in, "archive_structure")?;
    assert!(desc_reason.contains("descriptor when present"));
    assert!(desc_reason.contains("1 failed or could not complete per-member checks"));
    Ok(())
}

fn find_node<'a>(case: &'a Case, kind: &str) -> TestResult<&'a Node> {
    case.nodes()
        .iter()
        .find(|n| n.kind == kind)
        .ok_or_else(|| format!("missing {kind} node").into())
}

fn blob_bytes<'a>(case: &'a Case, node: &Node) -> TestResult<&'a [u8]> {
    let blob = node.blob.as_deref().ok_or("node has no byte blob")?;
    Ok(case
        .blobs()
        .iter()
        .find(|c| c.id == blob)
        .ok_or("missing node blob")?
        .bytes
        .as_slice())
}

fn find_byte_node<'a>(case: &'a Case, kind: &str, bytes: &[u8]) -> Option<&'a Node> {
    let blob_id = format!("sha256:{}", l2_workbench::sha256(bytes));
    case.nodes()
        .iter()
        .find(|n| n.kind == kind && n.blob.as_deref() == Some(blob_id.as_str()))
}

fn png(extra_chunks: &[([u8; 4], &[u8])]) -> Vec<u8> {
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&1_u32.to_be_bytes());
    ihdr.extend_from_slice(&1_u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut bytes, *b"IHDR", &ihdr);
    for &(kind, payload) in extra_chunks {
        png_chunk(&mut bytes, kind, payload);
    }
    png_chunk(&mut bytes, *b"IEND", &[]);
    bytes
}

fn png_chunk(output: &mut Vec<u8>, kind: [u8; 4], payload: &[u8]) {
    output.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    output.extend_from_slice(&kind);
    output.extend_from_slice(payload);
    let mut checksum_input = kind.to_vec();
    checksum_input.extend_from_slice(payload);
    output.extend_from_slice(&crc32(&checksum_input).to_be_bytes());
}

fn stored_zip_with_bad_descriptor(name: &[u8], content: &[u8]) -> TestResult<Vec<u8>> {
    let mut bytes = stored_zip(name, content)?;
    let desc_start = 30_usize
        .checked_add(name.len())
        .and_then(|o| o.checked_add(content.len()))
        .ok_or("ZIP member boundary overflowed")?;
    let old_eocd = bytes.len().checked_sub(22).ok_or("ZIP EOCD is missing")?;
    let central = old_eocd
        .checked_sub(46_usize.checked_add(name.len()).ok_or("central overflow")?)
        .ok_or("ZIP central header is missing")?;

    let flag = (1_u16 << 3).to_le_bytes();
    bytes
        .get_mut(6..8)
        .ok_or("local flags missing")?
        .copy_from_slice(&flag);
    bytes.get_mut(14..26).ok_or("local sizes missing")?.fill(0);
    bytes
        .get_mut(central + 8..central + 10)
        .ok_or("central flags missing")?
        .copy_from_slice(&flag);

    let size = u32::try_from(content.len())?;
    let descriptor: Vec<u8> = [0x0807_4b50_u32, crc32(content) ^ 1, size, size]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    bytes.splice(desc_start..desc_start, descriptor);

    let new_eocd = old_eocd.checked_add(16).ok_or("EOCD offset overflowed")?;
    let dir_off = u32::try_from(desc_start.checked_add(16).ok_or("dir offset overflowed")?)?;
    bytes
        .get_mut(new_eocd + 16..new_eocd + 20)
        .ok_or("central directory offset missing")?
        .copy_from_slice(&dir_off.to_le_bytes());
    Ok(bytes)
}
