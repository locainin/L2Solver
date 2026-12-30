use super::*;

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
    let relationships = expanded.edges()?;
    let edges: HashMap<_, _> = relationships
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
        assert_contains_member_edge(&expanded, root, node.id)?;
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
        assert_contains_member_edge(case, parent, leaf.id)?;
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
