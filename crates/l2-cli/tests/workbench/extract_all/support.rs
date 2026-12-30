use super::*;

pub(super) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(super) struct ExportRun {
    pub(super) dir: TempDir,
    pub(super) dest: PathBuf,
    pub(super) output: Output,
}

impl ExportRun {
    pub(super) fn from_case(case: &Case) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let case_path = save_case(dir.path(), "case.json", case)?;
        let dest = dir.path().join("artifacts");
        let output = run_extract_all(&case_path, &dest)?;
        Ok(Self { dir, dest, output })
    }

    pub(super) fn ok(case: &Case) -> TestResult<Self> {
        let res = Self::from_case(case)?;
        assert!(
            res.output.status.success(),
            "{}",
            String::from_utf8_lossy(&res.output.stderr)
        );
        Ok(res)
    }

    pub(super) fn manifest(&self) -> TestResult<Value> {
        Ok(serde_json::from_slice(&fs::read(
            self.dest.join("manifest.json"),
        )?)?)
    }

    pub(super) fn summary(&self) -> TestResult<String> {
        Ok(fs::read_to_string(self.dest.join("summary.txt"))?)
    }

    pub(super) fn artifact_files(&self) -> TestResult<Vec<PathBuf>> {
        let mut files = Vec::new();
        for entry in fs::read_dir(&self.dest)? {
            let path = entry?.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("artifact-"))
            {
                files.push(path);
            }
        }
        Ok(files)
    }

    pub(super) fn read(&self, file: &str) -> TestResult<Vec<u8>> {
        Ok(fs::read(self.dest.join(file))?)
    }

    pub(super) fn assert_empty(&self, check_manifest: bool) -> TestResult {
        assert_eq!(self.artifact_files()?.len(), 0);
        if check_manifest {
            assert_eq!(self.manifest()?.get("artifacts"), Some(&json!([])));
        }
        Ok(())
    }
}

pub(super) fn run_extract_all(case_path: &Path, dest: &Path) -> TestResult<Output> {
    run(
        &[
            "extract-all",
            path_arg(case_path)?,
            "--directory",
            path_arg(dest)?,
        ],
        &[],
    )
}

pub(super) fn add_edge(
    case: &mut Case,
    from: u64,
    to: u64,
    relation: &str,
    status: EvidenceStatus,
) -> TestResult {
    case.add_edge(Edge {
        from,
        to,
        relation: relation.to_owned(),
        status,
        reason: format!("test {relation}"),
    })?;
    Ok(())
}

pub(super) fn find_node<'a>(case: &'a Case, kind: &str) -> TestResult<&'a Node> {
    case.nodes()
        .iter()
        .find(|n| n.kind == kind)
        .ok_or_else(|| format!("{kind} node is missing").into())
}

pub(super) fn node_for_detail(case: &Case, kind: &str, key: &str, id: u64) -> TestResult<u64> {
    case.nodes()
        .iter()
        .find(|n| n.kind == kind && n.details.get(key).and_then(Value::as_u64) == Some(id))
        .map(|n| n.id)
        .ok_or_else(|| format!("{kind} node for {key}={id} is missing").into())
}

pub(super) fn node_blob(case: &Case, node_id: u64) -> TestResult<String> {
    case.nodes()
        .iter()
        .find(|n| n.id == node_id)
        .and_then(|n| n.blob.clone())
        .ok_or_else(|| "node blob is missing".into())
}

pub(super) fn blob_bytes<'a>(case: &'a Case, blob_id: &str) -> TestResult<&'a [u8]> {
    case.blobs()
        .iter()
        .find(|b| b.id == blob_id)
        .map(|b| b.bytes.as_slice())
        .ok_or_else(|| "blob is missing".into())
}

pub(super) fn manifest_node<'a>(manifest: &'a Value, file_name: &str) -> TestResult<&'a Value> {
    let record = manifest
        .get("artifacts")
        .and_then(Value::as_array)
        .and_then(|a| {
            a.iter()
                .find(|r| r.get("file").and_then(Value::as_str) == Some(file_name))
        })
        .ok_or_else(|| format!("manifest record for {file_name:?} is missing"))?;
    record
        .get("nodes")
        .and_then(Value::as_array)
        .and_then(|n| n.first())
        .ok_or_else(|| "manifest node record is missing".into())
}

pub(super) fn assert_fields(node: &Value, expected: &[(&str, Value)]) {
    for (key, value) in expected {
        assert_eq!(node.get(*key), Some(value), "mismatch for field {key}");
    }
}

pub(super) fn assert_observed_edge(
    case: &Case,
    from: u64,
    to: u64,
    relation: &str,
) -> TestResult<()> {
    assert!(case.edges()?.iter().any(|e| {
        e.from == from
            && e.to == to
            && e.relation == relation
            && e.status == EvidenceStatus::Observed
    }));
    Ok(())
}

pub(super) fn encoded_png() -> TestResult<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, 1, 1);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.write_header()?.write_image_data(&[1, 2, 3])?;
    Ok(bytes)
}

pub(super) fn expand_selected(case: &Case, node: u64) -> TestResult<Case> {
    let output = run(
        &["expand", "-", "--node", &node.to_string()],
        &case.to_json()?,
    )?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
    }
    Ok(Case::from_json(&output.stdout)?)
}

pub(super) fn add_parsed_structure(case: &mut Case, input: u64, kind: &str) -> TestResult<u64> {
    let blob = node_blob(case, input)?;
    let len = blob_bytes(case, &blob)?.len();
    let details = if kind == "archive_structure" {
        json!({"input_node":input,"format":"zip","archive_size":len})
    } else {
        json!({"input_node":input,"value_count":1,"boundary_range":{"offset":0,"length":len}})
    };
    let structure = case.add_node(kind, Some(&blob), Vec::new(), details)?;
    add_edge(
        case,
        input,
        structure,
        "parsed_as",
        EvidenceStatus::Observed,
    )?;
    Ok(structure)
}

pub(super) fn assemble_records_case(
    dir: &Path,
    terminal_sequence: Option<u16>,
    payloads: &[&[u8]],
    expected_kind: &str,
) -> TestResult<(Case, u64)> {
    let schema_path = dir.join("record-schema.json");
    let mut schema = json!({
        "records_offset":1,
        "count":{"kind":"field","field":{"offset":0,"width":1,"byte_order":"big_endian"}},
        "identifier":{"offset":0,"width":2},
        "sequence":{"offset":2,"width":2,"byte_order":"big_endian"},
        "length":{"offset":4,"width":2,"byte_order":"big_endian"},
        "data_offset":6,
        "length_meaning":"payload_bytes",
        "sequence_base":0
    });
    if let Some(term) = terminal_sequence {
        schema
            .as_object_mut()
            .ok_or("schema object")?
            .insert("terminal_sequence".to_owned(), json!(term));
    }
    fs::write(&schema_path, serde_json::to_vec(&schema)?)?;
    let mut stream = vec![u8::try_from(payloads.len())?];
    for payload in payloads {
        stream.extend_from_slice(b"P1");
        stream.extend_from_slice(&0_u16.to_be_bytes());
        stream.extend_from_slice(&u16::try_from(payload.len())?.to_be_bytes());
        stream.extend_from_slice(payload);
    }
    let mut source = Case::new();
    let input = source.add_bytes_node("candidate_stream", &stream, Vec::new(), json!({}))?;
    let output = run(
        &[
            "records",
            "-",
            "--node",
            &input.to_string(),
            "--schema",
            path_arg(&schema_path)?,
        ],
        &source.to_json()?,
    )?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
    }
    let assembled = Case::from_json(&output.stdout)?;
    let id = find_node(&assembled, expected_kind)?.id;
    Ok((assembled, id))
}

pub(super) fn signature_details(
    case: &Case,
    input_node: u64,
    bytes: &[u8],
    ext: &str,
) -> TestResult<Value> {
    let report = l2_workbench::artifact::scan_file_signatures(bytes);
    let sig = report
        .matches
        .iter()
        .find(|s| s.extensions.contains(&ext))
        .ok_or("requested signature is not present")?;
    let mut details = serde_json::to_value(sig)?;
    let obj = details.as_object_mut().ok_or("signature details object")?;
    obj.insert("input_node".to_owned(), json!(input_node));
    obj.insert("input_sha256".to_owned(), json!(report.source_sha256));
    obj.insert("input_blob".to_owned(), json!(node_blob(case, input_node)?));
    obj.insert(
        "coordinate_base".to_owned(),
        json!("zero_based_from_byte_0_of_input_blob"),
    );
    obj.insert(
        "unproven".to_owned(),
        json!([
            "complete_file_boundary",
            "structural_validity",
            "container_subtype",
            "delivery",
            "execution",
            "malicious_intent"
        ]),
    );
    Ok(details)
}

pub(super) fn add_signature_evidence(
    case: &mut Case,
    input_node: u64,
    bytes: &[u8],
    ext: &str,
) -> TestResult<u64> {
    let blob = node_blob(case, input_node)?;
    let details = signature_details(case, input_node, bytes, ext)?;
    let sig = case.add_node("file_signature_match", Some(&blob), Vec::new(), details)?;
    add_edge(
        case,
        input_node,
        sig,
        "contains_signature",
        EvidenceStatus::Observed,
    )?;
    Ok(sig)
}

pub(super) fn assert_validation_entry(
    manifest: &Value,
    file: &str,
    validated_as: &str,
    evidence_node: u64,
) -> TestResult {
    assert_fields(
        manifest_node(manifest, file)?,
        &[
            ("validated_as", json!(validated_as)),
            ("validation_evidence_node", json!(evidence_node)),
        ],
    );
    Ok(())
}

pub(super) fn assert_recovered_summary(res: &ExportRun) -> TestResult {
    let summary = res.summary()?;
    for expected in [
        "logs/session Ω.log",
        "archive-input.zip",
        "validated as \"zip_structure\"",
        "validation evidence node",
        "Evidence retention: complete",
    ] {
        assert!(summary.contains(expected), "summary missing {expected}");
    }
    assert!(!summary.contains("sha256"));
    assert!(
        String::from_utf8_lossy(&res.output.stdout).contains("Exported 4 recovered artifact files")
    );
    Ok(())
}
