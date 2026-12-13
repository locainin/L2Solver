use super::support::{path_arg, run, save_case, stored_zip};
use l2_workbench::evidence::{Case, Edge, EvidenceStatus, Node};
use serde_json::{Value, json};
use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::Output,
};
use tempfile::TempDir;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct ExportRun {
    dir: TempDir,
    dest: PathBuf,
    output: Output,
}

impl ExportRun {
    fn from_case(case: &Case) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let case_path = save_case(dir.path(), "case.json", case)?;
        let dest = dir.path().join("artifacts");
        let output = run_extract_all(&case_path, &dest)?;
        Ok(Self { dir, dest, output })
    }

    fn ok(case: &Case) -> TestResult<Self> {
        let res = Self::from_case(case)?;
        assert!(
            res.output.status.success(),
            "{}",
            String::from_utf8_lossy(&res.output.stderr)
        );
        Ok(res)
    }

    fn manifest(&self) -> TestResult<Value> {
        Ok(serde_json::from_slice(&fs::read(
            self.dest.join("manifest.json"),
        )?)?)
    }

    fn summary(&self) -> TestResult<String> {
        Ok(fs::read_to_string(self.dest.join("summary.txt"))?)
    }

    fn artifact_files(&self) -> TestResult<Vec<PathBuf>> {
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

    fn read(&self, file: &str) -> TestResult<Vec<u8>> {
        Ok(fs::read(self.dest.join(file))?)
    }

    fn assert_empty(&self, check_manifest: bool) -> TestResult {
        assert_eq!(self.artifact_files()?.len(), 0);
        if check_manifest {
            assert_eq!(self.manifest()?.get("artifacts"), Some(&json!([])));
        }
        Ok(())
    }
}

fn run_extract_all(case_path: &Path, dest: &Path) -> TestResult<Output> {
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

fn add_edge(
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

fn find_node<'a>(case: &'a Case, kind: &str) -> TestResult<&'a Node> {
    case.nodes()
        .iter()
        .find(|n| n.kind == kind)
        .ok_or_else(|| format!("{kind} node is missing").into())
}

fn node_for_detail(case: &Case, kind: &str, key: &str, id: u64) -> TestResult<u64> {
    case.nodes()
        .iter()
        .find(|n| n.kind == kind && n.details.get(key).and_then(Value::as_u64) == Some(id))
        .map(|n| n.id)
        .ok_or_else(|| format!("{kind} node for {key}={id} is missing").into())
}

fn node_blob(case: &Case, node_id: u64) -> TestResult<String> {
    case.nodes()
        .iter()
        .find(|n| n.id == node_id)
        .and_then(|n| n.blob.clone())
        .ok_or_else(|| "node blob is missing".into())
}

fn blob_bytes<'a>(case: &'a Case, blob_id: &str) -> TestResult<&'a [u8]> {
    case.blobs()
        .iter()
        .find(|b| b.id == blob_id)
        .map(|b| b.bytes.as_slice())
        .ok_or_else(|| "blob is missing".into())
}

fn manifest_node<'a>(manifest: &'a Value, file_name: &str) -> TestResult<&'a Value> {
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

fn assert_fields(node: &Value, expected: &[(&str, Value)]) {
    for (key, value) in expected {
        assert_eq!(node.get(*key), Some(value), "mismatch for field {key}");
    }
}

fn assert_observed_edge(case: &Case, from: u64, to: u64, relation: &str) {
    assert!(case.edges().iter().any(|e| {
        e.from == from
            && e.to == to
            && e.relation == relation
            && e.status == EvidenceStatus::Observed
    }));
}

fn encoded_png() -> TestResult<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, 1, 1);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.write_header()?.write_image_data(&[1, 2, 3])?;
    Ok(bytes)
}

fn expand_selected(case: &Case, node: u64) -> TestResult<Case> {
    let output = run(
        &["expand", "-", "--node", &node.to_string()],
        &case.to_json()?,
    )?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
    }
    Ok(Case::from_json(&output.stdout)?)
}

fn add_parsed_structure(case: &mut Case, input: u64, kind: &str) -> TestResult<u64> {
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

fn assemble_records_case(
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

fn signature_details(case: &Case, input_node: u64, bytes: &[u8], ext: &str) -> TestResult<Value> {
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

fn add_signature_evidence(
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

fn assert_validation_entry(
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

fn assert_recovered_summary(res: &ExportRun) -> TestResult {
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

#[test]
fn writes_recovered_artifacts() -> TestResult {
    let mut case = Case::new();
    let member_bytes = [0, 0xff, 0, b'A'];
    let archive_bytes = stored_zip(b"logs/session \xCE\xA9.log", &member_bytes)?;
    let der_bytes = [0x30, 0x03, 0x04, 0x01, b'A'];
    let archive_input =
        case.add_bytes_node("record_candidate", &archive_bytes, Vec::new(), json!({}))?;
    let der_input = case.add_bytes_node("candidate_object", &der_bytes, Vec::new(), json!({}))?;
    let record = case.add_bytes_node(
        "record_object",
        b"a plain text record\n",
        Vec::new(),
        json!({}),
    )?;
    let case = expand_selected(&expand_selected(&case, archive_input)?, der_input)?;
    let archive_structure =
        node_for_detail(&case, "archive_structure", "input_node", archive_input)?;
    let der_structure = node_for_detail(&case, "der_structure", "input_node", der_input)?;
    let member = node_for_detail(&case, "archive_member", "archive_node", archive_input)?;

    let res = ExportRun::ok(&case)?;
    assert_eq!(res.output.stderr.len(), 0);
    assert_eq!(res.artifact_files()?.len(), 4);
    assert_eq!(
        res.read(&format!("artifact-{archive_input}-archive-input.zip"))?,
        archive_bytes
    );
    assert_eq!(
        res.read(&format!("artifact-{der_input}-der-input.der"))?,
        der_bytes
    );
    assert_eq!(
        res.read(&format!("artifact-{member}-session Ω.log"))?,
        member_bytes
    );
    assert_eq!(
        res.read(&format!("artifact-{record}-record.txt"))?,
        b"a plain text record\n"
    );

    assert_recovered_summary(&res)?;

    let manifest = res.manifest()?;
    assert_eq!(
        manifest
            .get("artifacts")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(4)
    );
    assert_validation_entry(
        &manifest,
        &format!("artifact-{archive_input}-archive-input.zip"),
        "zip_structure",
        archive_structure,
    )?;
    assert_validation_entry(
        &manifest,
        &format!("artifact-{der_input}-der-input.der"),
        "der_structure",
        der_structure,
    )?;
    assert_validation_entry(
        &manifest,
        &format!("artifact-{member}-session Ω.log"),
        "zip_member",
        archive_structure,
    )?;
    assert_observed_edge(&case, archive_input, archive_structure, "parsed_as");
    assert_observed_edge(&case, der_input, der_structure, "parsed_as");
    assert_observed_edge(&case, archive_input, member, "contains_member");
    assert!(fs::read_to_string(res.dest.join("manifest.json"))?.contains("logs/session Ω.log"));
    Ok(())
}

#[test]
fn record_objects_keep_validation_evidence() -> TestResult {
    let zip_bytes = stored_zip(b"member.txt", b"member bytes")?;
    let der_bytes = [0x30, 0x03, 0x04, 0x01, b'A'];
    let mut case = Case::new();
    let zip_input = case.add_bytes_node("record_object", &zip_bytes, Vec::new(), json!({}))?;
    let der_input = case.add_bytes_node("record_object", &der_bytes, Vec::new(), json!({}))?;
    let case = expand_selected(&expand_selected(&case, zip_input)?, der_input)?;
    let zip_struct = node_for_detail(&case, "archive_structure", "input_node", zip_input)?;
    let der_struct = node_for_detail(&case, "der_structure", "input_node", der_input)?;

    let res = ExportRun::ok(&case)?;
    assert_eq!(res.artifact_files()?.len(), 3);
    let manifest = res.manifest()?;
    assert_fields(
        manifest_node(&manifest, &format!("artifact-{zip_input}-record.bin"))?,
        &[
            ("validated_as", json!("zip_structure")),
            ("validation_evidence_node", json!(zip_struct)),
        ],
    );
    assert_fields(
        manifest_node(&manifest, &format!("artifact-{der_input}-record.bin"))?,
        &[
            ("validated_as", json!("der_structure")),
            ("validation_evidence_node", json!(der_struct)),
        ],
    );
    assert_observed_edge(&case, zip_input, zip_struct, "parsed_as");
    assert_observed_edge(&case, der_input, der_struct, "parsed_as");
    Ok(())
}

#[test]
fn record_assembly_completion_reported_independently_of_structure() -> TestResult {
    let dir = tempfile::tempdir()?;
    let archive = stored_zip(b"member.txt", b"record-assembled archive")?;

    // Incomplete prefix assembly
    let (case, cid) = assemble_records_case(dir.path(), None, &[&archive], "record_candidate")?;
    assert_fields(
        &find_node(&case, "record_candidate")?.details,
        &[
            ("group_complete", json!(false)),
            ("assembly_complete", json!(false)),
        ],
    );
    let res = ExportRun::ok(&expand_selected(&case, cid)?)?;
    assert_fields(
        manifest_node(
            &res.manifest()?,
            &format!("artifact-{cid}-archive-input.zip"),
        )?,
        &[
            ("reconstruction_status", json!("incomplete")),
            ("structural_validation_status", json!("validated")),
            ("validated_as", json!("zip_structure")),
            ("completion_basis", json!("observed_prefix_only")),
        ],
    );
    let summary = res.summary()?;
    assert!(summary.contains("Reconstruction: incomplete"));
    assert!(summary.contains("Structural validation: validated as \"zip_structure\""));

    // Complete assembly with terminal sequence
    let (case, oid) = assemble_records_case(dir.path(), Some(0), &[&archive], "record_object")?;
    assert_fields(
        &find_node(&case, "record_object")?.details,
        &[
            ("group_complete", json!(true)),
            ("assembly_complete", json!(true)),
        ],
    );
    let res = ExportRun::ok(&expand_selected(&case, oid)?)?;
    let manifest = res.manifest()?;
    let prefix = format!("artifact-{oid}-record.");
    let record = manifest
        .get("artifacts")
        .and_then(Value::as_array)
        .and_then(|a| {
            a.iter().find(|r| {
                r.get("file")
                    .and_then(Value::as_str)
                    .is_some_and(|f| f.starts_with(&prefix))
            })
        })
        .and_then(|r| {
            r.get("nodes")
                .and_then(Value::as_array)
                .and_then(|n| n.first())
        })
        .ok_or("manifest record for assembled artifact is missing")?;
    assert_fields(
        record,
        &[
            ("reconstruction_status", json!("complete")),
            ("structural_validation_status", json!("validated")),
            ("validated_as", json!("zip_structure")),
        ],
    );
    Ok(())
}

#[test]
fn duplicate_record_archive_exports_incomplete_after_validation() -> TestResult {
    let dir = tempfile::tempdir()?;
    let archive = stored_zip(b"member.txt", b"member from conflicting records")?;
    let (assembled, cid) =
        assemble_records_case(dir.path(), Some(0), &[&archive, &[]], "record_candidate")?;
    let candidate = find_node(&assembled, "record_candidate")?;
    assert_fields(
        &candidate.details,
        &[
            ("group_complete", json!(false)),
            ("assembly_complete", json!(false)),
        ],
    );
    assert_eq!(
        blob_bytes(&assembled, candidate.blob.as_deref().ok_or("blob")?)?,
        archive
    );
    let receipt = find_node(&assembled, "record_parse_receipt")?;
    let receipt_json: Value = serde_json::from_slice(blob_bytes(
        &assembled,
        receipt.blob.as_deref().ok_or("receipt")?,
    )?)?;
    assert_eq!(
        receipt_json.pointer("/assembly/groups/0/duplicate_sequences"),
        Some(&json!([0]))
    );
    assert!(!assembled.nodes().iter().any(|n| n.kind == "record_object"));

    let expanded = expand_selected(&assembled, cid)?;
    node_for_detail(&expanded, "archive_structure", "input_node", cid)?;
    node_for_detail(&expanded, "archive_member", "archive_node", cid)?;
    let res = ExportRun::ok(&expanded)?;
    let file_name = format!("artifact-{cid}-archive-input.zip");
    assert_fields(
        manifest_node(&res.manifest()?, &file_name)?,
        &[
            ("reconstruction_status", json!("incomplete")),
            ("structural_validation_status", json!("validated")),
            ("validated_as", json!("zip_structure")),
        ],
    );
    assert_eq!(res.read(&file_name)?, archive);
    assert!(res.summary()?.contains("Reconstruction: incomplete"));
    Ok(())
}

#[test]
fn validated_png_and_trailer_exported() -> TestResult {
    let png_bytes = encoded_png()?;
    let mut input_bytes = png_bytes.clone();
    input_bytes.extend_from_slice(b"trailing carrier bytes");
    let mut case = Case::new();
    let input = case.add_bytes_node("candidate_object", &input_bytes, Vec::new(), json!({}))?;
    let expanded = expand_selected(&case, input)?;
    let sid = find_node(&expanded, "png_structure")?.id;
    let tid = find_node(&expanded, "png_trailing_data")?.id;

    let res = ExportRun::ok(&expanded)?;
    let file = format!("artifact-{sid}-png.png");
    assert_eq!(res.read(&file)?, png_bytes);
    assert_eq!(
        res.read(&format!("artifact-{tid}-png-trailing-data.bin"))?,
        b"trailing carrier bytes"
    );
    assert_eq!(res.artifact_files()?.len(), 2);
    let manifest = res.manifest()?;
    assert_eq!(manifest.pointer("/artifacts/0/file"), Some(&json!(file)));
    assert_fields(
        manifest.pointer("/artifacts/0/nodes/0").ok_or("node 0")?,
        &[
            ("validated_as", json!("png_structure")),
            ("id", json!(sid)),
            ("validation_evidence_node", json!(sid)),
        ],
    );
    assert_eq!(
        manifest.pointer("/artifacts/1/nodes/0/validation_evidence_node"),
        Some(&json!(sid))
    );
    assert!(String::from_utf8(res.output.stdout)?.contains("Exported 2 recovered artifact files"));
    assert_observed_edge(&expanded, input, sid, "parsed_as");
    assert_observed_edge(&expanded, sid, tid, "followed_by");
    Ok(())
}

#[test]
fn forged_png_trailer_rejected() -> TestResult {
    let mut input_bytes = encoded_png()?;
    input_bytes.extend_from_slice(b"trusted trailer");
    let mut case = Case::new();
    let input = case.add_bytes_node("candidate_object", &input_bytes, Vec::new(), json!({}))?;
    let mut expanded = expand_selected(&case, input)?;
    let sid = find_node(&expanded, "png_structure")?.id;
    let details = find_node(&expanded, "png_trailing_data")?.details.clone();
    let forged =
        expanded.add_bytes_node("png_trailing_data", b"forged trailer", Vec::new(), details)?;
    add_edge(
        &mut expanded,
        sid,
        forged,
        "followed_by",
        EvidenceStatus::Observed,
    )?;

    let res = ExportRun::ok(&expanded)?;
    assert_eq!(res.artifact_files()?.len(), 2);
    assert!(
        !res.dest
            .join(format!("artifact-{forged}-png-trailing-data.bin"))
            .exists()
    );
    Ok(())
}

#[test]
fn invalid_png_evidence_variants_rejected() -> TestResult {
    let valid_png = encoded_png()?;
    let truncated_png = b"\x89PNG\r\n\x1a\ntruncated".to_vec();

    // Hypothesis edge, missing parser fields, or forged truncated PNG bytes
    for (bytes, full_details, status) in [
        (&valid_png, true, EvidenceStatus::Hypothesis),
        (&valid_png, false, EvidenceStatus::Observed),
        (&truncated_png, true, EvidenceStatus::Observed),
    ] {
        let mut case = Case::new();
        let input = case.add_bytes_node("candidate_object", bytes, Vec::new(), json!({}))?;
        let details = if full_details {
            json!({"input_node":input,"chunk_count":3,"bytes_after_iend":0,"iend_end_offset":bytes.len(),"object_range":{"offset":0,"length":bytes.len()}})
        } else {
            json!({"input_node":input})
        };
        let structure = case.add_bytes_node("png_structure", bytes, Vec::new(), details)?;
        add_edge(&mut case, input, structure, "parsed_as", status)?;
        ExportRun::ok(&case)?.assert_empty(true)?;
    }

    // Signature match without parse structure
    let mut case = Case::new();
    let input = case.add_bytes_node("candidate_object", &valid_png, Vec::new(), json!({}))?;
    let blob = node_blob(&case, input)?;
    case.add_node("file_signature_match", Some(&blob), Vec::new(), json!({
        "input_node":input,"ambiguous":false,"extensions":["png"],"range":{"offset":0,"length":8}
    }))?;
    ExportRun::ok(&case)?.assert_empty(true)?;
    Ok(())
}

#[test]
fn exact_bytes_deduplicated() -> TestResult {
    let mut case = Case::new();
    let first_record =
        case.add_bytes_node("record_object", b"same exact bytes", Vec::new(), json!({}))?;
    case.add_bytes_node("record_object", b"same exact bytes", Vec::new(), json!({}))?;

    let res = ExportRun::ok(&case)?;
    assert_eq!(res.artifact_files()?.len(), 1);
    assert!(
        String::from_utf8(res.output.stdout.clone())?
            .contains("Exported 1 recovered artifact file from 2 retained nodes")
    );
    assert_eq!(
        res.read(&format!("artifact-{first_record}-record.txt"))?,
        b"same exact bytes"
    );
    assert!(
        res.summary()?
            .contains("Files: 1; retained artifact nodes: 2; duplicate byte references grouped: 1")
    );
    let manifest = res.manifest()?;
    let nodes = manifest
        .pointer("/artifacts/0/nodes")
        .and_then(Value::as_array)
        .ok_or("nodes")?;
    assert_eq!(nodes.len(), 2);
    assert_fields(
        nodes.first().ok_or("first node")?,
        &[
            ("reconstruction_status", json!("unknown")),
            ("structural_validation_status", json!("not_checked")),
        ],
    );
    Ok(())
}

#[test]
fn unlinked_and_hypothesis_artifacts_rejected() -> TestResult {
    // Hypothesis archive parse
    let mut case = Case::new();
    let input = case.add_bytes_node(
        "candidate_object",
        b"unconfirmed archive",
        Vec::new(),
        json!({}),
    )?;
    let structure = case.add_node(
        "archive_structure",
        None,
        Vec::new(),
        json!({"input_node":input}),
    )?;
    add_edge(
        &mut case,
        input,
        structure,
        "parsed_as",
        EvidenceStatus::Hypothesis,
    )?;
    ExportRun::ok(&case)?.assert_empty(true)?;

    // Orphan archive member and orphan PNG trailer
    for (kind, bytes, details) in [
        (
            "archive_member",
            &b"forged member bytes"[..],
            json!({"utf8_name":"orphan.txt"}),
        ),
        ("png_trailing_data", &b"unlinked trailer"[..], json!({})),
    ] {
        let mut case = Case::new();
        case.add_bytes_node(kind, bytes, Vec::new(), details)?;
        ExportRun::ok(&case)?.assert_empty(false)?;
    }
    Ok(())
}

#[test]
fn forged_and_mismatched_archive_members_rejected() -> TestResult {
    let archive = stored_zip(b"real.txt", b"real member bytes")?;
    let mut base = Case::new();
    let input = base.add_bytes_node("candidate_object", &archive, Vec::new(), json!({}))?;
    let expanded = expand_selected(&base, input)?;
    let valid_member = find_node(&expanded, "archive_member")?;
    let valid_id = valid_member.id;
    let base_details = valid_member.details.clone();

    // Forged bytes with cloned details
    let mut case = expanded.try_clone()?;
    let forged_bytes = case.add_bytes_node(
        "archive_member",
        b"forged member bytes",
        Vec::new(),
        base_details.clone(),
    )?;
    add_edge(
        &mut case,
        input,
        forged_bytes,
        "contains_member",
        EvidenceStatus::Observed,
    )?;
    let res = ExportRun::ok(&case)?;
    assert_eq!(res.artifact_files()?.len(), 2);
    assert_eq!(
        res.read(&format!("artifact-{input}-archive-input.zip"))?,
        archive
    );
    assert_eq!(
        res.read(&format!("artifact-{valid_id}-real.txt"))?,
        b"real member bytes"
    );
    assert!(
        !res.dest
            .join(format!("artifact-{forged_bytes}-real.txt"))
            .exists()
    );

    // Metadata tampering (all 5 parser facts) + parent mismatch
    let mut case = expanded;
    let mismatched_parent =
        case.add_bytes_node("candidate_object", &archive, Vec::new(), json!({}))?;
    let mut forged_ids = Vec::new();
    for (field, value) in [
        ("raw_name_sha256", json!("sha256:forged")),
        ("raw_name_hex", json!("00")),
        ("raw_name_truncated", json!(true)),
        ("compression_method", json!(8)),
        ("encrypted", json!(true)),
        ("archive_node", json!(mismatched_parent)),
    ] {
        let mut details = base_details.clone();
        details
            .as_object_mut()
            .ok_or("details object")?
            .insert(field.to_owned(), value);
        let id =
            case.add_bytes_node("archive_member", b"real member bytes", Vec::new(), details)?;
        add_edge(
            &mut case,
            input,
            id,
            "contains_member",
            EvidenceStatus::Observed,
        )?;
        forged_ids.push(id);
    }
    let res = ExportRun::ok(&case)?;
    assert_eq!(res.artifact_files()?.len(), 2);
    assert!(
        res.dest
            .join(format!("artifact-{valid_id}-real.txt"))
            .is_file()
    );
    for id in forged_ids {
        assert!(!res.dest.join(format!("artifact-{id}-real.txt")).exists());
    }
    Ok(())
}

#[test]
fn forged_zip_and_der_structures_rejected() -> TestResult {
    let valid_zip = stored_zip(b"member.txt", b"member bytes")?;
    let valid_der = [0x30, 0x03, 0x04, 0x01, b'A'];

    // Forged invalid ZIP with member & forged invalid DER
    let mut zip_case = Case::new();
    let input = zip_case.add_bytes_node(
        "record_candidate",
        b"PK\x03\x04 not a valid archive",
        Vec::new(),
        json!({}),
    )?;
    let structure = add_parsed_structure(&mut zip_case, input, "archive_structure")?;
    let member = zip_case.add_bytes_node("archive_member", b"invented member bytes", Vec::new(), json!({
        "archive_node":input,"structure_node":structure,"entry_index":0,"utf8_name":"invented.txt"
    }))?;
    add_edge(
        &mut zip_case,
        input,
        member,
        "contains_member",
        EvidenceStatus::Observed,
    )?;
    ExportRun::ok(&zip_case)?.assert_empty(false)?;

    let mut der_case = Case::new();
    let input = der_case.add_bytes_node("candidate_object", b"DER input", Vec::new(), json!({}))?;
    add_parsed_structure(&mut der_case, input, "der_structure")?;
    ExportRun::ok(&der_case)?.assert_empty(false)?;

    // Valid bytes with omitted parser facts OR mismatched input_node reference (for both ZIP & DER)
    for (kind, bytes, mismatch_details) in [
        (
            "archive_structure",
            valid_zip.as_slice(),
            json!({"format":"zip","archive_size":valid_zip.len()}),
        ),
        (
            "der_structure",
            &valid_der[..],
            json!({"value_count":1,"boundary_range":{"offset":0,"length":valid_der.len()}}),
        ),
    ] {
        // Omitted facts
        let mut case = Case::new();
        let input = case.add_bytes_node("candidate_object", bytes, Vec::new(), json!({}))?;
        let blob = node_blob(&case, input)?;
        let forged = case.add_node(kind, Some(&blob), Vec::new(), json!({"input_node":input}))?;
        add_edge(
            &mut case,
            input,
            forged,
            "parsed_as",
            EvidenceStatus::Observed,
        )?;
        assert_observed_edge(&case, input, forged, "parsed_as");
        ExportRun::ok(&case)?.assert_empty(false)?;

        // Reference mismatch
        let mut case = Case::new();
        let input = case.add_bytes_node("candidate_object", bytes, Vec::new(), json!({}))?;
        let other = case.add_bytes_node("candidate_object", bytes, Vec::new(), json!({}))?;
        let blob = node_blob(&case, input)?;
        let mut details = mismatch_details;
        details
            .as_object_mut()
            .ok_or("details object")?
            .insert("input_node".to_owned(), json!(other));
        let forged = case.add_node(kind, Some(&blob), Vec::new(), details)?;
        add_edge(
            &mut case,
            input,
            forged,
            "parsed_as",
            EvidenceStatus::Observed,
        )?;
        ExportRun::ok(&case)?.assert_empty(false)?;
    }
    Ok(())
}

#[test]
fn incomplete_case_reported() -> TestResult {
    let mut case = Case::new();
    case.add_bytes_node("record_object", b"retained bytes", Vec::new(), json!({}))?;
    case.mark_incomplete("Some source bytes were omitted")?;

    let res = ExportRun::from_case(&case)?;
    assert_eq!(res.output.status.code(), Some(3));
    let stdout = std::str::from_utf8(&res.output.stdout)?;
    assert!(stdout.contains("Exported 1 recovered artifact file from 1 retained node"));
    assert!(stdout.contains("Evidence retention is incomplete"));
    assert!(res.summary()?.contains("Evidence retention: incomplete"));
    assert!(res.dest.join("artifact-1-record.txt").is_file());
    Ok(())
}

#[test]
fn signature_extensions_validated_or_rejected() -> TestResult {
    // Valid PNG signature preserved
    let png_bytes = encoded_png()?;
    let mut case = Case::new();
    let record = case.add_bytes_node("record_object", &png_bytes, Vec::new(), json!({}))?;
    let sig = add_signature_evidence(&mut case, record, &png_bytes, "png")?;
    let res = ExportRun::ok(&case)?;
    assert_eq!(
        res.read(&format!("artifact-{record}-record.png"))?,
        png_bytes
    );
    let manifest = res.manifest()?;
    let prov = manifest
        .pointer("/artifacts/0/nodes/0")
        .ok_or("provenance")?;
    assert_fields(
        prov,
        &[
            ("extension_evidence_node", json!(sig)),
            ("structural_validation_status", json!("validated")),
            ("validated_as", json!("png_structure")),
        ],
    );
    assert!(prov.get("validation_evidence_node").is_none());

    // Invalid PNG & invalid ZIP extensions rejected
    for (bytes, ext, expect_format) in [
        (
            &b"\x89PNG\r\n\x1a\ntruncated"[..],
            "png",
            Some("png_structure"),
        ),
        (&b"PK\x03\x04not a valid archive"[..], "zip", None),
    ] {
        let mut case = Case::new();
        let rec = case.add_bytes_node("record_object", bytes, Vec::new(), json!({}))?;
        let sig = add_signature_evidence(&mut case, rec, bytes, ext)?;
        let res = ExportRun::ok(&case)?;
        assert_eq!(res.read(&format!("artifact-{rec}-record.bin"))?, bytes);
        assert!(
            !res.dest
                .join(format!("artifact-{rec}-record.{ext}"))
                .exists()
        );
        if let Some(fmt) = expect_format {
            let manifest = res.manifest()?;
            assert_fields(
                manifest.pointer("/artifacts/0/nodes/0").ok_or("prov")?,
                &[
                    ("extension_evidence_node", json!(sig)),
                    ("structural_validation_status", json!("rejected")),
                    ("structural_validation_format", json!(fmt)),
                ],
            );
        }
    }
    Ok(())
}

#[test]
fn signature_tampering_and_interior_signatures_excluded() -> TestResult {
    let png_bytes = encoded_png()?;
    for tampering in ["blob", "range", "edge"] {
        let mut case = Case::new();
        let record = case.add_bytes_node("record_object", &png_bytes, Vec::new(), json!({}))?;
        let mut details = signature_details(&case, record, &png_bytes, "png")?;
        let mut evidence_blob = node_blob(&case, record)?;
        if tampering == "range" {
            details
                .get_mut("range")
                .and_then(Value::as_object_mut)
                .ok_or("range")?
                .insert("length".to_owned(), json!(7));
        }
        if tampering == "blob" {
            evidence_blob = case.add_blob(b"unrelated bytes")?;
        }
        let sig = case.add_node(
            "file_signature_match",
            Some(&evidence_blob),
            Vec::new(),
            details,
        )?;
        if tampering != "edge" {
            add_edge(
                &mut case,
                record,
                sig,
                "contains_signature",
                EvidenceStatus::Observed,
            )?;
        }
        let res = ExportRun::ok(&case)?;
        assert!(
            res.dest
                .join(format!("artifact-{record}-record.bin"))
                .is_file(),
            "{tampering}"
        );
        assert!(
            !res.dest
                .join(format!("artifact-{record}-record.png"))
                .exists(),
            "{tampering}"
        );
        assert!(
            res.manifest()?
                .pointer("/artifacts/0/nodes/0/extension_evidence_node")
                .is_none(),
            "{tampering}"
        );
    }

    // Interior signature ignored
    let mut case = Case::new();
    let bytes = vec![0; 1024];
    let record = case.add_bytes_node("record_object", &bytes, Vec::new(), json!({}))?;
    let blob = node_blob(&case, record)?;
    case.add_node("file_signature_match", Some(&blob), Vec::new(), json!({
        "input_node":record,"ambiguous":false,"extensions":["h5"],"range":{"offset":512,"length":8}
    }))?;
    let res = ExportRun::ok(&case)?;
    assert_eq!(res.read(&format!("artifact-{record}-record.bin"))?, bytes);
    assert!(
        !res.dest
            .join(format!("artifact-{record}-record.h5"))
            .exists()
    );
    Ok(())
}

#[test]
fn safe_archive_names_preserved_and_incomplete_evidence_excluded() -> TestResult {
    // Safe archive names preserved without traversal
    let archive = stored_zip(b"../../outside/\xCE\xA9.bin", b"member bytes")?;
    let mut case = Case::new();
    let input = case.add_bytes_node("candidate_object", &archive, Vec::new(), json!({}))?;
    let expanded = expand_selected(&case, input)?;
    let node = find_node(&expanded, "archive_member")?.id;
    let res = ExportRun::ok(&expanded)?;
    let files = res.artifact_files()?;
    assert_eq!(files.len(), 2);
    let expected = format!("artifact-{node}-Ω.bin");
    let file = files
        .iter()
        .find(|f| f.file_name().and_then(|n| n.to_str()) == Some(expected.as_str()))
        .ok_or("missing member")?;
    assert_eq!(fs::read(file)?, b"member bytes");
    assert!(!res.dir.path().join("outside").exists());
    assert!(res.summary()?.contains("../../outside/Ω.bin"));

    // Incomplete evidence kinds, directories, and symlinks excluded
    let mut case = Case::new();
    for kind in [
        "packet",
        "tcp_run",
        "record_parse_receipt",
        "record_candidate",
        "der_value",
        "png_structure",
        "png_chunk_payload",
        "file_signature_match",
    ] {
        case.add_bytes_node(kind, kind.as_bytes(), Vec::new(), json!({}))?;
    }
    case.add_bytes_node(
        "archive_member",
        b"directory",
        Vec::new(),
        json!({"utf8_name":"folder/","is_directory":true}),
    )?;
    case.add_bytes_node(
        "archive_member",
        b"link target",
        Vec::new(),
        json!({"utf8_name":"linked-file.txt","unix_mode":0o120_777}),
    )?;
    let res = ExportRun::ok(&case)?;
    res.assert_empty(false)?;
    let summary = res.summary()?;
    assert!(summary.contains("Files: 0"));
    for kind in ["packet", "tcp_run", "record_candidate", "png_chunk_payload"] {
        assert!(!summary.contains(kind));
    }
    Ok(())
}

#[test]
fn unsafe_destinations_and_invalid_case_rejected() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut case = Case::new();
    case.add_bytes_node(
        "archive_member",
        b"new",
        Vec::new(),
        json!({"utf8_name":"new.txt"}),
    )?;
    let case_path = save_case(dir.path(), "case.json", &case)?;

    // Existing directory preserved
    let existing = dir.path().join("existing");
    fs::create_dir(&existing)?;
    fs::write(existing.join("keep.txt"), b"preserve existing data")?;
    let out = run_extract_all(&case_path, &existing)?;
    assert_eq!((out.status.code(), out.stdout.len()), (Some(1), 0));
    assert_eq!(
        fs::read(existing.join("keep.txt"))?,
        b"preserve existing data"
    );
    assert_eq!(fs::read_dir(&existing)?.count(), 1);

    // Output traversal rejected
    let escaped = dir.path().join("..").join("escaped-artifacts");
    let out = run_extract_all(&case_path, &escaped)?;
    assert_eq!((out.status.code(), out.stdout.len()), (Some(1), 0));
    assert!(!escaped.exists());

    // Invalid case JSON rejected
    let invalid_case = dir.path().join("invalid.json");
    fs::write(&invalid_case, b"not a case")?;
    let invalid_dest = dir.path().join("invalid-out");
    let out = run_extract_all(&invalid_case, &invalid_dest)?;
    assert_eq!((out.status.code(), out.stdout.len()), (Some(1), 0));
    assert!(!invalid_dest.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlink_destinations_rejected() -> TestResult {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir()?;
    let mut case = Case::new();
    case.add_bytes_node(
        "archive_member",
        b"new",
        Vec::new(),
        json!({"utf8_name":"new.txt"}),
    )?;
    let case_path = save_case(dir.path(), "case.json", &case)?;

    // Output symlink rejected
    let target = dir.path().join("target");
    let link_dest = dir.path().join("artifacts-link");
    fs::create_dir(&target)?;
    fs::write(target.join("keep.txt"), b"preserve")?;
    symlink(&target, &link_dest)?;
    let out = run_extract_all(&case_path, &link_dest)?;
    assert_eq!((out.status.code(), out.stdout.len()), (Some(1), 0));
    assert_eq!(fs::read(target.join("keep.txt"))?, b"preserve");
    assert_eq!(fs::read_dir(&target)?.count(), 1);
    assert!(fs::symlink_metadata(&link_dest)?.file_type().is_symlink());

    // Parent symlink rejected
    let parent_target = dir.path().join("parent-target");
    let parent_link = dir.path().join("target-link");
    fs::create_dir(&parent_target)?;
    symlink(&parent_target, &parent_link)?;
    let out = run_extract_all(&case_path, &parent_link.join("artifacts"))?;
    assert_eq!((out.status.code(), out.stdout.len()), (Some(1), 0));
    assert!(!parent_target.join("artifacts").exists());
    assert_eq!(fs::read_dir(&parent_target)?.count(), 0);
    Ok(())
}
