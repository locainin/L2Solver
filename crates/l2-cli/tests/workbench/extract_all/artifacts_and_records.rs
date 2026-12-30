use super::*;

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
    assert_observed_edge(&case, archive_input, archive_structure, "parsed_as")?;
    assert_observed_edge(&case, der_input, der_structure, "parsed_as")?;
    assert_observed_edge(&case, archive_input, member, "contains_member")?;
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
    assert_observed_edge(&case, zip_input, zip_struct, "parsed_as")?;
    assert_observed_edge(&case, der_input, der_struct, "parsed_as")?;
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
    assert_observed_edge(&expanded, input, sid, "parsed_as")?;
    assert_observed_edge(&expanded, sid, tid, "followed_by")?;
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
