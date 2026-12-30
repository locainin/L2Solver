use super::*;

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
        assert_observed_edge(&case, input, forged, "parsed_as")?;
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
