use super::*;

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
    assert_contains_member_edge(&result, input, member.id)?;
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
