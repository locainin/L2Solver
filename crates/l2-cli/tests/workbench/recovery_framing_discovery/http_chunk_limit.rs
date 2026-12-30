use super::*;
use l2_workbench::application::{
    ParseContext,
    http::{HttpBody, HttpRequestMethod, MAX_HTTP_CHUNKS, decode_http_with_methods},
};

struct Response {
    case: Case,
    bytes: Vec<u8>,
    run: u64,
    candidate: u64,
    checks: u64,
    suffix: usize,
}

fn response(budget: &str) -> TestResult<Response> {
    let mut bytes = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    bytes.extend(b"1\r\na\r\n".repeat(MAX_HTTP_CHUNKS));
    let suffix = bytes.len();
    bytes.extend_from_slice(b"2\r\nbc\r\n0\r\n\r\n");
    let report = decode_http_with_methods(
        &bytes,
        ParseContext {
            start_known: true,
            end_observed: true,
        },
        &[Some(HttpRequestMethod::Other)],
    );
    let message = report.findings.first().ok_or("missing response")?;
    let HttpBody::Chunked { chunks, .. } = &message.body else {
        return Err("missing HTTP chunks".into());
    };
    let mut omissions = serde_json::to_value(report.budget_omissions)?;
    assert_eq!(omissions.pointer("/0/budget"), Some(&json!("http_chunks")));
    // Negative control replaces only the reported budget
    *omissions.pointer_mut("/0/budget").ok_or("missing limit")? = json!(budget);
    let mut case = Case::new();
    let source = capture(&mut case, "chunk_limit")?;
    let run = add_tcp_run(&mut case, &source, "scope", 1, 1, 0, &bytes)?;
    let checks = case.add_node(
        "application_checks",
        None,
        vec![],
        json!({
            "start_known": true, "end_observed": true,
            "http": { "status":report.status, "messages":report.findings.len(),
                "unparsed":report.unparsed, "budget_omissions":omissions }
        }),
    )?;
    let candidate = case.add_bytes_node(
        "http_message_candidate",
        &serde_json::to_vec(message)?,
        vec![],
        json!({
            "status":message.status, "framing":message.framing, "start":message.start,
            "range":message.range, "chunk_count":chunks.len(), "representation":"json_blob",
        }),
    )?;
    add_edge(
        &mut case,
        run,
        checks,
        "tested_by",
        EvidenceStatus::Observed,
        "HTTP parser",
    )?;
    add_edge(
        &mut case,
        run,
        candidate,
        "parsed_as",
        EvidenceStatus::Hypothesis,
        "HTTP response",
    )?;
    Ok(Response {
        case,
        bytes,
        run,
        candidate,
        checks,
        suffix,
    })
}

#[test]
fn chunk_budget_excludes_only_speculative_fast_framing() -> TestResult {
    let Response {
        mut case,
        bytes,
        run,
        candidate,
        checks,
        suffix,
    } = response("http_chunks")?;
    let mut policy = framing_policy(&case)?;
    policy.prefer_native_framing = true;
    disable_root_expansion(&mut policy);
    let result = execute(&mut case, &framing_plan(), &policy)?;
    let node = case
        .node(discovery_report_node(&result, &[run])?)
        .ok_or("missing receipt")?;
    assert_eq!(
        node.details.get("framing_policy"),
        Some(&json!("fast_http_chunk_limit"))
    );
    assert_eq!(
        node.details.pointer("/http_chunk_limit/unparsed_offset"),
        Some(&json!(suffix))
    );
    assert_eq!(
        node.details
            .pointer("/http_chunk_limit/message_candidate_node_id"),
        Some(&json!(candidate))
    );
    assert_eq!(
        node.details
            .pointer("/http_chunk_limit/application_checks_node_id"),
        Some(&json!(checks))
    );
    let receipt = discovery_report_for(&result, &case, &[run])?;
    assert_eq!(receipt.get("bootstrap"), Some(&Value::Null));
    assert_eq!(
        receipt.pointer("/unknown_wire_relational_scope/native_http_coverage_receipts"),
        Some(&json!([]))
    );
    let blob = case
        .node(run)
        .and_then(|n| n.blob.as_deref())
        .and_then(|id| case.blob(id))
        .ok_or("missing wire bytes")?;
    assert_eq!(blob.bytes, bytes);
    Ok(())
}

#[test]
fn chunk_budget_preserves_explicit_and_general_search() -> TestResult {
    for (fast, explicit, limit) in [
        (false, false, "http_chunks"),
        (true, true, "http_chunks"),
        (true, false, "entries"),
    ] {
        let Response { mut case, run, .. } = response(limit)?;
        let mut policy = framing_policy(&case)?;
        policy.prefer_native_framing = fast;
        disable_root_expansion(&mut policy);
        let mut plan = framing_plan();
        if explicit {
            plan.framings.push(FramingKind::FixedSize { bytes: 64 });
        }
        let result = execute(&mut case, &plan, &policy)?;
        let node = case
            .node(discovery_report_node(&result, &[run])?)
            .ok_or("missing receipt")?;
        assert!(node.details.get("framing_policy").is_none());
        let receipt = discovery_report_for(&result, &case, &[run])?;
        assert!(receipt.get("bootstrap").is_some_and(Value::is_object));
    }
    Ok(())
}
