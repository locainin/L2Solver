use super::support::{Result, claim, run, snapshot};
use serde_json::{Value, json};

#[test]
fn agreement_does_not_verify() -> Result<()> {
    let input = snapshot(&[
        claim("c", "verified", "disabled", "review"),
        claim("b", "observed", "enabled", "log"),
        claim("a", "declared", "disabled", "policy"),
        claim("b", "declared", "enabled", "configuration"),
        claim("c", "observed", "enabled", "report"),
    ]);
    let output = run(&input.to_string(), None, "json")?;
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout)?;
    for (path, expected) in [
        ("/controls/0/status", "unknown"),
        ("/controls/1/status", "agreement"),
        ("/controls/1/verified", "unknown"),
        ("/controls/2/status", "conflict"),
        ("/controls/2/verified", "disabled"),
        ("/controls/2/observed", "enabled"),
        ("/controls/2/declared", "unknown"),
    ] {
        assert_eq!(report.pointer(path), Some(&json!(expected)), "{path}");
    }
    assert_eq!(report.get("history"), Some(&Value::Null));
    Ok(())
}

#[test]
fn history_preserves_provenance_and_ignores_order() -> Result<()> {
    let first = claim("a", "observed", "enabled", "log");
    let second = claim("a", "observed", "disabled", "report");
    let old = claim("b", "declared", "enabled", "policy");
    let new = json!({"sha256":"b".repeat(64), "scope":"west","control":"b","role":"declared","source":"policy","state":"enabled"});
    let previous = snapshot(&[
        first.clone(),
        second.clone(),
        old,
        claim("c", "verified", "enabled", "review"),
    ])
    .to_string();
    let current = snapshot(&[
        second,
        first,
        new,
        claim("d", "observed", "disabled", "log"),
    ])
    .to_string();
    let output = run(&current, Some(&previous), "json")?;
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(
        report.pointer("/controls/0/observed"),
        Some(&json!("conflict"))
    );
    assert_eq!(
        report.pointer("/controls/0/status"),
        Some(&json!("conflict"))
    );
    let history = report
        .get("history")
        .and_then(Value::as_array)
        .ok_or("history")?;
    assert_eq!(history.len(), 3);
    for (change, kind) in history.iter().zip(["changed", "removed", "added"]) {
        assert_eq!(change.get("change"), Some(&json!(kind)));
    }
    assert_eq!(
        report.pointer("/history/0/before/claims/0/sha256"),
        Some(&json!("a".repeat(64)))
    );
    assert_eq!(
        report.pointer("/controls/1/claims/0/sha256"),
        Some(&json!("b".repeat(64)))
    );
    for format in ["html", "text"] {
        let output = run(&current, Some(&previous), format)?;
        assert!(output.status.success());
        let body = String::from_utf8(output.stdout)?;
        for term in [
            "conflict",
            "removed",
            "west",
            "review",
            &"a".repeat(64),
            &"b".repeat(64),
        ] {
            assert!(body.contains(term), "{term}");
        }
        assert_eq!(body.contains("</html>"), format == "html");
    }
    Ok(())
}

#[test]
fn rejects_invalid_snapshots_before_writing() -> Result<()> {
    let valid = claim("a", "observed", "enabled", "log");
    let input = snapshot(std::slice::from_ref(&valid)).to_string();
    for invalid in [
        input.replace("enabled", "other"),
        input.replace("observed", "verified"),
        input.replace("log", "raw"),
        input.replace("west", "<script>"),
        input.replace("west", ""),
        input.replace("\"a\"", "\"a/b\""),
        input.replace(&"a".repeat(64), &"A".repeat(64)),
        input.replace(&"a".repeat(64), &"a".repeat(63)),
        input.replace("\"role\":", "\"role\":\"declared\",\"role\":"),
        input.replace("\"claims\":", "\"claims\":[],\"claims\":"),
        input.replace("west", &"a".repeat(65)),
        input.replace(&"a".repeat(64), &"g".repeat(64)),
        input.replace("control-evidence-v1", "control-evidence-v2"),
        input.replace("\"scope\":", "\"scope\":\"east\",\"scope\":"),
        input.replace("\"scope\":", "\"raw\":true,\"scope\":"),
        input.replace("\"claims\":", "\"extra\":true,\"claims\":"),
        snapshot(&[valid.clone(), valid]).to_string(),
        format!("{input}{}", " ".repeat(1_048_576)),
        format!("{input}[]"),
    ] {
        let output = run(&input, Some(&invalid), "json")?;
        assert!(
            !output.status.success() && output.stdout.is_empty(),
            "{output:?}"
        );
    }
    Ok(())
}

#[test]
fn scope_and_size_boundaries() -> Result<()> {
    let mut claims = Vec::new();
    for index in 0..4096 {
        let mut item = claim(&"a".repeat(64), "declared", "enabled", "policy");
        *item.get_mut("scope").ok_or("missing scope")? = json!(format!("area-{index}"));
        claims.push(item);
    }
    let mut input = snapshot(&claims).to_string();
    input.push_str(&" ".repeat(1_048_576 - input.len()));
    let output = run(&input, None, "json")?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(
        report
            .get("controls")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(4096)
    );
    claims.push(claim("extra", "declared", "enabled", "policy"));
    let oversized = snapshot(&claims).to_string();
    assert!(oversized.len() < 1_048_576);
    let output = run(&oversized, None, "text")?;
    assert!(!output.status.success() && output.stdout.is_empty());
    Ok(())
}

#[test]
fn empty_snapshots_and_rejected_values() -> Result<()> {
    let empty = snapshot(&[]).to_string();
    let output = run(&empty, Some(&empty), "json")?;
    assert!(output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report.get("controls"), Some(&json!([])));
    assert_eq!(report.get("history"), Some(&json!([])));

    let invalid = snapshot(&[claim("a", "private-value", "enabled", "log")]).to_string();
    let output = run(&invalid, None, "html")?;
    assert!(!output.status.success() && output.stdout.is_empty());
    assert!(!String::from_utf8(output.stderr)?.contains("private-value"));
    Ok(())
}
