use super::support::{Result, claim, policy, report, run, snapshot};
use serde_json::{Value, json};

#[test]
fn inherits_and_expires_without_changing_evidence() -> Result<()> {
    let mut input = policy();
    let old = input.to_string();
    let first = report(&input, None)?;
    assert_eq!(first.pointer("/schema"), Some(&json!("control-report-v2")));
    assert_eq!(
        first.pointer("/controls/0/missing"),
        Some(&json!(["verified"]))
    );
    assert_eq!(
        first.pointer("/controls/1/quality/verified"),
        Some(&json!("missing"))
    );
    assert_eq!(
        first.pointer("/controls/0/disposition"),
        Some(&json!("excepted"))
    );
    assert_eq!(first.pointer("/controls/0/status"), Some(&json!("unknown")));
    *input.get_mut("as_of").ok_or("time")? = json!(101);
    let current = report(&input, Some(&old))?;
    assert_eq!(
        current.pointer("/controls/0/disposition"),
        Some(&json!("incomplete"))
    );
    assert_eq!(
        current.pointer("/controls/0/exception/expired"),
        Some(&json!(true))
    );
    assert_eq!(
        current.pointer("/history/0/before/claims"),
        first.pointer("/controls/0/claims")
    );
    assert_eq!(
        current.pointer("/history/0/regressions"),
        Some(&json!(["exception_expired"]))
    );
    for format in ["text", "html"] {
        let output = run(&input.to_string(), Some(&old), format)?;
        let body = String::from_utf8(output.stdout)?;
        for term in [
            "local",
            "pending_review",
            "exception_expired",
            "verified=missing",
            "incomplete",
        ] {
            assert!(body.contains(term), "{term}");
        }
    }
    Ok(())
}

#[test]
fn migrates_and_tracks_stage_loss() -> Result<()> {
    let old = snapshot(&[
        claim("a", "observed", "enabled", "log"),
        claim("a", "verified", "enabled", "review"),
    ])
    .to_string();
    let result = report(&policy(), Some(&old))?;
    assert_eq!(
        result.pointer("/previous/schema"),
        Some(&json!("control-evidence-v1"))
    );
    assert_eq!(
        result.pointer("/history/0/regressions"),
        Some(&json!(["verified_lost", "agreement_lost"]))
    );
    assert_eq!(
        result.pointer("/controls/0/quality/observed"),
        Some(&json!("consistent"))
    );
    Ok(())
}

#[test]
fn rejects_invalid_profiles_and_exceptions() -> Result<()> {
    let valid = policy().to_string();
    for invalid in [
        valid.replace("\"extends\":\"base\"", "\"extends\":\"local\""),
        valid.replace("\"extends\":\"base\"", "\"extends\":\"absent\""),
        valid.replace("\"version\":2", "\"version\":0"),
        valid.replace("pending_review", "private-value"),
        valid.replace("\"expires\":101", "\"expires\":0"),
        valid.replace("\"observed\",\"verified\"", "\"verified\",\"verified\""),
        valid.replace("\"profile\":\"local\"", "\"profile\":\"absent\""),
    ] {
        let output = run(&invalid, None, "json")?;
        assert!(
            !output.status.success() && output.stdout.is_empty(),
            "{invalid}"
        );
        assert!(!String::from_utf8(output.stderr)?.contains("private-value"));
    }
    Ok(())
}

#[test]
fn conflict_survives_exception_and_reordering() -> Result<()> {
    let mut input = policy();
    *input.get_mut("as_of").ok_or("time")? = json!(98);
    let old = input.to_string();
    *input.get_mut("as_of").ok_or("time")? = json!(99);
    input
        .get_mut("claims")
        .and_then(Value::as_array_mut)
        .ok_or("claims")?
        .push(claim("a", "observed", "disabled", "report"));
    let result = report(&input, Some(&old))?;
    assert_eq!(
        result.pointer("/controls/0/status"),
        Some(&json!("conflict"))
    );
    assert_eq!(
        result.pointer("/controls/0/quality/observed"),
        Some(&json!("conflicting"))
    );
    assert_eq!(
        result.pointer("/history/0/regressions"),
        Some(&json!(["observed_conflict", "new_conflict"]))
    );
    let prior = input.to_string();
    *input.get_mut("as_of").ok_or("time")? = json!(100);
    for path in ["/profiles/1/rules/0/required", "/claims", "/profiles"] {
        input
            .pointer_mut(path)
            .and_then(Value::as_array_mut)
            .ok_or("array")?
            .reverse();
    }
    assert_eq!(
        report(&input, Some(&prior))?.get("history"),
        Some(&json!([]))
    );
    Ok(())
}

#[test]
fn bounds_and_duplicate_keys() -> Result<()> {
    for path in ["/profiles", "/profiles/0/rules", "/exceptions"] {
        let mut input = policy();
        let array = input
            .pointer_mut(path)
            .and_then(Value::as_array_mut)
            .ok_or("array")?;
        array.push(array.first().ok_or("first")?.clone());
        let output = run(&input.to_string(), None, "json")?;
        assert!(!output.status.success() && output.stdout.is_empty());
    }
    let mut input = policy();
    let profiles = input
        .get_mut("profiles")
        .and_then(Value::as_array_mut)
        .ok_or("profiles")?;
    for id in 2..=16 {
        let parent = if id == 2 {
            "local".to_owned()
        } else {
            format!("p{}", id - 1)
        };
        profiles.push(json!({"id":format!("p{id}"),"version":1,"extends":parent,"rules":[]}));
    }
    let output = run(&input.to_string(), None, "json")?;
    assert!(!output.status.success() && output.stdout.is_empty());
    input
        .get_mut("profiles")
        .and_then(Value::as_array_mut)
        .ok_or("profiles")?
        .pop();
    report(&input, None)?;
    Ok(())
}
