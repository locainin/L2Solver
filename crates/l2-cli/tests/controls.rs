use serde_json::{Value, json};
use std::{
    error::Error,
    fs,
    process::{Command, Output},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn claim(control: &str, role: &str, state: &str, source: &str) -> Value {
    json!({"scope":"west","control":control,"role":role,"state":state,
        "source":source,"sha256":"a".repeat(64)})
}

fn snapshot(claims: &[Value]) -> Value {
    json!({"schema":"control-evidence-v1","claims":claims})
}

fn run(current: &str, previous: Option<&str>, format: &str) -> Result<Output> {
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("current"), current)?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command
        .current_dir(dir.path())
        .args(["controls", "current", "--format", format]);
    if let Some(old) = previous {
        fs::write(dir.path().join("old"), old)?;
        command.args(["--previous", "old"]);
    }
    Ok(command.output()?)
}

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

fn policy() -> Value {
    json!({
        "schema":"control-evidence-v2","as_of":100,"profile":"local",
        "profiles":[
            {"id":"base","version":1,"rules":[
                {"scope":"west","control":"a","required":["declared"]},
                {"scope":"west","control":"b","required":["verified"]}]},
            {"id":"local","version":2,"extends":"base","rules":[
                {"scope":"west","control":"a","required":["observed","verified"]}]}
        ],
        "claims":[claim("a","observed","enabled","log")],
        "exceptions":[{"scope":"west","control":"a","justification":"pending_review","expires":101}]
    })
}

fn report(input: &Value, previous: Option<&str>) -> Result<Value> {
    let output = run(&input.to_string(), previous, "json")?;
    assert!(output.status.success(), "{output:?}");
    Ok(serde_json::from_slice(&output.stdout)?)
}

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

fn event(kind: &str, time: u64) -> Value {
    json!({"origin":kind,"at":time,"scope":"west","control":"a","state":"enabled","sha256":"b".repeat(64)})
}

#[test]
fn events_only_supply_observations() -> Result<()> {
    let export = json!({"schema":"control-events-v1","as_of":100,"events":[event("switch",98),event("management",99)]});
    let result = report(&export, None)?;
    assert_eq!(
        result.pointer("/controls/0/verified"),
        Some(&json!("unknown"))
    );
    assert_eq!(
        result.pointer("/controls/0/observed"),
        Some(&json!("enabled"))
    );
    assert_eq!(
        result.pointer("/controls/0/claims/0/event/at"),
        Some(&json!(99))
    );
    let mut input = policy();
    input.as_object_mut().ok_or("input")?.insert(
        "events".into(),
        export.pointer("/events").ok_or("/events")?.clone(),
    );
    *input
        .pointer_mut("/events/0/state")
        .ok_or("/events/0/state")? = json!("disabled");
    *input.get_mut("as_of").ok_or("time")? = json!(99);
    let result = report(&input, None)?;
    *input.get_mut("as_of").ok_or("time")? = json!(100);
    assert_eq!(
        result.pointer("/controls/0/status"),
        Some(&json!("conflict"))
    );
    assert_eq!(
        report(&input, Some(&result.to_string()))?
            .get("history")
            .ok_or("history")?,
        &json!([])
    );
    for bad in [
        export.to_string().replace("switch", "review"),
        export.to_string().replace("98", "101"),
        export
            .to_string()
            .replace("\"at\":98", "\"role\":\"verified\""),
        json!({"schema":"control-events-v1","as_of":100,"events":vec![event("switch",1);4097]})
            .to_string(),
    ] {
        let output = run(&bad, None, "json")?;
        assert!(!output.status.success() && output.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn compares_revalidated_reports() -> Result<()> {
    for input in [
        snapshot(&[claim("a", "verified", "enabled", "review")]),
        policy(),
    ] {
        let mut previous = input.clone();
        if let Some(time) = previous.get_mut("as_of") {
            *time = json!(99);
        }
        let mut prior = report(&previous, None)?;
        assert_eq!(
            report(&input, Some(&prior.to_string()))?
                .get("history")
                .ok_or("history")?,
            &json!([])
        );
        *prior
            .pointer_mut("/controls/0/verified")
            .ok_or("/controls/0/verified")? = json!("disabled");
        let output = run(&input.to_string(), Some(&prior.to_string()), "json")?;
        assert!(!output.status.success() && output.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn separates_approved_baseline_from_latest() -> Result<()> {
    let mut base = policy();
    *base.pointer_mut("/as_of").ok_or("/as_of")? = json!(80);
    *base.pointer_mut("/claims").ok_or("/claims")? =
        json!([claim("a", "verified", "enabled", "review")]);
    *base
        .pointer_mut("/profiles/1/version")
        .ok_or("/profiles/1/version")? = json!(1);
    let mut latest = policy();
    *latest.pointer_mut("/as_of").ok_or("/as_of")? = json!(90);
    let series =
        json!({"schema":"control-history-v1","approved_as_of":80,"snapshots":[base,latest]})
            .to_string();
    let current = policy();
    let result = report(&current, Some(&series))?;
    assert_eq!(result.pointer("/history").ok_or("/history")?, &json!([]));
    assert_eq!(
        result
            .pointer("/baseline/regressions/0/reasons")
            .ok_or("/baseline/regressions/0/reasons")?,
        &json!(["verified_lost"])
    );
    assert_eq!(
        result
            .pointer("/trend/0/metadata/lineage/1/version")
            .ok_or("/trend/0/metadata/lineage/1/version")?,
        1
    );
    assert_eq!(
        result
            .pointer("/trend/1/regressed")
            .ok_or("/trend/1/regressed")?,
        1
    );
    assert_eq!(
        result
            .pointer("/trend/2/regressed")
            .ok_or("/trend/2/regressed")?,
        0
    );
    let html = String::from_utf8(run(&current.to_string(), Some(&series), "html")?.stdout)?;
    for term in [
        "<table>",
        "Evidence requirements",
        "Approved baseline",
        "verified_lost",
        "Historical trend",
    ] {
        assert!(html.contains(term), "{term}");
    }
    for bad in [
        series.replace("80", "100"),
        series.replace("90", "80"),
        series.replace("\"approved_as_of\":80", "\"approved_as_of\":79"),
    ] {
        let output = run(&current.to_string(), Some(&bad), "json")?;
        assert!(!output.status.success() && output.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn detects_policy_drift_without_assuming_enabled_is_better() -> Result<()> {
    let mut base = policy();
    *base.get_mut("as_of").ok_or("time")? = json!(99);
    *base.pointer_mut("/claims/0/state").ok_or("state")? = json!("disabled");
    *base
        .pointer_mut("/profiles/1/rules/0/required")
        .ok_or("required")? = json!(["declared", "observed", "verified"]);
    let series =
        json!({"schema":"control-history-v1","approved_as_of":99,"snapshots":[base]}).to_string();
    let mut current = policy();
    let result = report(&current, Some(&series))?;
    assert_eq!(
        result.pointer("/baseline/regressions/0/reasons"),
        Some(&json!(["requirement_removed", "observed_changed"]))
    );
    assert_eq!(
        result.pointer("/trend/1/policy_changes/0/before"),
        Some(&json!(["declared", "observed", "verified"]))
    );
    assert_eq!(
        result.pointer("/trend/1/policy_changes/0/after"),
        Some(&json!(["observed", "verified"]))
    );
    *current.get_mut("as_of").ok_or("time")? = json!(101);
    assert_eq!(
        report(&current, Some(&result.to_string()))?.get("baseline"),
        Some(&Value::Null)
    );
    Ok(())
}

#[test]
fn renders_event_provenance() -> Result<()> {
    let export = json!({"schema":"control-events-v1","as_of":100,"events":[event("switch",100)]});
    for format in ["text", "html"] {
        let output = run(&export.to_string(), None, format)?;
        assert!(String::from_utf8(output.stdout)?.contains("origin=switch at=100"));
    }
    Ok(())
}

#[test]
fn rejects_inconsistent_saved_evidence() -> Result<()> {
    let mut input = policy();
    *input.get_mut("as_of").ok_or("time")? = json!(99);
    let saved = report(&input, None)?;
    *input.get_mut("as_of").ok_or("time")? = json!(100);
    for (field, value) in [
        ("/current/lineage/0/id", json!("local")),
        ("/current/schema", json!("control-evidence-v1")),
        ("/controls/0/claims/0/source", json!("private-value")),
        ("/controls/0/exception/expired", json!(true)),
        ("/controls/0/required", json!(["verified", "observed"])),
        ("/controls/0/quality/verified", json!("consistent")),
        ("/controls/1/scope", json!("<script>")),
    ] {
        let mut bad = saved.clone();
        *bad.pointer_mut(field).ok_or("field")? = value;
        let output = run(&input.to_string(), Some(&bad.to_string()), "html")?;
        assert!(
            !output.status.success() && output.stdout.is_empty(),
            "{field}"
        );
        assert!(!String::from_utf8(output.stderr)?.contains("private-value"));
    }
    Ok(())
}

#[test]
fn history_requires_bounded_dated_snapshots() -> Result<()> {
    let input = policy();
    for frames in [
        json!([]),
        json!([snapshot(&[])]),
        json!([input]),
        json!(
            (0..65)
                .map(|at| json!({"schema":"control-events-v1","as_of":at,"events":[]}))
                .collect::<Vec<_>>()
        ),
    ] {
        let series = json!({"schema":"control-history-v1","snapshots":frames});
        let output = run(&input.to_string(), Some(&series.to_string()), "json")?;
        assert!(!output.status.success() && output.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn single_previous_requires_increasing_dates() -> Result<()> {
    let dated = |time: u64| json!({"schema":"control-events-v1","as_of":time,"events":[]});
    let current = dated(100).to_string();
    for (before, valid) in [
        (dated(99), true),
        (dated(100), false),
        (dated(200), false),
        (snapshot(&[]), true),
    ] {
        for previous in [before.clone(), report(&before, None)?] {
            let output = run(&current, Some(&previous.to_string()), "json")?;
            assert_eq!(output.status.success(), valid, "{output:?}");
            assert_eq!(output.stdout.is_empty(), !valid);
        }
    }
    Ok(())
}
