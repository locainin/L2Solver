use super::support::{Result, claim, event, policy, report, run, snapshot};
use serde_json::{Value, json};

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
