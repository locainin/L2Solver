use super::admit_histories;

#[test]
fn duplicate_history_keys() {
    let first = r#"{"max_bytes":1024,"entry_capacity":0,"marker_bytes":0}"#;
    let second = r#"{"max_bytes":512,"entry_capacity":0,"marker_bytes":0}"#;
    let s1 = format!(r#"{{"slots":[{{"history":{first}}}]}}"#);
    let s2 = format!(r#"{{"slots":[{{"history":{second}}}]}}"#);
    let r1 = format!(r#"{{"histories":{s1}}}"#);
    let r2 = format!(r#"{{"histories":{s2}}}"#);
    let cases = [
        (
            "history",
            format!(r#"{{"state":{{"relational_samples":{{"histories":{{"slots":[{{"history":{first},"history":{second}}}]}}}}}}}}"#),
        ),
        (
            "slots",
            format!(r#"{{"state":{{"relational_samples":{{"histories":{{"slots":[{{"history":{first}}}],"slots":[{{"history":{second}}}]}}}}}}}}"#),
        ),
        (
            "histories",
            format!(r#"{{"state":{{"relational_samples":{{"histories":{s1},"histories":{s2}}}}}}}"#),
        ),
        (
            "relational_samples",
            format!(r#"{{"state":{{"relational_samples":{r1},"relational_samples":{r2}}}}}"#),
        ),
        (
            "state",
            format!(r#"{{"state":{{"relational_samples":{r1}}},"state":{{"relational_samples":{r2}}}}}"#),
        ),
        (
            "dimension",
            r#"{"state":{"relational_samples":{"histories":{"slots":[{"history":{"max_bytes":1024,"max_bytes":512,"entry_capacity":0,"marker_bytes":0}}]}}}}"#
                .to_owned(),
        ),
    ];
    for (field, bytes) in cases {
        assert!(
            admit_histories(bytes.as_bytes(), None, 1024).is_err(),
            "duplicate {field} key was accepted"
        );
    }
    let valid = format!(r#"{{"state":{{"relational_samples":{{"histories":{s1}}}}}}}"#);
    assert!(admit_histories(valid.as_bytes(), None, 1024).is_ok());
}
