use super::admit_histories;

#[test]
fn duplicate_history_keys() {
    let first = r#"{"max_bytes":1024,"entry_capacity":0,"marker_bytes":0}"#;
    let second = r#"{"max_bytes":512,"entry_capacity":0,"marker_bytes":0}"#;
    let first_slots = format!(r#"{{"slots":[{{"history":{first}}}]}}"#);
    let second_slots = format!(r#"{{"slots":[{{"history":{second}}}]}}"#);
    let first_samples = format!(r#"{{"histories":{first_slots}}}"#);
    let second_samples = format!(r#"{{"histories":{second_slots}}}"#);
    let cases = [
        (
            "history",
            format!(
                r#"{{"state":{{"relational_samples":{{"histories":{{"slots":[{{"history":{first},"history":{second}}}]}}}}}}}}"#,
            ),
        ),
        (
            "slots",
            format!(
                r#"{{"state":{{"relational_samples":{{"histories":{{"slots":[{{"history":{first}}}],"slots":[{{"history":{second}}}]}}}}}}}}"#,
            ),
        ),
        (
            "histories",
            format!(
                r#"{{"state":{{"relational_samples":{{"histories":{first_slots},"histories":{second_slots}}}}}}}"#,
            ),
        ),
        (
            "relational_samples",
            format!(
                r#"{{"state":{{"relational_samples":{first_samples},"relational_samples":{second_samples}}}}}"#,
            ),
        ),
        (
            "state",
            format!(
                r#"{{"state":{{"relational_samples":{first_samples}}},"state":{{"relational_samples":{second_samples}}}}}"#,
            ),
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

    let valid = format!(r#"{{"state":{{"relational_samples":{{"histories":{first_slots}}}}}}}"#);
    assert!(admit_histories(valid.as_bytes(), None, 1024).is_ok());
}
