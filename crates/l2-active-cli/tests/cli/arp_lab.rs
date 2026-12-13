use std::error::Error;

#[test]
fn private_lab() -> Result<(), Box<dyn Error>> {
    let helper = crate::namespace::matching_helper()?;
    let output = crate::namespace::command()
        .args([
            "arp",
            "lab",
            "--helper",
            helper.to_str().ok_or("non-UTF-8 helper path")?,
            "--timeout-ms",
            "20000",
            "--format",
            "json",
        ])
        .output()?;
    assert_eq!(
        output.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(
        report.get("operation").and_then(serde_json::Value::as_str),
        Some("arp_lab")
    );
    assert_eq!(
        report.get("status").and_then(serde_json::Value::as_str),
        Some("redirection_observed")
    );
    assert_eq!(
        report.get("completion").and_then(serde_json::Value::as_str),
        Some("complete")
    );
    assert_eq!(
        report
            .get("authenticated")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        report
            .get("restoration")
            .and_then(serde_json::Value::as_str),
        Some("confirmed")
    );
    assert_eq!(
        report
            .get("topology_cleanup")
            .and_then(serde_json::Value::as_str),
        Some("confirmed")
    );
    Ok(())
}
