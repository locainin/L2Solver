use super::support::{TestResult, sysmon_event_xml};
use l2_workbench::endpoint::parse_event_xml;
use std::fmt::Write;

#[test]
fn many_unique_and_duplicate_event_attributes() -> TestResult {
    let mut attributes = String::new();
    // Extra attributes exercise the parser's larger duplicate-name set
    for index in 0..256 {
        write!(attributes, " field{index}=\"value\"")?;
    }
    let unique = sysmon_event_xml().replace("<Provider ", &format!("<Provider{attributes} "));
    let report = parse_event_xml(unique.as_bytes())?;
    let event = report.events.first().ok_or("event missing")?;
    assert_eq!(
        (event.provider.as_deref(), event.event_id.as_deref()),
        (Some("Microsoft-Windows-Sysmon"), Some("2"))
    );

    attributes.push_str(" field0=\"repeated\"");
    let duplicate = sysmon_event_xml().replace("<Provider ", &format!("<Provider{attributes} "));
    assert!(parse_event_xml(duplicate.as_bytes()).is_err());
    Ok(())
}
