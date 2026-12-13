//! Shared checks for first-hop reports from fixed captures and the isolated CLI

use std::error::Error;

use serde_json::Value;

pub(super) fn protocol_spec(
    protocol: &str,
) -> Result<(&'static str, &'static str, u64), Box<dyn Error>> {
    match protocol {
        "vrrp" => Ok(("vrrp_observe", "vrid", 42)),
        "hsrp" => Ok(("hsrp_observe", "group", 0)),
        _ => Err("unknown first-hop fixture".into()),
    }
}

pub(super) fn advertisement<'a>(
    report: &'a Value,
    protocol: &str,
) -> Result<&'a Value, Box<dyn Error>> {
    // A malformed candidate in the same capture cannot stand in for a selected claim
    let (operation, field, id) = protocol_spec(protocol)?;
    assert_eq!(
        report.get("operation").and_then(Value::as_str),
        Some(operation)
    );
    assert_eq!(
        report.get("status").and_then(Value::as_str),
        Some("observed")
    );
    assert_eq!(report.pointer("/tx/attempted"), Some(&Value::Bool(false)));
    assert_eq!(
        report
            .pointer(&format!("/details/selected_{field}"))
            .and_then(Value::as_u64),
        Some(id)
    );
    let observations = report
        .get("observations")
        .and_then(Value::as_array)
        .ok_or("missing observations")?;
    observations
        .iter()
        .find(|item| {
            item.get("disposition").and_then(Value::as_str) == Some("advertisement")
                && item.get(field).and_then(Value::as_u64) == Some(id)
        })
        .ok_or_else(|| "missing selected advertisement".into())
}

fn assert_no_key(value: &Value, forbidden: &str) {
    match value {
        Value::Object(map) => {
            assert!(
                !map.contains_key(forbidden),
                "unexpected key {forbidden:?} in JSON output"
            );
            for child in map.values() {
                assert_no_key(child, forbidden);
            }
        }
        Value::Array(items) => {
            for item in items {
                assert_no_key(item, forbidden);
            }
        }
        _ => {}
    }
}

pub fn assert_no_raw_frames(report: &Value) -> Result<(), Box<dyn Error>> {
    assert_no_key(report, "frame_hex");
    let details = report
        .get("details")
        .and_then(Value::as_object)
        .ok_or("missing details object")?;
    assert!(!details.contains_key("frame_hex"));
    let observations = report
        .get("observations")
        .and_then(Value::as_array)
        .ok_or("missing observations array")?;
    assert!(
        !observations.is_empty(),
        "expected at least one observation"
    );
    for item in observations {
        let object = item.as_object().ok_or("observation is not an object")?;
        assert!(!object.contains_key("frame_hex"));
    }
    Ok(())
}

pub fn assert_no_secrets(text: &str) {
    for secret in [
        "AuthP@ss",
        "PAD-SECRET",
        "VRRPauth",
        "4175746850407373",
        "5041442d534543524554",
        "5652525061757468",
        "65, 117, 116, 104, 80, 64, 115, 115",
    ] {
        assert!(!text.contains(secret), "sensitive data leaked into output");
    }
}
