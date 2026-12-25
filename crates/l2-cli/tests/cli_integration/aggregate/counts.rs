use super::support::{Result, check_report, save};
use crate::capture_paths::CapturePaths;
use serde_json::{Value, json};

#[test]
fn forensic_counts() -> Result<()> {
    let paths = CapturePaths::new()?;
    let mut input = save(&paths, "a", "lldp.pcap", false)?;
    assert_eq!(input.pointer("/quality/frames"), Some(&json!(1)));
    for (complete, seen, parsed, candidates, messages, valid) in [
        (true, 1, 1, 1, 1, true),
        (true, 2, 2, 0, 0, false),
        (false, 2, 2, 0, 0, false),
        (false, 0, 1, 0, 0, false),
        (false, 1, 0, 1, 0, false),
        (false, 1, 1, 0, 1, false),
        (false, 1, 0, 0, 0, true),
        (false, 1, 1, 1, 0, true),
    ] {
        *input.get_mut("analysis_complete").ok_or("completion")? = json!(complete);
        *input.get_mut("forensics").ok_or("forensics")? = json!({
            "ip_frames_seen": seen, "ip_frames_parsed": parsed,
            "dns_candidates_seen": candidates, "dns_messages_parsed": messages
        });
        check_report(&paths, &input, valid)?;
    }
    Ok(())
}

#[test]
fn partial_wired_counts() -> Result<()> {
    let paths = CapturePaths::new()?;
    let mut input = save(&paths, "a", "lldp.pcap", false)?;
    *input.get_mut("analysis_complete").ok_or("completion")? = json!(false);
    *input.pointer_mut("/quality/dropped").ok_or("drops")? = json!(u64::MAX);
    *input
        .pointer_mut("/quality/unsupported_link_types")
        .ok_or("link")? = json!(1);
    *input.pointer_mut("/quality/truncated").ok_or("truncated")? = json!(1);
    // A single frame can be both truncated and on an unsupported link
    check_report(&paths, &input, true)?;
    *input.pointer_mut("/quality/truncated").ok_or("truncated")? = json!(2);
    check_report(&paths, &input, false)?;
    *input.pointer_mut("/quality/truncated").ok_or("truncated")? = json!(0);
    let mut invalid = input.clone();
    *invalid.pointer_mut("/quality/invalid").ok_or("invalid")? = json!(1);
    check_report(&paths, &invalid, false)?;
    *input
        .pointer_mut("/forensics/ip_frames_seen")
        .ok_or("seen")? = json!(1);
    check_report(&paths, &input, false)?;

    // Decode errors can overlap IP observations but not other decode outcomes
    *input
        .pointer_mut("/quality/unsupported_link_types")
        .ok_or("link")? = json!(0);
    *input.pointer_mut("/quality/malformed").ok_or("malformed")? = json!(1);
    check_report(&paths, &input, true)?;
    *input.pointer_mut("/quality/invalid").ok_or("invalid")? = json!(1);
    check_report(&paths, &input, false)
}

#[test]
fn partial_wifi_counts() -> Result<()> {
    let paths = CapturePaths::new()?;
    save(&paths, "a", "lldp.pcap", false)?;
    let mut input = save(&paths, "b", "wifi-drift-radiotap.pcap", true)?;
    let summary = input.get_mut("summary").ok_or("summary")?;
    *summary.get_mut("frames").ok_or("frames")? = json!(1);
    *summary.get_mut("truncated").ok_or("truncated")? = json!(1);
    *summary.get_mut("unsupported_link").ok_or("link")? = json!(1);
    check_report(&paths, &input, true)?;
    *input.pointer_mut("/summary/truncated").ok_or("truncated")? = json!(2);
    check_report(&paths, &input, false)?;
    *input.pointer_mut("/summary/truncated").ok_or("truncated")? = json!(0);
    *input.pointer_mut("/summary/protected").ok_or("protected")? = json!(1);
    check_report(&paths, &input, false)?;
    // Existing reports can omit the protected frame count
    input
        .get_mut("summary")
        .and_then(Value::as_object_mut)
        .ok_or("summary")?
        .remove("protected");
    check_report(&paths, &input, true)
}

#[test]
fn wired_inventory_counts() -> Result<()> {
    let paths = CapturePaths::new()?;
    let mut input = save(&paths, "a", "lldp.pcap", false)?;
    let check = |report: &Value, valid: bool| check_report(&paths, report, valid);
    // LLDP is stored in the neighbor inventory, so include a protocol row for count checks
    let observation = json!({"protocol":"eapol","frames":1,"packet":1,"status":"observed"});
    *input
        .pointer_mut("/interfaces/0/protocols")
        .ok_or("protocols")? = json!([observation]);
    for (pointer, value) in [
        ("/quality/frames", json!(1000)),
        ("/interfaces/0/protocols", json!([observation, observation])),
        ("/interfaces/0/stp_frames", json!(12)),
        ("/interfaces/0/protocols/0/frames", json!(2)),
        ("/interfaces", json!([])),
    ] {
        let mut invalid = input.clone();
        *invalid.pointer_mut(pointer).ok_or(pointer)? = value;
        check(&invalid, false)?;
    }
    let mut second = input.pointer("/interfaces/0").ok_or("interface")?.clone();
    *second.get_mut("index").ok_or("index")? = json!(1);
    *second.get_mut("stp_frames").ok_or("stp")? = json!(1);
    input
        .get_mut("interfaces")
        .and_then(Value::as_array_mut)
        .ok_or("interfaces")?
        .push(second);
    *input.pointer_mut("/quality/frames").ok_or("frames")? = json!(2);
    check(&input, true)?;
    *input.pointer_mut("/interfaces/1/frames").ok_or("frames")? = json!(u64::MAX);
    check(&input, false)?;
    input.as_object_mut().ok_or("report")?.remove("interfaces");
    check(&input, true)
}
