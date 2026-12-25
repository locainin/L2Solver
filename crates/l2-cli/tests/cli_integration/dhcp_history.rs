use serde_json::{Value, json};
use std::{error::Error, fs, process::Command};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

enum Message {
    V4(Vec<u8>, [u8; 4]),
    V6(Vec<u8>),
}

fn v4(id: u8, kind: u8, leased: bool) -> Message {
    let reply = matches!(kind, 2 | 5 | 6);
    let mut body = vec![if reply { 2 } else { 1 }, 1, 6, 0, 222, 173, 190, id];
    body.resize(12, 0);
    if leased {
        body.extend([192, 0, 2, 1]);
    }
    body.resize(28, 0);
    body.extend(b"secret");
    body.resize(236, 0);
    body.extend([99, 130, 83, 99, 53, 1, kind, 255]);
    Message::V4(body, [0; 4])
}

fn v6(id: u8, kind: u8, options: &[u8]) -> Message {
    let mut body = vec![kind, 222, 173, id];
    body.extend(options);
    Message::V6(body)
}

fn report(records: impl IntoIterator<Item = (u32, Message)>) -> Result<Value> {
    let mut data = vec![
        212, 195, 178, 161, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0,
    ];
    for (ms, message) in records {
        let (ipv6, body, destination) = match message {
            Message::V4(body, destination) => (false, body, destination),
            Message::V6(body) => (true, body, [0; 4]),
        };
        let len = u16::try_from(body.len() + 8)?;
        let mut frame = vec![0; 12];
        let ports = if ipv6 {
            frame.extend([0x86, 0xdd, 96, 0, 0, 0]);
            frame.extend(len.to_be_bytes());
            frame.extend([17, 64]);
            frame.extend([0; 32]);
            if matches!(body.first(), Some(2 | 7)) {
                [547u16, 546]
            } else {
                [546, 547]
            }
        } else {
            frame.extend([8, 0, 69, 0]);
            frame.extend((len + 20).to_be_bytes());
            frame.extend([0, 0, 0, 0, 64, 17]);
            frame.extend([0; 6]);
            frame.extend(destination);
            if body.first() == Some(&2) {
                [67, 68]
            } else {
                [68, 67]
            }
        };
        for word in ports.into_iter().chain([len, 0]) {
            frame.extend(word.to_be_bytes());
        }
        frame.extend(body);
        let size = u32::try_from(frame.len())?;
        for word in [ms / 1000, ms % 1000 * 1000, size, size] {
            data.extend(word.to_le_bytes());
        }
        data.extend(frame);
    }
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("input.pcap");
    fs::write(&path, data)?;
    let out = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("history")
        .arg(path)
        .output()?;
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout)?;
    for private in ["secret", "deadbeef", "222,173", "115,101,99"] {
        assert!(!text.contains(private), "{text}");
    }
    let value: Value = serde_json::from_str(&text)?;
    Ok(value.get("dhcp").ok_or("missing dhcp")?.clone())
}

#[test]
fn dora_requires_every_stage_in_order() -> Result<()> {
    let value = report([
        (0, v4(239, 1, false)),
        (1, v4(239, 1, false)),
        (2, v4(239, 2, false)),
        (3, v4(239, 3, false)),
        (4, v4(239, 5, false)),
        (5, v4(239, 5, false)),
        (6, v4(2, 1, false)),
        (7, v4(2, 3, false)),
        (8, v4(2, 5, false)),
        (9, v4(3, 5, false)),
    ])?;
    assert_eq!(
        value.pointer("/transactions/v4_dora/completed"),
        Some(&json!(1))
    );
    assert_eq!(
        value.pointer("/transactions/v4_dora/incomplete"),
        Some(&json!(1))
    );
    assert_eq!(
        value.pointer("/transactions/v4_dora/completion_bps"),
        Some(&json!(5000))
    );
    assert_eq!(
        value.pointer("/transactions/v4_dora/min_ns"),
        Some(&json!(4_000_000))
    );
    assert_eq!(value.get("duplicates"), Some(&json!(2)));
    assert_eq!(value.get("out_of_order"), Some(&json!(3)));
    Ok(())
}

#[test]
fn lease_requests_include_negative_outcomes() -> Result<()> {
    let value = report([
        (3, v4(1, 3, true)),
        (2, v4(1, 5, false)),
        (4, v4(2, 3, true)),
        (5, v4(2, 6, false)),
        (6, v4(3, 3, false)),
        (7, v4(3, 5, false)),
    ])?;
    assert_eq!(
        value.pointer("/transactions/v4_renew_or_rebind/failure_bps"),
        Some(&json!(5000))
    );
    assert_eq!(
        value.pointer("/transactions/v4_renew_or_rebind/regressing"),
        Some(&json!(1))
    );
    assert_eq!(
        value.pointer("/transactions/v4_request/completed"),
        Some(&json!(1))
    );
    Ok(())
}

#[test]
fn direct_exchanges_check_status_and_client() -> Result<()> {
    let client = [0, 1, 0, 6, 115, 101, 99, 114, 101, 116];
    let value = report([
        (0, v6(1, 1, &[])),
        (1, v6(1, 2, &[])),
        (2, v6(2, 3, &client)),
        (3, v6(2, 7, &[0, 1, 0, 2, 1, 2])),
        (4, v6(2, 7, &client)),
        (5, v6(3, 5, &[])),
        (6, v6(3, 7, &[0, 13, 0, 2, 0, 3])),
        (7, v6(4, 6, &[])),
        // Well-framed status-code option with an invalid 1-byte payload counts as invalid_options
        (8, v6(4, 7, &[0, 13, 0, 1, 0])),
    ])?;
    for name in ["v6_solicit", "v6_request"] {
        assert_eq!(
            value.pointer(&format!("/transactions/{name}/completed")),
            Some(&json!(1))
        );
    }
    assert_eq!(
        value.pointer("/transactions/v6_renew/failed"),
        Some(&json!(1))
    );
    assert_eq!(
        value.pointer("/transactions/v6_rebind/incomplete"),
        Some(&json!(1))
    );
    assert_eq!(value.get("out_of_order"), Some(&json!(1)));
    assert_eq!(value.get("invalid_options"), Some(&json!(1)));
    Ok(())
}

#[test]
fn rapid_commit_requires_both_options_and_nested_errors_count() -> Result<()> {
    let rapid = [0, 14, 0, 0];
    let value = report([
        (0, v6(1, 1, &rapid)),
        (1, v6(1, 7, &[])),
        (2, v6(1, 7, &rapid)),
        (3, v6(2, 4, &[])),
        (4, v6(2, 7, &[0, 4, 0, 10, 0, 0, 0, 1, 0, 13, 0, 2, 0, 4])),
    ])?;
    assert_eq!(
        value.pointer("/transactions/v6_solicit/min_ns"),
        Some(&json!(2_000_000))
    );
    assert_eq!(
        value.pointer("/transactions/v6_confirm/failed"),
        Some(&json!(1))
    );
    assert_eq!(value.get("out_of_order"), Some(&json!(1)));
    Ok(())
}

#[test]
fn full_table_still_finishes_known_keys() -> Result<()> {
    let starts = (0u16..=4096).map(|id| {
        let [hi, lo] = id.to_be_bytes();
        (0, Message::V6(vec![11, 222, hi, lo]))
    });
    let value = report(starts.chain([(1, Message::V6(vec![7, 222, 0, 0]))]))?;
    assert_eq!(value.get("limit"), Some(&json!(1)));
    assert_eq!(
        value.pointer("/transactions/v6_information_request/completed"),
        Some(&json!(1))
    );
    assert_eq!(
        value.pointer("/transactions/v6_information_request/incomplete"),
        Some(&json!(4095))
    );
    Ok(())
}

#[test]
fn same_id_can_start_request_after_advertise() -> Result<()> {
    let value = report([1, 2, 3, 7, 7].map(|kind| (0, v6(1, kind, &[]))))?;
    for name in ["v6_solicit", "v6_request"] {
        assert_eq!(
            value.pointer(&format!("/transactions/{name}/completed")),
            Some(&json!(1))
        );
    }
    assert_eq!(value.get("duplicates"), Some(&json!(1)));
    assert_eq!(value.get("out_of_order"), Some(&json!(0)));
    Ok(())
}

#[test]
fn direct_operations_close_only_on_reply() -> Result<()> {
    let value = report([5, 6, 8, 9, 11].into_iter().flat_map(|kind| {
        [
            (0, v6(kind, kind, &[])),
            (1, v6(kind, 7, &[0, 13, 0, 2, 0, 0])),
        ]
    }))?;
    for name in [
        "renew",
        "rebind",
        "release",
        "decline",
        "information_request",
    ] {
        assert_eq!(
            value.pointer(&format!("/transactions/v6_{name}/completion_bps")),
            Some(&json!(10_000))
        );
    }
    Ok(())
}

#[test]
fn option_budget_and_invalid_singletons_preserve_pending_exchange() -> Result<()> {
    let value = report([
        (0, v6(1, 3, &[])),
        (1, v6(1, 7, &[0, 14, 0, 0].repeat(2))),
        (2, v6(1, 7, &[0, 1, 0, 2, 0, 1].repeat(2))),
        (3, v6(1, 7, &[0, 100, 0, 0].repeat(129))),
        (4, v6(1, 7, &[0, 100, 0, 0].repeat(128))),
    ])?;
    assert_eq!(value.get("invalid_options"), Some(&json!(3)));
    assert_eq!(
        value.pointer("/transactions/v6_request/max_ns"),
        Some(&json!(4_000_000))
    );
    Ok(())
}

#[test]
fn bound_requests_use_delivery_scope() -> Result<()> {
    let addressed = |id, destination| -> Result<Message> {
        let Message::V4(body, _) = v4(id, 3, true) else {
            return Err("missing DHCPv4 body".into());
        };
        Ok(Message::V4(body, destination))
    };
    let value = report([
        (1, addressed(1, [192, 0, 2, 10])?),
        (2, v4(1, 5, true)),
        (3, addressed(2, [255; 4])?),
        (4, v4(2, 6, true)),
        (5, addressed(3, [0; 4])?),
    ])?;
    assert_eq!(
        value.pointer("/transactions/v4_renew/completed"),
        Some(&json!(1))
    );
    assert_eq!(
        value.pointer("/transactions/v4_rebind/failed"),
        Some(&json!(1))
    );
    assert_eq!(
        value.pointer("/transactions/v4_renew_or_rebind/incomplete"),
        Some(&json!(1))
    );
    Ok(())
}
