use serde_json::{Value, json};
use std::{
    error::Error,
    fs,
    process::{Command, Output},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn capture(records: impl IntoIterator<Item = (u32, Vec<u8>)>) -> Result<Vec<u8>> {
    let mut data = crate::pcap_support::empty_pcap();
    for (ms, frame) in records {
        crate::pcap_support::append_pcap_record(&mut data, ms / 1000, ms % 1000 * 1000, &frame)?;
    }
    Ok(data)
}

fn history(data: &[u8], args: &[&str]) -> Result<Output> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("private.pcap");
    fs::write(&path, data)?;
    Ok(Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("history")
        .arg(path)
        .args(args)
        .output()?)
}

fn report(data: &[u8], args: &[&str]) -> Result<Value> {
    let output = history(data, args)?;
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout)?;
    for private in [
        "private",
        "deadbeef",
        "3735928559",
        "secret",
        "de:ad",
        "transaction_id",
    ] {
        assert!(!text.to_ascii_lowercase().contains(private), "{text}");
    }
    Ok(serde_json::from_str(&text)?)
}

fn ethernet(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut packet = vec![0xde, 0xad, 0xbe, 0xef, 0, 1, 0xde, 0xad, 0xbe, 0xef, 0, 2];
    packet.extend(kind.to_be_bytes());
    packet.extend(body);
    packet
}

#[test]
fn sparse_windows_count_backward_steps() -> Result<()> {
    let start = ethernet(0x888e, &[2, 1, 0, 0]);
    let data = capture([1500, 2499, 2500, 1499, 1501, u32::MAX].map(|ms| (ms, start.clone())))?;
    let value = report(&data, &[])?;
    assert_eq!(value.get("window_ms"), Some(&json!(1000)));
    assert_eq!(value.get("regressing_timestamps"), Some(&json!(1)));
    assert_eq!(value.pointer("/bins/0/index"), Some(&json!(-1)));
    assert_eq!(value.pointer("/bins/1/frames"), Some(&json!(3)));
    assert_eq!(value.pointer("/bins/2/protocols/eapol"), Some(&json!(1)));
    assert_eq!(value.pointer("/events/eapol_start"), Some(&json!(6)));
    Ok(())
}

#[test]
fn rejects_invalid_input_before_output() -> Result<()> {
    let mut data = capture([(0, vec![0; 14])])?;
    let zero = history(&data, &["--window-ms", "0"])?;
    assert!(!zero.status.success() && zero.stdout.is_empty());
    data.push(1);
    let tail = history(&data, &[])?;
    assert!(!tail.status.success() && tail.stdout.is_empty());
    Ok(())
}

fn ip(v6: bool, protocol: u8, body: &[u8]) -> Result<Vec<u8>> {
    let mut bytes = if v6 { vec![96, 0, 0, 0] } else { vec![69, 0] };
    bytes.extend(u16::try_from(body.len() + if v6 { 0 } else { 20 })?.to_be_bytes());
    if v6 {
        bytes.extend([protocol, 255]);
        bytes.extend([0; 32]);
    } else {
        bytes.extend([0, 0, 0, 0, 255, protocol]);
        bytes.extend([0; 10]);
    }
    bytes.extend(body);
    Ok(ethernet(if v6 { 0x86dd } else { 0x0800 }, &bytes))
}

fn udp(v6: bool, ports: (u16, u16), body: &[u8]) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for word in [ports.0, ports.1, u16::try_from(body.len() + 8)?, 0] {
        bytes.extend(word.to_be_bytes());
    }
    bytes.extend(body);
    ip(v6, 17, &bytes)
}

fn dhcp(kind: u8) -> Result<Vec<u8>> {
    let reply = matches!(kind, 2 | 5 | 6);
    let mut body = vec![if reply { 2 } else { 1 }, 1, 6, 0, 222, 173, 190, 239];
    body.resize(28, 0);
    body.extend(b"secret");
    body.resize(236, 0);
    body.extend([99, 130, 83, 99, 0, 53, 1, kind, 255]);
    udp(false, if reply { (67, 68) } else { (68, 67) }, &body)
}

#[test]
fn exchanges_are_paired_once_per_stage() -> Result<()> {
    let data = capture([
        (0, dhcp(1)?),
        (5, dhcp(1)?),
        (10, dhcp(2)?),
        (11, dhcp(2)?),
        (12, dhcp(3)?),
        (11, dhcp(5)?),
        (20, udp(true, (546, 547), &[1, 222, 173, 190])?),
        (30, udp(true, (547, 546), &[2, 222, 173, 190])?),
    ])?;
    let value = report(&data, &["--window-ms", "10"])?;
    assert_eq!(value.pointer("/events/dhcp_discover"), Some(&json!(2)));
    assert_eq!(
        value.pointer("/timing/discover_offer/samples"),
        Some(&json!(1))
    );
    assert_eq!(
        value.pointer("/timing/discover_offer/min_ns"),
        Some(&json!(10_000_000))
    );
    assert_eq!(
        value.pointer("/timing/request_ack/regressing"),
        Some(&json!(1))
    );
    assert_eq!(
        value.pointer("/timing/solicit_advertise/max_ns"),
        Some(&json!(10_000_000))
    );
    Ok(())
}

#[test]
fn counts_only_valid_control_events() -> Result<()> {
    let mut hello = vec![0, 0, 16, 3, 10, 100, 1, 0];
    hello.extend(b"secret!!");
    hello.extend([0; 4]);
    let packet = udp(false, (1985, 1985), &hello)?;
    let data = capture([
        (0, packet.clone()),
        (3000, packet),
        (
            3001,
            ip(false, 112, &[33, 1, 100, 1, 0, 1, 0, 0, 1, 2, 3, 4])?,
        ),
        (3010, ip(false, 112, &[33, 1])?),
        (
            3020,
            ip(
                true,
                58,
                &[134, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            )?,
        ),
        (3030, ip(false, 2, &[17, 0, 0, 0, 0, 0, 0, 0])?),
        (3040, ethernet(0x88e5, &[8, 0, 0, 0, 0, 1])),
    ])?;
    let value = report(&data, &[])?;
    assert_eq!(
        value.pointer("/timing/hsrp_v1/max_ns"),
        Some(&json!(3_000_000_000_u64))
    );
    assert_eq!(value.pointer("/validation/vrrp/truncated"), Some(&json!(1)));
    for name in [
        "vrrp_v2",
        "router_advertisement",
        "igmp_query",
        "macsec_encrypted",
    ] {
        assert_eq!(
            value.pointer(&format!("/events/{name}")),
            Some(&json!(1)),
            "{value}"
        );
    }
    Ok(())
}

#[test]
fn untimed_records_are_never_assigned_to_windows() -> Result<()> {
    let mut data = Vec::new();
    // Little-endian section, Ethernet interface and simple packet with no timestamp
    for word in [
        0x0a0d_0d0a_u32,
        28,
        0x1a2b_3c4d,
        1,
        u32::MAX,
        u32::MAX,
        28,
        1,
        20,
        1,
        65535,
        20,
        3,
        36,
        18,
    ] {
        data.extend(word.to_le_bytes());
    }
    data.extend(ethernet(0x888e, &[2, 2, 0, 0]));
    data.extend([0, 0, 36, 0, 0, 0]);
    let value = report(&data, &[])?;
    assert_eq!(value.get("missing_timestamps"), Some(&json!(1)));
    assert_eq!(value.get("bins"), Some(&json!([])));
    assert_eq!(value.pointer("/events/eapol_logoff"), Some(&json!(1)));
    Ok(())
}

#[test]
fn excess_windows_preserve_totals() -> Result<()> {
    let data = capture((0..4098).map(|ms| (ms, ethernet(0x888e, &[2, 1, 0, 0]))))?;
    let value = report(&data, &["--window-ms", "1"])?;
    assert_eq!(
        value.get("bins").and_then(Value::as_array).map(Vec::len),
        Some(4096)
    );
    assert_eq!(value.get("unbinned_limit"), Some(&json!(2)));
    assert_eq!(value.pointer("/events/eapol_start"), Some(&json!(4098)));
    Ok(())
}

#[test]
fn nak_consumes_pending_request() -> Result<()> {
    let data = capture([(0, dhcp(3)?), (1, dhcp(6)?), (2, dhcp(5)?)])?;
    let value = report(&data, &[])?;
    assert_eq!(
        value.pointer("/timing/request_nak/samples"),
        Some(&json!(1))
    );
    assert!(value.pointer("/timing/request_ack").is_none());
    Ok(())
}

#[test]
fn version_counts_include_nonperiodic_control_messages() -> Result<()> {
    let mut hello = vec![1, 40, 2, 0, 6, 4, 0, 1];
    hello.resize(42, 0);
    let packet = udp(false, (1985, 1985), &hello)?;
    *hello.get_mut(3).ok_or("missing opcode")? = 1;
    let coup = udp(false, (1985, 1985), &hello)?;
    let vrrp = ip(false, 112, &[49, 1, 100, 1, 0, 100, 0, 0, 1, 2, 3, 4])?;
    let data = capture([
        (0, packet.clone()),
        (1, coup),
        (2, packet),
        (3, vrrp.clone()),
        (6, vrrp),
    ])?;
    let value = report(&data, &[])?;
    assert_eq!(value.pointer("/events/hsrp_v2"), Some(&json!(3)));
    assert_eq!(
        value.pointer("/timing/hsrp_v2/min_ns"),
        Some(&json!(2_000_000))
    );
    assert_eq!(
        value.pointer("/timing/vrrp_v3/max_ns"),
        Some(&json!(3_000_000))
    );
    Ok(())
}

#[test]
fn bounds_pending_transactions_and_reuses_slots() -> Result<()> {
    let mut records = Vec::new();
    for n in 0..4097_u16 {
        let [a, b] = n.to_be_bytes();
        records.push((0, udp(true, (546, 547), &[3, 0, a, b])?));
    }
    records.push((1, udp(true, (547, 546), &[7, 0, 0, 0])?));
    records.push((2, udp(true, (546, 547), &[3, 0, 16, 0])?));
    records.push((3, udp(true, (547, 546), &[7, 0, 16, 0])?));
    let value = report(&capture(records)?, &[])?;
    assert_eq!(value.get("timing_limit"), Some(&json!(1)));
    assert_eq!(
        value.pointer("/timing/request_reply/samples"),
        Some(&json!(2))
    );
    Ok(())
}

#[test]
fn projects_fields_and_filters_invalid_lifecycle_messages() -> Result<()> {
    let mut mka = vec![3, 5, 0, 48, 3, 0, 0, 28];
    mka.resize(52, 0);
    let data = capture([
        (0, ethernet(0x888e, &mka)),
        (1, ethernet(0x888e, &[3, 5, 0, 0])),
        (2, ethernet(0x8847, &[0, 0, 1, 64])),
        (3, ip(true, 58, &[133, 0, 0, 0, 0, 0, 0, 0])?),
        (4, ip(true, 58, &[143, 0, 0, 0, 0, 0, 0, 0])?),
        (5, udp(true, (546, 547), &[1, 2])?),
        // Option length extending past the UDP payload must not record events or latency
        (6, udp(true, (546, 547), &[1, 0, 0, 9, 0, 1, 0, 10, 0])?),
        (7, udp(true, (547, 546), &[2, 0, 0, 9, 0, 1, 0, 10, 0])?),
    ])?;
    let value = report(&data, &[])?;
    assert!(value.pointer("/events/dhcpv6_solicit").is_none());
    assert!(value.pointer("/events/dhcpv6_advertise").is_none());
    assert!(value.pointer("/timing/solicit_advertise").is_none());
    assert_eq!(
        value.pointer("/validation/dhcpv6/malformed"),
        Some(&json!(2))
    );
    for field in [
        "/events/mka",
        "/validation/mka/malformed",
        "/projected_field_counts/mpls.stack_depth",
        "/events/router_solicitation",
        "/events/mld_report",
        "/validation/dhcpv6/truncated",
    ] {
        assert_eq!(value.pointer(field), Some(&json!(1)), "{field} {value}");
    }
    Ok(())
}

#[test]
fn refuses_stdin_even_for_a_valid_capture() -> Result<()> {
    use std::{io::Write, process::Stdio};
    let mut child = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(["history", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().ok_or("missing pipe")?;
    if let Err(error) = input.write_all(&capture([])?)
        && error.kind() != std::io::ErrorKind::BrokenPipe
    {
        return Err(error.into());
    }
    drop(input);
    let output = child.wait_with_output()?;
    assert!(!output.status.success() && output.stdout.is_empty());
    Ok(())
}

#[test]
fn separates_clients_and_counts_renewals() -> Result<()> {
    let mut unrelated = dhcp(5)?;
    *unrelated.get_mut(42 + 28).ok_or("missing client")? = 1;
    let data = capture([
        (0, dhcp(3)?),
        (1, unrelated),
        (4, dhcp(5)?),
        (5, udp(true, (546, 547), &[5, 1, 2, 3])?),
        (9, udp(true, (547, 546), &[7, 1, 2, 3])?),
    ])?;
    let value = report(&data, &[])?;
    assert_eq!(
        value.pointer("/timing/request_ack/min_ns"),
        Some(&json!(4_000_000))
    );
    assert_eq!(value.pointer("/events/dhcpv6_renew"), Some(&json!(1)));
    Ok(())
}

#[test]
fn separates_advertised_changes_from_notifications() -> Result<()> {
    let mut rapid = vec![66, 66, 3, 0, 0, 2, 2, 1];
    rapid.resize(39, 0);
    let mut mst = rapid.clone();
    *mst.get_mut(5).ok_or("missing version")? = 3;
    mst.extend([0, 64]);
    mst.resize(105, 0);
    let data = capture([
        (0, ethernet(39, &rapid)),
        (1000, ethernet(105, &mst)),
        (1010, ethernet(7, &[66, 66, 3, 0, 0, 0, 128])),
        (1020, ethernet(8, &[66, 66, 3, 0, 0, 2, 2, 1])),
        (1030, dhcp(1)?),
    ])?;
    let value = report(&data, &[])?;
    for key in [
        "/bins/0/events/stp_change_flag",
        "/bins/1/events/stp_change_flag",
        "/bins/1/events/stp_notification",
        "/bins/1/events/dhcp_discover",
        "/distributions/stp.version/2",
        "/distributions/stp.version/3",
        "/validation/stp/malformed",
    ] {
        assert_eq!(value.pointer(key), Some(&json!(1)), "{key} {value}");
    }
    assert_eq!(value.pointer("/events/stp_change_flag"), Some(&json!(2)));
    assert_eq!(value.pointer("/validation/stp/observed"), Some(&json!(3)));
    Ok(())
}

#[test]
fn counts_valid_ttls_and_encapsulation_depth() -> Result<()> {
    let lldp = [2, 7, 4, 0, 1, 2, 3, 4, 5, 4, 2, 5, 65, 6, 2, 0, 120, 0, 0];
    let data = capture([
        (0, ethernet(0x88cc, &lldp)),
        (1, ethernet(0x88cc, lldp.split_at(17).0)),
        (
            2,
            ethernet(
                0x88a8,
                &[0, 1, 129, 0, 0, 2, 136, 71, 0, 0, 0, 63, 0, 0, 1, 63],
            ),
        ),
    ])?;
    let value = report(&data, &[])?;
    for key in [
        "/distributions/lldp.ttl_seconds/120",
        "/distributions/ethernet.vlan_count/2",
        "/distributions/mpls.stack_depth/2",
    ] {
        assert_eq!(value.pointer(key), Some(&json!(1)), "{key} {value}");
    }
    assert_eq!(
        value.pointer("/distributions/ethernet.vlan_count/0"),
        Some(&json!(2))
    );
    Ok(())
}

#[test]
fn correlates_only_complete_saved_eap_exchanges() -> Result<()> {
    let request = ethernet(0x888e, &[2, 0, 0, 5, 1, 7, 0, 5, 1]);
    let mut response = ethernet(0x888e, &[2, 0, 0, 5, 2, 7, 0, 5, 1]);
    response.get_mut(..12).ok_or("source")?.rotate_left(6);
    let data = capture([
        (0, request.clone()),
        (1, request.clone()),
        (2, response.clone()),
        (5, ethernet(0x888e, &[2, 0, 0, 4, 3, 7, 0, 4])),
        (6, request.clone()),
        (8, response),
        (9, ethernet(0x888e, &[2, 0, 0, 4, 4, 7, 0, 4])),
        (10, request),
        (11, ethernet(0x888e, &[2, 0, 0, 4, 3, 8, 0, 4])),
        (12, ethernet(0x888e, &[2, 0, 0, 4, 3, 7, 0, 5])),
    ])?;
    let value = report(&data, &[])?;
    for name in [
        "success",
        "failure",
        "pending",
        "repeated_requests",
        "unmatched_result",
    ] {
        assert_eq!(
            value.pointer(&format!("/authentication/{name}")),
            Some(&json!(1)),
            "{name} {value}"
        );
    }
    assert_eq!(
        value.pointer("/authentication/duration/min_ns"),
        Some(&json!(3_000_000))
    );
    assert_eq!(
        value.pointer("/authentication/duration/max_ns"),
        Some(&json!(5_000_000))
    );
    Ok(())
}

#[test]
fn separates_checksum_evidence_and_transition_timing() -> Result<()> {
    let mut hello = vec![1, 40, 2, 0, 4, 6, 0, 1];
    hello.resize(42, 0);
    let standby = udp(true, (2029, 2029), &hello)?;
    *hello.get_mut(4).ok_or("state")? = 6;
    let active = udp(true, (2029, 2029), &hello)?;
    let data = capture([
        (0, standby),
        (1, active.clone()),
        (4, active),
        (
            5,
            ip(false, 112, &[49, 1, 100, 1, 0, 100, 0, 0, 1, 2, 3, 4])?,
        ),
    ])?;
    let value = report(&data, &[])?;
    assert_eq!(value.pointer("/events/hsrp_v2"), Some(&json!(3)));
    assert_eq!(value.pointer("/events/hsrp_state_change"), Some(&json!(1)));
    assert_eq!(
        value.pointer("/timing/hsrp_v2/mean_ns"),
        Some(&json!(2_000_000))
    );
    assert_eq!(
        value.pointer("/timing/hsrp_v2/range_ns"),
        Some(&json!(2_000_000))
    );
    assert_eq!(
        value.pointer("/timing/hsrp_state_repeated/min_ns"),
        Some(&json!(3_000_000))
    );
    assert_eq!(
        value.pointer("/timing/hsrp_state_change/max_ns"),
        Some(&json!(1_000_000))
    );
    assert_eq!(
        value.pointer("/events/vrrp_checksum_invalid"),
        Some(&json!(1))
    );
    assert_eq!(
        value.pointer("/events/hsrp_checksum_invalid"),
        Some(&json!(3))
    );
    Ok(())
}

#[test]
fn strict_windows_preserve_late_frames_and_report_overflow() -> Result<()> {
    let limit = u32::try_from(crate::replay_time::MAX_WINDOWS)?;
    let records = (0..limit).chain([0]).map(|i| (i * 1000, vec![0; 14]));
    let mut data = capture(records)?;
    let exact = report(&data, &["--strict-windows"])?;
    assert_eq!(exact.pointer("/bins/0/frames"), Some(&json!(2)));
    crate::pcap_support::append_pcap_record(&mut data, limit, 0, &[0; 14])?;
    let strict = history(&data, &["--strict-windows"])?;
    assert_eq!(strict.status.code(), Some(3));
    let output: Value = serde_json::from_slice(&strict.stdout)?;
    assert_eq!(output, report(&data, &[])?);
    assert_eq!(output.get("unbinned_limit"), Some(&json!(1)));
    Ok(())
}
