use std::{io, path::Path, sync::atomic::AtomicBool};

use clap::Parser;

use super::{Error, OutputFormat, parse_snapshot_bytes, read_snapshot};
use crate::ActiveOutcome;

#[derive(Parser)]
struct TestCli {
    #[command(subcommand)]
    command: crate::ActiveCommand,
}

#[test]
fn snapshot_parser_accepts_name_and_vtp_acquire_name_hex_formats()
-> Result<(), Box<dyn std::error::Error>> {
    use l2_active::switching::vtp::VtpEthernetVlan;

    let with_name = br#"{"vlans":[{"id":1,"status":0,"vlan_type":1,"mtu":1500,"said":100001,"name":"default"}]}"#;
    let parsed = parse_snapshot_bytes(with_name)?;
    assert_eq!(parsed.len(), 1);
    assert_eq!(
        parsed.first().map(VtpEthernetVlan::name),
        Some(b"default".as_slice())
    );

    let acquire_snapshot = br#"{"source_mac":"02:00:00:00:00:01","version":2,"domain":"lab","revision":5,"vlan_count":1,"vlans":[{"id":1,"status":0,"vlan_type":1,"mtu":1500,"said":100001,"name_hex":"64656661756c74","tlvs":[]}]}"#;
    let parsed_hex = parse_snapshot_bytes(acquire_snapshot)?;
    assert_eq!(parsed_hex.len(), 1);
    assert_eq!(
        parsed_hex.first().map(VtpEthernetVlan::name),
        Some(b"default".as_slice())
    );

    let acquire_report = br#"{"operation":"vtp_database_acquire","status":"database_acquired","snapshot":{"source_mac":"02:00:00:00:00:01","version":2,"domain":"lab","revision":5,"vlan_count":1,"vlans":[{"id":1,"status":0,"vlan_type":1,"mtu":1500,"said":100001,"name_hex":"64656661756c74","tlvs":[]}]}}"#;
    let parsed_report = parse_snapshot_bytes(acquire_report)?;
    assert_eq!(parsed_report.len(), 1);
    assert_eq!(
        parsed_report.first().map(VtpEthernetVlan::name),
        Some(b"default".as_slice())
    );

    // Reject ambiguous entry carrying both name and name_hex
    let both = br#"{"vlans":[{"id":1,"status":0,"vlan_type":1,"mtu":1500,"said":100001,"name":"default","name_hex":"64656661756c74"}]}"#;
    assert!(parse_snapshot_bytes(both).is_err());

    // Reject unknown fields in strict snapshot schema
    let unknown = br#"{"vlans":[{"id":1,"status":0,"vlan_type":1,"mtu":1500,"said":100001,"name":"default"}],"unexpected":true}"#;
    assert!(parse_snapshot_bytes(unknown).is_err());
    Ok(())
}

#[test]
fn missing_snapshot_preserves_not_found_io_error_classification() {
    let missing = Path::new("/nonexistent-l2solver-vtp-snapshot-file.json");
    let err = read_snapshot(missing);
    assert!(
        matches!(err, Err(Error::Scope(ref io_err)) if io_err.kind() == io::ErrorKind::NotFound),
        "unexpected error: {err:?}"
    );
    if let Err(error) = err {
        assert_eq!(error.code(), "not_found");
    }
}

#[test]
fn preflight_cancellation_uses_consistent_vtp_operation_names()
-> Result<(), Box<dyn std::error::Error>> {
    let common = "--interface eth0 --domain lab --revision 1 --snapshot /tmp/snap.json --updater 192.0.2.1 --allow-vlan-advertisement --dedicated-interface";
    let cases = [
        (
            format!("active vtp add-vlan {common} --vlan-id 20 --vlan-name ops"),
            "vtp_add_vlan",
        ),
        (
            format!("active vtp delete-vlan {common} --vlan-id 20"),
            "vtp_delete_vlan",
        ),
        (
            format!("active vtp delete-all-vlans {common}"),
            "vtp_delete_all_vlans",
        ),
    ];
    for (command_line, expected_op) in cases {
        let parsed = TestCli::try_parse_from(command_line.split_whitespace())?;
        let mut out = Vec::new();
        let outcome = crate::execute(
            &crate::ActiveArgs {
                format: OutputFormat::Json,
                command: parsed.command,
            },
            &AtomicBool::new(true),
            &mut out,
        )?;
        assert_eq!(outcome, ActiveOutcome::Cancelled);
        let json: serde_json::Value = serde_json::from_slice(&out)?;
        assert_eq!(
            json.get("operation").and_then(serde_json::Value::as_str),
            Some(expected_op)
        );
    }
    Ok(())
}
