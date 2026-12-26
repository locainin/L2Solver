use std::{error::Error, process::Command, sync::atomic::AtomicBool};

use clap::Parser;
use l2_active_cli::{ActiveCommand, ActiveOutcome, Cli, Dot1xCommand, execute};

#[test]
fn eapol_start_acknowledgement_and_pre_discovery_cancellation() -> Result<(), Box<dyn Error>> {
    for (args, expected_flag) in [
        (
            &["dot1x", "probe", "--interface", "l2s-no-test"][..],
            "allow-eapol-start",
        ),
        (
            &[
                "dot1x",
                "probe",
                "--interface",
                "l2s-no-test",
                "--allow-eapol-start",
            ][..],
            "dedicated-interface",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_l2solver-active"))
            .args(args)
            .output()?;
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains(expected_flag));
    }

    let mut cli = Cli::try_parse_from([
        "l2solver-active",
        "dot1x",
        "probe",
        "--interface",
        "l2s-no-test",
        "--allow-eapol-start",
        "--dedicated-interface",
        "--format",
        "json",
    ])?;
    let mut output = Vec::new();
    assert_eq!(
        execute(&cli.active, &AtomicBool::new(true), &mut output)?,
        ActiveOutcome::Cancelled
    );
    let report: serde_json::Value = serde_json::from_slice(&output)?;
    assert_eq!(
        report.pointer("/tx/attempted"),
        Some(&serde_json::Value::Bool(false))
    );
    assert_eq!(
        report
            .pointer("/cleanup/state")
            .and_then(serde_json::Value::as_str),
        Some("not_started")
    );

    let ActiveCommand::Dot1x {
        command: Dot1xCommand::Probe(options),
    } = &mut cli.active.command
    else {
        return Err("expected 802.1X probe".into());
    };
    options.dedicated_interface = false;
    let error = execute(&cli.active, &AtomicBool::new(false), &mut Vec::new())
        .err()
        .ok_or("missing error")?;
    assert_eq!(
        (error.code(), error.stage()),
        ("permission_denied", "scope")
    );

    let ActiveCommand::Dot1x {
        command: Dot1xCommand::Probe(options),
    } = &mut cli.active.command
    else {
        return Err("expected 802.1X probe".into());
    };
    options.dedicated_interface = true;
    options.allow_eapol_start = false;
    let error = execute(&cli.active, &AtomicBool::new(false), &mut Vec::new())
        .err()
        .ok_or("missing error")?;
    assert_eq!(error.code(), "permission_denied");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn dot1x_cli_observes_owned_veth_request_and_confirms_cleanup() -> Result<(), Box<dyn Error>> {
    if crate::namespace::child_mode("dot1x")? {
        let interface = std::env::var("L2_TEST_DOT1X_INTERFACE")?;
        let helper = std::env::var_os("L2_TEST_ACTIVE_HELPER").ok_or("missing helper")?;
        let output = crate::namespace::command()
            .args([
                "dot1x",
                "probe",
                "--interface",
                &interface,
                "--allow-eapol-start",
                "--dedicated-interface",
                "--timeout-ms",
                "600",
                "--format",
                "json",
                "--helper",
            ])
            .arg(helper)
            .output()?;
        let report = crate::namespace::completed(&output, "dot1x_probe")?;
        crate::namespace::accepted(&report, 60);
        assert_eq!(crate::json_u64(&report, "/requests/0/identifier")?, 41);
        assert_eq!(crate::json_u64(&report, "/requests/0/request_type")?, 1);
        assert!(!crate::json_bool(&report, "/authenticated")?);
        return Ok(());
    }
    crate::namespace::run_veth_fixture(
        "../l2-active/tests/dot1x/fixtures/veth.py",
        "dot1x",
        "dot1x::dot1x_cli_observes_owned_veth_request_and_confirms_cleanup",
        // Exercise a cold Scapy import even on runners with cached Python bytecode
        &[
            ("PYTHONPYCACHEPREFIX", env!("CARGO_TARGET_TMPDIR")),
            ("PYTHONDONTWRITEBYTECODE", "1"),
        ],
        &["start_captured=true request_captured=true"],
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn mka_cli_observes_owned_veth_posture_without_disclosing_frame() -> Result<(), Box<dyn Error>> {
    if crate::namespace::child_mode("mka")? {
        let interface = std::env::var("L2_TEST_MKA_INTERFACE")?;
        let (report, text) = crate::namespace::run_cli_json(
            &[
                "dot1x",
                "mka-posture",
                "--interface",
                &interface,
                "--allow-eapol-start",
                "--dedicated-interface",
            ],
            "600",
        )?;
        assert_eq!(crate::json_str(&report, "/operation")?, "mka_posture");
        assert_eq!(crate::json_str(&report, "/status")?, "observed");
        assert_eq!(crate::json_str(&report, "/completion")?, "complete");
        assert!(crate::json_bool(&report, "/cleanup/confirmed")?);
        assert_eq!(crate::json_u64(&report, "/tx/accepted_packets")?, 1);
        assert_eq!(crate::json_u64(&report, "/tx/accepted_bytes")?, 60);
        assert_eq!(
            crate::json_str(&report, "/postures/0/source_mac")?,
            "02:00:00:00:00:02"
        );
        assert!(crate::json_bool(&report, "/postures/0/key_server")?);
        assert!(!crate::json_bool(
            &report,
            "/postures/0/cryptographically_verified"
        )?);
        assert!(!text.contains("PRIVATE-KEY-DATA") && !text.contains("frame_hex"));
        return Ok(());
    }
    crate::namespace::run_veth_fixture(
        "../l2-active/tests/mka/fixtures/veth.py",
        "mka",
        "dot1x::mka_cli_observes_owned_veth_posture_without_disclosing_frame",
        &[],
        &[
            "start_captured=true mka_delivered=true",
            "cleanup_confirmed=true",
        ],
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn eapol_key_cli_relays_a_pinned_bidirectional_exchange_without_disclosing_key_material()
-> Result<(), Box<dyn Error>> {
    if crate::namespace::child_mode("eapol-key-relay")? {
        let auth = std::env::var("L2_TEST_EAPOL_KEY_AUTH_INTERFACE")?;
        let supp = std::env::var("L2_TEST_EAPOL_KEY_SUPP_INTERFACE")?;
        let (report, _) = crate::namespace::run_cli_json(
            &[
                "dot1x",
                "key-relay",
                "--authenticator-interface",
                &auth,
                "--supplicant-interface",
                &supp,
                "--authenticator-mac",
                "02:00:00:00:00:a1",
                "--supplicant-mac",
                "02:00:00:00:00:b1",
                "--max-relay-frames",
                "2",
                "--allow-eapol-key-relay",
                "--dedicated-interfaces",
            ],
            "1200",
        )?;
        assert_eq!(crate::json_str(&report, "/operation")?, "eapol_key_relay");
        assert_eq!(crate::json_str(&report, "/completion")?, "complete");
        assert_eq!(
            crate::json_str(&report, "/status")?,
            "bidirectional_key_exchange_relayed"
        );
        assert_eq!(crate::json_u64(&report, "/relayed_frames")?, 2);
        assert!(crate::json_bool(&report, "/bidirectional")?);
        let entries = crate::json_array(&report, "/entries")?;
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|entry| {
            entry
                .get("replay_counter")
                .and_then(serde_json::Value::as_u64)
                == Some(7)
                && entry
                    .get("cryptographically_verified")
                    .and_then(serde_json::Value::as_bool)
                    == Some(false)
                && ["nonce", "eapol", "frame", "key_data_bytes", "mic_bytes"]
                    .iter()
                    .all(|key| entry.get(key).is_none())
        }));
        return Ok(());
    }
    crate::namespace::run_veth_fixture(
        "../l2-active/tests/dot1x/fixtures/eapol_key_veth.py",
        "eapol-key-relay",
        "dot1x::eapol_key_cli_relays_a_pinned_bidirectional_exchange_without_disclosing_key_material",
        &[],
        &[
            "auth_to_supp=true supp_to_auth=true",
            "cleanup_confirmed=true",
        ],
    )?;
    Ok(())
}
