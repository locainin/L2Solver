use std::error::Error;

#[test]
fn pppoe_cli_exchanges_discovery_frames_and_confirms_helper_cleanup() -> Result<(), Box<dyn Error>>
{
    if crate::namespace::child_mode("pppoe")? {
        let interface = std::env::var("L2_TEST_PPPOE_INTERFACE")?;
        let (report, text) = crate::namespace::run_cli_json(
            &[
                "pppoe",
                "discover",
                "--interface",
                &interface,
                "--service-name",
                "managed-service",
                "--expected-access-concentrator",
                "02:00:00:00:00:02",
            ],
            "500",
        )?;
        assert_eq!(crate::json_str(&report, "/operation")?, "pppoe_discover");
        assert_eq!(crate::json_str(&report, "/status")?, "matched_expected");
        assert_eq!(crate::json_str(&report, "/completion")?, "complete");
        assert!(crate::json_bool(&report, "/cleanup/confirmed")?);
        assert_eq!(crate::json_u64(&report, "/rx/capture_loss")?, 0);
        assert_eq!(crate::json_u64(&report, "/tx/accepted_packets")?, 1);
        assert_eq!(crate::json_u64(&report, "/tx/accepted_bytes")?, 60);
        assert_eq!(
            crate::json_str(&report, "/offers/0/source_mac")?,
            "02:00:00:00:00:02"
        );
        assert_eq!(
            crate::json_str(&report, "/offers/0/access_concentrator_name")?,
            "ac-east"
        );
        assert_eq!(
            crate::json_str(&report, "/offers/0/service_name")?,
            "managed-service"
        );
        assert!(crate::json_bool(&report, "/offers/0/matches_expected")?);
        assert_eq!(crate::json_u64(&report, "/offers/0/ac_cookie_bytes")?, 4);
        assert_eq!(
            crate::json_u64(&report, "/offers/0/relay_session_id_bytes")?,
            4
        );
        assert!(
            !text.contains("01020304") && !text.contains("05060708") && !text.contains("frame_hex")
        );
        return Ok(());
    }
    crate::namespace::run_veth_fixture(
        "../l2-active/tests/pppoe/fixtures/veth.py",
        "pppoe",
        "pppoe::pppoe_cli_exchanges_discovery_frames_and_confirms_helper_cleanup",
        &[],
        &[
            "padi_captured=true pado_delivered=true",
            "cleanup_confirmed=true",
        ],
    )?;
    Ok(())
}
