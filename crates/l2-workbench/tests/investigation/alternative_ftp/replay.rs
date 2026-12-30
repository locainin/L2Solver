//! Opt-in replay of the original capture tuples, including non-mail traffic

use l2_workbench::store::{Options, Result, Store};
use serde_json::Value;
use std::{fs::File, path::PathBuf};

#[test]
#[ignore = "set L2_CAPTURE_FIXTURES to the directory containing all four challenge captures"]
fn capture_application_matrix() -> Result<()> {
    let fixtures =
        PathBuf::from(std::env::var_os("L2_CAPTURE_FIXTURES").ok_or("missing fixture directory")?);
    for (name, packets, tcp, mail, alternatives) in [
        ("harbor", 54_071, 1_554, 31, 6),
        ("breakwater", 121_785, 2_760, 681, 649),
        ("undertow", 142_932, 2_680, 724, 686),
        ("crosscurrent", 162_447, 2_681, 1_077, 1_037),
    ] {
        let temp = tempfile::tempdir()?;
        let mut store = Store::create(temp.path(), Options::default())?;
        let source = File::open(fixtures.join(format!("{name}.pcap")))?;
        let receipt = store.ingest(name, source)?;
        assert_eq!(receipt.packets, packets, "{name}");
        let mut counts = (0, 0, 0);
        store.visit_flows(0, None, |flow| {
            if flow.protocol != 6 {
                return Ok(());
            }
            counts.0 += 1;
            let result = store.investigate_flow(flow.id)?;
            assert!(
                result.complete && result.case.collection_complete(),
                "{name} flow {} was partial: {:?}",
                flow.id,
                result.case.limitations()
            );
            // Only the test inventory uses ports to identify the known fixture cohort
            let smtp = flow.port_a == 25 || flow.port_b == 25;
            counts.1 += usize::from(smtp);
            for check in result
                .case
                .nodes()
                .iter()
                .filter(|node| node.kind == "application_checks")
            {
                if check
                    .details
                    .pointer("/ftp/budget_impact")
                    .and_then(Value::as_str)
                    == Some("alternative_candidate")
                {
                    assert!(
                        smtp && check
                            .details
                            .get("smtp_data_candidate")
                            .is_some_and(Value::is_object)
                    );
                    assert_eq!(
                        check
                            .details
                            .pointer("/ftp/budget_omissions/0/budget")
                            .and_then(Value::as_str),
                        Some("entries")
                    );
                    counts.2 += 1;
                }
            }
            Ok(())
        })?;
        eprintln!("{name} TCP, mail and alternate FTP limits: {counts:?}");
        assert_eq!(counts, (tcp, mail, alternatives), "{name}");
    }
    Ok(())
}
