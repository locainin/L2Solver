use std::{error::Error, sync::atomic::AtomicBool, time::Instant};

use serde_json::json;

use super::{Kind, ListenArgs, run, run_until};
use crate::{ActiveOutcome, InterfaceSessionArgs, OutputFormat, SessionArgs, session_options};

fn listener(timeout_ms: u64) -> Result<ListenArgs, Box<dyn Error>> {
    Ok(ListenArgs {
        scope: InterfaceSessionArgs {
            interface: l2_active_linux::InterfaceSelector::new("l2s-no-test")?,
            session: SessionArgs {
                helper: None,
                timeout_ms,
                max_received_packets: 1,
                max_received_bytes: 512,
            },
        },
    })
}

#[test]
fn listener_budget_precedes_lookup() -> Result<(), Box<dyn Error>> {
    // Embedded callers can supply a timeout without going through clap
    let options = listener(0)?;
    for kind in [Kind::Stp, Kind::Discovery] {
        let result = run(
            kind,
            &options,
            OutputFormat::Json,
            &AtomicBool::new(false),
            &mut Vec::new(),
        );
        assert!(
            matches!(
                result,
                Err(crate::Error::Plan(l2_active::PlanError::InvalidTimeout))
            ),
            "expected an invalid timeout before lookup, got {result:?}"
        );
    }
    Ok(())
}

#[test]
fn listener_discovery_timeout() -> Result<(), Box<dyn Error>> {
    let options = listener(500)?;
    let (limits, _) = session_options::start(&options.scope.session)?;
    for kind in [Kind::Stp, Kind::Discovery] {
        // An expired window must win over the missing interface without a sleep
        let mut output = Vec::new();
        let outcome = run_until(
            kind,
            &options,
            limits,
            Instant::now(),
            OutputFormat::Json,
            &AtomicBool::new(false),
            &mut output,
        )?;
        assert_eq!(outcome, ActiveOutcome::Incomplete);
        let report: serde_json::Value = serde_json::from_slice(&output)?;
        assert_eq!(report.get("completion"), Some(&json!("incomplete")));
        assert_eq!(report.get("stop_reason"), Some(&json!("discovery_timeout")));
        assert_eq!(report.get("stage"), Some(&json!("preflight")));
        assert_eq!(
            report.pointer("/cleanup/state"),
            Some(&json!("not_started"))
        );
        assert_eq!(report.pointer("/tx/attempted"), Some(&json!(false)));
    }
    Ok(())
}
