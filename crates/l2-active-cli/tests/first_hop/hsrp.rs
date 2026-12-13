use std::{error::Error, sync::atomic::AtomicBool, time::Duration};

use l2_active::{Limits, first_hop::hsrp::HsrpMonitor};
use serde_json::Value;

use super::fixture::{self, SensitiveLink};
use crate::{
    ActiveOutcome, OutputFormat,
    first_hop_output::{Disclosure, write_hsrp},
};

const ADVERTISEMENT: &[u8] =
    include_bytes!("../../../l2-active/tests/first_hop/hsrp/fixtures/advertisement.bin");
const EXTENSION: &[u8] =
    include_bytes!("../../../l2-active/tests/first_hop/hsrp/fixtures/extension.bin");

fn sample(disclosure: Disclosure) -> Result<Value, Box<dyn Error>> {
    let limits = Limits::new(Duration::from_millis(50), 8, 4096)?;
    let mut link = SensitiveLink::pair(ADVERTISEMENT, EXTENSION)?;
    let report = HsrpMonitor::new(Some(0), limits).run(&mut link, &AtomicBool::new(false))?;
    fixture::render("hsrp", limits, disclosure, |context, format, output| {
        write_hsrp(context, Some(0), &report, format, output)
    })
}

#[test]
fn redacts_authentication_and_errors() -> Result<(), Box<dyn Error>> {
    let value = sample(Disclosure::OmitRaw)?;
    let advertisement = super::assertions::advertisement(&value, "hsrp")?;
    assert_eq!(value.pointer("/observations/0"), Some(advertisement));
    assert_eq!(
        value
            .pointer("/details/unmatched_packets")
            .and_then(Value::as_u64),
        Some(0)
    );
    Ok(())
}

#[test]
fn raw_frames_preserve_extensions() -> Result<(), Box<dyn Error>> {
    let value = sample(Disclosure::IncludeRaw)?;
    fixture::check_raw(&value, [ADVERTISEMENT, EXTENSION])
}

#[test]
fn silent_window() -> Result<(), Box<dyn Error>> {
    let (outcome, value) = fixture::window(&[], |link, context, output| {
        let report = HsrpMonitor::new(None, context.limits).run(link, &AtomicBool::new(false))?;
        Ok(write_hsrp(
            context,
            None,
            &report,
            OutputFormat::Json,
            output,
        )?)
    })?;
    assert_eq!(outcome, ActiveOutcome::Incomplete);
    assert_eq!(
        value.get("status").and_then(Value::as_str),
        Some("inconclusive")
    );
    assert_eq!(value.pointer("/details/selected_group"), Some(&Value::Null));
    Ok(())
}
