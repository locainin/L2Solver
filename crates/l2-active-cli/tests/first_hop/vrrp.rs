use std::{error::Error, num::NonZeroU8, sync::atomic::AtomicBool, time::Duration};

use l2_active::{Limits, first_hop::vrrp::VrrpMonitor};
use serde_json::Value;

use super::fixture::{self, SensitiveLink};
use crate::{
    ActiveOutcome, OutputFormat,
    first_hop_output::{Disclosure, write_vrrp},
};

const ADVERTISEMENT: &[u8] =
    include_bytes!("../../../l2-active/tests/first_hop/vrrp/fixtures/valid.bin");
const MALFORMED: &[u8] =
    include_bytes!("../../../l2-active/tests/first_hop/vrrp/fixtures/bad-ttl.bin");

fn sample(tagged: &[u8], disclosure: Disclosure) -> Result<Value, Box<dyn Error>> {
    let limits = Limits::new(Duration::from_millis(50), 8, 4096)?;
    let mut link = SensitiveLink::pair(tagged, MALFORMED)?;
    let vrid = NonZeroU8::new(42).ok_or("invalid test VRID")?;
    let report = VrrpMonitor::new(Some(vrid), limits).run(&mut link, &AtomicBool::new(false))?;
    fixture::render("vrrp", limits, disclosure, |context, format, output| {
        write_vrrp(context, Some(vrid), &report, format, output)
    })
}

#[test]
fn redacts_padding_and_errors() -> Result<(), Box<dyn Error>> {
    let tagged = [ADVERTISEMENT, fixture::SECRET.as_bytes()].concat();
    let value = sample(&tagged, Disclosure::OmitRaw)?;
    let advertisement = super::assertions::advertisement(&value, "vrrp")?;
    assert_eq!(value.pointer("/observations/0"), Some(advertisement));
    assert_eq!(
        value
            .pointer("/details/unrelated_packets")
            .and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(
        value
            .pointer("/observations/1/reason")
            .and_then(Value::as_str),
        Some("ttl")
    );
    Ok(())
}

#[test]
fn raw_frames_preserve_padding() -> Result<(), Box<dyn Error>> {
    let tagged = [ADVERTISEMENT, fixture::SECRET.as_bytes()].concat();
    let value = sample(&tagged, Disclosure::IncludeRaw)?;
    fixture::check_raw(&value, [&tagged, MALFORMED])
}

fn window(frames: &[&[u8]]) -> Result<(ActiveOutcome, Value), Box<dyn Error>> {
    fixture::window(frames, |link, context, output| {
        let report = VrrpMonitor::new(None, context.limits).run(link, &AtomicBool::new(false))?;
        Ok(write_vrrp(
            context,
            None,
            &report,
            OutputFormat::Json,
            output,
        )?)
    })
}

#[test]
fn silent_window() -> Result<(), Box<dyn Error>> {
    let (outcome, value) = window(&[])?;
    assert_eq!(outcome, ActiveOutcome::Incomplete);
    assert_eq!(
        value.get("status").and_then(Value::as_str),
        Some("inconclusive")
    );
    assert_eq!(value.pointer("/details/selected_vrid"), Some(&Value::Null));
    Ok(())
}

#[test]
fn repeated_valid_advertisements() -> Result<(), Box<dyn Error>> {
    // Two valid advertisements must both be retained and keep the window complete
    let (outcome, value) = window(&[ADVERTISEMENT, ADVERTISEMENT])?;
    assert_eq!(outcome, ActiveOutcome::Completed);
    assert_eq!(
        value.get("status").and_then(Value::as_str),
        Some("observed")
    );
    assert_eq!(
        value.get("completion").and_then(Value::as_str),
        Some("complete")
    );
    let observations = value
        .get("observations")
        .and_then(Value::as_array)
        .ok_or("missing observations")?;
    assert_eq!(observations.len(), 2);
    for observation in observations {
        assert_eq!(
            observation.get("disposition").and_then(Value::as_str),
            Some("advertisement")
        );
        assert_eq!(observation.get("vrid").and_then(Value::as_u64), Some(42));
    }
    Ok(())
}

#[test]
fn mixed_evidence() -> Result<(), Box<dyn Error>> {
    // One valid observation establishes status, but every candidate must decode for completion
    for (frames, status, outcome) in [
        (&[ADVERTISEMENT][..], "observed", ActiveOutcome::Completed),
        (&[MALFORMED][..], "inconclusive", ActiveOutcome::Incomplete),
        (
            &[MALFORMED, ADVERTISEMENT][..],
            "observed",
            ActiveOutcome::Incomplete,
        ),
    ] {
        let (actual, value) = window(frames)?;
        assert_eq!(actual, outcome);
        assert_eq!(value.get("status").and_then(Value::as_str), Some(status));
    }
    Ok(())
}
