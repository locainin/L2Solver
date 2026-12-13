use std::{error::Error, io};

use l2_active::{Limits, ReceiveEvent};
use l2_active_linux::InterfaceSelector;
use serde_json::Value;

pub use super::assertions::assert_no_secrets;
pub use crate::mock_link::captured;
use crate::{
    ActiveOutcome, OutputFormat,
    first_hop_output::{Context, Disclosure},
    mock_link::MockLink,
};

pub const SECRET: &str = "AuthP@ss PAD-SECRET";

pub struct SensitiveLink;

impl SensitiveLink {
    pub fn frames(frames: &[&[u8]]) -> Result<MockLink, Box<dyn Error>> {
        let frames = frames
            .iter()
            .map(|bytes| captured(bytes))
            .collect::<Result<Vec<_>, _>>()?;
        let mut link = MockLink::listen(frames)?;
        link.receive_error = Some(|| io::Error::other(SECRET));
        link.loss_error = Some(|| io::Error::other(SECRET));
        link.backlog_error = Some(|| io::Error::other(SECRET));
        Ok(link)
    }

    pub(super) fn pair(first: &[u8], second: &[u8]) -> Result<MockLink, Box<dyn Error>> {
        Self::frames(&[first, second])
    }
}

pub(super) fn render(
    protocol: &str,
    limits: Limits,
    disclosure: Disclosure,
    write: impl Fn(&Context<'_>, OutputFormat, &mut Vec<u8>) -> Result<ActiveOutcome, crate::Error>,
) -> Result<Value, Box<dyn Error>> {
    let selector = InterfaceSelector::new("test0")?;
    // The default view also exercises a cleanup error carrying the sensitive marker
    let close = io::Error::other(SECRET);
    let context = Context {
        interface: &selector,
        vlan: None,
        limits,
        close_error: (disclosure == Disclosure::OmitRaw).then_some(&close),
        disclosure,
    };
    let mut json = Vec::new();
    let mut text = Vec::new();
    for (format, output) in [
        (OutputFormat::Text, &mut text),
        (OutputFormat::Json, &mut json),
    ] {
        assert_eq!(write(&context, format, output)?, ActiveOutcome::Incomplete);
        let body = std::str::from_utf8(output)?;
        match disclosure {
            Disclosure::OmitRaw => {
                assert_no_secrets(body);
                if format == OutputFormat::Text {
                    assert!(
                        !body.contains("frame_hex"),
                        "raw candidate appeared without opt-in"
                    );
                }
            }
            Disclosure::IncludeRaw => {
                assert!(body.contains("4175746850407373"), "missing raw candidate");
                assert!(
                    !body.contains(SECRET),
                    "backend diagnostic must remain code-only"
                );
            }
        }
    }
    let value: Value = serde_json::from_slice(&json)?;
    check_report_fields(
        &value,
        &text,
        protocol,
        disclosure,
        context.close_error.is_some(),
    )?;
    Ok(value)
}

fn check_report_fields(
    value: &Value,
    text: &[u8],
    protocol: &str,
    disclosure: Disclosure,
    has_close_error: bool,
) -> Result<(), Box<dyn Error>> {
    let (operation, field, id) = super::assertions::protocol_spec(protocol)?;
    assert_eq!(value.get("authenticated"), Some(&Value::Bool(false)));
    assert_eq!(
        value.get("completion").and_then(Value::as_str),
        Some("incomplete")
    );
    for path in [
        "/transport_error/code",
        "/transport_error/message",
        "/loss_error/code",
        "/loss_error/message",
        "/backlog_error/code",
        "/backlog_error/message",
    ] {
        assert_eq!(
            value.pointer(path).and_then(Value::as_str),
            Some("io_error"),
            "{path}"
        );
    }
    if has_close_error {
        assert_eq!(
            value.pointer("/cleanup/error").and_then(Value::as_str),
            Some("io_error")
        );
    }
    if disclosure == Disclosure::OmitRaw {
        super::assertions::assert_no_raw_frames(value)?;
    }
    // Positive assertions on text output prevent empty output from passing negative redaction checks
    let text_body = std::str::from_utf8(text)?;
    let (header, pretty) = text_body
        .split_once('\n')
        .ok_or("missing text header line")?;
    assert_eq!(
        header,
        format!("{operation} on test0: observed; completion: incomplete")
    );
    let parsed_text: Value = serde_json::from_str(pretty)?;
    assert_eq!(&parsed_text, value);
    assert_eq!(
        parsed_text
            .pointer(&format!("/details/selected_{field}"))
            .and_then(Value::as_u64),
        Some(id)
    );
    Ok(())
}

pub(super) fn check_raw(value: &Value, frames: [&[u8]; 2]) -> Result<(), Box<dyn Error>> {
    let observations = value
        .get("observations")
        .and_then(Value::as_array)
        .ok_or("missing candidates")?;
    // Match the count before zip so a missing final candidate cannot pass
    assert_eq!(observations.len(), frames.len());
    for (observation, expected) in observations.iter().zip(frames) {
        crate::fixture_assert::frame_hex(observation, expected)?;
        for field in ["captured_bytes", "original_bytes"] {
            assert_eq!(
                observation.get(field).and_then(Value::as_u64),
                Some(u64::try_from(expected.len())?),
                "{field}"
            );
        }
    }
    Ok(())
}

// A clean capture separates evidence classification from backend failures
pub(super) fn window(
    frames: &[&[u8]],
    render: impl FnOnce(
        &mut crate::test_support::Link,
        &Context<'_>,
        &mut Vec<u8>,
    ) -> Result<ActiveOutcome, Box<dyn Error>>,
) -> Result<(ActiveOutcome, Value), Box<dyn Error>> {
    let events = frames
        .iter()
        .map(|bytes| captured(bytes).map(ReceiveEvent::Frame))
        .collect::<Result<_, _>>()?;
    let mut link = crate::test_support::Link::new(events, Some(0))?;
    let selector = InterfaceSelector::new("test0")?;
    let context = Context {
        interface: &selector,
        vlan: None,
        limits: Limits::new(std::time::Duration::from_millis(10), 8, 4096)?,
        close_error: None,
        disclosure: Disclosure::OmitRaw,
    };
    let mut output = Vec::new();
    let outcome = render(&mut link, &context, &mut output)?;
    let value: Value = serde_json::from_slice(&output)?;
    assert_eq!(value.pointer("/tx/attempted"), Some(&Value::Bool(false)));
    assert_eq!(
        value
            .get("observations")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(frames.len())
    );
    Ok((outcome, value))
}
