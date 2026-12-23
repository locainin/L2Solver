use std::{error::Error, fs::OpenOptions, io, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits,
    discovery::{DiscoveryMonitor, DiscoveryReport},
};
use l2_active_linux::InterfaceSelector;

use crate::{ActiveOutcome, OutputFormat, listen_output, mock_link::MockLink};

fn silent_report() -> Result<(Limits, DiscoveryReport), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_millis(20), 8, 1024)?;
    let report =
        DiscoveryMonitor::new(limits).run(&mut MockLink::listen([])?, &AtomicBool::new(false))?;
    Ok((limits, report))
}

#[test]
fn listener_text_escapes_unicode_controls_and_json_preserves_original_values()
-> Result<(), Box<dyn Error>> {
    let interface = "if\u{202e}0";
    let diagnostic =
        "failure \u{001b}\u{007f}\u{009b}\u{061c}\u{200e}\u{2069}\u{206f}\u{2028} café 🚀";
    let selector = InterfaceSelector::new(interface)?;
    let (limits, report) = silent_report()?;
    let error = io::Error::other(diagnostic);
    for format in [OutputFormat::Text, OutputFormat::Json] {
        let mut output = Vec::new();
        let outcome = listen_output::write_discovery(
            &selector,
            None,
            limits,
            &report,
            Some(&error),
            format,
            &mut output,
        )?;
        assert_eq!(outcome, ActiveOutcome::Incomplete);
        let text = String::from_utf8(output)?;
        for control in [
            '\u{202e}', '\u{001b}', '\u{007f}', '\u{009b}', '\u{061c}', '\u{200e}', '\u{2069}',
            '\u{206f}', '\u{2028}',
        ] {
            assert!(
                !text.contains(control),
                "raw control {control:?} in {format:?} output"
            );
        }
        assert!(text.contains("café 🚀"));
        let json = match format {
            OutputFormat::Json => text.as_str(),
            OutputFormat::Text => text.split_once('\n').ok_or("missing JSON body")?.1,
        };
        if format == OutputFormat::Text {
            assert!(json.starts_with("{\n  \"operation\":"));
        }
        let report: serde_json::Value = serde_json::from_str(json)?;
        assert_eq!(
            report
                .pointer("/scope/interface")
                .and_then(serde_json::Value::as_str),
            Some(interface)
        );
        assert_eq!(
            report
                .pointer("/cleanup/error")
                .and_then(serde_json::Value::as_str),
            Some(diagnostic)
        );
    }
    Ok(())
}

#[test]
fn listener_json_propagates_real_output_failure() -> Result<(), Box<dyn Error>> {
    let selector = InterfaceSelector::new("test0")?;
    let (limits, report) = silent_report()?;
    let mut full = OpenOptions::new().write(true).open("/dev/full")?;
    assert!(matches!(
        listen_output::write_discovery(
            &selector,
            None,
            limits,
            &report,
            None,
            OutputFormat::Json,
            &mut full,
        ),
        Err(crate::Error::Json(_))
    ));
    Ok(())
}

#[test]
fn safe_json_compact_line_escapes_controls_in_keys_and_values_and_roundtrips()
-> Result<(), Box<dyn Error>> {
    let key = "k\u{202e}\u{0085}ey";
    let value = "ok \x00\x1b\x7f\u{0080}\u{009f}\u{061c}\u{200e}\u{200f}\u{2028}\u{2029}\u{202e}\u{2066}\u{206f} café 🚀";
    let mut map = serde_json::Map::new();
    map.insert(key.to_owned(), serde_json::json!([value, "plain_ascii"]));
    let payload = serde_json::Value::Object(map);

    let mut buffer = Vec::new();
    crate::safe_json::write_compact_line(&mut buffer, &payload)?;
    let line = String::from_utf8(buffer)?;
    assert!(line.ends_with('\n'));
    assert_eq!(line.lines().count(), 1);
    for control in [
        '\x00', '\x1b', '\x7f', '\u{0080}', '\u{0085}', '\u{009f}', '\u{061c}', '\u{200e}',
        '\u{200f}', '\u{2028}', '\u{2029}', '\u{202e}', '\u{2066}', '\u{206f}',
    ] {
        assert!(!line.contains(control), "un-escaped {control:?} in {line}");
    }
    assert!(line.contains("plain_ascii"));
    assert!(line.contains("café 🚀"));
    let decoded: serde_json::Value = serde_json::from_str(&line)?;
    assert_eq!(decoded, payload);
    Ok(())
}
