//! Bound the diagnostic consumer even if the producer emits an entire cohort
use super::{TestResult, Value};
use std::io::{BufRead, BufReader, Read};

const MAX_LINE: usize = 64 * 1024;

#[test]
fn progress_rejects_cohorts_and_overlong_lines() {
    let mut exact = br#"{"recovery_transitions":{"records":[]}}"#.to_vec();
    exact.resize(MAX_LINE, b' ');
    assert!(measure(exact.as_slice()).is_ok());
    exact.push(b'\n');
    for input in [
        br#"{"recovery_transitions":{"cohorts":[{}]}}"#.to_vec(),
        exact,
        Vec::new(),
    ] {
        assert!(measure(input.as_slice()).is_err());
    }
    let valid = b"{\"recovery_transitions\":{\"records\":[]}}\n";
    assert!(measure(valid.as_slice()).is_ok());
}

#[test]
fn progress_preserves_the_extractor_error() -> TestResult {
    let failed = br#"{"type":"error","message":"recovery evidence write failed"}"#;
    let diagnostic = measure(failed.as_slice())
        .err()
        .ok_or("accepted a failure")?;
    assert!(
        diagnostic
            .to_string()
            .contains("recovery evidence write failed")
    );
    Ok(())
}

pub(super) fn run(command: &mut std::process::Command) -> TestResult<i32> {
    use std::process::Stdio;
    let mut child = command
        .env("PATH", "")
        .args(["--progress", "json"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let result = child
        .stderr
        .take()
        .ok_or_else(|| "missing progress stream".into())
        .and_then(measure);
    if result.is_err() {
        // Stop at the first oversized snapshot, even if recovery is still busy
        let _ = child.kill();
    }
    let status = child.wait()?;
    result?;
    status
        .code()
        .filter(|code| matches!(code, 0 | 3))
        .ok_or_else(|| format!("capture extraction failed with {status}").into())
}

fn measure(input: impl Read) -> TestResult {
    let mut input = BufReader::new(input);
    let mut line = Vec::new();
    let (mut count, mut total, mut peak) = (0u64, 0u64, 0usize);
    loop {
        line.clear();
        let n = input
            .by_ref()
            .take(u64::try_from(MAX_LINE + 1)?)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        if n > MAX_LINE {
            return Err("progress snapshot exceeded 64 KiB".into());
        }
        let event: Value = serde_json::from_slice(&line).map_err(|error| {
            format!(
                "invalid progress ({error}): {}",
                String::from_utf8_lossy(line.get(..240).unwrap_or(&line))
            )
        })?;
        let Some(transitions) = event.get("recovery_transitions").and_then(Value::as_object) else {
            // The CLI shares this stream with fatal diagnostics. Keep the
            // original failure visible without saving a full progress log
            let message = event
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("progress omitted recovery counters");
            return Err(message.chars().take(512).collect::<String>().into());
        };
        if transitions.contains_key("cohorts") {
            return Err("progress repeated the detailed cohort report".into());
        }
        count += 1;
        total += u64::try_from(n)?;
        peak = peak.max(n);
    }
    if count == 0 {
        return Err("no progress observed".into());
    }
    eprintln!("progress_snapshots={count} total_bytes={total} peak_bytes={peak}");
    Ok(())
}
