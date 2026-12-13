#![cfg(all(feature = "daemon", target_os = "linux"))]

use std::{
    error::Error,
    io::{Read, Write},
    os::unix::net::UnixListener,
    process::{Command, Stdio},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

fn session(commands: &str, replies: &[(&str, &str)]) -> Result<String> {
    let dir = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()?;
    let socket = dir.path().join("registry");
    let listener = UnixListener::bind(&socket)?;
    let mut shell = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .current_dir(dir.path())
        .args(["reports", "--socket", "registry", "shell"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    shell
        .stdin
        .take()
        .ok_or("missing stdin")?
        .write_all(commands.as_bytes())?;
    let manifest = serde_json::json!({
        "version": 1, "expires_unix": SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 60,
        "reports": [{"id": "a".repeat(64), "bytes": 42, "kind":"wired", "quality":{}}]
    })
    .to_string();
    let mut expected = std::iter::once(("LIST", manifest.as_str())).chain(replies.iter().copied());
    listener.set_nonblocking(true)?;
    let start = std::time::Instant::now();
    while shell.try_wait()?.is_none() {
        if start.elapsed() > Duration::from_secs(5) {
            shell.kill()?;
            shell.wait()?;
            return Err("shell stalled".into());
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                let mut request = String::new();
                stream.read_to_string(&mut request)?;
                let (operation, response) = expected.next().ok_or("unexpected request")?;
                assert_eq!(request, format!("L2REPORT/1 {operation}\n"));
                stream.write_all(response.as_bytes())?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e.into()),
        }
    }
    let output = shell.wait_with_output()?;
    assert!(output.status.success());
    assert!(expected.next().is_none());
    Ok(String::from_utf8(output.stdout)?)
}

#[test]
fn queries_live_service_and_checks_responses() -> Result {
    let text = session(
        "health\ncapabilities\nquit\n",
        &[
            ("HEALTH", r#"{"version":1,"status":"ok"}"#),
            ("CAPABILITIES", "unexpected"),
        ],
    )?;
    assert!(text.contains(r#""status":"ok""#));
    assert!(text.contains("error unexpected registry response"));
    Ok(())
}

#[test]
fn help_and_completion_use_command_context() -> Result {
    let text = session(
        "help compare\ncomplete summary a\ncomplete help he\nquit\n",
        &[],
    )?;
    assert!(text.contains("compare LEFT RIGHT"));
    assert!(text.contains("right minus left"));
    assert!(text.lines().any(|line| line == "a".repeat(64)));
    assert!(text.lines().any(|line| line == "health"));
    Ok(())
}

#[test]
fn history_omits_paths_and_suppressed_commands() -> Result {
    let text = session(
        &format!(
            "complete su\n help quality\ndownload {} sensitive\ninvalid secret\nhistory\nhistory off\ncomplete li\nhistory on\nhistory\nquit\n",
            "b".repeat(64)
        ),
        &[],
    )?;
    assert!(text.contains("unknown report ID"));
    assert!(!text.contains("sensitive") && !text.contains("secret"));
    assert!(
        !text
            .lines()
            .any(|line| line == "help quality" || line == "complete li")
    );
    assert_eq!(
        text.lines().filter(|line| *line == "complete su").count(),
        1
    );
    Ok(())
}

#[test]
fn history_evicts_oldest_and_clears() -> Result {
    let text = session(
        &format!(
            "complete su\n{}history\nhistory clear\nhistory\nquit\n",
            "complete li\n".repeat(32)
        ),
        &[],
    )?;
    assert!(!text.lines().any(|line| line == "complete su"));
    assert_eq!(
        text.lines().filter(|line| *line == "complete li").count(),
        32
    );
    Ok(())
}

#[test]
fn comparison_preserves_unknown_quality_counts() -> Result {
    let id = "a".repeat(64);
    let text = session(&format!("compare {id} {id}\nquit\n"), &[])?;
    let comparison: serde_json::Value = serde_json::from_str(&text)?;
    assert_eq!(
        comparison.get("dropped_delta"),
        Some(&serde_json::Value::Null)
    );
    assert_eq!(comparison.get("bytes_delta"), Some(&"0".into()));
    Ok(())
}

#[test]
fn completion_handles_empty_argument_prefixes() -> Result {
    let id = "a".repeat(64);
    let text = session(
        &format!("complete summary\ncomplete compare {id} a\ncomplete history\nquit\n"),
        &[],
    )?;
    assert_eq!(
        text.lines().collect::<Vec<_>>(),
        [id.as_str(), id.as_str(), "on", "off", "clear"]
    );
    Ok(())
}
