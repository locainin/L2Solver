//! Local shell over a bounded metadata snapshot. No external command execution

use super::{
    client::{self, Result, download},
    registry::Manifest,
};
use crate::arguments::{ReportsArgs, ReportsCommand as Action};
use rustix::{
    event::{PollFd, PollFlags, poll},
    termios::{LocalModes, QueueSelector, tcflush, tcgetattr},
};
use std::{
    collections::VecDeque,
    io::{self, BufRead, IsTerminal, Read, Write},
    path::Path,
    time::{Duration, Instant},
};

const HELP: &[(&str, &str)] = &[
    ("help [COMMAND]", "Show command usage"),
    (
        "complete [COMMAND] [PREFIX]",
        "List matches, or press Tab then Enter at the prompt",
    ),
    ("health", "Check the running registry"),
    ("capabilities", "Query live protocol operations and limits"),
    ("list", "List the initial report snapshot"),
    (
        "summary ID",
        "Show metadata for a full lowercase SHA-256 ID",
    ),
    ("quality ID", "Show completeness and quality counts"),
    (
        "compare LEFT RIGHT",
        "Compare two IDs, deltas are right minus left",
    ),
    (
        "download ID NEW_PATH",
        "Save verified bytes to a new path without whitespace",
    ),
    (
        "history [on|off|clear]",
        "Keep 32 commands in memory. Off clears history. A leading space suppresses one line",
    ),
    ("quit", "End this session"),
];

fn name(usage: &str) -> &str {
    usage.split_once(' ').map_or(usage, |(command, _)| command)
}

fn complete(words: &[&str], manifest: &Manifest, output: &mut impl Write) -> Result {
    // A complete command name starts its argument list even without a trailing space
    let (prefix, context) = match words {
        ["summary" | "quality" | "download" | "compare" | "history" | "help"] => (&"", words),
        _ => words.split_last().unwrap_or((&"", &[])),
    };
    manifest.check()?;
    let mut commands = HELP.iter().map(|(usage, _)| name(usage));
    let mut ids = manifest.reports.iter().map(|report| report.id.as_str());
    let matches = |candidate: &str| -> io::Result<()> {
        if candidate.starts_with(prefix) {
            writeln!(output, "{candidate}")?;
        }
        Ok(())
    };
    match context {
        [] => commands.chain(ids).try_for_each(matches)?,
        ["help"] => commands.try_for_each(matches)?,
        ["history"] => ["on", "off", "clear"].into_iter().try_for_each(matches)?,
        ["summary" | "quality" | "download" | "compare"] | ["compare", _] => {
            ids.try_for_each(matches)?;
        }
        _ => return Err("no completion for this argument".into()),
    }
    Ok(())
}

#[derive(Default)]
struct History {
    lines: VecDeque<String>,
    disabled: bool,
}

impl History {
    fn command(&mut self, args: &[&str], output: &mut impl Write) -> Result {
        match args {
            [] => {
                for line in &self.lines {
                    writeln!(output, "{line}")?;
                }
            }
            ["off"] => {
                self.lines.clear();
                self.disabled = true;
            }
            ["on"] => self.disabled = false,
            ["clear"] => self.lines.clear(),
            _ => return Err("usage: history [on|off|clear]".into()),
        }
        Ok(())
    }

    fn record(&mut self, line: &str) {
        if !self.disabled && !line.starts_with(char::is_whitespace) {
            if self.lines.len() == 32 {
                self.lines.pop_front();
            }
            self.lines.push_back(line.trim_end().to_owned());
        }
    }
}

fn help(args: &[&str], output: &mut impl Write) -> Result {
    let entries = match args {
        [] => HELP,
        [command] => std::slice::from_ref(
            HELP.iter()
                .find(|(usage, _)| name(usage) == *command)
                .ok_or("unknown help topic")?,
        ),
        _ => return Err("usage: help [COMMAND]".into()),
    };
    for (usage, description) in entries {
        writeln!(output, "{usage}  {description}")?;
    }
    Ok(())
}

fn save_report(
    socket: &Path,
    manifest: &Manifest,
    id: &str,
    path: &str,
    output: &mut impl Write,
) -> Result {
    manifest.check()?;
    // A replacement service cannot expand the initial set of reports
    if !manifest.reports.iter().any(|report| report.id == id) {
        return Err("unknown report ID".into());
    }
    download(socket, id, Path::new(path))?;
    writeln!(output, "saved {id}")?;
    Ok(())
}

fn query(words: &[&str], socket: &Path, manifest: &Manifest, output: &mut impl Write) -> Result {
    let action = match words {
        ["health"] => Action::Health,
        ["capabilities"] => Action::Capabilities,
        ["list"] => Action::List,
        ["summary", id] => Action::Summary { id: (*id).into() },
        ["quality", id] => Action::Quality { id: (*id).into() },
        ["compare", left, right] => Action::Compare {
            left: (*left).into(),
            right: (*right).into(),
        },
        _ => return Err("unknown command or arguments (help lists commands)".into()),
    };
    // Only service diagnostics are live. Metadata stays pinned to the first LIST
    match action {
        Action::Health | Action::Capabilities => client::reports(
            &ReportsArgs {
                socket: Some(socket.to_owned()),
                command: action,
            },
            output,
        ),
        _ => manifest.display(&action, output),
    }
}

fn execute(
    command: &str,
    history: &mut History,
    socket: &Path,
    manifest: &Manifest,
    output: &mut impl Write,
) -> Result {
    let words: Vec<_> = command.split_whitespace().collect();
    match words.as_slice() {
        [] => return Ok(()),
        ["history", args @ ..] => return history.command(args, output),
        // Never retain a local destination, even after a successful download
        ["download", id, path] => return save_report(socket, manifest, id, path, output),
        ["help", args @ ..] => help(args, output),
        ["complete", args @ ..] => complete(args, manifest, output),
        _ => query(&words, socket, manifest, output),
    }?;
    history.record(command);
    Ok(())
}

fn idle_limit(input: &io::Stdin) -> Result<Option<Duration>> {
    if !input.is_terminal() {
        return Ok(None);
    }
    if !tcgetattr(input)?.local_modes.contains(LocalModes::ICANON) {
        return Err("report shell requires a line-oriented terminal".into());
    }
    let seconds = match std::env::var("L2SOLVER_SHELL_IDLE_SECONDS") {
        Ok(value) => value.parse()?,
        Err(std::env::VarError::NotPresent) => 300,
        Err(error) => return Err(error.into()),
    };
    if !(1..=300).contains(&seconds) {
        return Err("L2SOLVER_SHELL_IDLE_SECONDS must be 1 to 300".into());
    }
    Ok(Some(Duration::from_secs(seconds)))
}

fn poll_ready_until(input: &io::Stdin, deadline: Instant) -> Result<bool> {
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Ok(false);
        };
        let mut fds = [PollFd::new(input, PollFlags::IN)];
        match poll(&mut fds, Some(&remaining.try_into()?)) {
            Ok(0) => return Ok(false),
            Ok(_) => return Ok(true),
            Err(rustix::io::Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

fn read_retrying_eintr(
    mut read_once: impl FnMut() -> std::result::Result<usize, rustix::io::Errno>,
) -> std::result::Result<usize, rustix::io::Errno> {
    loop {
        match read_once() {
            Err(rustix::io::Errno::INTR) => {}
            result => return result,
        }
    }
}

fn terminal_line(
    input: &io::Stdin,
    limit: Duration,
    output: &mut impl Write,
    machine: bool,
) -> Result<String> {
    if !machine {
        write!(output, "reports> ")?;
    }
    output.flush()?;
    let deadline = Instant::now() + limit;
    if !poll_ready_until(input, deadline)? {
        // Discard unfinished input before returning control to the login shell
        tcflush(input, QueueSelector::IFlush)?;
        if machine {
            client::json(
                &serde_json::json!({"command":null,"ok":false,"error":"idle timeout"}),
                output,
            )?;
        } else {
            writeln!(output, "idle timeout")?;
        }
        return Ok(String::new());
    }
    // A canonical read returns one line, including a partial line on Ctrl-D
    let mut bytes = [0; 4096];
    let count = read_retrying_eintr(|| rustix::io::read(input, &mut bytes[..]))?;
    // Linux discards excess bytes on long canonical lines. Never execute a
    // possibly truncated destination at the terminal buffer boundary
    if count == bytes.len() {
        return Err("terminal command too long".into());
    }
    Ok(std::str::from_utf8(bytes.split_at(count).0)?.to_owned())
}

fn read_command(
    input: &io::Stdin,
    idle: Option<Duration>,
    machine: bool,
    output: &mut impl Write,
) -> Result<String> {
    if let Some(limit) = idle {
        return terminal_line(input, limit, output, machine);
    }
    output.flush()?;
    let mut line = String::new();
    if input.lock().take(4097).read_line(&mut line)? > 4096 {
        return Err("shell command exceeds 4096 bytes".into());
    }
    Ok(line)
}

fn tab_matches(command: &str, manifest: &Manifest, output: &mut impl Write) -> Result {
    let mut words: Vec<_> = command.split_whitespace().collect();
    if command.ends_with(char::is_whitespace) {
        words.push("");
    }
    complete(&words, manifest, output)
}

// Only known verbs enter the envelope. Never echo rejected input or destination paths
fn record(command: &str, result: Result, bytes: &[u8], output: &mut impl Write) -> Result {
    let verb = command
        .split_whitespace()
        .next()
        .filter(|word| HELP.iter().any(|(usage, _)| name(usage) == *word));
    let row = if let Err(error) = result {
        serde_json::json!({"command":verb,"ok":false,"error":error.to_string()})
    } else {
        let data: serde_json::Value = match verb {
            Some("help" | "complete" | "history") => {
                serde_json::json!(std::str::from_utf8(bytes)?.lines().collect::<Vec<_>>())
            }
            Some("download") => serde_json::json!({"id":command.split_whitespace().nth(1)}),
            Some("quit") => serde_json::Value::Null,
            _ => serde_json::from_slice(bytes)?,
        };
        serde_json::json!({"command":verb,"ok":true,"data":data})
    };
    client::json(&row, output)
}

pub(super) fn browse(
    socket: &Path,
    manifest: &Manifest,
    output: &mut impl Write,
    machine: bool,
) -> Result {
    let input = io::stdin();
    let idle = idle_limit(&input)?;
    let mut history = History::default();
    loop {
        let line = read_command(&input, idle, machine, output)?;
        let command = line.trim_end_matches(['\r', '\n']);
        // Keep the terminal in canonical mode, so signals and line editing
        // retain their normal behavior and no settings need restoration
        let completion = idle
            .filter(|_| !machine)
            .and_then(|_| command.strip_suffix('\t'));
        if completion.unwrap_or(command).chars().any(char::is_control) {
            return Err("invalid control character".into());
        }
        if machine && !line.is_empty() {
            if command.trim() == "quit" {
                return record("quit", Ok(()), &[], output);
            }
            if !command.trim().is_empty() {
                let mut bytes = Vec::new();
                let result = execute(command, &mut history, socket, manifest, &mut bytes);
                record(command, result, &bytes, output)?;
            }
            continue;
        }
        let result = if let Some(prefix) = completion {
            tab_matches(prefix, manifest, output)
        } else if line.is_empty() || command.trim() == "quit" {
            return Ok(());
        } else {
            execute(command, &mut history, socket, manifest, output)
        };
        if let Err(error) = result {
            writeln!(output, "error {error}")?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_retrying_eintr_recovers_after_signal_interrupt() {
        let mut attempts = 0_u8;
        let result = read_retrying_eintr(|| {
            attempts += 1;
            if attempts < 3 {
                Err(rustix::io::Errno::INTR)
            } else {
                Ok(5)
            }
        });
        assert_eq!(result, Ok(5));
        assert_eq!(attempts, 3);
    }
}
