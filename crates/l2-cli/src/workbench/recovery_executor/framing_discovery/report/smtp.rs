//! Strict recognition for selecting line framing on a contiguous SMTP direction

use l2_workbench::application::smtp::{Data, messages};

pub(super) fn complete(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"220") {
        return server(bytes).is_some();
    }
    let mut end = 0;
    for message in messages(bytes) {
        let Data::Complete(body) = message else {
            return false;
        };
        // The shared parser checks CRLF and dot stuffing. Only select the
        // fast path for textual commands and DATA within SMTP wire limits
        let body_end = body.offset + body.length;
        if !bytes
            .get(end..body.offset)
            .is_some_and(|commands| lines(commands, 512))
            || !bytes
                .get(body.offset..body_end)
                .is_some_and(|data| lines(data, 1000))
        {
            return false;
        }
        end = body_end + b".\r\n".len();
    }
    // messages stops at an unknown command, so check the unconsumed tail
    end != 0
        && bytes
            .get(end..)
            .is_some_and(|tail| tail.is_empty() || tail.eq_ignore_ascii_case(b"QUIT\r\n"))
}

fn lines(bytes: &[u8], limit: usize) -> bool {
    bytes
        .split_inclusive(|byte| *byte == b'\n')
        .all(|line| line.len() <= limit && line.strip_suffix(b"\r\n").is_some_and(text))
}

fn text(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| matches!(byte, b'\t' | b' '..=b'~'))
}

fn server(mut bytes: &[u8]) -> Option<()> {
    if reply(&mut bytes)? != b"220" || reply(&mut bytes)? != b"250" {
        return None;
    }
    loop {
        // Require acceptance of a sender, one or more recipients, DATA
        // readiness and a final delivery response in that order
        if reply(&mut bytes)? != b"250" || !matches!(reply(&mut bytes)?, b"250" | b"251") {
            return None;
        }
        loop {
            match reply(&mut bytes)? {
                b"250" | b"251" => (),
                b"354" => break,
                _ => return None,
            }
        }
        if reply(&mut bytes)? != b"250" {
            return None;
        }
        if bytes.is_empty() {
            return Some(());
        }
        if bytes.starts_with(b"221") {
            return (reply(&mut bytes)? == b"221" && bytes.is_empty()).then_some(());
        }
    }
}

fn reply<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let code = bytes.get(..3)?;
    loop {
        // Continuations cannot change the code or consume a later reply
        let length = bytes.iter().take(512).position(|byte| *byte == b'\n')? + 1;
        let (line, tail) = bytes.split_at_checked(length)?;
        *bytes = tail;
        match line.strip_suffix(b"\r\n")?.strip_prefix(code)? {
            [b'-', rest @ ..] if text(rest) => (),
            [b' ', rest @ ..] if text(rest) => return Some(code),
            [] => return Some(code),
            _ => return None,
        }
    }
}

#[cfg(test)]
#[path = "../../../../../tests/workbench/recovery_executor/framing_discovery/report/smtp.rs"]
mod tests;
