use super::support::TestResult;
use l2_workbench::endpoint::parse_strace;
use std::process::Command;

type ExpectedEvent<'a> = (i64, bool, &'a [u8], bool);
type StraceCase<'a> = (&'a [u8], bool, u64, &'a [ExpectedEvent<'a>]);

#[test]
fn strace_event_completeness_and_ranges() -> TestResult {
    // Table of (trace, complete, incomplete_events, expected: (ret, bytes_complete, bytes, has_data))
    let cases: &[StraceCase<'_>] = &[
        (b"412 write(4, \"\\x41\", 1) = -1 EPIPE (Broken pipe)\n412 read(5, \"\", 1) = 0\n", true, 0, &[(-1, true, b"", true), (0, true, b"", true)]),
        (b"412 recvfrom(3<UDP:[127.0.0.1:48193->127.0.0.1:48194]>, 0x7f001234, 100, 0, 0x7f005678, [16]) = -1 EAGAIN (Resource temporarily unavailable)\n", true, 0, &[(-1, true, b"", false)]),
        (b"412 read(4, 0x7f001234, 8) = 3\n", false, 1, &[(3, false, b"", false)]),
        (b"412 recvfrom(3<UDP:[127.0.0.1:48193->127.0.0.1:48194]>, 0x7f001234, 100, 0, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr(\"192.0.2.1\")}, [16]) = 4\n", false, 1, &[(4, false, b"", false)]),
        (b"412 recvfrom(3, 0x7f001234, 100, 0, 0x7f005678, [16]) = -1 EAGAIN (Resource temporarily unavailable)\n412 read(4, \"\\x41\\x42\", 2) = 2\n", true, 0, &[(-1, true, b"", false), (2, true, b"AB", true)]),
    ];
    for &(trace, complete, incomplete, expected) in cases {
        let rep = parse_strace(trace)?;
        assert_eq!(
            (rep.complete, rep.incomplete_events),
            (complete, incomplete)
        );
        assert_eq!(rep.events.len(), expected.len());
        for (ev, &(ret, done, bytes, has_data)) in rep.events.iter().zip(expected) {
            assert_eq!((ev.return_value, ev.bytes_complete), (Some(ret), done));
            assert_eq!(
                (ev.bytes.as_slice(), ev.data_source_range.is_some()),
                (bytes, has_data)
            );
            if let Some(r) = &ev.data_source_range {
                assert!(r.source == rep.source_sha256 && r.length > 0);
            }
        }
        if expected.len() == 1 && expected.first().is_some_and(|e| e.0 == -1) {
            let ev = rep.events.first().ok_or("event missing")?;
            let line = trace.strip_suffix(b"\n").ok_or("terminator missing")?;
            assert_eq!(
                (ev.source_range.offset, ev.source_range.length),
                (0, u64::try_from(line.len())?)
            );
        }
    }

    // Final syscall without trailing newline and exact quoted buffer source range
    let no_nl = b"412 write(4, \"\\x41\", 1) = 1\n412 write(4, \"\\x42\\x43\", 2) = 1";
    let rep = parse_strace(no_nl)?;
    let (e0, e1) = (
        rep.events.first().ok_or("e0")?,
        rep.events.get(1).ok_or("e1")?,
    );
    assert!(rep.complete && rep.events.len() == 2 && e0.bytes == b"A" && e1.bytes == b"B");
    assert_eq!(
        (e1.return_value, e1.source_range.offset),
        (Some(1), e0.source_range.length + 1)
    );
    assert_eq!(
        e1.source_range.offset + e1.source_range.length,
        u64::try_from(no_nl.len())?
    );

    let quoted = b"412 write(4, \"left,right\", 10) = 10\n";
    let ev = parse_strace(quoted)?
        .events
        .into_iter()
        .next()
        .ok_or("write missing")?;
    assert!(ev.bytes_complete && ev.bytes == b"left,right");
    let r = ev.data_source_range.ok_or("quoted range missing")?;
    let end = usize::try_from(r.offset.checked_add(r.length).ok_or("range overflow")?)?;
    assert_eq!(
        quoted.get(usize::try_from(r.offset)?..end),
        Some(b"\"left,right\"".as_slice())
    );
    Ok(())
}

#[test]
fn owned_nonblocking_receive_later_bytes() -> TestResult {
    let output = Command::new("strace")
        .args([
            "-qq",
            "-xx",
            "-s",
            "65535",
            "-yy",
            "-e",
            "trace=recvfrom,sendto",
            "--",
        ])
        .args(["python3", "-c", NONBLOCKING_UDP_SCRIPT])
        .output()?;
    assert!(output.status.success());
    let rep = parse_strace(&output.stderr)?;
    let failed = rep
        .events
        .iter()
        .find(|e| e.return_value.is_some_and(|v| v < 0))
        .ok_or("recv fail missing")?;
    let ok = rep
        .events
        .iter()
        .find(|e| {
            e.bytes == b"owned-udp-response" && e.direction == super::IoDirection::IntoProcess
        })
        .ok_or("response missing")?;
    assert!(
        failed.syscall == "recvfrom"
            && failed.bytes_complete
            && failed.bytes.is_empty()
            && failed.data_source_range.is_none()
    );
    assert!(ok.bytes_complete && rep.complete);
    Ok(())
}

const NONBLOCKING_UDP_SCRIPT: &str = r#"
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); s.settimeout(2)
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.bind(("127.0.0.1", 0)); c.setblocking(False)
try: c.recvfrom(100)
except BlockingIOError: pass
c.settimeout(2); c.sendto(b"owned-udp-request", s.getsockname()); s.recvfrom(100)
s.sendto(b"owned-udp-response", c.getsockname()); c.recvfrom(100)
"#;
