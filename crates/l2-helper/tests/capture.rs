#![cfg(target_os = "linux")]

#[path = "../../l2-live/tests/receive/isolation.rs"]
mod isolation;

use l2_helper::CaptureClient;
use l2_io::LinkIo;
use l2_live::StopReason;
use rustix::{
    event::{PollFd, PollFlags, poll},
    process::{
        Pid, PidfdFlags, Resource, Rlimit, Signal, getrlimit, pidfd_open, pidfd_send_signal,
        setrlimit,
    },
};
use std::{error::Error, fs, io, net::UdpSocket, os::fd::OwnedFd, time::Duration};

type TestResult = Result<(), Box<dyn Error>>;
const CHILDREN: &str = "/proc/thread-self/children";

fn helper_pid() -> io::Result<i32> {
    // Parsing the entire list requires exactly one child of this launcher
    fs::read_to_string(CHILDREN)?
        .trim()
        .parse()
        .map_err(io::Error::other)
}

fn isolated(test: fn() -> TestResult) -> TestResult {
    if !isolation::run_in_private_namespace()? {
        return Ok(());
    }
    // The fixture runs one exact test per process, including the same proof FDs
    let descriptors = || {
        fs::read_dir("/proc/self/fd")?
            .map(|entry| entry.map(|e| e.file_name()))
            .collect::<io::Result<std::collections::BTreeSet<_>>>()
    };
    let before = descriptors()?;
    test()?;
    assert!(
        fs::read_to_string(CHILDREN)?.trim().is_empty(),
        "unreaped helper"
    );
    assert_eq!(descriptors()?, before, "frontend descriptor set changed");
    Ok(())
}

#[test]
fn startup_failure_is_reported() -> TestResult {
    isolated(|| {
        let error = CaptureClient::open("bad/name", 1).err();
        assert!(error.is_some_and(|error| error.to_string().contains("unknown capture interface")));
        Ok(())
    })
}

#[test]
fn invalid_limits_rejected_before_spawning_helper() -> TestResult {
    isolated(|| {
        // Exhausting file descriptors proves validation runs before socketpair/spawn
        let original = getrlimit(Resource::Nofile);
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(3),
                ..original
            },
        )?;
        let zero_packets = CaptureClient::open_with_limits("lo", 0, Duration::from_secs(1));
        let excess_packets = CaptureClient::open_with_limits("lo", 10_001, Duration::from_secs(1));
        let short_duration = CaptureClient::open_with_limits("lo", 1, Duration::from_millis(999));
        let long_duration = CaptureClient::open_with_limits("lo", 1, Duration::from_secs(301));
        setrlimit(Resource::Nofile, original)?;

        for result in [zero_packets, excess_packets] {
            let message = result
                .err()
                .map(|err| err.to_string())
                .ok_or("expected packet limit error")?;
            assert_eq!(message, "packet count must be from 1 to 10000");
        }
        for result in [short_duration, long_duration] {
            let message = result
                .err()
                .map(|err| err.to_string())
                .ok_or("expected duration limit error")?;
            assert_eq!(message, "capture duration must be from 1s to 5m");
        }
        Ok(())
    })
}

#[test]
fn rejects_non_socket_launcher() -> TestResult {
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_l2-capture-helper"))
        .stdin(std::process::Stdio::null())
        .status()?;
    assert!(!status.success());
    Ok(())
}

#[test]
fn supervised_loopback() -> TestResult {
    isolated(|| {
        let mut link = CaptureClient::open_with_limits("lo", 1, Duration::from_secs(1))?;
        let initial = link.interface_identity()?;
        assert_eq!(initial.datalink(), u32::from(link.link_type().raw()));
        assert!(link.try_recv()?.is_pending());
        assert_eq!(link.statistics()?.received(), 0);
        assert!(link.recv()?.is_none());
        assert_eq!(link.stop_reason(), Some(StopReason::Deadline));
        assert_eq!(link.interface_identity()?, initial);
        assert_eq!(link.statistics()?.capture_dropped(), 0);
        link.shutdown()?;
        assert!(link.statistics().is_err());
        Ok(())
    })
}

#[test]
fn cancellation_interrupts_receive_and_reaps() -> TestResult {
    isolated(|| {
        let mut link = CaptureClient::open("lo", 1)?;
        let pid = helper_pid()?;
        let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
        for field in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
            assert!(status.contains(&format!("{field}:\t0000000000000000")));
        }
        assert!(status.contains("NoNewPrivs:\t1"));
        let cancel = link.cancellation()?;
        let reader = std::thread::spawn(move || link.recv());
        cancel.cancel();
        assert!(reader.join().map_err(|_| "reader failed")?.is_err());
        Ok(())
    })
}

#[test]
fn launcher_exit_terminates_helper_even_with_open_channel() -> TestResult {
    isolated(|| {
        let opener = std::thread::spawn(|| -> io::Result<_> {
            let link = CaptureClient::open("lo", 1)?;
            Ok((link, helper_pid()?))
        });
        let (mut link, pid) = opener.join().map_err(|_| "launcher failed")??;
        // Require the worker to exit before any request could trigger client-side abort
        wait_for_exit(&helper_fd(pid)?)?;
        assert!(link.try_recv().is_err());
        // The launcher thread is gone, so its child may have moved to another thread
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).try_exists()?);
        Ok(())
    })
}

fn helper_fd(pid: i32) -> io::Result<OwnedFd> {
    Ok(pidfd_open(
        Pid::from_raw(pid).ok_or_else(|| io::Error::other("invalid child PID"))?,
        PidfdFlags::empty(),
    )?)
}

fn wait_for_exit(child: &OwnedFd) -> TestResult {
    let mut fds = [PollFd::new(child, PollFlags::IN)];
    let timeout = Duration::from_secs(2).try_into()?;
    assert_eq!(poll(&mut fds, Some(&timeout))?, 1, "helper did not exit");
    assert!(fds[0].revents().contains(PollFlags::IN));
    Ok(())
}

#[test]
fn helper_crash_is_reaped_on_receive() -> TestResult {
    isolated(|| {
        let mut link = CaptureClient::open("lo", 1)?;
        let child = helper_fd(helper_pid()?)?;
        pidfd_send_signal(&child, Signal::KILL)?;
        wait_for_exit(&child)?;
        assert!(link.recv().is_err());
        assert_eq!(link.stop_reason(), None);
        // Check before Drop can hide a missing wait in the error path
        assert_eq!(fs::read_to_string(CHILDREN)?.trim(), "", "unreaped helper");
        Ok(())
    })
}

#[test]
fn independent_sessions_share_loopback() -> TestResult {
    isolated(|| {
        let duration = Duration::from_secs(5);
        let mut first = CaptureClient::open_with_limits("lo", 1, duration)?;
        let mut second = CaptureClient::open_with_limits("lo", 2, duration)?;
        assert_eq!(fs::read_to_string(CHILDREN)?.split_whitespace().count(), 2);

        deliver_to(&mut [&mut first, &mut second])?;
        finish_at_limit(&mut first)?;
        helper_pid()?;
        assert!(second.try_recv()?.is_pending());
        deliver_to(&mut [&mut second])?;
        finish_at_limit(&mut second)
    })
}

// Keep the destination bound during delivery so no ICMP error pollutes either capture
fn deliver_to(links: &mut [&mut CaptureClient]) -> TestResult {
    let receiver = UdpSocket::bind(("127.0.0.1", 0))?;
    let sender = UdpSocket::bind(("127.0.0.1", 0))?;
    let payload = b"l2solver private loopback deadline test";
    assert_eq!(
        sender.send_to(payload, receiver.local_addr()?)?,
        payload.len()
    );
    for link in links {
        let frame = link.recv()?.ok_or("missing loopback datagram")?;
        assert!(frame.bytes().ends_with(payload));
        assert!(!frame.is_truncated());
        assert_eq!(
            usize::try_from(frame.metadata().original_len())?,
            frame.captured_len()
        );
        assert!(frame.metadata().timestamp().is_some());
    }
    Ok(())
}

fn finish_at_limit(link: &mut CaptureClient) -> TestResult {
    assert!(link.recv()?.is_none());
    assert_eq!(link.stop_reason(), Some(StopReason::PacketLimit));
    link.shutdown()?;
    Ok(())
}

#[test]
fn descriptor_exhaustion_allows_retry() -> TestResult {
    isolated(|| {
        // Only the isolated test process loses allocation capacity during open
        let original = getrlimit(Resource::Nofile);
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(3),
                ..original
            },
        )?;
        let result = CaptureClient::open("lo", 1);
        setrlimit(Resource::Nofile, original)?;
        assert_eq!(
            result.err().and_then(|err| err.raw_os_error()),
            Some(nix::libc::EMFILE)
        );
        let mut link = CaptureClient::open("lo", 1)?;
        link.shutdown()?;
        Ok(())
    })
}

#[test]
fn frontend_drop_reaps_with_channel_held() -> TestResult {
    isolated(|| {
        let link = CaptureClient::open("lo", 1)?;
        let cancel = link.cancellation()?;
        helper_pid()?;
        // An early frontend return must reap without waiting for the last socket owner
        drop(link);
        assert_eq!(fs::read_to_string(CHILDREN)?.trim(), "", "unreaped helper");
        drop(cancel);
        Ok(())
    })
}
