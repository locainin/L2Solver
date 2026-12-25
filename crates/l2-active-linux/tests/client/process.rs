use super::{HelperLink, expect_open, helper_command, receive_deadline};
use crate::{
    channel::{Channel, Peer},
    wire,
};
use l2_active::{ActiveLink, ArpProbe, Limits, ReceiveEvent};
use l2_capture::LinuxInterfaceIdentity;
use l2_core::MacAddress;
use nix::unistd::{Pid, getpgid, getpgrp};
use nix::{fcntl::OFlag, unistd::pipe2};
use std::{
    cell::Cell,
    io,
    net::Ipv4Addr,
    os::fd::AsRawFd,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

thread_local! {
    static OBSERVED_DROP_KILLS: Cell<Option<usize>> = const { Cell::new(None) };
}

pub(super) fn kill_during_drop(child: &mut std::process::Child) -> io::Result<()> {
    if OBSERVED_DROP_KILLS.with(|counter| {
        counter.get().is_some_and(|count| {
            counter.set(Some(count + 1));
            true
        })
    }) {
        // Count the attempt without risking a signal to a reused PID
        Ok(())
    } else {
        child.kill()
    }
}

fn test_bound() -> io::Result<u64> {
    crate::deadline::encode_deadline(
        Instant::now() + Duration::from_secs(1),
        l2_active::MAX_TIMEOUT,
    )
}

fn err_kind<T>(result: io::Result<T>) -> Option<io::ErrorKind> {
    result.err().map(|error| error.kind())
}

fn open_record(kind: u8, profile: u16, frame: &[u8], bound: Option<u64>) -> Vec<u8> {
    let mut writer = wire::Writer::new(wire::OK);
    writer.u8(kind);
    writer.u16(profile);
    writer.u16(u16::try_from(frame.len()).unwrap_or(u16::MAX));
    writer.bytes(frame);
    if let Some(bound) = bound {
        writer.u64(bound);
    }
    writer.finish()
}

fn earlier(now: Instant, ms: u64) -> Result<Instant, &'static str> {
    now.checked_sub(Duration::from_millis(ms))
        .ok_or("clock cannot represent the earlier deadline")
}

fn peer_pair() -> io::Result<(Channel, std::os::fd::OwnedFd)> {
    Channel::pair(Peer {
        pid: std::process::id(),
        uid: nix::unistd::getuid().as_raw(),
    })
}

fn spawn_cancel_after(ms: u64) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let cancelled = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&cancelled);
    let worker = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(ms));
        signal.store(true, Ordering::Release);
    });
    (cancelled, worker)
}

fn link_for_deadline(
    deadline: Instant,
) -> Result<(HelperLink, std::os::fd::OwnedFd), Box<dyn std::error::Error>> {
    let (channel, peer) = peer_pair()?;
    let limits = Limits::new(Duration::from_secs(1), 1, 60)?;
    let probe = ArpProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 2),
        None,
        limits,
    )?;
    Ok((
        HelperLink {
            channel,
            control: None,
            child: None,
            lease: None,
            intent: crate::intent::Intent::arp(&probe)?,
            identity: LinuxInterfaceIdentity::new(1, 2, 3, 4, 5)?,
            deadline,
            send_confirmations: 0,
            poisoned: false,
            signalled: false,
        },
        peer,
    ))
}

#[test]
fn helper_runs_in_a_different_process_group_from_the_terminal_frontend() -> io::Result<()> {
    let mut child = helper_command(Path::new("sleep")).arg("60").spawn()?;
    let child_pid = i32::try_from(child.id()).map_err(io::Error::other)?;
    let group = getpgid(Some(Pid::from_raw(child_pid))).map_err(io::Error::other)?;
    let parent_group = getpgrp();
    let (kill, wait) = (child.kill(), child.wait());
    assert_eq!(group.as_raw(), child_pid);
    assert_ne!(group, parent_group);
    kill?;
    wait?;
    Ok(())
}

#[test]
fn dropping_an_externally_reaped_child_retains_ownership_without_reusing_its_pid()
-> Result<(), Box<dyn std::error::Error>> {
    let mut child = std::process::Command::new("sleep")
        .arg("60")
        .stdout(std::process::Stdio::piped())
        .spawn()?;
    let fd = child
        .stdout
        .as_ref()
        .ok_or("missing child stdout")?
        .as_raw_fd();
    let fd_path = Path::new("/proc/self/fd").join(fd.to_string());
    let identity = std::fs::read_link(&fd_path)?;
    let pid = Pid::from_raw(i32::try_from(child.id())?);
    child.kill()?;
    nix::sys::wait::waitpid(pid, None)?;
    let (mut link, _peer) = link_for_deadline(Instant::now() + Duration::from_secs(1))?;
    // Keep the real background reaper ready while this fixture uses isolated storage
    drop(crate::reaper::reserve()?);
    link.child = Some(child);
    link.lease = Some(crate::reaper::tests::drop_unknown_lease()?);

    OBSERVED_DROP_KILLS.set(Some(0));
    crate::reaper::tests::start_handoff_observation();
    let start = Instant::now();
    drop(link);
    let elapsed = start.elapsed();
    assert_eq!(
        OBSERVED_DROP_KILLS.replace(None),
        Some(0),
        "drop tried to signal an externally reaped PID"
    );
    assert_eq!(
        crate::reaper::tests::finish_handoff_observation(),
        Some(0),
        "drop handed the stale PID to the reaper"
    );
    assert_eq!(crate::reaper::tests::drop_unknown_slots(), 1);
    assert_eq!(std::fs::read_link(&fd_path)?, identity);
    let (retained_child, retained_lease) = crate::reaper::tests::take_drop_unknown()?;
    assert_eq!(std::fs::read_link(&fd_path)?, identity);
    drop((retained_child, retained_lease));
    assert_eq!(crate::reaper::tests::drop_unknown_slots(), 0);
    assert!(
        elapsed < Duration::from_millis(500),
        "drop exceeded its bound: {elapsed:?}"
    );
    Ok(())
}

#[test]
fn dropping_a_live_child_still_attempts_to_kill_it() -> Result<(), Box<dyn std::error::Error>> {
    // The input pipe also releases the child if its owner is dropped
    let child = std::process::Command::new("sh")
        .args(["-c", "read -r line"])
        .stdin(std::process::Stdio::piped())
        .spawn()?;
    let path = Path::new("/proc").join(child.id().to_string());
    let (mut link, _peer) = link_for_deadline(Instant::now() + Duration::from_secs(1))?;
    link.child = Some(child);
    link.lease = Some(crate::reaper::reserve()?);

    OBSERVED_DROP_KILLS.set(Some(0));
    drop(link);
    let attempted_kills = OBSERVED_DROP_KILLS.replace(None);
    let deadline = Instant::now() + Duration::from_secs(3);
    while path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        attempted_kills,
        Some(1),
        "drop did not try to terminate the live child"
    );
    assert!(
        !path.exists(),
        "the reaper did not terminate and reap the live child"
    );
    Ok(())
}

#[test]
fn deadline_expiring_while_preparing_receive_is_a_timeout_event() -> io::Result<()> {
    assert_eq!(receive_deadline(Instant::now())?, None);
    Ok(())
}

#[test]
fn helper_open_requires_exact_reconstructed_frame_bytes() -> io::Result<()> {
    let record = open_record(1, 0, &[1, 2, 3], Some(test_bound()?));
    let deadline = Instant::now() + Duration::from_secs(1);
    expect_open(&record, 1, 0, &[1, 2, 3], u64::MAX, deadline)?;
    assert_eq!(
        err_kind(expect_open(&record, 1, 0, &[1, 2, 4], u64::MAX, deadline)),
        Some(io::ErrorKind::InvalidData)
    );
    Ok(())
}

#[test]
fn helper_open_rejects_a_different_empty_frame_listen_profile() -> io::Result<()> {
    let record = open_record(4, 0, &[], Some(test_bound()?));
    let deadline = Instant::now() + Duration::from_secs(1);
    expect_open(&record, 4, 0, &[], u64::MAX, deadline)?;
    assert_eq!(
        err_kind(expect_open(&record, 5, 0, &[], u64::MAX, deadline)),
        Some(io::ErrorKind::InvalidData)
    );
    Ok(())
}

#[test]
fn helper_open_accepts_a_worker_deadline_in_the_acknowledgement() -> io::Result<()> {
    let client = Instant::now() + Duration::from_secs(2);
    let worker = Instant::now() + Duration::from_secs(1);
    let bound = crate::deadline::encode_deadline(worker, l2_active::MAX_TIMEOUT)?;
    let admitted = expect_open(
        &open_record(4, 0, &[], Some(bound)),
        4,
        0,
        &[],
        bound,
        client,
    )?;
    assert!(admitted <= worker, "worker deadline must not be extended");
    assert!(admitted <= client, "client deadline must not be extended");
    Ok(())
}

#[test]
fn helper_open_rejects_missing_expired_zero_and_extended_worker_deadlines() -> io::Result<()> {
    let requested = test_bound()?;
    let deadline = Instant::now() + Duration::from_secs(1);
    for (bound, kind) in [
        (None, io::ErrorKind::InvalidData),
        (Some(0), io::ErrorKind::InvalidData),
        (Some(1), io::ErrorKind::TimedOut),
        (requested.checked_add(1), io::ErrorKind::InvalidData),
    ] {
        let record = open_record(4, 0, &[], bound);
        assert_eq!(
            err_kind(expect_open(&record, 4, 0, &[], requested, deadline)),
            Some(kind),
            "worker bound {bound:?}"
        );
    }
    for len in [7, 9] {
        let mut record = open_record(4, 0, &[], None);
        record.extend(std::iter::repeat_n(0, len));
        assert_eq!(
            err_kind(expect_open(&record, 4, 0, &[], requested, deadline)),
            Some(io::ErrorKind::InvalidData),
            "malformed deadline length {len}"
        );
    }
    Ok(())
}

#[test]
fn helper_open_retains_an_earlier_client_deadline() -> io::Result<()> {
    let client = Instant::now() + Duration::from_secs(1);
    let bound = crate::deadline::encode_deadline(
        Instant::now() + Duration::from_secs(2),
        l2_active::MAX_TIMEOUT,
    )?;
    assert_eq!(
        expect_open(
            &open_record(4, 0, &[], Some(bound)),
            4,
            0,
            &[],
            bound,
            client
        )?,
        client
    );
    Ok(())
}

#[test]
fn helper_open_rejects_an_expired_client_deadline() -> io::Result<()> {
    let bound = test_bound()?;
    let record = open_record(4, 0, &[], Some(bound));
    assert_eq!(
        err_kind(expect_open(&record, 4, 0, &[], bound, Instant::now())),
        Some(io::ErrorKind::TimedOut)
    );
    Ok(())
}

#[test]
fn receive_reports_an_earlier_worker_deadline_even_when_both_deadlines_expired()
-> Result<(), Box<dyn std::error::Error>> {
    let now = Instant::now();
    let (mut link, _peer) = link_for_deadline(earlier(now, 20)?)?;
    let result = link.receive(earlier(now, 10)?, &AtomicBool::new(false), 60)?;
    assert!(matches!(result, ReceiveEvent::BackendTimedOut));
    Ok(())
}

#[test]
fn receive_reports_an_earlier_caller_deadline_when_both_deadlines_expired()
-> Result<(), Box<dyn std::error::Error>> {
    let now = Instant::now();
    let (mut link, _peer) = link_for_deadline(earlier(now, 10)?)?;
    let result = link.receive(earlier(now, 20)?, &AtomicBool::new(false), 60)?;
    assert!(matches!(result, ReceiveEvent::TimedOut));
    Ok(())
}

#[test]
fn send_rejects_an_expired_admitted_deadline_even_if_caller_allows_more_time()
-> Result<(), Box<dyn std::error::Error>> {
    let now = Instant::now();
    let (mut link, _peer) = link_for_deadline(earlier(now, 1)?)?;
    let frame = link.intent.frame().to_vec();
    assert_eq!(
        err_kind(link.send(
            &frame,
            now + Duration::from_secs(1),
            &AtomicBool::new(false)
        )),
        Some(io::ErrorKind::TimedOut)
    );
    Ok(())
}

#[test]
fn confirmed_send_is_rejected_before_the_expired_deadline_check()
-> Result<(), Box<dyn std::error::Error>> {
    let now = Instant::now();
    let (mut link, _peer) = link_for_deadline(earlier(now, 1)?)?;
    link.send_confirmations = link.intent.max_sends();
    let frame = link.intent.frame().to_vec();
    assert_eq!(
        err_kind(link.send(
            &frame,
            now + Duration::from_secs(1),
            &AtomicBool::new(false)
        )),
        Some(io::ErrorKind::PermissionDenied)
    );
    Ok(())
}

#[test]
fn helper_open_rejects_a_different_listener_selection() -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(1);
    for (kind, profile, different) in [(7, 42, 43), (8, 0, 1), (8, 1, 0), (8, 256, 0)] {
        let record = open_record(kind, profile, &[], Some(test_bound()?));
        expect_open(&record, kind, profile, &[], u64::MAX, deadline)?;
        assert_eq!(
            err_kind(expect_open(
                &record,
                kind,
                different,
                &[],
                u64::MAX,
                deadline
            )),
            Some(io::ErrorKind::InvalidData)
        );
        let other = if kind == 7 { 8 } else { 7 };
        assert_eq!(
            err_kind(expect_open(
                &record,
                other,
                profile,
                &[],
                u64::MAX,
                deadline
            )),
            Some(io::ErrorKind::InvalidData)
        );
    }
    Ok(())
}

#[test]
fn hsrp_open_distinguishes_all_groups_from_group_zero_and_group_255()
-> Result<(), Box<dyn std::error::Error>> {
    let mac = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let limits = Limits::new(Duration::from_secs(1), 1, 60)?;
    for (group, expected) in [(None, 0), (Some(0), 1), (Some(255), 256)] {
        let intent =
            crate::intent::Intent::listen(mac, limits, crate::intent::ListenKind::Hsrp { group });
        assert_eq!(intent.profile(), expected);
    }
    Ok(())
}

#[test]
fn cancellation_interrupts_a_silent_helper_during_open() -> Result<(), Box<dyn std::error::Error>> {
    let (_control_read, control_write) = pipe2(OFlag::O_CLOEXEC | OFlag::O_NONBLOCK)?;
    let (mut link, _other) = link_for_deadline(Instant::now() + Duration::from_secs(1))?;
    link.control = Some(control_write);
    let (cancelled, worker) = spawn_cancel_after(20);
    let start = Instant::now();
    let result = link.exchange(
        &[wire::OPEN],
        start + Duration::from_secs(1),
        Some(&cancelled),
    );
    worker
        .join()
        .map_err(|_| io::Error::other("cancellation thread failed"))?;
    assert_eq!(err_kind(result), Some(io::ErrorKind::Interrupted));
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "cancellation waited for startup deadline"
    );
    Ok(())
}

#[test]
fn interrupted_receive_keeps_the_client_usable() -> Result<(), Box<dyn std::error::Error>> {
    use nix::sys::socket::{MsgFlags, send};

    let deadline = Instant::now() + Duration::from_secs(3);
    let (mut link, remote) = link_for_deadline(deadline)?;
    send(remote.as_raw_fd(), b"first", MsgFlags::empty())?;
    send(remote.as_raw_fd(), b"second", MsgFlags::empty())?;

    let interrupted = crate::channel::fault::InterruptedReceive::once();
    assert_eq!(link.exchange(&[wire::OPEN], deadline, None)?, b"first");
    assert_eq!(crate::channel::fault::InterruptedReceive::attempts(), 2);
    assert!(!link.poisoned, "an interrupted receive poisoned the client");
    drop(interrupted);
    assert_eq!(link.exchange(&[wire::OPEN], deadline, None)?, b"second");
    Ok(())
}

#[test]
fn repeated_receive_interruptions_leave_startup_cancellable()
-> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let (mut link, _remote) = link_for_deadline(deadline)?;
    let (cancelled, worker) = spawn_cancel_after(20);
    let _interrupted =
        crate::channel::fault::InterruptedReceive::repeated(Duration::from_millis(1));
    let start = Instant::now();
    let result = link.exchange(&[wire::OPEN], deadline, Some(&cancelled));
    worker
        .join()
        .map_err(|_| io::Error::other("cancellation thread failed"))?;
    assert_eq!(err_kind(result), Some(io::ErrorKind::Interrupted));
    assert!(
        link.signalled,
        "the cancellation was not observed by the client"
    );
    assert!(
        crate::channel::fault::InterruptedReceive::attempts() > 1,
        "receive did not retry interrupted calls"
    );
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "retries delayed cancellation until the operation deadline"
    );
    Ok(())
}

#[test]
fn late_ipc_frame_at_deadline_returns_clean_timeout_event() -> Result<(), Box<dyn std::error::Error>>
{
    let identity = l2_capture::LinuxInterfaceIdentity::new(1, 2, 3, 4, 5)?;
    let mut writer = wire::Writer::new(wire::FRAME);
    writer.u8(1);
    writer.u8(1);
    writer.u8(0);
    writer.u32(60);
    writer.bytes(&[0xab; 60]);
    let record = writer.finish();

    let now = Instant::now();
    let future = now + Duration::from_secs(1);
    let past_early = earlier(now, 20)?;
    let past_late = earlier(now, 10)?;

    // Before both deadlines, the frame is delivered normally
    let delivered = super::decode_receive_reply(&record, now, future, future, identity, 60)?;
    assert!(matches!(delivered, Some(ReceiveEvent::Frame(frame)) if frame.bytes().len() == 60));

    // At or past the caller deadline, a late IPC frame returns TimedOut (not Err(TimedOut))
    let caller_expired = super::decode_receive_reply(&record, now, now, future, identity, 60)?;
    assert!(matches!(caller_expired, Some(ReceiveEvent::TimedOut)));

    // When the backend deadline elapsed first, BackendTimedOut is preserved
    let backend_expired =
        super::decode_receive_reply(&record, now, past_late, past_early, identity, 60)?;
    assert!(matches!(
        backend_expired,
        Some(ReceiveEvent::BackendTimedOut)
    ));
    Ok(())
}

#[test]
fn helper_send_allows_mandatory_cleanup_after_cancellation()
-> Result<(), Box<dyn std::error::Error>> {
    use nix::sys::socket::{MsgFlags, send};

    let deadline = Instant::now() + Duration::from_secs(2);
    let (mut link, remote) = link_for_deadline(deadline)?;
    let limits = Limits::new(Duration::from_secs(2), 16, 4_096)?;
    let assessment = l2_active::dot1q::TaggedArpAssessment::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        MacAddress::new([2, 0, 0, 0, 0, 3])?,
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(192, 0, 2, 20),
        37,
        limits,
    )?;
    let ack = crate::ActiveAssessmentAcknowledgement::new(true, true)?;
    link.intent = crate::intent::Intent::tagged_arp(&assessment, ack)?;

    // Initial stimulus is rejected when cancelled
    let cancelled = AtomicBool::new(true);
    assert_eq!(
        err_kind(link.send(assessment.claim_frame(), deadline, &cancelled)),
        Some(io::ErrorKind::Interrupted)
    );

    // Once the stimulus was confirmed, the mandatory restoration frame proceeds even if cancelled
    link.send_confirmations = 1;
    send(remote.as_raw_fd(), &[wire::OK], MsgFlags::empty())?;
    link.send(assessment.restoration_frame(), deadline, &cancelled)?;
    assert_eq!(link.send_confirmations, 2);
    Ok(())
}
