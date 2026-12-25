use super::{AddressFamily, SockFlag, SockType, socketpair, wire};
use std::{io, time::Duration};

#[test]
fn rejects_stale_and_truncated_records() -> io::Result<()> {
    let (sender, receiver) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )?;
    let mut buffer = [0; 16];
    wire::write(&sender, 1, wire::NEXT, &[])?;
    assert!(wire::read(&receiver, 2, &mut buffer, Duration::from_secs(1)).is_err());
    wire::write(&sender, 2, wire::NEXT, &[0; 4])?;
    assert!(wire::read(&receiver, 2, &mut buffer, Duration::from_secs(1)).is_err());
    assert_eq!(
        wire::read(&receiver, 2, &mut buffer, Duration::ZERO)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::TimedOut)
    );
    Ok(())
}

#[test]
fn complete_snaplen_and_truncation() -> io::Result<()> {
    use l2_capture::{LinkType, MAX_FRAME_LENGTH};
    let identity = l2_live::LiveInterfaceIdentity::resolve("lo")?;
    let mut data = u64::MAX.to_be_bytes().to_vec();
    data.extend(65536_u32.to_be_bytes());
    data.extend(65535_u32.to_be_bytes());
    data.resize(MAX_FRAME_LENGTH + 16, 0xab);
    let frame = super::decode_frame(identity, LinkType::Ethernet, &data)?;
    assert!(frame.is_truncated());
    assert_eq!(frame.captured_len(), MAX_FRAME_LENGTH);
    assert_eq!(
        frame
            .metadata()
            .timestamp()
            .map(l2_capture::CaptureTimestamp::ticks),
        Some(u64::MAX)
    );
    data.pop();
    assert!(super::decode_frame(identity, LinkType::Ethernet, &data).is_err());
    Ok(())
}

#[test]
fn executable_custody_rejects_links_and_writable_files() -> io::Result<()> {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = tempfile::tempdir()?;
    let path = root.path().join("worker");
    let alias = root.path().join("alias");
    std::fs::write(&path, b"fixture")?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
    symlink(&path, &alias)?;
    assert!(super::pin_executable(&alias).is_err());
    let pinned = super::pin_executable(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777))?;
    assert!(super::pin_executable(&path).is_err());
    std::fs::remove_file(&path)?;
    std::fs::write(&path, b"replacement")?;
    assert_eq!(pinned.metadata()?.len(), 7);
    Ok(())
}

#[test]
fn shutdown_deadline_boundary() -> io::Result<()> {
    use std::{process::Command, time::Instant};

    // A reaped child always has a ready status, independent of scheduler timing
    let mut child = Command::new("true").spawn()?;
    assert!(child.wait()?.success());
    let before = Instant::now();
    let end = before + Duration::from_nanos(1);
    assert!(super::wait_for_exit(&mut child, end, || before)?.is_some());
    assert!(super::wait_for_exit(&mut child, end, || end)?.is_none());
    Ok(())
}

#[test]
fn failed_request_closes_channel() -> io::Result<()> {
    use std::{process::Command, sync::Arc};

    let (client, peer) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )?;
    // Prequeue a worker failure so no helper or live interface is needed
    wire::write(&peer, 7, wire::FAILED, b"fixture stopped")?;
    let mut session = super::Session {
        child: Command::new("true").spawn()?,
        socket: super::CaptureCancellation(Arc::new(client)),
        sequence: 7,
        buffer: vec![0; wire::MAX_RECORD],
    };
    let Err(error) = session.request(wire::NEXT, &[], |_, _| Ok(())) else {
        return Err(io::Error::other("worker failure accepted"));
    };
    assert_eq!(error.to_string(), "capture helper: fixture stopped");

    let mut buffer = [0; wire::HEADER_LEN];
    assert_eq!(
        wire::read(&peer, 7, &mut buffer, Duration::ZERO)?,
        (wire::NEXT, &[][..])
    );
    assert_eq!(
        wire::read(&peer, 8, &mut buffer, Duration::ZERO)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::UnexpectedEof)
    );
    Ok(())
}

#[test]
fn write_two_scatter_gather_round_trips() -> io::Result<()> {
    let (sender, receiver) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )?;
    wire::write_two(&sender, 9, wire::FRAME, &[1, 2, 3, 4], &[5, 6, 7])?;
    let mut buffer = [0; 64];
    let (tag, body) = wire::read(&receiver, 9, &mut buffer, Duration::from_secs(1))?;
    assert_eq!(tag, wire::FRAME);
    assert_eq!(body, &[1, 2, 3, 4, 5, 6, 7]);
    Ok(())
}
