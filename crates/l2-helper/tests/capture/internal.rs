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
