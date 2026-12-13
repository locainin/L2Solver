use std::os::fd::OwnedFd;

use l2_helper::{FrontendTransport, HelperTransport, PeerIdentity, SocketType, TransportError};
use nix::errno::Errno;
use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};
use nix::unistd::dup;

mod support;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn make_socketpair(kind: SockType) -> TestResult<Option<(OwnedFd, OwnedFd)>> {
    match socketpair(AddressFamily::Unix, kind, None, SockFlag::SOCK_CLOEXEC) {
        Ok(pair) => Ok(Some(pair)),
        // The managed development sandbox denies AF_UNIX creation
        Err(Errno::EPERM) => Ok(None),
        Err(error) => Err(Box::new(error)),
    }
}

#[test]
fn local_pair_credentials_bounds_and_close() -> TestResult {
    let Some((frontend, helper)) = support::pair()? else {
        return Ok(());
    };
    let expected = PeerIdentity::current();
    assert_eq!(
        (frontend.peer_identity()?, helper.peer_identity()?),
        (expected, expected)
    );
    assert_eq!(
        (frontend.peer_socket_type()?, helper.peer_socket_type()?),
        (SocketType::SeqPacket, SocketType::SeqPacket)
    );

    let oversized = vec![0xa5; l2_helper::MAX_IPC_BYTES + 1];
    assert!(matches!(
        frontend.try_send(&oversized),
        Err(TransportError::MessageTooLarge { length, maximum })
            if length == oversized.len() && maximum == l2_helper::MAX_IPC_BYTES
    ));

    let packet = vec![0x5a; l2_helper::MAX_IPC_BYTES];
    let mut saturated = false;
    for _ in 0..100_000 {
        match frontend.try_send(&packet) {
            Ok(()) => {}
            Err(TransportError::WouldBlock) => {
                saturated = true;
                break;
            }
            Err(error) => return Err(Box::new(error)),
        }
    }
    assert!(
        saturated,
        "seqpacket queue did not fill within the test bound"
    );
    drop(helper);

    let Some((frontend, helper)) = support::pair()? else {
        return Ok(());
    };
    drop(helper);
    assert!(matches!(
        frontend.try_recv(),
        Err(TransportError::PeerClosed)
    ));
    Ok(())
}

#[test]
fn unrelated_socket_types_and_aliased_channels_rejected() -> TestResult {
    let Some((stream_a, stream_b)) = make_socketpair(SockType::Stream)? else {
        return Ok(());
    };
    let result = FrontendTransport::from_owned_fds(stream_a, stream_b);
    if matches!(&result, Err(TransportError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied)
    {
        return Ok(());
    }
    assert!(matches!(result, Err(TransportError::WrongSocketType(_))));

    if let Some((data, _peer)) = make_socketpair(SockType::SeqPacket)? {
        let control = dup(&data)?;
        assert!(matches!(
            FrontendTransport::from_owned_fds(data, control),
            Err(TransportError::AliasedChannels)
        ));
    }
    if let Some((data, _peer)) = make_socketpair(SockType::SeqPacket)? {
        let control = dup(&data)?;
        assert!(matches!(
            HelperTransport::from_owned_fds(data, control),
            Err(TransportError::AliasedChannels)
        ));
    }
    Ok(())
}
