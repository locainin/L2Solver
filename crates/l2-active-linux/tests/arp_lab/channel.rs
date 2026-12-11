use std::{
    io,
    time::{Duration, Instant},
};

use super::{pair, receive_message, receive_parent, send_record};

#[test]
fn authenticated_record() -> io::Result<()> {
    let (left, right) = pair()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    send_record(&left, b"record", deadline)?;
    let message = receive_message(&right, deadline)?;
    assert_eq!(message.record, b"record");
    assert_eq!(
        message.credentials.pid(),
        i32::try_from(std::process::id()).map_err(io::Error::other)?
    );
    assert_eq!(message.credentials.uid(), nix::unistd::getuid().as_raw());
    Ok(())
}

#[test]
fn ancestor_required() -> io::Result<()> {
    let (left, right) = pair()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    send_record(&left, b"authorization", deadline)?;
    assert_eq!(
        receive_parent(&right, deadline)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );
    Ok(())
}

#[test]
fn expired() -> io::Result<()> {
    let (_left, right) = pair()?;
    assert_eq!(
        receive_message(&right, Instant::now())
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::TimedOut)
    );
    Ok(())
}
