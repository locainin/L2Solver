use super::{
    AddressFamily, Duration, Instant, Result, SocketAddrUnix, SocketFlags, SocketType,
    connect_with_deadline, io, mpsc, net, thread,
};
use rustix::net::{bind, listen};

fn saturate_backlog(address: &SocketAddrUnix) -> io::Result<Vec<rustix::fd::OwnedFd>> {
    let mut held = Vec::new();
    for _ in 0..64 {
        let client = net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )?;
        match net::connect(&client, address) {
            Ok(()) => held.push(client),
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INPROGRESS) => break,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(held)
}

#[test]
fn full_backlog_connect_bounds_retries_and_recovers() -> Result {
    let temp = tempfile::tempdir()?;
    let sock = temp.path().join("backlog.sock");
    let address = SocketAddrUnix::new(&sock)?;
    let listener = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    bind(&listener, &address)?;
    listen(&listener, 1)?;
    let held = saturate_backlog(&address)?;

    // Saturated queue must time out cleanly with bounded sleep retries rather than busy-spinning
    let client = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    let start = Instant::now();
    let mut timeout_retries = 0;
    let error = connect_with_deadline(
        &client,
        &address,
        start + Duration::from_millis(80),
        &mut timeout_retries,
    )
    .err()
    .ok_or("expected full backlog timeout")?;
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(start.elapsed() >= Duration::from_millis(70));
    assert!(
        timeout_retries <= 20,
        "unexpected saturated retry count {timeout_retries}"
    );

    // Draining the queue before deadline allows a pending connect to succeed
    let (done_tx, done_rx) = mpsc::sync_channel::<()>(1);
    let drainer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(40));
        drop(held);
        while net::accept(&listener).is_ok() {}
        let _ = done_rx.recv_timeout(Duration::from_secs(1));
    });
    let mut recover_retries = 0;
    connect_with_deadline(
        &client,
        &address,
        Instant::now() + Duration::from_secs(1),
        &mut recover_retries,
    )?;
    let _ = done_tx.send(());
    drainer.join().map_err(|_| "drainer panicked")?;
    Ok(())
}
