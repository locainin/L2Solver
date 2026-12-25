use super::*;

#[test]
fn eintr_helpers_retry_and_bound_poll_deadline() -> io::Result<()> {
    let mut attempts = 0_u32;
    let value = retry_nix_eintr(|| {
        attempts += 1;
        if attempts < 3 {
            Err(nix::errno::Errno::EINTR)
        } else {
            Ok(42_usize)
        }
    })?;
    assert_eq!(value, 42);
    assert_eq!(attempts, 3);

    let error = retry_nix_eintr(|| -> nix::Result<()> { Err(nix::errno::Errno::EPIPE) });
    assert_eq!(
        error.err().and_then(|err| err.raw_os_error()),
        Some(nix::libc::EPIPE)
    );

    // Poll retries EINTR with shrinking remaining durations until ready
    let start = Instant::now();
    let ticks = [
        start,
        start + Duration::from_millis(30),
        start + Duration::from_millis(70),
    ];
    let mut tick_index = 0_usize;
    let mut observed_waits = Vec::new();
    poll_until(
        Duration::from_millis(100),
        || {
            let current = ticks
                .get(tick_index)
                .copied()
                .unwrap_or(start + Duration::from_millis(100));
            tick_index += 1;
            current
        },
        |remaining| {
            observed_waits.push(remaining);
            if observed_waits.len() < 3 {
                Err(rustix::io::Errno::INTR)
            } else {
                Ok(1)
            }
        },
    )?;
    assert_eq!(
        observed_waits,
        vec![
            Duration::from_millis(100),
            Duration::from_millis(70),
            Duration::from_millis(30),
        ]
    );

    // Once the deadline elapses during EINTR, polling fails with TimedOut instead of looping
    let mut expired_calls = 0_u32;
    let timed_out = poll_until(
        Duration::from_millis(50),
        || {
            expired_calls += 1;
            if expired_calls == 1 {
                start
            } else {
                start + Duration::from_millis(50)
            }
        },
        |_| Err(rustix::io::Errno::INTR),
    );
    assert_eq!(
        timed_out.err().map(|err| err.kind()),
        Some(io::ErrorKind::TimedOut)
    );
    Ok(())
}
