use super::{ROLE_HOLDER, SYSCTL, format_mac, role_command};
use std::{
    error::Error,
    io::Write,
    process::Stdio,
    thread,
    time::{Duration, Instant},
};

#[test]
fn role_command_args() {
    assert_eq!(SYSCTL, "/usr/sbin/sysctl");
    let command = role_command();
    assert_eq!(command.get_program(), "/usr/bin/unshare");
    assert_eq!(
        command.get_args().collect::<Vec<_>>(),
        [
            "--net",
            "--",
            "/usr/bin/setpriv",
            "--no-new-privs",
            "--securebits",
            "+noroot,+noroot_locked,+no_setuid_fixup,+no_setuid_fixup_locked",
            "--inh-caps",
            "-all",
            "--ambient-caps",
            "-all",
            "--bounding-set",
            "-all",
            "--",
            "/usr/bin/bash",
            "--noprofile",
            "--norc",
            "-c",
            ROLE_HOLDER,
        ]
    );
}

#[test]
fn role_io() -> Result<(), Box<dyn Error>> {
    for (input, expected) in [
        (b"".as_slice(), 0),
        (b"x".as_slice(), 125),
        (b"\0".as_slice(), 125),
    ] {
        let mut child = std::process::Command::new("/usr/bin/bash")
            .args(["--noprofile", "--norc", "-c", ROLE_HOLDER])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut input_pipe = child.stdin.take().ok_or("missing role input")?;
        input_pipe.write_all(input)?;
        if input.is_empty() {
            drop(input_pipe);
            assert_eq!(child.wait()?.code(), Some(expected));
            continue;
        }

        let deadline = Instant::now() + Duration::from_secs(1);
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                child.kill()?;
                child.wait()?;
                return Err("role did not reject input promptly".into());
            }
            thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(status.code(), Some(expected));
    }
    Ok(())
}

#[test]
fn mac_format() {
    assert_eq!(format_mac([2, 0, 0, 0, 0x10, 1]), "02:00:00:00:10:01");
}
