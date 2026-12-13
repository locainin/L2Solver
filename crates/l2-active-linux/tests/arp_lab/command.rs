use std::{io, time::Instant};

use super::{Program, command, run};

#[test]
fn fixed_programs() {
    for (program, path) in [
        (Program::Ip, "/usr/bin/ip"),
        (Program::NamespaceEnter, "/usr/bin/nsenter"),
    ] {
        let process = command(program, &["--version"]);
        assert_eq!(process.get_program(), path);
        assert_eq!(process.get_args().collect::<Vec<_>>(), ["--version"]);
        assert!(process.get_envs().next().is_none());
    }
}

#[test]
fn expired() {
    assert_eq!(
        run(Program::Ip, &["--version"], Instant::now())
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::TimedOut)
    );
}

#[test]
fn failed() {
    let result = run(
        Program::Ip,
        &["--unsupported-l2-argument"],
        Instant::now() + std::time::Duration::from_secs(2),
    );
    assert!(result.is_err());
}
