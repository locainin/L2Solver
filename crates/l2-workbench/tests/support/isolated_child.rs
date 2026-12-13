use std::{io, process::Command};

pub fn exact_command(test: &str) -> io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command.args(["--exact", test, "--nocapture"]);
    Ok(command)
}
