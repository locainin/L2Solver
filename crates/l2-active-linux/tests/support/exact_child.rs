use std::{io, process::Command};

pub fn run(wrapper: &mut Command, test: &str) -> io::Result<()> {
    let output = wrapper
        .arg(std::env::current_exe()?)
        .args(["--exact", test, "--format=pretty", "--color=never"])
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "child test {test} failed ({}): {stdout}{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    // Libtest also exits successfully when an exact name matches no tests
    let passed = format!("test {test} ... ok");
    if !stdout.lines().any(|line| line == passed) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("child did not run {test}: {stdout}"),
        ));
    }
    Ok(())
}
