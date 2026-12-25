use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Command};

#[test]
fn fuzz_uses_installed_nightly_toolchain() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = capture_fuzz_arguments("canary")?;
    assert_eq!(
        arguments.lines().collect::<Vec<_>>(),
        [
            "+nightly",
            "fuzz",
            "run",
            "canary",
            "--",
            "-runs=1000",
            "-timeout=5",
            "-max_len=65535"
        ]
    );
    Ok(())
}

#[test]
fn native_endpoint_mutations_event_log() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = capture_fuzz_arguments("native_endpoints")?;
    let configured = arguments
        .lines()
        .find_map(|line| line.strip_prefix("-max_len="))
        .ok_or("fuzz input limit missing")?
        .parse::<usize>()?;
    // A valid EVTX envelope needs its file header and a complete 64 KiB chunk
    assert!(configured >= 4_096 + 65_536);
    assert!(
        configured <= 1_048_576,
        "input exceeds the native endpoint harness budget"
    );
    Ok(())
}

#[test]
fn cmin_persists_result() -> Result<(), Box<dyn std::error::Error>> {
    let project = MinimizeProject::new()?;
    let output = project.run()?;
    assert!(
        output.status.success(),
        "xtask failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert_eq!(
        fs::read(project.output.join("minimized-seed"))?,
        b"minimized"
    );
    assert_eq!(fs::read(project.source.join("seed"))?, b"original");
    Ok(())
}

#[test]
fn cmin_refuses_existing_result() -> Result<(), Box<dyn std::error::Error>> {
    let project = MinimizeProject::new()?;
    fs::create_dir(&project.output)?;
    fs::write(project.output.join("sentinel"), b"keep")?;

    let output = project.run()?;
    assert!(!output.status.success());
    assert_eq!(fs::read(project.output.join("sentinel"))?, b"keep");
    assert!(!project.log.exists());
    Ok(())
}

struct MinimizeProject {
    root: tempfile::TempDir,
    source: PathBuf,
    output: PathBuf,
    log: PathBuf,
}

impl MinimizeProject {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        fs::write(root.path().join("Cargo.toml"), "[workspace]\n")?;
        fs::create_dir_all(root.path().join("fuzz/fuzz_targets"))?;
        fs::write(root.path().join("fuzz/fuzz_targets/sample.rs"), "")?;
        let source = root.path().join("fuzz/corpus/sample");
        fs::create_dir_all(&source)?;
        fs::write(source.join("seed"), b"original")?;

        let log = root.path().join("cargo-arguments.txt");
        let fake_cargo = root.path().join("cargo");
        fs::write(
            &fake_cargo,
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$L2SOLVER_XTASK_CAPTURE\"\nprintf '%s' minimized > \"$5/minimized-seed\"\n",
        )?;
        let mut permissions = fs::metadata(&fake_cargo)?.permissions();
        permissions.set_mode(0o700);
        fs::set_permissions(&fake_cargo, permissions)?;

        Ok(Self {
            output: root.path().join("fuzz/corpus/sample_minimized"),
            root,
            source,
            log,
        })
    }

    fn run(&self) -> std::io::Result<std::process::Output> {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg("corpus-minimize")
            .current_dir(self.root.path())
            .env("PATH", self.root.path())
            .env("L2SOLVER_XTASK_CAPTURE", &self.log)
            .output()
    }
}

fn capture_fuzz_arguments(target: &str) -> Result<String, Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    fs::write(root.path().join("Cargo.toml"), "[workspace]\n")?;
    fs::create_dir_all(root.path().join("fuzz/fuzz_targets"))?;
    fs::write(
        root.path().join(format!("fuzz/fuzz_targets/{target}.rs")),
        "",
    )?;

    let log = root.path().join("cargo-arguments.txt");
    let fake_cargo = root.path().join("cargo");
    fs::write(
        &fake_cargo,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$L2SOLVER_XTASK_CAPTURE\"\n",
    )?;
    let mut permissions = fs::metadata(&fake_cargo)?.permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&fake_cargo, permissions)?;

    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("fuzz-smoke")
        .current_dir(root.path())
        .env("PATH", root.path())
        .env("L2SOLVER_XTASK_CAPTURE", &log)
        .output()?;
    assert!(
        output.status.success(),
        "xtask failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(fs::read_to_string(&log)?)
}
