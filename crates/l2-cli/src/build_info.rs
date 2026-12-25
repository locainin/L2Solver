//! Inspect the local installation without starting helpers or opening devices
mod programs;

use serde_json::json;
use std::{
    env,
    error::Error,
    fs,
    io::{self, IsTerminal, Read, Write},
};

pub fn features() -> Vec<&'static str> {
    [
        ("daemon", cfg!(feature = "daemon")),
        ("dev-fixtures", cfg!(feature = "dev-fixtures")),
        ("dev-tools", cfg!(feature = "dev-tools")),
        ("image-analysis", cfg!(feature = "image-analysis")),
        ("live", cfg!(feature = "live")),
        ("playbook", cfg!(feature = "playbook")),
        ("workbench", cfg!(feature = "workbench")),
    ]
    .into_iter()
    .filter_map(|(name, enabled)| enabled.then_some(name))
    .collect()
}

fn kernel_release() -> Option<String> {
    let mut release = String::new();
    fs::File::open("/proc/sys/kernel/osrelease")
        .ok()?
        .take(128)
        .read_to_string(&mut release)
        .ok()?;
    let version = release.trim().split('-').next()?;
    version
        .split('.')
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        .then(|| version.to_owned())
}

fn packet_socket_support() -> &'static str {
    // A hidden procfs or an unloaded module can obscure support. Never read socket entries
    if !cfg!(target_os = "linux") {
        "unsupported_platform"
    } else if std::path::Path::new("/proc/net/packet").is_file() {
        "detected"
    } else {
        "unknown: check procfs visibility and CONFIG_PACKET"
    }
}

fn terminal_mode(terminal: bool, no_color: bool) -> &'static str {
    if !terminal {
        return "redirected";
    }
    match env::var("TERM").as_deref() {
        Err(_) | Ok("") => "unknown",
        Ok("dumb") => "dumb",
        Ok(_) if no_color => "plain",
        Ok(term) if term.ends_with("-256color") => "256color",
        Ok(_) => "interactive",
    }
}

fn runtime() -> serde_json::Value {
    let helper = programs::helper_status();
    let proc_fd = std::path::Path::new("/proc/self/fd").is_dir();
    let terminal = io::stdout().is_terminal();
    let no_color = env::var_os("NO_COLOR").is_some();
    let openssl = programs::dependency("openssl");
    // File checks alone cannot establish effective capture authorization
    let (permission, hint) = match helper {
        "disabled" => (
            "disabled",
            "Build with the live feature on Linux for passive capture",
        ),
        "present" if !proc_fd => (
            "unavailable",
            "Check /proc/self/fd visibility for helper launch",
        ),
        "present" => (
            "requires_authorized_helper",
            "Verify helper authorization for CAP_NET_RAW separately",
        ),
        "not_executable" => (
            "unavailable",
            "Check helper execute permissions and mount options",
        ),
        "untrusted" => (
            "unavailable",
            "Check root or effective user ownership, set-ID bits and group/other write access",
        ),
        _ => (
            "unavailable",
            "Check for a regular, non-symlink l2-capture-helper beside l2solver",
        ),
    };
    json!({
        "capture_helper":helper,
        "capture_permission":permission,
        "capture_hint":hint,
        "kernel":kernel_release(),
        "packet_socket_support":packet_socket_support(),
        "openssl":openssl == "available",
        "dependencies":{
            "openssl":openssl,
            "tshark":programs::dependency("tshark"),
            "r2":programs::dependency("r2"),
        },
        "terminal":terminal,
        "terminal_mode":terminal_mode(terminal, no_color),
        "color_disabled":no_color,
        "sysfs":std::path::Path::new("/sys/class/net").is_dir(),
        "proc_fd":proc_fd,
    })
}

pub fn run(
    doctor: bool,
    show_features: bool,
    json: bool,
    output: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    let version = env!("CARGO_PKG_VERSION");
    if !json {
        writeln!(
            output,
            "l2solver {version} ({} {})",
            env::consts::OS,
            env::consts::ARCH
        )?;
        if show_features {
            writeln!(output, "features [{}]", features().join(", "))?;
        }
        if doctor {
            let runtime = runtime();
            if let Some(entries) = runtime.as_object() {
                for (name, value) in entries {
                    writeln!(output, "{name} {value}")?;
                }
            }
        }
        return Ok(());
    }
    let mut report = json!({
        "version": version,
        "features": features(),
        "os": env::consts::OS,
        "arch": env::consts::ARCH,
    });
    if doctor && let Some(map) = report.as_object_mut() {
        map.insert("runtime".into(), runtime());
    }
    serde_json::to_writer(&mut *output, &report)?;
    writeln!(output)?;
    Ok(())
}
