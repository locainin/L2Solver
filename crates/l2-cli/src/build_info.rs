//! Inspect the local installation without starting helpers or opening devices
use serde_json::json;
use std::{
    env,
    error::Error,
    fs,
    io::{self, IsTerminal, Write},
};

pub fn features() -> Vec<&'static str> {
    [
        ("daemon", cfg!(feature = "daemon")),
        ("dev-fixtures", cfg!(feature = "dev-fixtures")),
        ("live", cfg!(feature = "live")),
        ("playbook", cfg!(feature = "playbook")),
        ("tui", cfg!(feature = "tui")),
        ("workbench", cfg!(feature = "workbench")),
    ]
    .into_iter()
    .filter_map(|(name, enabled)| enabled.then_some(name))
    .collect()
}

fn helper_status() -> &'static str {
    if !cfg!(feature = "live") {
        return "disabled";
    }
    let Ok(exe) = env::current_exe() else {
        return "unknown";
    };
    let helper = exe.with_file_name("l2-capture-helper");
    // A regular sibling is a packaging check only. Launch-time checks still apply
    match fs::symlink_metadata(helper) {
        Ok(meta) if meta.is_file() => "present",
        Ok(_) => "invalid",
        Err(error) if error.kind() == io::ErrorKind::NotFound => "missing",
        Err(_) => "inaccessible",
    }
}

fn runtime() -> serde_json::Value {
    let helper = helper_status();
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .and_then(|s| s.trim().split('-').next().map(str::to_owned))
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
    // Do not try to open a capture socket to determine effective runtime permissions
    let permission = match helper {
        "present" => "requires_authorized_helper",
        "disabled" => "disabled",
        _ => "unavailable",
    };
    let openssl = env::var_os("PATH")
        .is_some_and(|paths| env::split_paths(&paths).any(|p| p.join("openssl").is_file()));
    json!({
        "capture_helper":helper,
        "capture_permission":permission,
        "kernel":kernel,
        "openssl":openssl,
        "terminal":io::stdout().is_terminal(),
        "color_disabled":env::var_os("NO_COLOR").is_some(),
        "sysfs":std::path::Path::new("/sys/class/net").is_dir(),
        "proc_fd":std::path::Path::new("/proc/self/fd").is_dir(),
    })
}

pub fn run(
    doctor: bool,
    show_features: bool,
    json: bool,
    output: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    let version = env!("CARGO_PKG_VERSION");
    let features = features();
    let mut report = json!({"version":version,"features":features,"os":env::consts::OS,"arch":env::consts::ARCH});
    if doctor && let Some(map) = report.as_object_mut() {
        map.insert("runtime".into(), runtime());
    }
    if json {
        serde_json::to_writer(&mut *output, &report)?;
        writeln!(output)?;
    } else {
        writeln!(
            output,
            "l2solver {version} ({} {})",
            env::consts::OS,
            env::consts::ARCH
        )?;
        if show_features {
            writeln!(output, "features [{}]", features.join(", "))?;
        }
        if let Some(runtime) = report.get("runtime").and_then(serde_json::Value::as_object) {
            for (name, value) in runtime {
                writeln!(output, "{name} {value}")?;
            }
        }
    }
    Ok(())
}
