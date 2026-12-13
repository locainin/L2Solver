//! Single-session receive-only helper, launched with a private socket on stdin

#[cfg(target_os = "linux")]
#[path = "../capture/wire.rs"]
mod wire;
#[cfg(target_os = "linux")]
#[path = "../capture/worker.rs"]
mod worker;

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if worker::run().is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    std::process::ExitCode::FAILURE
}
