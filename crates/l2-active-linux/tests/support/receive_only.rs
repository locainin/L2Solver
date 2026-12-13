use std::{
    error::Error,
    io,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

#[path = "child_mode.rs"]
pub mod child_mode;
pub use child_mode::assert_owned;

use l2_active::{ActiveLink, Limits, RunSummary};
use l2_active_linux::{HelperLink, InterfaceInfo, InterfaceSelector, discover};

pub const MODE_FLAGS: u32 = 0x300;

pub struct ChildContext {
    pub selector: InterfaceSelector,
    pub info: InterfaceInfo,
    pub helper: PathBuf,
    pub limits: Limits,
    pub original_modes: u32,
    pub original_promisc: bool,
}

impl ChildContext {
    pub fn open(iface_env: &str, timeout_secs: u64) -> Result<Self, Box<dyn Error>> {
        assert_owned()?;
        let selector = InterfaceSelector::new(&std::env::var(iface_env)?)?;
        let info = discover(&selector)?;
        let helper = std::env::var_os("L2_TEST_ACTIVE_HELPER")
            .ok_or("missing helper")?
            .into();
        let limits = Limits::new(Duration::from_secs(timeout_secs), 128, 65_536)?;
        let original_modes = info.flags() & MODE_FLAGS;
        let original_promisc = promiscuous(&selector)?;
        Ok(Self {
            selector,
            info,
            helper,
            limits,
            original_modes,
            original_promisc,
        })
    }

    pub fn deadline(&self) -> Instant {
        Instant::now() + self.limits.timeout()
    }

    pub fn check_modes(&self) -> Result<(), Box<dyn Error>> {
        assert_eq!(
            discover(&self.selector)?.flags() & MODE_FLAGS,
            self.original_modes
        );
        assert_eq!(promiscuous(&self.selector)?, self.original_promisc);
        Ok(())
    }
}

pub fn run_fixture(fixture: &str, parent: &str, marker: &str) -> Result<(), Box<dyn Error>> {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join(fixture);
    let output = Command::new("python3")
        .arg(fixture)
        .arg("--")
        .arg(std::env::current_exe()?)
        .args(["--exact", parent, "--nocapture"])
        .env(child_mode::ENV, parent)
        .env(
            "L2_TEST_ACTIVE_HELPER",
            env!("CARGO_BIN_EXE_l2solver-active-helper"),
        )
        .output()?;
    // Fixture error output may include untrusted network data
    assert!(
        output.status.success(),
        "private fixture failed with status {:?}",
        output.status.code()
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains(marker));
    Ok(())
}

pub fn ready(prefix: &str) -> Result<(), Box<dyn Error>> {
    if let Some(path) = std::env::var_os(format!("L2_TEST_{prefix}_READY")) {
        std::fs::write(path, b"ready")?;
    } else {
        let dir = std::env::var_os(format!("L2_TEST_{prefix}_SYNC_DIR"))
            .ok_or("missing fixture synchronization directory")?;
        std::fs::write(Path::new(&dir).join("ready"), b"ready")?;
    }
    Ok(())
}

pub fn assert_send_denied(link: &mut HelperLink, deadline: Instant, cancelled: &AtomicBool) {
    for frame in [&[][..], &[0_u8; 60][..]] {
        assert_eq!(
            link.send(frame, deadline, cancelled)
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );
    }
}

pub fn assert_passive_summary(summary: &RunSummary, expected_rx: Option<u32>) {
    assert!(!summary.send_attempted());
    assert_eq!(summary.sent_packets(), 0);
    assert_eq!(summary.capture_loss(), Some(0));
    if let Some(rx) = expected_rx {
        assert_eq!(summary.received_packets(), rx);
    }
}

pub fn promiscuous(selector: &InterfaceSelector) -> Result<bool, Box<dyn Error>> {
    const IFF_PROMISC: u32 = 0x100;
    Ok(discover(selector)?.flags() & IFF_PROMISC != 0)
}
