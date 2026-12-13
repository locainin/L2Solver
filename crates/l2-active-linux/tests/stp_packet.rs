#![cfg(target_os = "linux")]

use std::{error::Error, sync::atomic::AtomicBool};

use l2_active::stp::StpMonitor;
use l2_active_linux::HelperLink;

const CONFIGURATION: &[u8] = include_bytes!("../../l2-active/tests/fixtures/stp-configuration.bin");
const PEER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];

#[path = "support/receive_only.rs"]
mod support;

const PARENT_TEST: &str = "owned_veth_receives_stp_without_transmitting_and_confirms_cleanup";

#[test]
fn owned_veth_receives_stp_without_transmitting_and_confirms_cleanup() -> Result<(), Box<dyn Error>>
{
    if support::child_mode::selected(PARENT_TEST)? {
        return owned_namespace_child_observes_stp_without_sending();
    }
    support::run_fixture(
        "tests/stp/namespace.py",
        PARENT_TEST,
        "stp_emitted=true stp_observed=true memberships_restored=true cleanup_confirmed=true",
    )
}

fn owned_namespace_child_observes_stp_without_sending() -> Result<(), Box<dyn Error>> {
    let ctx = support::ChildContext::open("L2_TEST_STP_INTERFACE", 4)?;
    let cancelled = AtomicBool::new(false);
    let mut link = HelperLink::open_stp(
        &ctx.helper,
        &ctx.selector,
        &ctx.info,
        ctx.limits,
        ctx.deadline(),
        &cancelled,
    )?;
    let deadline = link.deadline();
    support::assert_send_denied(&mut link, deadline, &cancelled);
    support::ready("STP")?;
    let report = StpMonitor::new(ctx.limits).run_until(&mut link, &cancelled, deadline)?;
    let mut expected = CONFIGURATION.to_vec();
    expected
        .get_mut(6..12)
        .ok_or("short STP fixture")?
        .copy_from_slice(&PEER_MAC);
    expected.resize(60, 0);
    let observed = report
        .observations()
        .iter()
        .find(|item| item.frame().bytes() == expected)
        .ok_or("independent STP frame was not retained")?;
    let decoded = observed.decoded().ok_or("STP candidate was not decoded")?;
    assert_eq!(
        decoded.root.map(|r| r.mac),
        Some([2, 0x11, 0x22, 0x33, 0x44, 0x55])
    );
    assert_eq!(decoded.port.map(|p| p.raw), Some(0x8001));
    assert_eq!(
        observed.frame().metadata().linux_interface(),
        Some(ctx.info.identity())
    );
    support::assert_passive_summary(report.summary(), None);
    assert_eq!(report.summary().capture_backlog(), Some(false));
    link.close()?;
    ctx.check_modes()?;
    std::fs::write(
        std::env::var_os("L2_TEST_STP_OBSERVED").ok_or("missing observation marker")?,
        b"observed",
    )?;
    Ok(())
}
