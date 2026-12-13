#![cfg(target_os = "linux")]

use std::{error::Error, sync::atomic::AtomicBool};

use l2_active::discovery::{DiscoveryDisposition, DiscoveryMonitor, DiscoveryProtocol};
use l2_active_linux::HelperLink;

#[path = "support/receive_only.rs"]
mod support;

const PARENT_TEST: &str = "owned_veth_receives_scoped_discovery_without_transmitting";

#[test]
fn owned_veth_receives_scoped_discovery_without_transmitting() -> Result<(), Box<dyn Error>> {
    if support::child_mode::selected(PARENT_TEST)? {
        return owned_namespace_child_observes_discovery_without_sending();
    }
    support::run_fixture(
        "tests/listen/namespace.py",
        PARENT_TEST,
        "lldp_sent=3 cdp_sent=1 cleanup=true",
    )
}

fn owned_namespace_child_observes_discovery_without_sending() -> Result<(), Box<dyn Error>> {
    let ctx = support::ChildContext::open("L2_TEST_DISCOVERY_INTERFACE", 2)?;
    let cancelled = AtomicBool::new(false);
    let mut link = HelperLink::open_discovery(
        &ctx.helper,
        &ctx.selector,
        &ctx.info,
        ctx.limits,
        ctx.deadline(),
        &cancelled,
    )?;
    let deadline = link.deadline();
    // Neither an empty record nor an arbitrary frame can turn listening into sending
    support::assert_send_denied(&mut link, deadline, &cancelled);
    support::ready("DISCOVERY")?;
    let report = DiscoveryMonitor::new(ctx.limits).run_until(&mut link, &cancelled, deadline)?;
    support::assert_passive_summary(report.summary(), None);
    assert_eq!(report.summary().capture_backlog(), Some(false));
    for (protocol, dst) in [
        (DiscoveryProtocol::Lldp, [1, 0x80, 0xc2, 0, 0, 14]),
        (DiscoveryProtocol::Lldp, [1, 0x80, 0xc2, 0, 0, 3]),
        (DiscoveryProtocol::Lldp, [1, 0x80, 0xc2, 0, 0, 0]),
        (DiscoveryProtocol::Cdp, [1, 0, 0x0c, 0xcc, 0xcc, 0xcc]),
    ] {
        assert!(
            report.observations().iter().any(|item| {
                item.protocol() == protocol
                    && item.destination_mac() == dst
                    && item.disposition() == DiscoveryDisposition::Advertisement
                    && item.frame().metadata().linux_interface() == Some(ctx.info.identity())
            }),
            "missing discovery scope {dst:02x?}: {report:?}"
        );
    }
    link.close()?;
    ctx.check_modes()?;
    std::fs::write(
        std::env::var_os("L2_TEST_DISCOVERY_OBSERVED").ok_or("missing observation path")?,
        b"observed",
    )?;
    Ok(())
}
