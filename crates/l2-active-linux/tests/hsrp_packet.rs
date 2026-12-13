#![cfg(target_os = "linux")]

use std::{error::Error, net::Ipv4Addr, path::Path, sync::atomic::AtomicBool};

use l2_active::first_hop::hsrp::{
    HsrpEvidence, HsrpMalformed, HsrpMonitor, HsrpOpcode, HsrpState, HsrpStatus,
};
use l2_active_linux::HelperLink;

#[path = "support/receive_only.rs"]
mod support;

const PARENT_TEST: &str = "owned_veth_delivers_hsrp_through_the_restricted_helper";

#[test]
fn owned_veth_delivers_hsrp_through_the_restricted_helper() -> Result<(), Box<dyn Error>> {
    if support::child_mode::selected(PARENT_TEST)? {
        return owned_namespace_child_observes_hsrp_without_sending();
    }
    support::run_fixture(
        "../l2-active/tests/first_hop/hsrp/fixtures/veth.py",
        PARENT_TEST,
        "messages_delivered=true no_client_send=true cleanup_confirmed=true",
    )
}

fn owned_namespace_child_observes_hsrp_without_sending() -> Result<(), Box<dyn Error>> {
    let ctx = support::ChildContext::open("L2_TEST_HSRP_INTERFACE", 2)?;
    let monitor = HsrpMonitor::new(Some(0), ctx.limits);
    let cancelled = AtomicBool::new(false);
    let mut link = HelperLink::open_hsrp(
        &ctx.helper,
        &ctx.selector,
        &ctx.info,
        &monitor,
        ctx.deadline(),
        &cancelled,
    )?;
    let deadline = link.deadline();
    support::assert_send_denied(&mut link, deadline, &cancelled);
    support::ready("HSRP")?;
    let report = monitor.run_until(&mut link, &cancelled, deadline)?;
    assert_eq!(report.status(), HsrpStatus::Observed);
    support::assert_passive_summary(report.summary(), Some(2));
    assert_eq!(report.unmatched_packets(), 0);
    let [bad_ttl, valid] = report.observations() else {
        return Err("unexpected scoped HSRP candidate count".into());
    };
    assert_eq!(
        bad_ttl.evidence(),
        &HsrpEvidence::Malformed(HsrpMalformed::Ipv4)
    );
    let HsrpEvidence::Advertisement(c) = valid.evidence() else {
        return Err("missing valid HSRP claim".into());
    };
    assert_eq!(
        (c.group(), c.priority(), c.opcode(), c.state()),
        (0, 120, HsrpOpcode::Hello, HsrpState::Active)
    );
    assert_eq!(
        (c.source_ip(), c.virtual_ip()),
        (Ipv4Addr::new(192, 0, 2, 2), Ipv4Addr::new(192, 0, 2, 1))
    );
    assert_eq!(
        valid.frame().metadata().linux_interface(),
        Some(ctx.info.identity())
    );
    let fixture = std::env::var_os("L2_TEST_HSRP_FIXTURE").ok_or("missing fixture directory")?;
    assert_eq!(
        valid.frame().bytes(),
        std::fs::read(Path::new(&fixture).join("advertisement.bin"))?
    );
    for output in [format!("{report:?}"), format!("{valid:?}")] {
        for marker in [
            "AuthP@ss",
            "PAD-SECRET",
            "4175746850407373",
            "5041442d534543524554",
        ] {
            assert!(
                !output.contains(marker),
                "default Debug included fixture secrets"
            );
        }
    }
    link.close()?;
    ctx.check_modes()
}
