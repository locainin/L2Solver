#![cfg(target_os = "linux")]

use std::{error::Error, sync::atomic::AtomicBool};

use l2_active::isl::{IslEvidence, IslMalformed, IslMonitor, IslStatus};
use l2_active_linux::HelperLink;

#[path = "support/switching_membership.rs"]
mod membership;
#[path = "support/receive_only.rs"]
mod support;

const VALID: &[u8] = include_bytes!("../../l2-active/tests/isl/fixtures/valid.bin");
const PARENT_TEST: &str = "owned_veth_delivers_isl_through_the_restricted_helper";

#[test]
fn owned_veth_delivers_isl_through_the_restricted_helper() -> Result<(), Box<dyn Error>> {
    if support::child_mode::selected(PARENT_TEST)? {
        return owned_namespace_child_observes_isl_without_sending();
    }
    support::run_fixture(
        "../l2-active/tests/isl/fixtures/veth.py",
        PARENT_TEST,
        "isl_delivered=true no_client_send=true cleanup_confirmed=true",
    )
}

fn owned_namespace_child_observes_isl_without_sending() -> Result<(), Box<dyn Error>> {
    let ctx = support::ChildContext::open("L2_TEST_ISL_INTERFACE", 2)?;
    let mcast = membership::Guard::capture(ctx.info.identity().ifindex())?;
    let monitor = IslMonitor::new(ctx.limits);
    let cancelled = AtomicBool::new(false);
    let mut link = HelperLink::open_isl(
        &ctx.helper,
        &ctx.selector,
        &ctx.info,
        &monitor,
        ctx.deadline(),
        &cancelled,
    )?;
    let deadline = link.deadline();
    let groups = [1_u8, 3]
        .into_iter()
        .flat_map(|p| (0_u8..16).map(move |u| format!("{p:02x}000c0000{u:02x}")));
    mcast.assert_added(groups)?;
    ctx.check_modes()?;
    support::assert_send_denied(&mut link, deadline, &cancelled);
    support::ready("ISL")?;
    let report = monitor.run_until(&mut link, &cancelled, deadline)?;
    assert_eq!(report.status(), IslStatus::Observed);
    support::assert_passive_summary(report.summary(), Some(3));
    assert_eq!(report.unmatched_packets(), 0);
    let [malformed, unspecified, valid] = report.observations() else {
        return Err("unexpected ISL candidates".into());
    };
    assert!(matches!(
        malformed.evidence(),
        IslEvidence::Malformed(IslMalformed::Header)
    ));
    assert!(matches!(
        unspecified.evidence(),
        IslEvidence::UnsupportedLength
    ));
    let IslEvidence::Frame(h) = valid.evidence() else {
        return Err("missing ISL frame".into());
    };
    assert_eq!(h.destination_prefix(), [1, 0, 0x0c, 0, 0]);
    assert_eq!(
        (
            h.media_type(),
            h.user(),
            h.vlan_id(),
            h.bpdu(),
            h.port_index()
        ),
        (0, 3, 37, true, 17)
    );
    assert_eq!(valid.frame().bytes(), VALID);
    assert_eq!(
        valid.frame().metadata().linux_interface(),
        Some(ctx.info.identity())
    );
    assert!(!format!("{report:?}").contains("PRIVATE-USER-CONTENT"));
    link.close()?;
    mcast.assert_restored()?;
    ctx.check_modes()
}
