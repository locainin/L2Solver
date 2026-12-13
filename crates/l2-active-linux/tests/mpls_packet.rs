#![cfg(target_os = "linux")]

use std::{error::Error, sync::atomic::AtomicBool};

use l2_active::mpls::{MplsEvidence, MplsLabel, MplsMonitor, MplsStatus, MplsUnsupported};
use l2_active_linux::HelperLink;

#[path = "support/receive_only.rs"]
mod support;

const PARENT_TEST: &str = "owned_veth_helper_observes_local_mpls_without_sending";

#[test]
fn owned_veth_helper_observes_local_mpls_without_sending() -> Result<(), Box<dyn Error>> {
    if support::child_mode::selected(PARENT_TEST)? {
        return owned_namespace_child_observes_mpls_without_sending();
    }
    support::run_fixture(
        "../l2-active/tests/mpls/fixtures/veth.py",
        PARENT_TEST,
        "mpls_delivered=true no_client_send=true cleanup_confirmed=true",
    )
}

fn owned_namespace_child_observes_mpls_without_sending() -> Result<(), Box<dyn Error>> {
    let ctx = support::ChildContext::open("L2_TEST_MPLS_INTERFACE", 3)?;
    let monitor = MplsMonitor::new(ctx.info.mac(), Some(101), ctx.limits)?;
    let cancelled = AtomicBool::new(false);
    let mut link = HelperLink::open_mpls(
        &ctx.helper,
        &ctx.selector,
        &ctx.info,
        &monitor,
        ctx.deadline(),
        &cancelled,
    )?;
    let deadline = link.deadline();
    ctx.check_modes()?;
    support::assert_send_denied(&mut link, deadline, &cancelled);
    support::ready("MPLS")?;
    let report = monitor.run_until(&mut link, &cancelled, deadline)?;
    assert_eq!(report.status(), MplsStatus::Observed);
    assert!(report.has_unexpected_top_label());
    support::assert_passive_summary(report.summary(), Some(3));
    let [zero_ttl, special, valid] = report.observations() else {
        return Err("expected three scoped MPLS candidates".into());
    };
    assert_eq!(zero_ttl.evidence(), MplsEvidence::Stack);
    assert!(zero_ttl.top_ttl_is_zero());
    assert_eq!(
        special.evidence(),
        MplsEvidence::Unsupported(MplsUnsupported::SpecialPurposeLabel(4))
    );
    assert_eq!(valid.evidence(), MplsEvidence::Stack);
    assert_eq!(valid.labels().next().map(MplsLabel::value), Some(100));
    assert!(!format!("{report:?}").contains("SENSITIVE-PAYLOAD"));
    link.close()?;
    ctx.check_modes()
}
