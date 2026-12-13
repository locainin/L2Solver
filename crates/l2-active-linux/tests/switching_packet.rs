#![cfg(target_os = "linux")]

use std::{error::Error, sync::atomic::AtomicBool};

use l2_active::switching::{
    dtp::{DtpEvidence, DtpMonitor, DtpStatus},
    vtp::{VtpEvidence, VtpMalformed, VtpMessageKind, VtpMonitor},
};
use l2_active_linux::HelperLink;

#[path = "support/switching_membership.rs"]
mod membership;
#[path = "support/receive_only.rs"]
mod support;

const DTP: &[u8] = include_bytes!("../../l2-active/tests/switching/fixtures/dtp.bin");
const VTP: &[u8] = include_bytes!("../../l2-active/tests/switching/fixtures/vtp-summary.bin");
const MULTICAST: &str = "01000ccccccc";
const FIXTURE: &str = "../l2-active/tests/switching/fixtures/veth.py";
const MARKER: &str = "switching_delivered=true no_client_send=true cleanup_confirmed=true";
const DTP_PARENT_TEST: &str = "owned_veth_delivers_dtp_through_the_restricted_helper";
const VTP_PARENT_TEST: &str = "owned_veth_delivers_vtp_through_the_restricted_helper";

#[test]
fn owned_veth_delivers_dtp_through_the_restricted_helper() -> Result<(), Box<dyn Error>> {
    if support::child_mode::selected(DTP_PARENT_TEST)? {
        return owned_namespace_child_observes_dtp_without_sending();
    }
    support::run_fixture(FIXTURE, DTP_PARENT_TEST, MARKER)
}

#[test]
fn owned_veth_delivers_vtp_through_the_restricted_helper() -> Result<(), Box<dyn Error>> {
    if support::child_mode::selected(VTP_PARENT_TEST)? {
        return owned_namespace_child_observes_vtp_without_sending();
    }
    support::run_fixture(FIXTURE, VTP_PARENT_TEST, MARKER)
}

fn prepare_switching(
    ctx: &support::ChildContext,
    mcast: &membership::Guard,
    link: &mut HelperLink,
    cancelled: &AtomicBool,
) -> Result<std::time::Instant, Box<dyn Error>> {
    let deadline = link.deadline();
    mcast.assert_added([MULTICAST.to_owned()])?;
    ctx.check_modes()?;
    support::assert_send_denied(link, deadline, cancelled);
    support::ready("SWITCHING")?;
    Ok(deadline)
}

fn owned_namespace_child_observes_dtp_without_sending() -> Result<(), Box<dyn Error>> {
    let ctx = support::ChildContext::open("L2_TEST_SWITCHING_INTERFACE", 2)?;
    let mcast = membership::Guard::capture(ctx.info.identity().ifindex())?;
    let monitor = DtpMonitor::new(ctx.limits);
    let cancelled = AtomicBool::new(false);
    let mut link = HelperLink::open_dtp(
        &ctx.helper,
        &ctx.selector,
        &ctx.info,
        &monitor,
        ctx.deadline(),
        &cancelled,
    )?;
    let deadline = prepare_switching(&ctx, &mcast, &mut link, &cancelled)?;
    let report = monitor.run_until(&mut link, &cancelled, deadline)?;
    support::assert_passive_summary(report.summary(), Some(2));
    assert_eq!(report.unmatched_packets(), 0);
    let [unsupported, valid] = report.observations() else {
        return Err("unexpected DTP candidates".into());
    };
    assert!(matches!(
        unsupported.evidence(),
        DtpEvidence::UnsupportedVersion(2)
    ));
    let DtpEvidence::Advertisement(claim) = valid.evidence() else {
        return Err("missing DTP claim".into());
    };
    assert_eq!(claim.domain(), Some(b"PRIVATE-DOMAIN\0".as_slice()));
    assert_eq!(claim.status().map(DtpStatus::raw), Some(0x83));
    assert_eq!(valid.frame().bytes(), DTP);
    assert_eq!(
        valid.frame().metadata().linux_interface(),
        Some(ctx.info.identity())
    );
    assert!(!format!("{report:?}").contains("PRIVATE-DOMAIN"));
    link.close()?;
    mcast.assert_restored()?;
    ctx.check_modes()
}

fn owned_namespace_child_observes_vtp_without_sending() -> Result<(), Box<dyn Error>> {
    let ctx = support::ChildContext::open("L2_TEST_SWITCHING_INTERFACE", 2)?;
    let mcast = membership::Guard::capture(ctx.info.identity().ifindex())?;
    let monitor = VtpMonitor::new(ctx.limits);
    let cancelled = AtomicBool::new(false);
    let mut link = HelperLink::open_vtp(
        &ctx.helper,
        &ctx.selector,
        &ctx.info,
        &monitor,
        ctx.deadline(),
        &cancelled,
    )?;
    let deadline = prepare_switching(&ctx, &mcast, &mut link, &cancelled)?;
    let report = monitor.run_until(&mut link, &cancelled, deadline)?;
    support::assert_passive_summary(report.summary(), Some(2));
    assert_eq!(report.unmatched_packets(), 0);
    let [malformed, valid] = report.observations() else {
        return Err("unexpected VTP candidates".into());
    };
    assert!(matches!(
        malformed.evidence(),
        VtpEvidence::Malformed(VtpMalformed::Protocol)
    ));
    let VtpEvidence::Message(message) = valid.evidence() else {
        return Err("missing VTP message".into());
    };
    assert_eq!(message.domain(), b"PRIVATE-DOMAIN");
    assert!(matches!(
        message.kind(),
        VtpMessageKind::Summary {
            revision: 0x0102_0304,
            followers: 1,
            ..
        }
    ));
    assert_eq!(valid.frame().bytes(), VTP);
    assert_eq!(
        valid.frame().metadata().linux_interface(),
        Some(ctx.info.identity())
    );
    for marker in ["PRIVATE-DOMAIN", "DIGEST-SECRET", "PADDING-SECRET"] {
        assert!(!format!("{report:?}").contains(marker));
    }
    link.close()?;
    mcast.assert_restored()?;
    ctx.check_modes()
}
