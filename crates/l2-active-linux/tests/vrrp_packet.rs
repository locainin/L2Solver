#![cfg(target_os = "linux")]

use std::{
    error::Error, num::NonZeroU8, os::unix::fs::MetadataExt, process::Command,
    sync::atomic::AtomicBool,
};

use l2_active::first_hop::vrrp::{VrrpEvidence, VrrpMalformed, VrrpMonitor, VrrpStatus};
use l2_active_linux::HelperLink;

#[path = "support/switching_membership.rs"]
mod membership;
#[path = "support/receive_only.rs"]
mod support;

const PARENT_TEST: &str = "owned_veth_helper_observes_vrrp_v3_without_sending_or_exposing_v2";

#[test]
fn receive_only_child_rejects_the_parent_network_namespace() -> Result<(), Box<dyn Error>> {
    let ns = std::fs::metadata("/proc/thread-self/ns/net")?;
    let output = Command::new(std::env::current_exe()?)
        .args(["--exact", PARENT_TEST, "--nocapture"])
        .env(support::child_mode::ENV, PARENT_TEST)
        .env("L2_TEST_PARENT_NET_DEVICE", ns.dev().to_string())
        .env("L2_TEST_PARENT_NET_INODE", ns.ino().to_string())
        .output()?;
    assert!(
        !output.status.success(),
        "receive-only child accepted the parent network namespace"
    );
    Ok(())
}

#[test]
fn owned_veth_helper_observes_vrrp_v3_without_sending_or_exposing_v2() -> Result<(), Box<dyn Error>>
{
    if support::child_mode::selected(PARENT_TEST)? {
        return owned_namespace_child_observes_vrrp_without_sending();
    }
    support::run_fixture(
        "../l2-active/tests/first_hop/vrrp/fixtures/veth.py",
        PARENT_TEST,
        "advertisements_delivered=true no_client_send=true cleanup_confirmed=true",
    )
}

fn owned_namespace_child_observes_vrrp_without_sending() -> Result<(), Box<dyn Error>> {
    let ctx = support::ChildContext::open("L2_TEST_VRRP_INTERFACE", 3)?;
    let mcast = membership::Guard::capture(ctx.info.identity().ifindex())?;
    let monitor = VrrpMonitor::new(NonZeroU8::new(42), ctx.limits);
    let cancelled = AtomicBool::new(false);
    let mut link = HelperLink::open_vrrp(
        &ctx.helper,
        &ctx.selector,
        &ctx.info,
        &monitor,
        ctx.deadline(),
        &cancelled,
    )?;
    let deadline = link.deadline();
    mcast.assert_added(["01005e000012".to_owned()])?;
    ctx.check_modes()?;
    support::assert_send_denied(&mut link, deadline, &cancelled);
    support::ready("VRRP")?;
    let report = monitor.run_until(&mut link, &cancelled, deadline)?;
    assert_eq!(report.status(), VrrpStatus::Observed);
    support::assert_passive_summary(report.summary(), Some(3));
    let [checksum, ttl, valid] = report.observations() else {
        return Err("expected two malformed candidates and one advertisement".into());
    };
    assert_eq!(
        checksum.evidence(),
        &VrrpEvidence::Malformed(VrrpMalformed::Checksum)
    );
    assert_eq!(ttl.evidence(), &VrrpEvidence::Malformed(VrrpMalformed::Ttl));
    let VrrpEvidence::Advertisement(advert) = valid.evidence() else {
        return Err("missing valid VRRP advertisement".into());
    };
    assert_eq!(advert.vrid().get(), 42);
    assert!(advert.source_matches_virtual_mac());
    assert_eq!(
        valid
            .addresses()
            .ok_or("missing virtual addresses")?
            .count(),
        2
    );
    // The discarded v2 authentication marker must not cross the helper channel
    for obs in report.observations() {
        assert!(!obs.frame().bytes().windows(8).any(|b| b == b"VRRPauth"));
    }
    link.close()?;
    mcast.assert_restored()?;
    ctx.check_modes()
}
