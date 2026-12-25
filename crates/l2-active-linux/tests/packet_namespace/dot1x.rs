use std::{
    error::Error,
    io,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_active::{
    ActiveLink, Limits, StopReason,
    dot1x::{Dot1xDestination, Dot1xProbe, Dot1xStatus},
};
use l2_active_linux::{HelperLink, InterfaceSelector, discover};
use l2_core::MacAddress;

use crate::probe_fixture as support;

const PARENT_TEST: &str = "dot1x::owned_veth_carries_one_typed_start_and_observes_request";

#[test]
fn owned_veth_carries_one_typed_start_and_observes_request() -> Result<(), Box<dyn Error>> {
    if support::selected(PARENT_TEST)? {
        return owned_namespace_child_performs_one_eapol_start();
    }
    support::run_fixture(
        "../l2-active/tests/dot1x/fixtures/veth.py",
        PARENT_TEST,
        &[],
        &["start_captured=true request_captured=true cleanup_confirmed=true"],
    )
}

fn assert_send_denied(
    link: &mut HelperLink,
    frame: &[u8],
    deadline: Instant,
    cancelled: &AtomicBool,
) {
    assert_eq!(
        link.send(frame, deadline, cancelled)
            .err()
            .map(|e| e.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );
}

fn owned_namespace_child_performs_one_eapol_start() -> Result<(), Box<dyn Error>> {
    support::assert_owned()?;
    let selector = InterfaceSelector::new(&std::env::var("L2_TEST_DOT1X_INTERFACE")?)?;
    let info = discover(&selector)?;
    assert_eq!(info.ipv4_assignments(), []);
    // Allow headroom for the Python fixture's lazy scapy import after Start arrives
    let limits = Limits::new(Duration::from_secs(4), 256, 65_536)?;
    let probe = Dot1xProbe::new(MacAddress::new(info.mac())?, limits)?;
    let helper = support::helper_path()?;
    let cancelled = AtomicBool::new(false);

    // A Start is not admitted without an explicit dedicated-interface choice
    let denied = HelperLink::open_dot1x(
        &helper,
        &selector,
        &info,
        &probe,
        false,
        Instant::now() + limits.timeout(),
        &cancelled,
    );
    assert_eq!(
        denied.err().map(|e| e.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );

    let mut link = HelperLink::open_dot1x(
        &helper,
        &selector,
        &info,
        &probe,
        true,
        Instant::now() + limits.timeout(),
        &cancelled,
    )?;
    let deadline = link.deadline();
    let mut changed: [u8; 60] = probe
        .frame()
        .try_into()
        .map_err(|_| io::Error::other("unexpected Start length"))?;
    if let Some(byte) = changed.first_mut() {
        *byte ^= 1;
    }
    assert_send_denied(&mut link, &changed, deadline, &cancelled);

    let report = probe.run_until(&mut link, &cancelled, deadline)?;
    assert_eq!(
        (
            report.summary().sent_packets(),
            report.summary().sent_bytes()
        ),
        (1, 60)
    );
    assert_eq!(
        report.summary().stop_reason(),
        StopReason::Deadline,
        "report: {report:?}"
    );
    assert_eq!(report.status(), Dot1xStatus::Observed, "report: {report:?}");
    assert!(report.observations().iter().any(|r| {
        r.source_mac().bytes() == [2, 0, 0, 0, 0, 2]
            && r.destination() == Dot1xDestination::SelectedInterface
            && r.identifier() == 41
            && r.request_type() == 1
    }));
    // The fixture independently witnesses excluded traffic on the client veth
    assert!(report.malformed().is_empty(), "report: {report:?}");
    assert_eq!(report.unrelated_packets(), 0, "report: {report:?}");
    assert_eq!(
        (
            report.summary().capture_loss(),
            report.summary().capture_backlog()
        ),
        (Some(0), Some(false))
    );
    assert_send_denied(
        &mut link,
        probe.frame(),
        Instant::now() + Duration::from_millis(200),
        &cancelled,
    );
    link.close()?;
    Ok(())
}
