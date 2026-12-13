use std::{
    error::Error,
    io,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use crate::{InterfaceSelector, pin::PinnedInterface};

use crate::child_mode;

#[test]
fn link_query_names_only_the_selected_interface_index() -> Result<(), Box<dyn Error>> {
    use netlink_packet_core::{NLM_F_REQUEST, NetlinkPayload};
    use netlink_packet_route::RouteNetlinkMessage;

    let packet = super::query::request(7, 11, 13);
    assert_eq!(packet.header.flags, NLM_F_REQUEST);
    assert_eq!(packet.header.sequence_number, 11);
    assert_eq!(packet.header.port_number, 13);
    let NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(link)) = packet.payload else {
        return Err("query is not RTM_GETLINK".into());
    };
    assert_eq!(link.header.index, 7);
    assert_eq!(
        link.attributes,
        [] as [netlink_packet_route::link::LinkAttribute; 0]
    );
    Ok(())
}

#[test]
fn cancellation_and_expired_deadline_stop_vlan_discovery() -> Result<(), Box<dyn Error>> {
    let selector = InterfaceSelector::new("lo")?;
    let selected = PinnedInterface::open(&selector)?;
    let cancelled = AtomicBool::new(true);
    let result = super::pin(
        &selector,
        &selected,
        Instant::now() + Duration::from_secs(1),
        &cancelled,
    );
    assert_eq!(
        result.err().map(|error| error.kind()),
        Some(io::ErrorKind::Interrupted)
    );
    let cancelled = AtomicBool::new(false);
    let result = super::pin(&selector, &selected, Instant::now(), &cancelled);
    assert_eq!(
        result.err().map(|error| error.kind()),
        Some(io::ErrorKind::TimedOut)
    );
    Ok(())
}

#[test]
fn non_vlan_interface_is_reported_without_a_vlan_pin() -> Result<(), Box<dyn Error>> {
    let selector = InterfaceSelector::new("lo")?;
    let selected = PinnedInterface::open(&selector)?;
    let result = super::pin(
        &selector,
        &selected,
        Instant::now() + Duration::from_secs(1),
        &AtomicBool::new(false),
    )?;
    assert!(result.is_none());
    super::check_unscoped(
        &selector,
        &selected,
        Instant::now() + Duration::from_secs(1),
        &AtomicBool::new(false),
    )?;
    Ok(())
}

#[test]
fn vlan_pin_retains_parent_and_rejects_stale_or_stacked_scope() -> Result<(), Box<dyn Error>> {
    if child_mode::selected("vlan-pin")? {
        return owned_vlan_pin_child_checks_scope_and_parent();
    }
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vlan/kernel.py");
    let result = std::process::Command::new("python3")
        .arg(script)
        .arg("--")
        .arg(std::env::current_exe()?)
        .output()?;
    assert!(
        result.status.success(),
        "{} {}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("cleanup_confirmed=true"));
    Ok(())
}

struct PinCtx<'a> {
    pinned: &'a super::VlanPin,
    selector: &'a InterfaceSelector,
    selected: &'a PinnedInterface,
    deadline: Instant,
    cancelled: &'a AtomicBool,
}

impl PinCtx<'_> {
    fn revalidate(&self) -> io::Result<()> {
        self.pinned
            .revalidate(self.selector, self.selected, self.deadline, self.cancelled)
    }

    fn check_rename(
        &self,
        dev: &str,
        tmp: &str,
        also_unscoped: bool,
        ctx: (&str, &str),
    ) -> Result<(), Box<dyn Error>> {
        for (replace, msg) in [(false, ctx.0), (true, ctx.1)] {
            ip(&["link", "set", "dev", dev, "name", tmp])?;
            if replace {
                ip(&["link", "add", "name", dev, "type", "dummy"])?;
            }
            let vlan_err = self.revalidate().err();
            let unscoped_err = also_unscoped.then(|| {
                super::check_unscoped(self.selector, self.selected, self.deadline, self.cancelled)
                    .err()
            });
            if replace {
                ip(&["link", "del", "dev", dev])?;
            }
            ip(&["link", "set", "dev", tmp, "name", dev])?;
            assert_scope_changed(vlan_err, msg)?;
            if let Some(err) = unscoped_err {
                assert_scope_changed(err, msg)?;
            }
        }
        Ok(())
    }
}

fn check_reorder_toggle(ctx: &PinCtx<'_>) -> Result<(), Box<dyn Error>> {
    ctx.revalidate()?;
    let name = ctx.selector.name();
    ip(&[
        "link",
        "set",
        "dev",
        name,
        "type",
        "vlan",
        "reorder_hdr",
        "off",
    ])?;
    let changed = ctx.revalidate().err();
    ip(&[
        "link",
        "set",
        "dev",
        name,
        "type",
        "vlan",
        "reorder_hdr",
        "on",
    ])?;
    assert_scope_changed(changed, "changed VLAN scope was accepted")?;
    ctx.revalidate()?;
    Ok(())
}

fn owned_vlan_pin_child_checks_scope_and_parent() -> Result<(), Box<dyn Error>> {
    child_mode::assert_owned()?;
    let case = std::env::var("L2_TEST_VLAN_PIN_CASE")?;
    let selector = InterfaceSelector::new(&std::env::var("L2_TEST_VLAN_INTERFACE")?)?;
    let selected = PinnedInterface::open(&selector)?;
    let cancelled = AtomicBool::new(false);
    let deadline = Instant::now() + Duration::from_secs(3);
    let result = super::pin(&selector, &selected, deadline, &cancelled);
    if case == "stacked" {
        assert_eq!(
            result.err().map(|e| e.kind()),
            Some(io::ErrorKind::Unsupported)
        );
        return Ok(());
    }
    let pinned = result?.ok_or("VLAN pin missing")?;
    assert_scope_changed(
        super::check_unscoped(&selector, &selected, deadline, &cancelled).err(),
        "VLAN interface was accepted as unscoped",
    )?;
    let info = pinned.info();
    assert_eq!(
        (info.id(), info.protocol(), info.reorders_headers()),
        (37, super::VlanProtocol::Ieee8021Q, true)
    );
    assert_eq!(
        info.parent_identity().ifindex(),
        std::env::var("L2_TEST_VLAN_PARENT_INDEX")?.parse::<u32>()?
    );
    assert_eq!(
        (
            info.parent_identity().namespace_device(),
            info.parent_identity().namespace_inode()
        ),
        (
            selected.identity.namespace_device(),
            selected.identity.namespace_inode()
        )
    );
    let ctx = PinCtx {
        pinned: &pinned,
        selector: &selector,
        selected: &selected,
        deadline,
        cancelled: &cancelled,
    };
    check_reorder_toggle(&ctx)?;
    // A stale or replaced parent or selected interface must invalidate the retained scope
    ctx.check_rename(
        "l2src0",
        "l2renamed0",
        false,
        (
            "a stale parent name remained admitted",
            "a replacement parent remained admitted",
        ),
    )?;
    ctx.check_rename(
        selector.name(),
        "l2vrenamed0",
        true,
        (
            "a stale selected interface remained admitted",
            "a replacement interface remained admitted",
        ),
    )
}

fn assert_scope_changed(error: Option<io::Error>, context: &str) -> Result<(), Box<dyn Error>> {
    let error = error.ok_or_else(|| io::Error::other(context.to_owned()))?;
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(
        error
            .get_ref()
            .ok_or("missing VLAN change source")?
            .is::<super::VlanScopeChanged>()
    );
    Ok(())
}

fn ip(arguments: &[&str]) -> Result<(), Box<dyn Error>> {
    let output = std::process::Command::new("ip").args(arguments).output()?;
    if !output.status.success() {
        return Err(io::Error::other(String::from_utf8_lossy(&output.stderr).into_owned()).into());
    }
    Ok(())
}
