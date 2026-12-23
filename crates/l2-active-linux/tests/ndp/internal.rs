use std::{error::Error, io, net::Ipv6Addr, time::Duration};

use l2_active::Limits;
use l2_capture::LinuxInterfaceIdentity;

use super::{
    Ipv6Assignment, NdpInterfaceInfo, discovery::parse_snapshot, prefix_contains, prepare,
    prepare_dhcpv6, prepare_router, select_link_local,
};
use crate::InterfaceInfo;

const SOURCE: &str = "fe80::1";
const TARGET: &str = "fe80::2";

fn assignment(
    address: &str,
    prefix_len: u8,
    scope: u8,
    flags: u8,
) -> Result<Ipv6Assignment, Box<dyn Error>> {
    Ok(Ipv6Assignment {
        address: address.parse()?,
        prefix_len,
        scope,
        flags,
    })
}

fn fixture(assignments: Vec<Ipv6Assignment>) -> Result<NdpInterfaceInfo, Box<dyn Error>> {
    Ok(NdpInterfaceInfo {
        interface: InterfaceInfo {
            name: "veth0".into(),
            identity: LinuxInterfaceIdentity::new(1, 2, 3, 4, 5)?,
            mac: [2, 0, 0, 0, 0, 1],
            mtu: 1500,
            flags: 0x1001,
            hardware_type: 1,
            assignments: Vec::new(),
            ipv6_assignments: assignments
                .iter()
                .map(|item| crate::Ipv6PrefixAssignment {
                    address: item.address,
                    prefix_len: item.prefix_len,
                })
                .collect(),
            vlan: None,
        },
        assignments,
    })
}

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_millis(20), 8, 1024)?)
}

#[test]
fn one_usable_assigned_source_supplies_the_prefix_for_the_probe() -> Result<(), Box<dyn Error>> {
    let info = fixture(vec![assignment(SOURCE, 64, 0x20, 0x80)?])?;
    let probe = prepare(&info, None, TARGET.parse()?, None, limits()?)?;
    assert_eq!(probe.source_ip(), SOURCE.parse::<Ipv6Addr>()?);
    assert_eq!(probe.prefix_len(), 64);
    assert_eq!(probe.target(), TARGET.parse::<Ipv6Addr>()?);
    Ok(())
}

#[test]
fn interface_at_the_minimum_ipv6_mtu_can_prepare_a_probe() -> Result<(), Box<dyn Error>> {
    let mut info = fixture(vec![assignment(SOURCE, 64, 0x20, 0x80)?])?;
    info.interface.mtu = 1280;
    let probe = prepare(&info, None, TARGET.parse()?, None, limits()?)?;
    assert_eq!(probe.source_ip(), SOURCE.parse::<Ipv6Addr>()?);
    Ok(())
}

#[test]
fn unusable_flags_unassigned_sources_and_off_link_targets_fail_closed() -> Result<(), Box<dyn Error>>
{
    for flag in [0x04, 0x08, 0x20, 0x40] {
        let info = fixture(vec![assignment(SOURCE, 64, 0x20, flag)?])?;
        assert_eq!(
            prepare(&info, None, TARGET.parse()?, None, limits()?)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        assert_eq!(
            prepare(
                &info,
                Some(SOURCE.parse()?),
                TARGET.parse()?,
                None,
                limits()?
            )
            .err()
            .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }
    let info = fixture(vec![assignment(SOURCE, 64, 0x20, 0x80)?])?;
    for (source, target) in [
        (Some("fe80::9".parse()?), TARGET.parse()?),
        (None, "fe80:0:0:1::2".parse()?),
        (None, SOURCE.parse()?),
    ] {
        assert_eq!(
            prepare(&info, source, target, None, limits()?)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }
    Ok(())
}

#[test]
fn multiple_eligible_sources_require_an_explicit_assigned_choice() -> Result<(), Box<dyn Error>> {
    let info = fixture(vec![
        assignment(SOURCE, 64, 0x20, 0x80)?,
        assignment("fe80::3", 64, 0x20, 0x01)?,
    ])?;
    let target = TARGET.parse()?;
    assert_eq!(
        prepare(&info, None, target, None, limits()?)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    let source = "fe80::3".parse()?;
    assert_eq!(
        prepare(&info, Some(source), target, None, limits()?)?.source_ip(),
        source
    );
    Ok(())
}

#[test]
fn global_assignment_prepares_a_candidate_without_claiming_route_authority()
-> Result<(), Box<dyn Error>> {
    let info = fixture(vec![assignment("2001:db8::1", 64, 0, 0x80)?])?;
    let source = "2001:db8::1".parse()?;
    let target = "2001:db8::2".parse()?;
    for requested in [None, Some(source)] {
        let candidate = prepare(&info, requested, target, None, limits()?)?;
        assert_eq!(candidate.source_ip(), source);
        assert_eq!(candidate.target(), target);
    }
    assert_eq!(
        prepare(&info, Some(source), TARGET.parse()?, None, limits()?)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn global_candidate_rejects_unusable_flags_and_inconsistent_scope() -> Result<(), Box<dyn Error>> {
    let target = "2001:db8::2".parse()?;
    for (scope, flags) in [(0, 0x04), (0, 0x08), (0, 0x20), (0, 0x40), (0x20, 0x80)] {
        let info = fixture(vec![assignment("2001:db8::1", 64, scope, flags)?])?;
        assert_eq!(
            prepare(&info, None, target, None, limits()?)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }
    Ok(())
}

#[test]
fn global_candidate_requires_one_selected_matching_source() -> Result<(), Box<dyn Error>> {
    let first: Ipv6Addr = "2001:db8::1".parse()?;
    let second: Ipv6Addr = "2001:db8::3".parse()?;
    let target = "2001:db8::2".parse()?;
    let info = fixture(vec![
        assignment("2001:db8::1", 64, 0, 0x80)?,
        assignment("2001:db8::3", 64, 0, 0x80)?,
    ])?;
    assert_eq!(
        prepare(&info, None, target, None, limits()?)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    assert_eq!(
        prepare(&info, Some(second), target, None, limits()?)?.source_ip(),
        second
    );
    assert_eq!(
        prepare(&info, Some("2001:db8::4".parse()?), target, None, limits()?)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    assert_eq!(
        prepare(
            &info,
            Some(first),
            "2001:db8:0:1::2".parse()?,
            None,
            limits()?
        )
        .err()
        .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn global_and_link_local_candidates_cannot_mix_address_scopes() -> Result<(), Box<dyn Error>> {
    let info = fixture(vec![
        assignment(SOURCE, 64, 0x20, 0x80)?,
        assignment("2001:db8::1", 64, 0, 0x80)?,
    ])?;
    for (source, target) in [("fe80::1", "2001:db8::2"), ("2001:db8::1", "fe80::2")] {
        assert_eq!(
            prepare(
                &info,
                Some(source.parse()?),
                target.parse()?,
                None,
                limits()?
            )
            .err()
            .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }
    Ok(())
}

#[test]
fn unsuitable_link_or_inconsistent_address_scope_is_rejected() -> Result<(), Box<dyn Error>> {
    for (hardware_type, flags, mtu) in [
        (0, 0x1001, 1500),
        (1, 0x1000, 1500),
        (1, 1, 1500),
        (1, 0x1001, 1279),
    ] {
        let mut info = fixture(vec![assignment(SOURCE, 64, 0x20, 0x80)?])?;
        info.interface.hardware_type = hardware_type;
        info.interface.flags = flags;
        info.interface.mtu = mtu;
        assert_eq!(
            prepare(&info, None, TARGET.parse()?, None, limits()?)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::Unsupported)
        );
    }
    let info = fixture(vec![assignment(SOURCE, 64, 0, 0x80)?])?;
    assert_eq!(
        prepare(&info, None, TARGET.parse()?, None, limits()?)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn proc_records_are_scoped_to_the_exact_interface_name_and_index() -> Result<(), Box<dyn Error>> {
    let input = "fe800000000000000000000000000001 05 40 20 80 veth0\nfe800000000000000000000000000003 06 40 20 80 veth1\n";
    let assignments = parse_snapshot(input, "veth0", 5)?;
    assert_eq!(assignments.len(), 1);
    let first = assignments.first().ok_or("missing assignment")?;
    assert_eq!(first.address(), SOURCE.parse::<Ipv6Addr>()?);
    assert_eq!(first.prefix_len(), 64);
    assert_eq!(first.scope(), 0x20);
    assert_eq!(first.flags(), 0x80);
    for bad in [
        "fe800000000000000000000000000001 06 40 20 80 veth0\n",
        "fe800000000000000000000000000001 05 40 20 80 veth1\n",
        "fe800000000000000000000000000001 05 81 20 80 veth0\n",
        "fe800000000000000000000000000001 05 40 20 80\n",
        "fe80000000000000000000000000000x 05 40 20 80 veth0\n",
    ] {
        assert_eq!(
            parse_snapshot(bad, "veth0", 5)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidData)
        );
    }
    Ok(())
}

#[test]
fn excessive_or_truncated_proc_data_is_rejected() {
    let line = "fe800000000000000000000000000001 05 40 20 80 veth0\n";
    let excessive = line.repeat(257);
    assert_eq!(
        parse_snapshot(&excessive, "veth0", 5)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    assert_eq!(
        parse_snapshot(line.trim_end(), "veth0", 5)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
}

#[test]
fn select_link_local_and_builders_enforce_eligibility_and_unambiguity() -> Result<(), Box<dyn Error>>
{
    let single = fixture(vec![
        assignment("2001:db8::1", 64, 0, 0x80)?,
        assignment(SOURCE, 64, 0x20, 0x80)?,
    ])?;
    let (mac, addr) = select_link_local(&single, None)?;
    assert_eq!(mac.bytes(), [2, 0, 0, 0, 0, 1]);
    assert_eq!(addr, SOURCE.parse::<Ipv6Addr>()?);

    let router = prepare_router(&single, None, None, limits()?)?;
    assert_eq!(router.source_ip(), addr);
    assert_eq!(router.source_mac(), mac);

    let dhcpv6 = prepare_dhcpv6(&single, Some(addr), [0x11, 0x22, 0x33], None, limits()?)?;
    assert_eq!(dhcpv6.source_ip(), addr);
    assert_eq!(dhcpv6.source_mac(), mac);
    assert_eq!(dhcpv6.transaction(), [0x11, 0x22, 0x33]);

    // Multiple link-local addresses require an explicit selection
    let multi = fixture(vec![
        assignment(SOURCE, 64, 0x20, 0x80)?,
        assignment("fe80::3", 64, 0x20, 0x80)?,
    ])?;
    assert_eq!(
        select_link_local(&multi, None)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    assert_eq!(
        select_link_local(&multi, Some("fe80::3".parse()?))?.1,
        "fe80::3".parse::<Ipv6Addr>()?
    );
    assert_eq!(
        select_link_local(&multi, Some("fe80::9".parse()?))
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    assert_eq!(
        select_link_local(&multi, Some("2001:db8::1".parse()?))
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn select_link_local_rejects_unsuitable_links_invalid_macs_and_unusable_addresses()
-> Result<(), Box<dyn Error>> {
    for (hardware_type, flags, mtu) in [
        (0, 0x1001, 1500),
        (1, 0x1000, 1500),
        (1, 1, 1500),
        (1, 0x1001, 1279),
    ] {
        let mut info = fixture(vec![assignment(SOURCE, 64, 0x20, 0x80)?])?;
        info.interface.hardware_type = hardware_type;
        info.interface.flags = flags;
        info.interface.mtu = mtu;
        assert_eq!(
            select_link_local(&info, None)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::Unsupported)
        );
        assert_eq!(
            prepare_router(&info, None, None, limits()?)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::Unsupported)
        );
        assert_eq!(
            prepare_dhcpv6(&info, None, [1, 2, 3], None, limits()?)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::Unsupported)
        );
    }

    let mut bad_mac = fixture(vec![assignment(SOURCE, 64, 0x20, 0x80)?])?;
    bad_mac.interface.mac = [0; 6];
    assert_eq!(
        select_link_local(&bad_mac, None)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    assert_eq!(
        prepare(&bad_mac, None, TARGET.parse()?, None, limits()?)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );

    let only_global = fixture(vec![assignment("2001:db8::1", 64, 0, 0x80)?])?;
    assert_eq!(
        select_link_local(&only_global, None)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    for (scope, flags) in [
        (0x20, 0x04),
        (0x20, 0x08),
        (0x20, 0x20),
        (0x20, 0x40),
        (0, 0x80),
    ] {
        let info = fixture(vec![assignment(SOURCE, 64, scope, flags)?])?;
        assert_eq!(
            select_link_local(&info, None)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }
    Ok(())
}

#[test]
fn prefix_contains_enforces_bounds_and_prefix_length_boundaries() -> Result<(), Box<dyn Error>> {
    let base: Ipv6Addr = "2001:db8:1::1".parse()?;
    let same_64: Ipv6Addr = "2001:db8:1::ffff".parse()?;
    let other_64: Ipv6Addr = "2001:db8:2::1".parse()?;

    assert!(!prefix_contains(base, 0, base));
    assert!(!prefix_contains(base, 129, base));
    assert!(prefix_contains(base, 128, base));
    assert!(!prefix_contains(base, 128, same_64));
    assert!(prefix_contains(base, 64, same_64));
    assert!(!prefix_contains(base, 64, other_64));
    assert!(prefix_contains(base, 1, "7fff::1".parse()?));
    assert!(!prefix_contains(base, 1, "8000::1".parse()?));
    Ok(())
}
