use std::{error::Error, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits,
    discovery::{
        CDP_LOAD_MAX_IDENTITIES, CDP_REFRESH_MAX_SENDS, CdpAdvertiseProbe, CdpLoadProbe,
        CdpProfile, CdpRefreshProbe,
    },
};
use l2_core::MacAddress;

use super::fixture;
use crate::support::Link;

#[test]
fn cdp_probe_sends_three_checksum_valid_virtual_device_advertisements() -> Result<(), Box<dyn Error>>
{
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let limits = Limits::new(Duration::from_millis(500), 8, 4096)?;
    let probe = CdpAdvertiseProbe::new(source, b"audit-switch", b"Test0", limits)?;
    let ethernet = l2_core::decode(probe.frame())?;
    assert_eq!(ethernet.destination, [1, 0, 0x0c, 0xcc, 0xcc, 0xcc]);
    let cdp = ethernet.payload.get(8..).ok_or("missing SNAP header")?;
    let decoded = l2_codecs::decode_cdp(cdp, l2_codecs::CdpLimits::new(16, 512))?;
    assert_eq!(decoded.device.value, b"audit-switch");
    assert_eq!(decoded.port.value, b"Test0");
    assert_eq!(decoded.hold_seconds, 180);

    let mut link = Link::new(vec![fixture::event(fixture::CDP.to_vec())?], Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(
        link.sent.len(),
        usize::from(l2_active::discovery::CDP_PROBE_SENDS)
    );
    assert!(link.sent.iter().all(|sent| sent == probe.frame()));
    assert_eq!(report.summary().sent_packets(), 3);
    assert_eq!(report.observations().len(), 1);
    Ok(())
}

#[test]
fn cdp_probe_rejects_empty_control_and_oversized_identity_values() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let limits = Limits::new(Duration::from_millis(500), 8, 4096)?;
    for (device, port) in [
        (&b""[..], &b"Test0"[..]),
        (&b"switch\nname"[..], &b"Test0"[..]),
        (&[b'x'; 65][..], &b"Test0"[..]),
    ] {
        assert!(CdpAdvertiseProbe::new(source, device, port, limits).is_err());
    }
    Ok(())
}

#[test]
fn cdp_load_probe_sends_distinct_checksum_valid_identities() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 0xf8])?;
    let limits = Limits::new(Duration::from_millis(800), 32, 65_536)?;
    let probe = CdpLoadProbe::new(source, b"l2-load", b"Test0", 4, limits)?;
    assert_eq!(probe.identity_count(), 4);
    assert_eq!(probe.frames().len(), 4);

    let mut devices = Vec::new();
    let mut sources = Vec::new();
    for frame in probe.frames() {
        let ethernet = l2_core::decode(frame)?;
        sources.push(ethernet.source);
        let cdp = ethernet.payload.get(8..).ok_or("missing SNAP header")?;
        let decoded = l2_codecs::decode_cdp(cdp, l2_codecs::CdpLimits::new(16, 512))?;
        devices.push(decoded.device.value.to_vec());
        assert_eq!(decoded.port.value, b"Test0");
    }
    sources.sort_unstable();
    sources.dedup();
    devices.sort_unstable();
    devices.dedup();
    assert_eq!(sources.len(), 4);
    assert_eq!(devices.len(), 4);

    let mut link = Link::new(vec![fixture::event(fixture::CDP.to_vec())?], Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent, probe.frames());
    assert_eq!(report.summary().sent_packets(), 4);
    assert_eq!(report.observations().len(), 1);
    Ok(())
}

#[test]
fn cdp_load_probe_enforces_small_fixed_identity_ceiling() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let limits = Limits::new(Duration::from_millis(500), 32, 65_536)?;
    for count in [0, 1, CDP_LOAD_MAX_IDENTITIES.saturating_add(1)] {
        assert!(CdpLoadProbe::new(source, b"l2-load", b"Test0", count, limits).is_err());
    }
    assert!(CdpLoadProbe::new(source, &[b'x'; 62], b"Test0", 2, limits).is_err());
    Ok(())
}

#[test]
fn cdp_profile_encodes_all_typed_virtual_device_fields() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let limits = Limits::new(Duration::from_secs(1), 8, 4096)?;
    let profile = CdpProfile::new(b"audit-switch", b"Ethernet0")?
        .with_hold_seconds(90)
        .with_capabilities(0x11)
        .with_address(std::net::Ipv4Addr::new(192, 0, 2, 10))
        .with_software(b"L2Solver 1")?
        .with_platform(b"bounded-audit")?;
    let probe = CdpAdvertiseProbe::with_profile(source, profile, limits)?;
    let ethernet = l2_core::decode(probe.frame())?;
    let cdp = ethernet.payload.get(8..).ok_or("missing SNAP header")?;
    let decoded = l2_codecs::decode_cdp(cdp, l2_codecs::CdpLimits::new(16, 512))?;
    assert_eq!(decoded.version, 2);
    assert_eq!(decoded.hold_seconds, 90);
    assert_eq!(decoded.capabilities_raw, Some(0x11));
    assert_eq!(decoded.tlv_count, 6);
    assert!(cdp.windows(4).any(|window| window == [192, 0, 2, 10]));
    assert!(
        cdp.windows(b"L2Solver 1".len())
            .any(|window| window == b"L2Solver 1")
    );
    assert!(
        cdp.windows(b"bounded-audit".len())
            .any(|window| window == b"bounded-audit")
    );
    Ok(())
}

#[test]
fn cdp_refresh_schedule_is_finite_and_derived_from_ttl() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let limits = Limits::new(Duration::from_secs(30), 8, 4096)?;
    let profile = CdpProfile::new(b"audit-switch", b"Ethernet0")?.with_hold_seconds(18);
    let probe = CdpRefreshProbe::new(source, profile, 3, limits)?;
    assert_eq!(probe.send_count(), 3);
    assert_eq!(probe.interval(), Duration::from_secs(6));
    assert_eq!(probe.frame(), probe.advertisement().frame());

    for count in [0, 1, CDP_REFRESH_MAX_SENDS.saturating_add(1)] {
        let profile = CdpProfile::new(b"audit-switch", b"Ethernet0")?.with_hold_seconds(18);
        assert!(CdpRefreshProbe::new(source, profile, count, limits).is_err());
    }
    let too_slow = CdpProfile::new(b"audit-switch", b"Ethernet0")?;
    assert!(CdpRefreshProbe::new(source, too_slow, 2, limits).is_err());
    assert!(
        CdpProfile::new(b"audit-switch", b"Ethernet0")?
            .with_version(3)
            .is_err()
    );
    Ok(())
}
