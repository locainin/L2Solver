use std::{
    error::Error,
    num::{NonZeroU16, NonZeroU32},
    sync::atomic::AtomicBool,
};

use l2_active::{
    Limits,
    stp::{
        STP_ALTERNATE_SENDS, STP_LOAD_MAX_IDENTITIES, STP_TCN_SENDS, StpAlternateProbe,
        StpGuardProbe, StpLoadKind, StpLoadProbe, StpRoleProbeError, StpTcnProbe,
    },
};
use l2_codecs::{PortRole, StpBpduType, StpVersion};
use l2_core::MacAddress;

use super::fixture;
use crate::support::Link;

#[test]
fn superior_probe_sends_three_priority_zero_configuration_bpdus() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let limits = Limits::new(std::time::Duration::from_millis(500), 8, 4096)?;
    let probe = StpGuardProbe::new(source, limits)?;
    let ethernet = l2_core::decode(probe.frame())?;
    let decoded = l2_codecs::decode_stp(ethernet.payload)?;
    assert_eq!(ethernet.destination, [1, 0x80, 0xc2, 0, 0, 0]);
    assert_eq!(decoded.bpdu_type, StpBpduType::Configuration);
    assert_eq!(
        decoded
            .root
            .ok_or("missing root")?
            .wire_priority_and_extension(),
        0
    );
    assert_eq!(decoded.root.ok_or("missing root")?.mac, source.bytes());
    assert_eq!(
        decoded
            .bridge
            .ok_or("missing bridge")?
            .wire_priority_and_extension(),
        0
    );

    let response = fixture::frame(fixture::SOURCE, fixture::ROOT, false);
    let mut link = Link::new(vec![fixture::event(response)?], Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(
        link.sent.len(),
        usize::from(l2_active::stp::STP_GUARD_SENDS)
    );
    assert!(link.sent.iter().all(|sent| sent == probe.frame()));
    assert_eq!(
        report.summary().sent_packets(),
        u32::from(l2_active::stp::STP_GUARD_SENDS)
    );
    assert_eq!(report.observations().len(), 1);
    Ok(())
}

#[test]
fn load_probe_sends_finite_distinct_topology_change_claims() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 0xfc])?;
    let limits = Limits::new(std::time::Duration::from_secs(2), 16, 16_384)?;
    let probe = StpLoadProbe::new(source, StpLoadKind::Configuration, 4, limits)?;
    assert_eq!(probe.identity_count(), 4);

    let mut sources = Vec::new();
    for frame in probe.frames() {
        let ethernet = l2_core::decode(frame)?;
        let decoded = l2_codecs::decode_stp(ethernet.payload)?;
        sources.push(ethernet.source);
        assert_eq!(decoded.bpdu_type, StpBpduType::Configuration);
        assert!(decoded.flags.topology_change());
        assert_eq!(decoded.root.ok_or("missing root")?.mac, ethernet.source);
        assert_eq!(decoded.bridge.ok_or("missing bridge")?.mac, ethernet.source);
    }
    sources.sort_unstable();
    sources.dedup();
    assert_eq!(sources.len(), 4);

    let mut link = Link::new(Vec::new(), Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent, probe.frames());
    assert_eq!(report.summary().sent_packets(), 4);
    Ok(())
}

#[test]
fn load_probe_enforces_identity_ceiling_for_both_kinds() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let limits = Limits::new(std::time::Duration::from_secs(2), 16, 16_384)?;
    for kind in [StpLoadKind::Configuration, StpLoadKind::TopologyChange] {
        for count in [0, 1, STP_LOAD_MAX_IDENTITIES.saturating_add(1)] {
            assert!(StpLoadProbe::new(source, kind, count, limits).is_err());
        }
    }
    Ok(())
}

#[test]
fn tcn_probe_sends_three_exact_topology_change_notifications() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let limits = Limits::new(std::time::Duration::from_millis(500), 8, 4096)?;
    let probe = StpTcnProbe::new(source, limits)?;
    let ethernet = l2_core::decode(probe.frame())?;
    let decoded = l2_codecs::decode_stp(ethernet.payload)?;
    assert_eq!(ethernet.destination, [1, 0x80, 0xc2, 0, 0, 0]);
    assert_eq!(ethernet.field, l2_core::FrameField::Length(7));
    assert_eq!(
        ethernet.payload.get(..7),
        Some([0x42, 0x42, 0x03, 0, 0, 0, 0x80].as_slice())
    );
    assert_eq!(ethernet.padding.len(), 39);
    assert_eq!(decoded.bpdu_type, StpBpduType::TopologyChange);
    assert!(decoded.root.is_none());
    assert!(decoded.bridge.is_none());

    let response = fixture::frame(fixture::SOURCE, fixture::ROOT, true);
    let mut link = Link::new(vec![fixture::event(response)?], Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent.len(), usize::from(STP_TCN_SENDS));
    assert!(link.sent.iter().all(|sent| sent == probe.frame()));
    assert_eq!(report.summary().sent_packets(), u32::from(STP_TCN_SENDS));
    assert_eq!(report.observations().len(), 1);
    Ok(())
}

#[test]
fn alternate_probe_sends_three_exact_rstp_role_claims() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 2])?;
    let root = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let limits = Limits::new(std::time::Duration::from_millis(500), 8, 4096)?;
    let probe = StpAlternateProbe::new(
        source,
        root,
        NonZeroU32::new(19).ok_or("zero path cost")?,
        NonZeroU16::new(7).ok_or("zero port")?,
        limits,
    )?;
    let ethernet = l2_core::decode(probe.frame())?;
    let decoded = l2_codecs::decode_stp(ethernet.payload)?;
    assert_eq!(ethernet.destination, [1, 0x80, 0xc2, 0, 0, 0]);
    assert_eq!(ethernet.field, l2_core::FrameField::Length(39));
    assert_eq!(decoded.version, StpVersion::Rstp);
    assert_eq!(decoded.bpdu_type, StpBpduType::Rapid);
    assert_eq!(decoded.flags.port_role(), PortRole::AlternateBackup);
    assert!(!decoded.flags.learning());
    assert!(!decoded.flags.forwarding());
    assert_eq!(
        decoded
            .root
            .ok_or("missing root")?
            .wire_priority_and_extension(),
        0
    );
    assert_eq!(decoded.root.ok_or("missing root")?.mac, root.bytes());
    assert_eq!(decoded.cost, Some(19));
    assert_eq!(
        decoded
            .bridge
            .ok_or("missing bridge")?
            .wire_priority_and_extension(),
        0x8000
    );
    assert_eq!(decoded.bridge.ok_or("missing bridge")?.mac, source.bytes());
    assert_eq!(decoded.port.ok_or("missing port")?.number(), 7);
    assert_eq!(decoded.version_1_length, Some(0));

    let response = fixture::frame(fixture::SOURCE, fixture::ROOT, false);
    let mut link = Link::new(vec![fixture::event(response)?], Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent.len(), usize::from(STP_ALTERNATE_SENDS));
    assert!(link.sent.iter().all(|sent| sent == probe.frame()));
    assert_eq!(
        report.summary().sent_packets(),
        u32::from(STP_ALTERNATE_SENDS)
    );
    assert_eq!(report.observations().len(), 1);
    Ok(())
}

#[test]
fn alternate_probe_rejects_ambiguous_or_reserved_claims() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let limits = Limits::new(std::time::Duration::from_millis(500), 8, 4096)?;
    assert!(matches!(
        StpAlternateProbe::new(
            source,
            source,
            NonZeroU32::new(1).ok_or("zero cost")?,
            NonZeroU16::new(1).ok_or("zero port")?,
            limits,
        ),
        Err(StpRoleProbeError::SameBridge)
    ));
    assert!(matches!(
        StpAlternateProbe::new(
            source,
            MacAddress::new([2, 0, 0, 0, 0, 2])?,
            NonZeroU32::new(1).ok_or("zero cost")?,
            NonZeroU16::new(4096).ok_or("zero port")?,
            limits,
        ),
        Err(StpRoleProbeError::InvalidPort)
    ));
    Ok(())
}
