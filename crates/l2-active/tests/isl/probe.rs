use std::{error::Error, num::NonZeroU16, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits, ReceiveEvent,
    isl::{ISL_PROBE_SENDS, IslCanaryProbe, IslEvidence},
};
use l2_canary::{AgentId, AgentKey, Canary, CanaryIdentity, RunId, SessionKey, UnverifiedCanary};
use l2_codecs::isl::{ISL_HEADER_LEN, ISL_SUFFIX_LEN, decode_isl_header};
use l2_onpath::MacAddress;

use crate::support;

fn probe() -> Result<(IslCanaryProbe, SessionKey), Box<dyn Error>> {
    let source_agent = AgentId::new([0x22; 16])?;
    let identity = CanaryIdentity::new(
        RunId::from_recorded([0x11; 16])?,
        source_agent,
        AgentId::new([0x33; 16])?,
    )?;
    let canary = Canary::new(identity, 1, [0x44; 16])?;
    let key = SessionKey::derive(&AgentKey::new(source_agent, &[0x55; 32])?, &identity)?;
    let probe = IslCanaryProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        37,
        3,
        NonZeroU16::new(17).ok_or("zero port index")?,
        &canary,
        &key,
        Limits::new(Duration::from_secs(1), 32, 65_536)?,
    )?;
    Ok((probe, key))
}

#[test]
fn isl_probe_encodes_a_crc_checked_authenticated_inner_frame() -> Result<(), Box<dyn Error>> {
    let (probe, key) = probe()?;
    assert_eq!(ISL_PROBE_SENDS, 1);
    let header = decode_isl_header(probe.frame())?;
    assert_eq!(header.destination, [1, 0, 0x0c, 0, 0, 3]);
    assert_eq!(header.source, probe.source_mac().bytes());
    assert_eq!(header.vlan_id(), 37);
    assert_eq!(header.priority(), 3);
    assert!(!header.bpdu());
    assert_eq!(header.port_index, 17);
    assert_eq!(header.reserved, 0);

    let declared_inner = usize::from(header.length - ISL_SUFFIX_LEN);
    let envelope = probe
        .frame()
        .get(ISL_HEADER_LEN..ISL_HEADER_LEN + declared_inner)
        .ok_or("missing ISL inner envelope")?;
    let (inner, fcs) = envelope
        .split_at_checked(envelope.len().checked_sub(4).ok_or("missing inner FCS")?)
        .ok_or("invalid inner FCS boundary")?;
    assert_eq!(fcs, ethernet_crc32(inner).to_le_bytes());
    let ethernet = l2_core::decode(inner)?;
    assert_eq!(ethernet.source, probe.source_mac().bytes());
    assert_eq!(ethernet.destination, probe.destination_mac().bytes());
    assert_eq!(
        ethernet.field,
        l2_core::FrameField::EtherType(l2_canary::ETHER_TYPE)
    );
    let verified = l2_canary::verify_for(
        UnverifiedCanary::new(ethernet.payload),
        &key,
        &probe.canary_identity(),
    )?;
    assert_eq!(verified.as_canary().sequence(), 1);
    Ok(())
}

#[test]
fn isl_probe_sends_exactly_one_typed_frame() -> Result<(), Box<dyn Error>> {
    let (probe, _) = probe()?;
    let mut link = support::Link::new(
        vec![
            crate::fixture::event(probe.frame())?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent, [probe.frame()]);
    assert_eq!(report.summary().sent_packets(), 1);
    assert_eq!(
        report.summary().sent_bytes(),
        u64::try_from(probe.frame().len())?
    );
    assert!(matches!(
        report
            .observations()
            .first()
            .map(l2_active::isl::IslObservation::evidence),
        Some(IslEvidence::Frame(header)) if header.vlan_id() == probe.vlan_id()
    ));
    Ok(())
}

#[test]
fn isl_probe_authenticated_payload_reconstruction_is_exact() -> Result<(), Box<dyn Error>> {
    let (probe, _) = probe()?;
    let reconstructed = IslCanaryProbe::from_authenticated_payload(
        probe.source_mac(),
        probe.destination_mac(),
        probe.vlan_id(),
        probe.priority(),
        probe.port_index(),
        probe.canary_identity(),
        *probe.payload(),
        probe.limits(),
    )?;
    assert_eq!(reconstructed.frame(), probe.frame());

    let mut changed = *probe.payload();
    *changed
        .get_mut(l2_canary::RUN_ID_OFFSET)
        .ok_or("missing run identity")? ^= 1;
    assert!(
        IslCanaryProbe::from_authenticated_payload(
            probe.source_mac(),
            probe.destination_mac(),
            probe.vlan_id(),
            probe.priority(),
            probe.port_index(),
            probe.canary_identity(),
            changed,
            probe.limits(),
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn isl_probe_rejects_reserved_vlan_priority_and_looped_identity() -> Result<(), Box<dyn Error>> {
    let (probe, key) = probe()?;
    let identity = probe.canary_identity();
    let canary = Canary::new(identity, 2, [0x66; 16])?;
    for vlan in [0, 4095] {
        assert!(
            IslCanaryProbe::new(
                probe.source_mac(),
                probe.destination_mac(),
                vlan,
                0,
                probe.port_index(),
                &canary,
                &key,
                probe.limits(),
            )
            .is_err()
        );
    }
    assert!(
        IslCanaryProbe::new(
            probe.source_mac(),
            probe.destination_mac(),
            37,
            4,
            probe.port_index(),
            &canary,
            &key,
            probe.limits(),
        )
        .is_err()
    );
    assert!(
        IslCanaryProbe::new(
            probe.source_mac(),
            probe.source_mac(),
            37,
            0,
            probe.port_index(),
            &canary,
            &key,
            probe.limits(),
        )
        .is_err()
    );
    Ok(())
}

fn ethernet_crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0_u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}
