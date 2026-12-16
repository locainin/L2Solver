#[path = "support/mod.rs"]
mod support;

use std::{
    error::Error,
    net::Ipv4Addr,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_active::{
    Limits, ReceiveEvent,
    dot1q::{
        PROVIDER_QINQ_MAX_CELLS, ProviderQinQMatrix, ProviderQinQMonitor, ProviderQinQProbe,
        QinQStack, QinQTag, QinQTpid, QinQTransformation, TaggedArpAssessment,
    },
};
use l2_canary::{AgentId, AgentKey, Canary, CanaryIdentity, RunId, SessionKey};
use l2_core::{EthernetFrame, FrameField, VlanTag};
use l2_onpath::MacAddress;

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_secs(2), 16, 16_384)?)
}

fn mac(last: u8) -> Result<MacAddress, Box<dyn Error>> {
    Ok(MacAddress::new([2, 0, 0, 0, 0, last])?)
}

fn canary() -> Result<(Canary, SessionKey), Box<dyn Error>> {
    let run = RunId::from_recorded([0x11; 16])?;
    let source = AgentId::new([0x22; 16])?;
    let destination = AgentId::new([0x33; 16])?;
    let identity = CanaryIdentity::new(run, source, destination)?;
    let canary = Canary::new(identity, 7, [0x44; 16])?;
    let agent_key = AgentKey::new(source, &[0x55; 32])?;
    let key = SessionKey::derive(&agent_key, &identity)?;
    Ok((canary, key))
}

fn stack(service_vlan: u16, customer_vlan: u16) -> Result<QinQStack, Box<dyn Error>> {
    Ok(QinQStack::new(
        QinQTag::new(QinQTpid::Service, service_vlan, 5, true)?,
        QinQTag::new(QinQTpid::Customer, customer_vlan, 3, false)?,
    ))
}

fn transformed_frame(frame: &[u8], tags: Vec<VlanTag>) -> Result<Vec<u8>, Box<dyn Error>> {
    let decoded = l2_core::decode(frame)?;
    let transformed = EthernetFrame {
        destination: decoded.destination,
        source: decoded.source,
        vlan_tags: tags,
        field: FrameField::EtherType(l2_canary::ETHER_TYPE),
        payload: decoded.payload,
        padding: &[],
    };
    let mut output = vec![0_u8; l2_core::encoded_len(&transformed)?];
    l2_core::encode(&transformed, &mut output)?;
    Ok(output)
}

#[test]
fn tagged_arp_claim_and_restoration_encode_exact_bindings() -> Result<(), Box<dyn Error>> {
    let plan = TaggedArpAssessment::new(
        mac(1)?,
        mac(2)?,
        mac(3)?,
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 30),
        37,
        limits()?,
    )?;
    assert_eq!(plan.expected_frame(0), Some(plan.claim_frame()));
    assert_eq!(plan.expected_frame(1), Some(plan.restoration_frame()));
    assert_eq!(plan.expected_frame(2), None);

    let claim = l2_core::decode(plan.claim_frame())?;
    assert_eq!(claim.source, mac(1)?.bytes());
    assert_eq!(claim.destination, mac(3)?.bytes());
    assert_eq!(claim.vlan_tags.len(), 1);
    assert_eq!(
        claim.vlan_tags.first().map(|tag| (tag.tpid, tag.tci)),
        Some((l2_core::TPID_8021Q, 37))
    );
    let claim_arp = l2_codecs::passive::arp_packet(&claim).ok_or("missing claim ARP")?;
    assert_eq!(claim_arp.operation, 2);
    assert_eq!(claim_arp.sender_mac, mac(1)?.bytes());
    assert_eq!(claim_arp.sender_ip, [192, 0, 2, 1]);
    assert_eq!(claim_arp.target_mac, mac(3)?.bytes());
    assert_eq!(claim_arp.target_ip, [192, 0, 2, 30]);

    let restoration = l2_core::decode(plan.restoration_frame())?;
    let restoration_arp =
        l2_codecs::passive::arp_packet(&restoration).ok_or("missing restoration ARP")?;
    assert_eq!(restoration.source, mac(2)?.bytes());
    assert_eq!(restoration_arp.sender_mac, mac(2)?.bytes());
    assert_eq!(restoration_arp.sender_ip, [192, 0, 2, 1]);
    assert_eq!(restoration_arp.target_mac, mac(3)?.bytes());
    assert_eq!(restoration_arp.target_ip, [192, 0, 2, 30]);
    Ok(())
}

#[test]
fn tagged_arp_rejects_reserved_scope_and_repeated_identities() -> Result<(), Box<dyn Error>> {
    for vlan in [0, 4095] {
        assert!(
            TaggedArpAssessment::new(
                mac(1)?,
                mac(2)?,
                mac(3)?,
                Ipv4Addr::new(192, 0, 2, 1),
                Ipv4Addr::new(192, 0, 2, 30),
                vlan,
                limits()?,
            )
            .is_err()
        );
    }
    assert!(
        TaggedArpAssessment::new(
            mac(1)?,
            mac(1)?,
            mac(3)?,
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 30),
            37,
            limits()?,
        )
        .is_err()
    );
    assert!(
        TaggedArpAssessment::new(
            mac(1)?,
            mac(2)?,
            mac(3)?,
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 1),
            37,
            limits()?,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn provider_qinq_encodes_exact_service_and_customer_tags() -> Result<(), Box<dyn Error>> {
    let (canary, key) = canary()?;
    let stack = stack(100, 37)?;
    let probe = ProviderQinQProbe::new(mac(1)?, [0xff; 6], stack, &canary, &key, limits()?)?;
    let decoded = l2_core::decode(probe.frame())?;
    assert_eq!(decoded.vlan_tags.len(), 2);
    assert_eq!(
        decoded.vlan_tags.first().copied(),
        Some(VlanTag {
            tpid: l2_core::TPID_8021AD,
            tci: (5_u16 << 13) | (1_u16 << 12) | 0x0064,
        })
    );
    assert_eq!(
        decoded.vlan_tags.get(1).copied(),
        Some(VlanTag {
            tpid: l2_core::TPID_8021Q,
            tci: (3_u16 << 13) | 0x0025,
        })
    );
    assert_eq!(decoded.field, FrameField::EtherType(l2_canary::ETHER_TYPE));
    assert_eq!(decoded.payload.len(), l2_canary::WIRE_LEN);
    Ok(())
}

#[test]
fn provider_qinq_classifies_each_exact_tag_transformation() -> Result<(), Box<dyn Error>> {
    let (canary, key) = canary()?;
    let stack = stack(100, 37)?;
    let probe = ProviderQinQProbe::new(mac(1)?, [0xff; 6], stack, &canary, &key, limits()?)?;
    let decoded = l2_core::decode(probe.frame())?;
    let cases = [
        (probe.frame().to_vec(), QinQTransformation::Intact),
        (
            transformed_frame(
                probe.frame(),
                vec![*decoded.vlan_tags.get(1).ok_or("missing inner tag")?],
            )?,
            QinQTransformation::OuterTagPopped,
        ),
        (
            transformed_frame(probe.frame(), Vec::new())?,
            QinQTransformation::AllTagsPopped,
        ),
    ];

    for (wire, expected) in cases {
        let monitor = ProviderQinQMonitor::new(mac(2)?, &canary, stack, limits()?);
        let mut link = support::Link::new(Vec::new(), None)?;
        let interface = link.source;
        link.events.push_back(ReceiveEvent::Frame(support::captured(
            wire.clone(),
            Some(interface),
            u32::try_from(wire.len())?,
        )?));
        link.events.push_back(ReceiveEvent::TimedOut);
        let report = monitor.collect_until(
            &mut link,
            &key,
            &AtomicBool::new(false),
            Instant::now() + Duration::from_secs(2),
        )?;
        assert!(report.arrived());
        assert_eq!(
            report
                .observations()
                .first()
                .ok_or("missing QinQ observation")?
                .transformation(),
            expected
        );
    }
    Ok(())
}

#[test]
fn provider_qinq_rejects_invalid_tags_and_matrix_shapes() -> Result<(), Box<dyn Error>> {
    for vlan in [0, 4095] {
        assert!(QinQTag::new(QinQTpid::Service, vlan, 0, false).is_err());
    }
    assert!(QinQTag::new(QinQTpid::Customer, 37, 8, false).is_err());
    assert!(ProviderQinQMatrix::new(Vec::new()).is_err());

    let first = stack(100, 37)?;
    assert!(ProviderQinQMatrix::new(vec![first, first]).is_err());
    let cells = (0..PROVIDER_QINQ_MAX_CELLS)
        .map(|offset| stack(100 + u16::try_from(offset)?, 37))
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    assert_eq!(ProviderQinQMatrix::new(cells)?.cells().len(), 8);
    let excessive = (0..=PROVIDER_QINQ_MAX_CELLS)
        .map(|offset| stack(200 + u16::try_from(offset)?, 38))
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    assert!(ProviderQinQMatrix::new(excessive).is_err());
    Ok(())
}

#[test]
fn provider_qinq_reconstructs_auxiliary_offloaded_vlan_tags() -> Result<(), Box<dyn Error>> {
    let (canary, key) = canary()?;
    let stack = stack(100, 37)?;
    let probe = ProviderQinQProbe::new(mac(1)?, [0xff; 6], stack, &canary, &key, limits()?)?;
    let decoded = l2_core::decode(probe.frame())?;
    let outer = *decoded.vlan_tags.first().ok_or("missing outer tag")?;
    let inner = *decoded.vlan_tags.get(1).ok_or("missing inner tag")?;

    let cases = [
        // Linux RX offload strips the outer tag from an intact double-tagged frame
        (
            transformed_frame(probe.frame(), vec![inner])?,
            l2_capture::VlanAuxData {
                tpid: outer.tpid,
                tci: outer.tci,
            },
            QinQTransformation::Intact,
        ),
        // Linux RX offload strips the remaining inner tag from an outer-popped frame
        (
            transformed_frame(probe.frame(), Vec::new())?,
            l2_capture::VlanAuxData {
                tpid: inner.tpid,
                tci: inner.tci,
            },
            QinQTransformation::OuterTagPopped,
        ),
    ];

    for (wire, aux_vlan, expected) in cases {
        let monitor = ProviderQinQMonitor::new(mac(2)?, &canary, stack, limits()?);
        let mut link = support::Link::new(Vec::new(), None)?;
        let metadata = l2_capture::CaptureMetadata::new(
            l2_capture::InterfaceId {
                section: 0,
                index: 5,
            },
            u32::try_from(wire.len())?,
            None,
            None,
            l2_capture::Direction::Inbound,
            Some(aux_vlan),
            l2_capture::FcsStatus::Absent,
        )
        .with_linux_interface(link.source);
        let frame = l2_capture::CapturedFrame::new(wire, metadata)?;
        link.events.push_back(ReceiveEvent::Frame(frame));
        link.events.push_back(ReceiveEvent::TimedOut);

        let report = monitor.collect_until(
            &mut link,
            &key,
            &AtomicBool::new(false),
            Instant::now() + Duration::from_secs(2),
        )?;
        assert!(report.arrived());
        assert_eq!(
            report
                .observations()
                .first()
                .ok_or("missing QinQ observation")?
                .transformation(),
            expected
        );
    }
    Ok(())
}
