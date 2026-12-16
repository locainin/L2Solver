use super::{Intent, IntentKind, test_fixture};
use l2_active::{
    Limits,
    mpls::{MplsIcmpEchoProbe, MplsProbeLabels, MplsTcpSynProbe, MplsUdpProbe},
};
use l2_canary::{AgentId, AgentKey, Canary, CanaryIdentity, RunId, SessionKey};
use l2_onpath::MacAddress;
use std::{net::Ipv4Addr, num::NonZeroU16, time::Duration};

fn interface() -> Result<crate::InterfaceInfo, Box<dyn std::error::Error>> {
    test_fixture::ipv4(0x1001)
}

fn probe() -> Result<MplsUdpProbe, Box<dyn std::error::Error>> {
    let source_agent = AgentId::new([0x22; 16])?;
    let identity = CanaryIdentity::new(
        RunId::from_recorded([0x11; 16])?,
        source_agent,
        AgentId::new([0x33; 16])?,
    )?;
    let canary = Canary::new(identity, 1, [0x44; 16])?;
    let key = SessionKey::derive(&AgentKey::new(source_agent, &[0x55; 32])?, &identity)?;
    Ok(MplsUdpProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        MplsProbeLabels::Double {
            outer: 100,
            inner: 200,
        },
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(192, 0, 2, 20),
        NonZeroU16::new(49_000).ok_or("zero source port")?,
        NonZeroU16::new(49_001).ok_or("zero destination port")?,
        &canary,
        &key,
        Limits::new(Duration::from_secs(1), 16, 4096)?,
    )?)
}

#[test]
fn mpls_intent_retains_typed_fields_and_one_send() -> Result<(), Box<dyn std::error::Error>> {
    let probe = probe()?;
    let intent = Intent::mpls_udp_probe(&probe)?;
    assert_eq!(intent.tag(), 27);
    assert_eq!(intent.frame(), probe.frame());
    assert_eq!(intent.expected_frame(0), Some(probe.frame()));
    assert_eq!(intent.expected_frame(1), None);
    assert_eq!(intent.max_sends(), 1);
    let IntentKind::MplsUdpProbe {
        scope,
        source_port,
        destination_port,
        canary_identity,
        payload,
    } = intent.kind()
    else {
        return Err("expected MPLS UDP intent".into());
    };
    assert_eq!(scope.destination_mac, probe.destination_mac());
    assert_eq!(
        scope.labels,
        MplsProbeLabels::Double {
            outer: 100,
            inner: 200
        }
    );
    assert_eq!(scope.source_ip, probe.source_ip());
    assert_eq!(scope.destination_ip, probe.destination_ip());
    assert_eq!(*source_port, probe.source_port());
    assert_eq!(*destination_port, probe.destination_port());
    assert_eq!(*canary_identity, probe.canary_identity());
    assert_eq!(payload, probe.payload());
    intent.validate(&interface()?)?;
    Ok(())
}

#[test]
fn mpls_tcp_intent_retains_typed_fields_and_one_send() -> Result<(), Box<dyn std::error::Error>> {
    let probe = MplsTcpSynProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        MplsProbeLabels::Single(100),
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(192, 0, 2, 20),
        NonZeroU16::new(49_000).ok_or("zero source port")?,
        NonZeroU16::new(443).ok_or("zero destination port")?,
        0x0102_0304,
        Limits::new(Duration::from_secs(1), 16, 4096)?,
    )?;
    let intent = Intent::mpls_tcp_syn_probe(&probe)?;
    assert_eq!(intent.tag(), 30);
    assert_eq!(intent.expected_frame(0), Some(probe.frame()));
    assert_eq!(intent.expected_frame(1), None);
    let IntentKind::MplsTcpSynProbe {
        scope,
        source_port,
        destination_port,
        sequence,
    } = intent.kind()
    else {
        return Err("expected MPLS TCP SYN intent".into());
    };
    assert_eq!(scope.labels, MplsProbeLabels::Single(100));
    assert_eq!(*source_port, probe.source_port());
    assert_eq!(*destination_port, probe.destination_port());
    assert_eq!(*sequence, 0x0102_0304);
    intent.validate(&interface()?)?;
    Ok(())
}

#[test]
fn mpls_icmp_intent_retains_typed_fields_and_one_send() -> Result<(), Box<dyn std::error::Error>> {
    let probe = MplsIcmpEchoProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        MplsProbeLabels::Double {
            outer: 100,
            inner: 200,
        },
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(192, 0, 2, 20),
        0x1234,
        0x5678,
        Limits::new(Duration::from_secs(1), 16, 4096)?,
    )?;
    let intent = Intent::mpls_icmp_echo_probe(&probe)?;
    assert_eq!(intent.tag(), 31);
    assert_eq!(intent.expected_frame(0), Some(probe.frame()));
    assert_eq!(intent.expected_frame(1), None);
    let IntentKind::MplsIcmpEchoProbe {
        scope,
        identifier,
        sequence,
    } = intent.kind()
    else {
        return Err("expected MPLS ICMP Echo intent".into());
    };
    assert_eq!(
        scope.labels,
        MplsProbeLabels::Double {
            outer: 100,
            inner: 200
        }
    );
    assert_eq!(*identifier, 0x1234);
    assert_eq!(*sequence, 0x5678);
    intent.validate(&interface()?)?;
    Ok(())
}

#[test]
fn mpls_intents_allow_remote_encapsulated_ipv4_destinations_and_reject_unassigned_sources()
-> Result<(), Box<dyn std::error::Error>> {
    let probe = MplsTcpSynProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        MplsProbeLabels::Single(100),
        Ipv4Addr::new(192, 0, 2, 10),
        // Remote destination outside the local 192.0.2.0/24 interface subnet
        Ipv4Addr::new(198, 51, 100, 44),
        NonZeroU16::new(49_000).ok_or("zero source port")?,
        NonZeroU16::new(443).ok_or("zero destination port")?,
        0x0102_0304,
        Limits::new(Duration::from_secs(1), 16, 4096)?,
    )?;
    Intent::mpls_tcp_syn_probe(&probe)?.validate(&interface()?)?;

    let unassigned_source = MplsTcpSynProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        MplsProbeLabels::Single(100),
        Ipv4Addr::new(192, 0, 2, 99),
        Ipv4Addr::new(198, 51, 100, 44),
        NonZeroU16::new(49_000).ok_or("zero source port")?,
        NonZeroU16::new(443).ok_or("zero destination port")?,
        0x0102_0304,
        Limits::new(Duration::from_secs(1), 16, 4096)?,
    )?;
    assert!(
        Intent::mpls_tcp_syn_probe(&unassigned_source)?
            .validate(&interface()?)
            .is_err()
    );
    Ok(())
}
