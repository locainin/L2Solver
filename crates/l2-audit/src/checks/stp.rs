//! Passive stp findings use only explicit observations and policy

use super::{Finding, Findings, InterfaceObservation, Severity, Verdict, scoped};
use crate::{BridgeIdentity, Disposition, ResolvedExpectations};

/// Evaluate only an observed root mismatch covered by an explicit policy
pub(super) fn evaluate_stp_policy(
    interface: &InterfaceObservation,
    policy: &ResolvedExpectations,
    findings: &mut Findings,
) {
    if policy.stp_endpoint == Disposition::Forbidden
        && let Some(packet) = interface.stp_packet
    {
        findings.push(|| {
            scoped(
                Some(interface),
                Some(packet),
                Finding {
                    check_id: "STP-003".into(),
                    verdict: Verdict::Fail,
                    severity: Severity::Medium,
                    title: "STP advertisements violate the endpoint-port policy".into(),
                    expected: "No STP advertisements are visible in the endpoint capture scope"
                        .into(),
                    observed: format!("{} STP frame(s) observed", interface.stp_frames),
                    evidence_packets: Vec::new(),
                    source_interfaces: Vec::new(),
                    remediation: "Review endpoint STP filtering and port-role configuration".into(),
                    limitations: vec![
                        "Passive receipt does not establish whether the endpoint transmitted a BPDU"
                            .into(),
                    ],
                },
            )
        });
    }
    if let Some(expected) = policy.expected_stp_bridge.as_ref() {
        for observed in &interface.stp {
            if observed.root.priority == expected.priority
                && observed.root.system_id_extension == expected.system_id_extension
                && observed.root.mac.eq_ignore_ascii_case(&expected.mac)
            {
                continue;
            }
            push_unexpected_root(
                findings,
                interface,
                observed.packet,
                format!("expected STP bridge {}", describe_bridge(expected)),
                format!("advertised STP bridge {}", describe_bridge(&observed.root)),
            );
        }
    } else if let Some(expected) = policy.expected_stp_root.as_deref() {
        for observed in &interface.stp {
            if observed.root.mac.eq_ignore_ascii_case(expected) {
                continue;
            }
            push_unexpected_root(
                findings,
                interface,
                observed.packet,
                "The advertised root differs from the expected policy root".into(),
                format!("advertised root {}; expected {expected}", observed.root.mac),
            );
        }
    }
}

fn push_unexpected_root(
    findings: &mut Findings,
    interface: &InterfaceObservation,
    packet: u64,
    expected: String,
    observed: String,
) {
    findings.push(|| {
        scoped(
            Some(interface),
            Some(packet),
            Finding {
                check_id: "STP-002".into(),
                verdict: Verdict::Fail,
                severity: Severity::Medium,
                title: "Unexpected untagged STP root was advertised".into(),
                expected,
                observed,
                evidence_packets: Vec::new(),
                source_interfaces: Vec::new(),
                remediation: "Review bridge priority and root-protection policy".into(),
                limitations: vec![
                    "The observation is an unauthenticated control-plane advertisement".into(),
                ],
            },
        )
    });
}

fn describe_bridge(bridge: &BridgeIdentity) -> String {
    format!(
        "priority={} system_id_extension={} mac={}",
        bridge.priority, bridge.system_id_extension, bridge.mac
    )
}
