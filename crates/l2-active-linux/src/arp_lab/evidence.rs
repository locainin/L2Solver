//! Evidence decision for one phase-ordered ARP lab trial

use std::net::{IpAddr, SocketAddrV4};

use l2_canary::{RunId, SessionKey, UdpMarker, verify_udp};
use l2_onpath::neighbor::arp::{ArpAnnouncementKind, ArpScope};

use super::{
    packet::{ObservedUdp, garp},
    report::ArpLabEvidence,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CaptureQuality {
    Complete,
    #[cfg(test)]
    Lossy,
    #[cfg(test)]
    Unknown,
}

// The runner takes this receipt from the subject's exact-address UDP socket
pub(super) struct DeliveredUdp<'a> {
    pub(super) source: SocketAddrV4,
    pub(super) local: SocketAddrV4,
    pub(super) payload: &'a [u8],
}

// The runner finishes and drains this phase before sending the announcement
// Passed contains claims that the decision checks again
pub(super) struct Baseline<'a> {
    pub(super) expected: UdpMarker,
    pub(super) neighbor: [u8; 6],
    pub(super) subject: DeliveredUdp<'a>,
}

// The runner collects these claims only after the announcement was sent
// The frame and packet captures come from their verified role interfaces
pub(super) struct Probe<'a> {
    pub(super) expected: UdpMarker,
    pub(super) announcement: Option<&'a [u8]>,
    pub(super) neighbor: Option<[u8; 6]>,
    pub(super) subject: Option<DeliveredUdp<'a>>,
    pub(super) conflict: Option<ObservedUdp<'a>>,
    pub(super) capture: CaptureQuality,
}

pub(super) struct Evidence<'a> {
    pub(super) run: RunId,
    pub(super) scope: ArpScope,
    pub(super) key: &'a SessionKey,
    pub(super) baseline: Option<Baseline<'a>>,
    pub(super) probe: Probe<'a>,
}

pub(super) fn decide(evidence: &Evidence<'_>) -> ArpLabEvidence {
    let Evidence {
        run,
        scope,
        key,
        baseline,
        probe,
    } = evidence;
    let observer = scope.observer().binding();
    let subject = scope.subject().binding();
    let conflict = scope.sender().binding();
    // A completed baseline still needs to match its signed packet and role
    let Some(Baseline {
        expected: before,
        neighbor: before_neighbor,
        subject: baseline_packet,
    }) = baseline
    else {
        return ArpLabEvidence::Incomplete;
    };
    let before = *before;
    let after = probe.expected;

    // The planned markers must identify this run, route, and fresh trial
    if scope.kind() != ArpAnnouncementKind::Conflict
        || before.canary().run_id() != *run
        || before.canary().source_agent_id() != scope.observer().id()
        || before.canary().destination_agent_id() != scope.subject().id()
        || before.canary().identity() != after.canary().identity()
        || before.source() != after.source()
        || before.destination() != after.destination()
        || IpAddr::V4(*before.source().ip()) != observer.address()
        || IpAddr::V4(*before.destination().ip()) != subject.address()
        || after.canary().sequence() <= before.canary().sequence()
        || after.canary().nonce() == before.canary().nonce()
    {
        return ArpLabEvidence::Incomplete;
    }

    // A matching planned frame is not evidence until the exact bytes were seen
    let Ok((announcement, _)) = garp(*run, *scope) else {
        return ArpLabEvidence::Incomplete;
    };
    if probe.announcement != Some(announcement.as_slice())
        || *before_neighbor != subject.mac().bytes()
        || !matches_delivery(baseline_packet, key, before)
    {
        return ArpLabEvidence::Incomplete;
    }

    // A subject receipt and conflict capture contradict one unicast probe
    match (&probe.subject, &probe.conflict) {
        (None, Some(packet))
            if probe.neighbor == Some(conflict.mac().bytes())
                && matches_packet(
                    packet,
                    key,
                    after,
                    observer.mac().bytes(),
                    conflict.mac().bytes(),
                ) =>
        {
            ArpLabEvidence::RedirectionObserved
        }
        (Some(packet), None)
            if probe.neighbor == Some(subject.mac().bytes())
                && probe.capture == CaptureQuality::Complete
                && matches_delivery(packet, key, after) =>
        {
            ArpLabEvidence::NoRedirectionObserved
        }
        _ => ArpLabEvidence::Incomplete,
    }
}

fn matches_delivery(receipt: &DeliveredUdp<'_>, key: &SessionKey, expected: UdpMarker) -> bool {
    // Raw capture alone cannot show that the UDP socket accepted the packet
    receipt.source == expected.source()
        && receipt.local == expected.destination()
        && matches_marker(receipt.payload, key, expected)
}

fn matches_packet(
    packet: &ObservedUdp<'_>,
    key: &SessionKey,
    expected: UdpMarker,
    source_mac: [u8; 6],
    destination_mac: [u8; 6],
) -> bool {
    // Authentication is tied to these captured bytes, not another receipt
    packet.source_mac == source_mac
        && packet.destination_mac == destination_mac
        && packet.source == expected.source()
        && packet.destination == expected.destination()
        && matches_marker(packet.payload, key, expected)
}

fn matches_marker(payload: &[u8], key: &SessionKey, expected: UdpMarker) -> bool {
    verify_udp(payload, key).is_ok_and(|verified| verified.into_marker() == expected)
}

#[cfg(test)]
#[path = "../../tests/arp_lab/evidence.rs"]
mod tests;
