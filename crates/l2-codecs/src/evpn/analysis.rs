use super::{EthernetTagVniMapping, EvpnError, EvpnRouteObservation, MacMobility};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    net::IpAddr,
};

const MAX_ROUTES: usize = 4096;
const MAX_MAPPINGS: usize = 1024;
const ZERO_ESI: [u8; 10] = [0; 10];

type BroadcastDomain = (u32, u32);
type RouteIdentity = (BroadcastDomain, [u8; 6], Option<IpAddr>);
type SequencedRouteIdentity = (BroadcastDomain, [u8; 6], Option<IpAddr>, u32);
type OwnerIdentity = (IpAddr, [u8; 10]);

/// One EVPN route-consistency finding
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EvpnFinding {
    /// One Ethernet Tag ID resolved to an unexpected VNI
    EthernetTagVniMismatch {
        ethernet_tag: u32,
        expected: u32,
        observed: u32,
    },
    /// A later observation regressed its MAC Mobility sequence number
    MobilitySequenceRegression {
        mac: [u8; 6],
        previous: u32,
        observed: u32,
    },
    /// A sticky MAC appeared behind a different VTEP
    StickyMacViolation {
        mac: [u8; 6],
        pinned: IpAddr,
        observed: IpAddr,
    },
    /// The same MAC/IP tuple appeared concurrently behind distinct VTEPs
    DuplicateMacIp {
        mac: [u8; 6],
        ip: Option<IpAddr>,
        first: IpAddr,
        observed: IpAddr,
    },
    /// The same route identity and sequence resolved to conflicting path context
    ConflictingPath {
        mac: [u8; 6],
        ip: Option<IpAddr>,
        sequence: Option<u32>,
    },
    /// A MAC moved from one VTEP to another and then back with increasing sequences
    MacMobilityOscillation {
        mac: [u8; 6],
        first: IpAddr,
        second: IpAddr,
        returned: IpAddr,
    },
}

/// Bounded EVPN route-consistency analysis result
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvpnAnalysis {
    route_count: usize,
    findings: Vec<EvpnFinding>,
}

impl EvpnAnalysis {
    /// Return the number of analyzed observations
    #[must_use]
    pub const fn route_count(&self) -> usize {
        self.route_count
    }

    /// Return all deterministic consistency findings
    #[must_use]
    pub fn findings(&self) -> &[EvpnFinding] {
        &self.findings
    }
}

/// Analyze an ordered EVPN route history without opening or mutating a BGP session
///
/// # Errors
///
/// Returns an error when an input budget is exceeded or the expected mapping
/// table contains the same Ethernet Tag ID more than once.
pub fn analyze_route_observations(
    routes: &[EvpnRouteObservation],
    expected_mappings: &[EthernetTagVniMapping],
) -> Result<EvpnAnalysis, EvpnError> {
    if routes.len() > MAX_ROUTES || expected_mappings.len() > MAX_MAPPINGS {
        return Err(EvpnError::Budget);
    }
    let mut mappings = BTreeMap::new();
    for mapping in expected_mappings {
        if mappings
            .insert(mapping.ethernet_tag(), mapping.vni())
            .is_some()
        {
            return Err(EvpnError::DuplicateMapping);
        }
    }

    let mut state = AnalysisState::new(mappings);
    for observation in routes {
        state.inspect(observation);
    }

    Ok(EvpnAnalysis {
        route_count: routes.len(),
        findings: state.findings,
    })
}

#[derive(Default)]
struct MacState {
    latest_sequence: Option<u32>,
    sticky_owner: Option<(OwnerIdentity, u32)>,
    // Retain only the last two distinct owner transitions needed for A->B->A oscillation checks
    recent: [Option<(OwnerIdentity, u32)>; 2],
}

struct ExactPathState {
    esi: [u8; 10],
    // Retain the first observed next-hop for each VTEP so shared-ESI peers still detect per-VTEP conflicts
    vtep_next_hops: BTreeMap<IpAddr, IpAddr>,
}

struct AnalysisState {
    mappings: BTreeMap<u32, u32>,
    findings: Vec<EvpnFinding>,
    active_route: BTreeMap<RouteIdentity, (OwnerIdentity, u32)>,
    exact_path: BTreeMap<SequencedRouteIdentity, ExactPathState>,
    macs: BTreeMap<(BroadcastDomain, [u8; 6]), MacState>,
}

impl AnalysisState {
    const fn new(mappings: BTreeMap<u32, u32>) -> Self {
        Self {
            mappings,
            findings: Vec::new(),
            active_route: BTreeMap::new(),
            exact_path: BTreeMap::new(),
            macs: BTreeMap::new(),
        }
    }

    fn inspect(&mut self, observation: &EvpnRouteObservation) {
        let route = *observation.route();
        let mac = route.mac();
        let ip = route.ip();
        let esi = route.ethernet_segment_identifier();
        let sequence = observation.mobility().map(MacMobility::sequence);
        // RFC 7432 §15 treats an absent MAC Mobility extended community as sequence 0
        let effective_seq = sequence.unwrap_or(0);
        let owner = (observation.vtep(), esi);
        let observed_vni = observation.vni();
        let expected_vni = self.mappings.get(&route.ethernet_tag()).copied();
        if let Some(expected) = expected_vni
            && expected != observed_vni
        {
            self.findings.push(EvpnFinding::EthernetTagVniMismatch {
                ethernet_tag: route.ethernet_tag(),
                expected,
                observed: observed_vni,
            });
        }
        // Scope route history to the broadcast domain while still correlating mismatched VNIs on a mapped Ethernet tag
        let domain = (route.ethernet_tag(), expected_vni.unwrap_or(observed_vni));
        let prior_owner =
            self.route_path(domain, mac, ip, sequence, effective_seq, owner, observation);
        let mac_state = self.macs.entry((domain, mac)).or_default();
        if let Some(previous) = mac_state.latest_sequence
            && effective_seq < previous
        {
            self.findings.push(EvpnFinding::MobilitySequenceRegression {
                mac,
                previous,
                observed: effective_seq,
            });
        }
        mac_state.latest_sequence = Some(
            mac_state
                .latest_sequence
                .map_or(effective_seq, |prev| prev.max(effective_seq)),
        );
        let is_sticky = observation.mobility().is_some_and(MacMobility::sticky);
        if let Some((pinned, pinned_seq)) = mac_state.sticky_owner {
            if !same_owner(pinned, owner) {
                self.findings.push(EvpnFinding::StickyMacViolation {
                    mac,
                    pinned: pinned.0,
                    observed: observation.vtep(),
                });
            } else if effective_seq >= pinned_seq {
                // Refresh sticky owner identity on a non-regressing same-VTEP ESI update
                mac_state.sticky_owner = Some((owner, effective_seq));
            }
        } else if is_sticky {
            if !same_owner(prior_owner, owner) {
                self.findings.push(EvpnFinding::StickyMacViolation {
                    mac,
                    pinned: prior_owner.0,
                    observed: observation.vtep(),
                });
            }
            mac_state.sticky_owner = Some((owner, effective_seq));
        }
        record_oscillation(mac, owner, effective_seq, mac_state, &mut self.findings);
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "route path validation keeps broadcast domain, route identity, sequence, owner, and observation explicit"
    )]
    fn route_path(
        &mut self,
        domain: BroadcastDomain,
        mac: [u8; 6],
        ip: Option<IpAddr>,
        sequence: Option<u32>,
        effective_seq: u32,
        owner: OwnerIdentity,
        observation: &EvpnRouteObservation,
    ) -> OwnerIdentity {
        let esi = owner.1;
        let prior_owner = match self.active_route.entry((domain, mac, ip)) {
            Entry::Occupied(mut entry) => {
                let (active_owner, active_seq) = *entry.get();
                if same_owner(active_owner, owner) {
                    // Refresh owner identity when a non-regressing advertisement updates the ESI on the same VTEP
                    let next_owner = if effective_seq >= active_seq {
                        owner
                    } else {
                        active_owner
                    };
                    entry.insert((next_owner, active_seq.max(effective_seq)));
                } else if effective_seq > active_seq {
                    // A strictly higher mobility sequence supersedes the previous owner instead of duplicating it
                    entry.insert((owner, effective_seq));
                } else {
                    self.findings.push(EvpnFinding::DuplicateMacIp {
                        mac,
                        ip,
                        first: active_owner.0,
                        observed: observation.vtep(),
                    });
                }
                active_owner
            }
            Entry::Vacant(entry) => entry.insert((owner, effective_seq)).0,
        };
        // Key by normalized effective_seq so absent mobility (0) and explicit Some(0) collide cleanly
        match self.exact_path.entry((domain, mac, ip, effective_seq)) {
            Entry::Occupied(mut entry) => {
                let state = entry.get_mut();
                let shared_nonzero_esi = esi != ZERO_ESI && state.esi == esi;
                let conflict = if state.esi != esi {
                    true
                } else if let Some(&prev_next_hop) = state.vtep_next_hops.get(&observation.vtep()) {
                    prev_next_hop != observation.next_hop()
                } else if shared_nonzero_esi {
                    // All-active multihomed PEs share one nonzero ESI; retain each PE's next-hop independently
                    state
                        .vtep_next_hops
                        .insert(observation.vtep(), observation.next_hop());
                    false
                } else {
                    true
                };
                if conflict {
                    self.findings
                        .push(EvpnFinding::ConflictingPath { mac, ip, sequence });
                }
            }
            Entry::Vacant(entry) => {
                let mut vtep_next_hops = BTreeMap::new();
                vtep_next_hops.insert(observation.vtep(), observation.next_hop());
                entry.insert(ExactPathState {
                    esi,
                    vtep_next_hops,
                });
            }
        }
        prior_owner
    }
}

fn record_oscillation(
    mac: [u8; 6],
    owner: OwnerIdentity,
    effective_seq: u32,
    mac_state: &mut MacState,
    findings: &mut Vec<EvpnFinding>,
) {
    let current = (owner, effective_seq);
    if let [Some(first), Some(second)] = mac_state.recent
        && same_owner(first.0, current.0)
        && !same_owner(first.0, second.0)
        && increasing(first.1, second.1, current.1)
    {
        findings.push(EvpnFinding::MacMobilityOscillation {
            mac,
            first: first.0.0,
            second: second.0.0,
            returned: current.0.0,
        });
    }
    // Keep the last two distinct owner transitions so repeated advertisements or same-ES peers do not mask A->B->A oscillation
    match mac_state.recent[1] {
        Some((prev_owner, prev_seq)) if same_owner(prev_owner, current.0) => {
            // Refresh owner identity when a non-regressing advertisement updates the ESI on the same VTEP
            let next_owner = if current.1 >= prev_seq {
                current.0
            } else {
                prev_owner
            };
            mac_state.recent[1] = Some((next_owner, prev_seq.max(current.1)));
        }
        _ => {
            mac_state.recent = [mac_state.recent[1], Some(current)];
        }
    }
}

fn same_owner(first: OwnerIdentity, second: OwnerIdentity) -> bool {
    first.0 == second.0 || (first.1 != ZERO_ESI && first.1 == second.1)
}

const fn increasing(first: u32, second: u32, third: u32) -> bool {
    first < second && second < third
}
