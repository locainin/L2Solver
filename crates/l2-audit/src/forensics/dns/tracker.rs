use super::{DnsAddressUse, DnsObservation, DnsResponseMatch};
use crate::{
    ResourceLimit, ResourceLimitStatus,
    forensics::{ForensicTracker, model::ScopeKey},
};
use l2_discovery::{
    IpPacket, NetworkAddress,
    dns::{DnsDecoding, DnsMessage, DnsName, DnsSection, DnsValue},
};
use std::collections::HashMap;

#[derive(Eq, Hash, PartialEq)]
struct QueryKey {
    scope: ScopeKey,
    client: NetworkAddress,
    server: NetworkAddress,
    client_port: u16,
    server_port: u16,
    id: u16,
    questions: Vec<(Vec<u8>, u16, u16)>,
}

struct PendingAddress {
    query: u64,
    response: u64,
    record: usize,
    requester: NetworkAddress,
    // These two bits bound followups to the first observation in each client category
    same_seen: bool,
    other_seen: bool,
}

pub struct DnsTracker {
    pub(in crate::forensics) observations: Vec<DnsObservation>,
    pub(in crate::forensics) matches: Vec<DnsResponseMatch>,
    pub(in crate::forensics) uses: Vec<DnsAddressUse>,
    pending: HashMap<QueryKey, Vec<u64>>,
    addresses: HashMap<(ScopeKey, NetworkAddress), Vec<PendingAddress>>,
    max_messages: usize,
    pub(in crate::forensics) candidates_seen: u64,
    pub(in crate::forensics) messages_parsed: u64,
}

impl DnsTracker {
    pub fn new(max_messages: usize) -> Self {
        Self {
            observations: Vec::new(),
            matches: Vec::new(),
            uses: Vec::new(),
            pending: HashMap::new(),
            addresses: HashMap::new(),
            max_messages,
            candidates_seen: 0,
            messages_parsed: 0,
        }
    }

    pub fn count(&mut self, decoding: &DnsDecoding) {
        self.candidates_seen += 1;
        self.messages_parsed += u64::from(matches!(decoding, DnsDecoding::Decoded { .. }));
    }

    pub const fn record_count(&self) -> usize {
        self.observations.len() + self.matches.len() + self.uses.len()
    }
}

impl ForensicTracker {
    pub(in crate::forensics) fn dns_observe(
        &mut self,
        scope: ScopeKey,
        context: (usize, u64),
        ip: IpPacket<'_>,
        decoding: DnsDecoding,
        can_reference: bool,
        status: &mut ResourceLimitStatus,
    ) -> bool {
        if status.is_reached(ResourceLimit::DnsMessages) {
            return false;
        }
        if self.dns.observations.len() == self.dns.max_messages {
            status.mark(ResourceLimit::DnsMessages);
            // After an omitted message, stale pending state cannot produce later DNS chains
            self.dns.pending.clear();
            self.dns.addresses.clear();
            return false;
        }
        let Some(transport) = ip.transport else {
            return false;
        };
        if !self.try_reserve_new(can_reference, status) {
            return false;
        }
        let (payload_offset, packet) = context;
        let index = self.dns.observations.len();
        self.dns.observations.push(DnsObservation {
            scope: scope.into_scope(),
            source: ip.source,
            destination: ip.destination,
            ports: transport.ports,
            packet,
            payload_offset: payload_offset + transport.payload_offset,
            payload_length: transport.payload.len(),
            decoding,
        });
        // Extract match key from the stored observation and defer answer walking until unique match
        let plan = self
            .dns
            .observations
            .get(index)
            .and_then(|obs| match &obs.decoding {
                DnsDecoding::Decoded { message } => build_query_key(scope, ip, message),
                DnsDecoding::Unresolved { .. } => None,
            });
        if let Some((key, response)) = plan {
            self.dns_transaction(key, response, index, packet, can_reference, status);
        }
        true
    }

    fn dns_transaction(
        &mut self,
        key: QueryKey,
        response: bool,
        observation_index: usize,
        packet: u64,
        can_reference: bool,
        status: &mut ResourceLimitStatus,
    ) {
        if !response {
            self.dns.pending.entry(key).or_default().push(packet);
            return;
        }
        if !self.try_reserve_new(can_reference, status) {
            return;
        }
        let candidates = self.dns.pending.get(&key);
        let candidate_queries = candidates.map_or(0, Vec::len);
        let query_packet = match candidates.map(Vec::as_slice) {
            Some([query]) => Some(*query),
            _ => None,
        };
        self.dns.matches.push(DnsResponseMatch {
            response_packet: packet,
            query_packet,
            candidate_queries,
        });
        let Some(query) = query_packet else {
            return;
        };
        // Only a unique observed match consumes a query and resolves answer addresses
        self.dns.pending.remove(&key);
        let addresses = self
            .dns
            .observations
            .get(observation_index)
            .map_or_else(Vec::new, |obs| match &obs.decoding {
                DnsDecoding::Decoded { message } => resolve_addresses(message),
                DnsDecoding::Unresolved { .. } => Vec::new(),
            });
        for (record, address) in addresses {
            let pending = self.dns.addresses.entry((key.scope, address)).or_default();
            // One address may have duplicate RRs, but it needs only one source record for this response
            if pending
                .last()
                .is_some_and(|previous| previous.response == packet)
            {
                continue;
            }
            pending.push(PendingAddress {
                query,
                response: packet,
                record,
                requester: key.client,
                same_seen: false,
                other_seen: false,
            });
        }
    }

    pub(in crate::forensics) fn dns_followup(
        &mut self,
        scope: ScopeKey,
        ip: IpPacket<'_>,
        packet: u64,
        can_reference: bool,
        status: &mut ResourceLimitStatus,
    ) -> bool {
        if status.is_reached(ResourceLimit::DnsMessages)
            || status.is_reached(ResourceLimit::ForensicRecords)
            || !scope.supports_binding_comparison()
        {
            return false;
        }
        let key = (scope, ip.destination);
        let mut retained = self.retained_records();
        let Some(pending) = self.dns.addresses.get_mut(&key) else {
            return false;
        };
        let mut changed = false;
        for answer in pending.iter_mut() {
            let same_client = ip.source == answer.requester;
            let seen = if same_client {
                &mut answer.same_seen
            } else {
                &mut answer.other_seen
            };
            if *seen || answer.response >= packet {
                continue;
            }
            if retained >= self.max_records {
                status.mark(ResourceLimit::ForensicRecords);
                break;
            }
            if !can_reference {
                status.mark(ResourceLimit::EvidenceReferences);
                break;
            }
            self.dns.uses.push(DnsAddressUse {
                query_packet: answer.query,
                response_packet: answer.response,
                packet,
                answer_record: answer.record,
                address: ip.destination,
                client_matches_requester: same_client,
            });
            retained += 1;
            *seen = true;
            changed = true;
        }
        // Completed first-use pairs need no further per-packet scanning
        pending.retain(|answer| !answer.same_seen || !answer.other_seen);
        if pending.is_empty() {
            self.dns.addresses.remove(&key);
        }
        changed
    }
}

fn build_query_key(
    scope: ScopeKey,
    ip: IpPacket<'_>,
    message: &DnsMessage,
) -> Option<(QueryKey, bool)> {
    // Reserved VID 4095, non-standard opcodes, and empty questions stay raw observations only
    if !scope.supports_binding_comparison() || message.opcode() != 0 || message.questions.is_empty()
    {
        return None;
    }
    let ports = ip.ports()?;
    let response = message.is_response();
    let (client, server, client_port, server_port) = if response {
        (ip.destination, ip.source, ports.1, ports.0)
    } else {
        (ip.source, ip.destination, ports.0, ports.1)
    };
    Some((
        QueryKey {
            scope,
            client,
            server,
            client_port,
            server_port,
            id: message.id,
            questions: message
                .questions
                .iter()
                .map(|question| (question.name.canonical(), question.qtype, question.qclass))
                .collect(),
        },
        response,
    ))
}

fn names_eq(left: &DnsName, right: &DnsName) -> bool {
    left.wire().eq_ignore_ascii_case(right.wire())
}

fn resolve_addresses(message: &DnsMessage) -> Vec<(usize, NetworkAddress)> {
    let [question] = message.questions.as_slice() else {
        return Vec::new();
    };
    if question.qclass != 1
        || !matches!(question.qtype, 1 | 28)
        || message.flags & 0x0200 != 0
        || message.response_code() != 0
    {
        return Vec::new();
    }
    let mut current: &DnsName = &question.name;
    let mut visited: Vec<&DnsName> = Vec::new();
    // Every CNAME hop must visit a new owner name, bounding the walk by the message records
    loop {
        let mut alias: Option<&DnsName> = None;
        let mut conflicting_alias = false;
        let mut found = Vec::new();
        let mut has_address = false;
        for (index, record) in message.records.iter().enumerate() {
            if record.section != DnsSection::Answer
                || record.class != 1
                || !names_eq(&record.name, current)
            {
                continue;
            }
            match &record.value {
                DnsValue::Name(target) if record.rr_type == 5 => match alias {
                    None => alias = Some(target),
                    Some(existing) if names_eq(existing, target) => {}
                    Some(_) => conflicting_alias = true,
                },
                DnsValue::Address(address) => {
                    has_address = true;
                    if record.rr_type == question.qtype {
                        found.push((index, *address));
                    }
                }
                _ => {}
            }
        }
        if conflicting_alias || (alias.is_some() && has_address) {
            return Vec::new();
        }
        let Some(target) = alias else {
            return found;
        };
        visited.push(current);
        if visited.iter().any(|seen| names_eq(seen, target)) {
            return Vec::new();
        }
        current = target;
    }
}
