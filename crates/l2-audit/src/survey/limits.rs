use crate::AuditError;

// References scale independently while embedded packet bytes stay small and predictable
const ABSOLUTE_MAX_EVIDENCE_REFS: usize = 262_144;
const ABSOLUTE_MAX_EMBEDDED_PACKETS: usize = 4_096;
const ABSOLUTE_MAX_EMBEDDED_BYTES: usize = 64 * 1024 * 1024;
const ABSOLUTE_MAX_MAC_FACTS: usize = 65_536;
const ABSOLUTE_MAX_VLAN_CONTEXTS: usize = 4_096;
const ABSOLUTE_MAX_NEIGHBORS: usize = 4_096;
const ABSOLUTE_MAX_PROTOCOL_IDENTITIES: usize = 65_536;
const ABSOLUTE_MAX_STP_TRANSITIONS: usize = 10_000;
const ABSOLUTE_MAX_FORENSIC_RECORDS: usize = 65_536;
const ABSOLUTE_MAX_DNS_MESSAGES: usize = 4_096;

/// Runtime retention limits constrained by absolute process ceilings
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SurveyLimits {
    pub(super) evidence_references: usize,
    pub(super) embedded_packets: usize,
    pub(super) embedded_bytes: usize,
    pub(super) mac_facts: usize,
    pub(super) vlan_contexts: usize,
    pub(super) neighbors: usize,
    pub(super) protocol_identities: usize,
    pub(super) stp_transitions: usize,
    pub(super) forensic_records: usize,
    pub(super) dns_messages: usize,
}

impl Default for SurveyLimits {
    fn default() -> Self {
        Self {
            evidence_references: 131_072,
            embedded_packets: 256,
            embedded_bytes: 4 * 1024 * 1024,
            mac_facts: ABSOLUTE_MAX_MAC_FACTS,
            vlan_contexts: ABSOLUTE_MAX_VLAN_CONTEXTS,
            neighbors: ABSOLUTE_MAX_NEIGHBORS,
            protocol_identities: 16_384,
            stp_transitions: ABSOLUTE_MAX_STP_TRANSITIONS,
            forensic_records: 16_384,
            dns_messages: 1_024,
        }
    }
}

macro_rules! limit_setter {
    ($(#[$meta:meta])* $method:ident, $field:ident, $max:ident, $msg:literal) => {
        $(#[$meta])*
        /// # Errors
        /// Rejects zero or a value above the absolute process ceiling
        pub const fn $method(mut self, limit: usize) -> Result<Self, AuditError> {
            if limit == 0 || limit > $max {
                return Err(AuditError::InvalidLimit($msg));
            }
            self.$field = limit;
            Ok(self)
        }
    };
}

impl SurveyLimits {
    limit_setter!(
        /// Bound retained DNS message layouts independently of lightweight relationships
        with_dns_messages,
        dns_messages,
        ABSOLUTE_MAX_DNS_MESSAGES,
        "DNS messages must be in 1..=4096"
    );
    limit_setter!(
        /// Set the shared ceiling for communication, ARP, change, and trailing-data records
        with_forensic_records,
        forensic_records,
        ABSOLUTE_MAX_FORENSIC_RECORDS,
        "forensic records must be in 1..=65536"
    );
    limit_setter!(
        /// Set the maximum number of distinct source-MAC facts
        with_mac_facts,
        mac_facts,
        ABSOLUTE_MAX_MAC_FACTS,
        "MAC facts must be in 1..=65536"
    );
    limit_setter!(
        /// Set the maximum number of distinct VLAN-stack contexts
        with_vlan_contexts,
        vlan_contexts,
        ABSOLUTE_MAX_VLAN_CONTEXTS,
        "VLAN contexts must be in 1..=4096"
    );
    limit_setter!(
        /// Set the maximum number of distinct LLDP neighbors
        with_neighbors,
        neighbors,
        ABSOLUTE_MAX_NEIGHBORS,
        "neighbors must be in 1..=4096"
    );
    limit_setter!(
        /// Set the maximum number of distinct protocol identity claims
        with_protocol_identities,
        protocol_identities,
        ABSOLUTE_MAX_PROTOCOL_IDENTITIES,
        "protocol identities must be in 1..=65536"
    );
    limit_setter!(
        /// Set the maximum number of retained STP root transitions
        with_stp_transitions,
        stp_transitions,
        ABSOLUTE_MAX_STP_TRANSITIONS,
        "STP transitions must be in 1..=10000"
    );
    limit_setter!(
        /// Set the maximum number of hashed evidence references
        with_evidence_references,
        evidence_references,
        ABSOLUTE_MAX_EVIDENCE_REFS,
        "evidence references must be in 1..=262144"
    );
    limit_setter!(
        /// Set the maximum number of embedded raw packets
        with_embedded_packets,
        embedded_packets,
        ABSOLUTE_MAX_EMBEDDED_PACKETS,
        "embedded packets must be in 1..=4096"
    );
    limit_setter!(
        /// Set the maximum total bytes retained in embedded raw packets
        with_embedded_bytes,
        embedded_bytes,
        ABSOLUTE_MAX_EMBEDDED_BYTES,
        "embedded bytes must be in 1..=67108864"
    );
}
