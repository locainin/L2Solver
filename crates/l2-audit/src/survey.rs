//! A terminal survey cannot export partially updated inventory after a limit error

mod limits;
mod summary;

pub use summary::SurveySummary;

pub use limits::SurveyLimits;

use crate::{
    AssessmentProfile, AssessmentResult, AuditError, EvidenceLocator, EvidenceRef, ForensicReport,
    InterfaceObservation, LinuxInterfaceEvidence, PacketEvidence, PlannerInput, Policy, Quality,
    Report, ResourceLimit, ResourceLimitStatus, SourceLabelMap,
    assessment::{
        assess_validated_with_source_labels_and_forensics, assess_with_input_and_forensics,
    },
    exposures::MdnsNameMap,
    forensics::{ForensicCounts, ForensicTracker},
    inventory,
};
use l2_capture::{CaptureLocator, CaptureTimestamp, CapturedFrame};
use l2_codecs::{StpError, Validity};
use l2_core::FrameField;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const MAX_INTERFACES: usize = 64;
const MAX_MDNS_NAMES_PER_INTERFACE: usize = 8;

/// A summary collection can only be finished as a summary, never as a full evidence report
pub struct Survey<const SUMMARY_ONLY: bool = false> {
    interfaces: BTreeMap<(u32, u32), InterfaceObservation>,
    mdns_names: MdnsNameMap,
    evidence_refs: Vec<EvidenceRef>,
    evidence: Vec<PacketEvidence>,
    remaining_references: usize,
    remaining_packets: usize,
    remaining_bytes: usize,
    resource_limits: ResourceLimitStatus,
    quality: Quality,
    inventory: inventory::InventoryTracker,
    forensics: ForensicTracker,
    terminated: bool,
}

impl Default for Survey {
    fn default() -> Self {
        Self::new()
    }
}

impl Survey {
    /// Construct an empty passive collection
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(SurveyLimits::default())
    }

    /// Construct a passive collection with runtime retention limits
    #[must_use]
    pub fn with_limits(limits: SurveyLimits) -> Self {
        Self::start(limits)
    }

    /// Account for evidence limits without storing packet bytes or references
    #[must_use]
    pub fn summary_with_limits(limits: SurveyLimits) -> Survey<true> {
        Survey::start(limits)
    }

    /// Evaluate explicit policy over the collected observations
    /// # Errors
    /// Rejects invalid policy or a collection that failed earlier
    pub fn finish(self, policy: &Policy) -> Result<Report, AuditError> {
        self.finish_with_profile(policy, AssessmentProfile::Opportunistic)
    }

    /// Evaluate explicit policy using the selected active-check planning profile
    /// # Errors
    /// Rejects invalid policy or a collection that failed earlier
    pub fn finish_with_profile(
        self,
        policy: &Policy,
        profile: AssessmentProfile,
    ) -> Result<Report, AuditError> {
        self.finish_with_profile_and_optional_source_labels(policy, profile, None)
    }

    /// Evaluate policy using checked runtime labels for capture interfaces
    ///
    /// # Errors
    /// Rejects an invalid policy, an incomplete source mapping, or a collection
    /// that failed earlier
    pub fn finish_with_profile_and_source_labels(
        self,
        policy: &Policy,
        profile: AssessmentProfile,
        labels: &SourceLabelMap,
    ) -> Result<Report, AuditError> {
        self.finish_with_profile_and_optional_source_labels(policy, profile, Some(labels))
    }

    fn finish_with_profile_and_optional_source_labels(
        self,
        policy: &Policy,
        profile: AssessmentProfile,
        labels: Option<&SourceLabelMap>,
    ) -> Result<Report, AuditError> {
        let evaluated = self.evaluate(policy, profile, labels)?;
        let assessment = evaluated.assessment;
        let forensics = evaluated
            .forensics_report
            .unwrap_or_else(|| ForensicTracker::new(0, 0).finish());
        Ok(Report {
            schema_version: 8,
            tool_version: env!("CARGO_PKG_VERSION").into(),
            assessment_profile: profile,
            policy: policy.clone(),
            interfaces: evaluated.interfaces,
            network_model: assessment.network_model,
            forensics,
            port_roles: assessment.port_roles,
            exposures: assessment.exposures,
            findings: assessment.findings,
            coverage: assessment.coverage,
            coverage_summary: assessment.coverage_summary,
            plan: assessment.plan,
            quality: evaluated.quality,
            resource_limits: evaluated.resource_limits,
            evidence_refs: evaluated.evidence_refs,
            evidence: evaluated.evidence,
        })
    }
}

// Both report forms use the same policy evaluation and collection status
struct Evaluated {
    assessment: AssessmentResult,
    interfaces: Vec<InterfaceObservation>,
    quality: Quality,
    resource_limits: ResourceLimitStatus,
    forensics_counts: ForensicCounts,
    forensics_report: Option<ForensicReport>,
    evidence_refs: Vec<EvidenceRef>,
    evidence: Vec<PacketEvidence>,
}

impl<const SUMMARY_ONLY: bool> Survey<SUMMARY_ONLY> {
    fn start(limits: SurveyLimits) -> Self {
        Self {
            interfaces: BTreeMap::new(),
            mdns_names: BTreeMap::new(),
            evidence_refs: Vec::new(),
            evidence: Vec::new(),
            remaining_references: limits.evidence_references,
            remaining_packets: limits.embedded_packets,
            remaining_bytes: limits.embedded_bytes,
            resource_limits: ResourceLimitStatus::default(),
            quality: Quality::default(),
            inventory: inventory::InventoryTracker::new(
                limits.mac_facts,
                limits.vlan_contexts,
                limits.neighbors,
                limits.protocol_identities,
                limits.stp_transitions,
            ),
            terminated: false,
            forensics: ForensicTracker::new(limits.forensic_records, limits.dns_messages),
        }
    }

    /// Observe one captured frame without granting any transmit authority
    /// # Errors
    /// Returns a resource limit or prior terminal error
    pub fn observe(&mut self, packet: &CapturedFrame) -> Result<(), AuditError> {
        if self.terminated {
            return Err(AuditError::Terminated);
        }
        let result = self.collect(packet);
        if result.is_err() {
            self.terminated = true;
        }
        result
    }

    /// Record source loss or an incomplete live sampling deadline
    /// # Errors
    /// Returns an error if loss accounting overflows or collection already failed
    pub const fn record_quality(
        &mut self,
        dropped: u64,
        incomplete: bool,
    ) -> Result<(), AuditError> {
        if self.terminated {
            return Err(AuditError::Terminated);
        }
        let Some(total) = self.quality.dropped.checked_add(dropped) else {
            self.terminated = true;
            return Err(AuditError::Limit("drop counter"));
        };
        self.quality.dropped = total;
        self.quality.incomplete |= incomplete;
        Ok(())
    }

    /// Retain where acquisition conditions came from
    ///
    /// # Errors
    /// Returns an error when collection already failed
    pub const fn record_acquisition_authority(
        &mut self,
        authority: l2_capture::CollectionAuthority,
    ) -> Result<(), AuditError> {
        if self.terminated {
            return Err(AuditError::Terminated);
        }
        self.quality.acquisition_authority = authority;
        Ok(())
    }

    fn evaluate(
        mut self,
        policy: &Policy,
        profile: AssessmentProfile,
        labels: Option<&SourceLabelMap>,
    ) -> Result<Evaluated, AuditError> {
        if self.terminated {
            return Err(AuditError::Terminated);
        }
        // The lookup tables have no role in assessment or report assembly
        drop(self.inventory);
        let mut interfaces: Vec<_> = self.interfaces.into_values().collect();
        inventory::sort_interfaces(&mut interfaces);
        let planner_input = PlannerInput::from_interfaces(&interfaces).with_profile(profile);
        let source_ids: Vec<_> = interfaces
            .iter()
            .map(|interface| l2_capture::InterfaceId {
                section: interface.section,
                index: interface.index,
            })
            .collect();
        let forensics_counts = self.forensics.counters();
        let forensics_report = (!SUMMARY_ONLY).then(|| self.forensics.finish());
        let mdns_names = (!SUMMARY_ONLY).then_some(&self.mdns_names);
        let assessment = if let Some(labels) = labels {
            policy.validate_source_mapping(labels, &source_ids)?;
            assess_validated_with_source_labels_and_forensics(
                &interfaces,
                policy,
                &self.quality,
                &planner_input,
                labels,
                forensics_report.as_ref(),
                mdns_names,
            )?
        } else {
            assess_with_input_and_forensics(
                &interfaces,
                policy,
                &self.quality,
                &planner_input,
                forensics_report.as_ref(),
                mdns_names,
            )?
        };
        // Collection and assessment share one set of completion limits
        for resource in assessment.resource_limits.reached() {
            self.resource_limits.mark(*resource);
        }
        Ok(Evaluated {
            assessment,
            interfaces,
            quality: self.quality,
            resource_limits: self.resource_limits,
            forensics_counts,
            forensics_report,
            evidence_refs: self.evidence_refs,
            evidence: self.evidence,
        })
    }

    fn collect(&mut self, packet: &CapturedFrame) -> Result<(), AuditError> {
        let sequence = self
            .quality
            .frames
            .checked_add(1)
            .ok_or(AuditError::Limit("frame count"))?;
        self.quality.frames = sequence;
        let id = packet.metadata().interface();
        let key = (id.section, id.index);
        if self.interfaces.len() == MAX_INTERFACES && !self.interfaces.contains_key(&key) {
            return Err(AuditError::Limit("interface count"));
        }
        let interface = self
            .interfaces
            .entry(key)
            .or_insert_with(|| empty_interface(id.section, id.index));
        interface.frames += 1;
        let truncated = packet.is_truncated();
        if truncated {
            self.quality.truncated += 1;
        }
        if !packet.metadata().link_type().is_ethernet() {
            self.quality.unsupported_link_types += 1;
            return Ok(());
        }
        if truncated {
            return Ok(());
        }
        let Ok(frame) = l2_core::decode(packet.bytes()) else {
            self.quality.malformed += 1;
            return Ok(());
        };

        let mut changed = collect_decoded(
            interface,
            &frame,
            sequence,
            &mut self.quality,
            &mut self.inventory,
            &mut self.resource_limits,
            packet.metadata(),
        );
        if !SUMMARY_ONLY {
            changed |= collect_mdns_names(&mut self.mdns_names, key, &frame, sequence);
        }
        changed |= self.forensics.observe(
            packet,
            &frame,
            sequence,
            self.remaining_references != 0,
            &mut self.resource_limits,
        );
        if changed {
            self.record_evidence(sequence, packet);
        }
        Ok(())
    }

    fn record_evidence(&mut self, sequence: u64, packet: &CapturedFrame) {
        if self.remaining_references != 0 {
            self.remaining_references -= 1;
            if !SUMMARY_ONLY {
                self.evidence_refs.push(evidence_ref(sequence, packet));
            }
        } else {
            self.resource_limits.mark(ResourceLimit::EvidenceReferences);
        }
        // A packet that exceeds the byte budget leaves its slot available for a smaller one
        if self.remaining_packets == 0 {
            self.resource_limits.mark(ResourceLimit::EmbeddedPackets);
        } else if packet.captured_len() > self.remaining_bytes {
            self.resource_limits.mark(ResourceLimit::EmbeddedBytes);
        } else {
            self.remaining_bytes -= packet.captured_len();
            self.remaining_packets -= 1;
            if !SUMMARY_ONLY {
                self.evidence.push(PacketEvidence {
                    sequence,
                    raw_bytes: packet.bytes().to_vec(),
                });
            }
        }
    }
}

const fn empty_interface(section: u32, index: u32) -> InterfaceObservation {
    InterfaceObservation {
        section,
        index,
        frames: 0,
        macs: Vec::new(),
        vlans: Vec::new(),
        untagged_packet: None,
        neighbors: Vec::new(),
        protocols: Vec::new(),
        identities: Vec::new(),
        stp_frames: 0,
        stp_packet: None,
        stp: Vec::new(),
        misconfigurations: Vec::new(),
    }
}

fn collect_decoded(
    interface: &mut InterfaceObservation,
    frame: &l2_core::EthernetFrame<'_>,
    sequence: u64,
    quality: &mut Quality,
    tracker: &mut inventory::InventoryTracker,
    limits: &mut ResourceLimitStatus,
    metadata: &l2_capture::CaptureMetadata,
) -> bool {
    // Lower-layer facts remain valid when a protocol payload is malformed
    let mut changed = inventory::ethernet(interface, frame, sequence, tracker, limits);
    let discovery = l2_discovery::discover(frame);
    let fingerprint = discovery.as_ref().map(|item| item.fingerprint);
    if let Some(discovery) = discovery {
        changed |= inventory::protocol(interface, discovery.fingerprint, sequence);
        if let Some(identity) = discovery.identity {
            changed |= inventory::protocol_identity(
                interface,
                discovery.fingerprint.protocol,
                identity,
                (&frame.vlan_tags, metadata.vlan()),
                sequence,
                tracker,
                limits,
            );
        }
        match discovery.fingerprint.status {
            l2_discovery::FingerprintStatus::Observed => {}
            l2_discovery::FingerprintStatus::Malformed => quality.invalid += 1,
            l2_discovery::FingerprintStatus::Truncated => quality.malformed += 1,
            l2_discovery::FingerprintStatus::Unsupported => {
                quality.unsupported_fingerprints += 1;
            }
        }
    }
    // Decode STP once so both inventory and misconfiguration checks reuse it
    let decoded_stp = decode_stp_candidate(frame, quality, &mut changed);
    changed |= crate::misconfigurations::collect(
        interface,
        frame,
        fingerprint,
        decoded_stp.as_ref(),
        sequence,
        limits,
    );
    changed |= collect_lldp(interface, frame, sequence, quality, tracker, limits);
    if let Some(stp) = decoded_stp {
        changed |= inventory::stp(
            interface,
            &stp,
            sequence,
            frame.vlan_tags.is_empty(),
            tracker,
            limits,
        );
    }
    changed
}

fn decode_stp_candidate<'a>(
    frame: &l2_core::EthernetFrame<'a>,
    quality: &mut Quality,
    changed: &mut bool,
) -> Option<l2_codecs::StpFrame<'a>> {
    if !matches!(frame.field, FrameField::Length(_))
        || !frame.payload.starts_with(&[0x42, 0x42, 0x03])
    {
        return None;
    }
    match l2_codecs::decode_stp(frame.payload) {
        Ok(stp) => Some(stp),
        Err(
            StpError::UnsupportedVersion { .. }
            | StpError::UnsupportedType { .. }
            | StpError::UnsupportedExtension { .. },
        ) => {
            quality.unsupported_stp += 1;
            *changed |= quality.unsupported_stp == 1;
            None
        }
        Err(_) => {
            quality.malformed += 1;
            None
        }
    }
}

fn collect_lldp(
    interface: &mut InterfaceObservation,
    frame: &l2_core::EthernetFrame<'_>,
    sequence: u64,
    quality: &mut Quality,
    tracker: &mut inventory::InventoryTracker,
    limits: &mut ResourceLimitStatus,
) -> bool {
    if frame.field != FrameField::EtherType(0x88cc) {
        return false;
    }
    match l2_codecs::decode_lldp(frame.payload) {
        Ok(lldp) if lldp.validity == Validity::Valid => {
            inventory::lldp(interface, &lldp, sequence, tracker, limits)
        }
        Ok(_) => {
            quality.invalid += 1;
            false
        }
        Err(l2_codecs::DecodeError::TooManyTlvs { .. }) => {
            // Reaching the parser budget leaves the remaining TLV unexamined
            quality.incomplete = true;
            let first = !limits.is_reached(ResourceLimit::LldpTlvs);
            limits.mark(ResourceLimit::LldpTlvs);
            first
        }
        Err(_) => {
            quality.malformed += 1;
            false
        }
    }
}

fn evidence_ref(sequence: u64, packet: &CapturedFrame) -> EvidenceRef {
    let metadata = packet.metadata();
    let timestamp = metadata.timestamp();
    let units = timestamp.map(|time| {
        let resolution = time.resolution();
        (resolution.radix(), resolution.exponent())
    });
    EvidenceRef {
        sequence,
        section: metadata.interface().section,
        interface: metadata.interface().index,
        captured_len: packet.captured_len(),
        original_len: metadata.original_len(),
        sha256: sha256(packet.bytes()),
        locator: match metadata.locator() {
            Some(CaptureLocator::ClassicPcap {
                record_offset,
                data_offset,
            }) => EvidenceLocator::ClassicPcap {
                record_offset,
                data_offset,
            },
            Some(CaptureLocator::PcapNg {
                block_offset,
                data_offset,
                block_type,
            }) => EvidenceLocator::PcapNg {
                block_offset,
                data_offset,
                block_type,
            },
            None => EvidenceLocator::Unavailable,
        },
        timestamp_ticks: timestamp.map(CaptureTimestamp::ticks),
        timestamp_radix: units.map(|(radix, _)| radix),
        timestamp_exponent: units.map(|(_, exponent)| exponent),
        timestamp_offset_seconds: timestamp.map(CaptureTimestamp::offset_seconds),
        timestamp_source: timestamp.map(|time| format!("{:?}", time.source())),
        direction: format!("{:?}", metadata.direction()),
        fcs: format!("{:?}", metadata.fcs()),
        vlan_aux: metadata.vlan().map(|vlan| (vlan.tpid, vlan.tci)),
        linux_interface: metadata
            .linux_interface()
            .map(|identity| LinuxInterfaceEvidence {
                namespace_device: identity.namespace_device(),
                namespace_inode: identity.namespace_inode(),
                interface_device: identity.interface_device(),
                interface_inode: identity.interface_inode(),
                ifindex: identity.ifindex(),
            }),
    }
}

fn collect_mdns_names(
    mdns_names: &mut MdnsNameMap,
    key: (u32, u32),
    frame: &l2_core::EthernetFrame<'_>,
    sequence: u64,
) -> bool {
    let Some(ip) = l2_discovery::ip_packet(frame) else {
        return false;
    };
    let Some(l2_discovery::dns::DnsDecoding::Decoded { message }) =
        l2_discovery::dns::mdns_udp_message(ip)
    else {
        return false;
    };
    let bucket = mdns_names.entry(key).or_default();
    if bucket.len() >= MAX_MDNS_NAMES_PER_INTERFACE {
        return false;
    }
    let mut added = false;
    let mut insert = |name: &l2_discovery::dns::DnsName| -> bool {
        let canonical = name.canonical();
        if bucket.contains_key(&canonical) {
            return true;
        }
        if bucket.len() >= MAX_MDNS_NAMES_PER_INTERFACE {
            return false;
        }
        bucket.insert(canonical, (name.to_string(), sequence));
        added = true;
        true
    };
    for record in &message.records {
        let keep_going = match &record.value {
            l2_discovery::dns::DnsValue::Name(target) => insert(target),
            l2_discovery::dns::DnsValue::Address(_) => insert(&record.name),
            l2_discovery::dns::DnsValue::Opaque => true,
        };
        if !keep_going {
            return added;
        }
    }
    for question in &message.questions {
        if !insert(&question.name) {
            return added;
        }
    }
    added
}

fn sha256(bytes: &[u8]) -> String {
    l2_core::hex::encode_hex(&Sha256::digest(bytes))
}
