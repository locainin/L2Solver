//! Policy coverage calculation for the observed capture scope

use super::input::PlannerInput;
use super::types::PolicyRequirement;
use crate::{
    AuditError, DEFAULT_SOURCE, Disposition, Policy, Protocol, SegmentExpectations, SourceLabelMap,
};

/// Policy fields explicitly covered by the observed source scope
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct PolicyCoverage {
    any: u16,
    all: u16,
    matched_source: bool,
    expected_stp_root_sources: usize,
    all_expected_stp_root_have_advertisements: bool,
    has_macsec_protocol_policy: bool,
}

impl PolicyCoverage {
    /// Gather policy coverage once before evaluating the check catalog
    pub(super) fn for_input(input: &PlannerInput, policy: &Policy) -> Self {
        let mut coverage = Self::default();
        if !input.capture_available() {
            return coverage;
        }
        if policy.uses_versioned_fields() {
            for source in input.sources() {
                if let Some(segment) = policy.versioned_segment_for(source.section, source.index) {
                    coverage.include_segment(segment, input.has_stp_root_advertisement(*source));
                }
            }
        } else if input.sources().contains(&DEFAULT_SOURCE) {
            coverage.include_legacy(policy, input.has_stp_root_advertisement(DEFAULT_SOURCE));
        }
        coverage
    }

    /// Gather policy coverage after resolving sources through stable labels
    pub(super) fn for_input_with_source_labels(
        input: &PlannerInput,
        policy: &Policy,
        labels: &SourceLabelMap,
    ) -> Result<Self, AuditError> {
        if !policy.uses_stable_fields() {
            return Ok(Self::for_input(input, policy));
        }
        let mut coverage = Self::default();
        if !input.capture_available() {
            return Ok(coverage);
        }
        for source in input.sources() {
            if let Some(segment) = policy.versioned_segment_for_source(*source, labels)? {
                coverage.include_segment(segment, input.has_stp_root_advertisement(*source));
            }
        }
        Ok(coverage)
    }

    /// Add every explicit field represented by one borrowed segment
    fn include_segment(&mut self, segment: &SegmentExpectations, has_stp_root: bool) {
        let mut fields = 0_u16;
        for (present, req) in [
            (
                segment.allowed_vlans.is_some(),
                PolicyRequirement::AllowedVlans,
            ),
            (
                segment.require_8021x == Some(true),
                PolicyRequirement::Dot1xRequired,
            ),
            (
                segment.lldp != Disposition::Unspecified,
                PolicyRequirement::LldpVisibility,
            ),
            (
                segment.priority_tagged != Disposition::Unspecified,
                PolicyRequirement::PriorityTaggedFrames,
            ),
            (
                segment.stp_endpoint != Disposition::Unspecified,
                PolicyRequirement::StpEndpointVisibility,
            ),
            (
                segment.untagged != Disposition::Unspecified,
                PolicyRequirement::UntaggedFrames,
            ),
            (
                segment.max_vlan_depth.is_some(),
                PolicyRequirement::MaximumVlanDepth,
            ),
            (
                segment.expected_stp_bridge.is_some(),
                PolicyRequirement::ExpectedStpRoot,
            ),
            (
                !segment.protocols.is_empty(),
                PolicyRequirement::ProtocolPolicy,
            ),
            (
                !segment.isolation_from.is_empty() || !segment.allow_to.is_empty(),
                PolicyRequirement::SegmentationPaths,
            ),
        ] {
            if present {
                fields |= req.mask();
            }
        }
        if segment.protocols.contains_key(&Protocol::Macsec)
            || segment.protocols.contains_key(&Protocol::Mka)
        {
            self.has_macsec_protocol_policy = true;
        }
        self.include_fields(fields, has_stp_root);
    }

    /// Add every explicit field represented by the legacy capture scope
    const fn include_legacy(&mut self, policy: &Policy, has_stp_root: bool) {
        let mut fields = 0_u16;
        if policy.allowed_vlans.is_some() {
            fields |= PolicyRequirement::AllowedVlans.mask();
        }
        if policy.allow_untagged.is_some() {
            fields |= PolicyRequirement::UntaggedFrames.mask();
        }
        if policy.allow_priority_tagged.is_some() {
            fields |= PolicyRequirement::PriorityTaggedFrames.mask();
        }
        if policy.max_vlan_depth.is_some() {
            fields |= PolicyRequirement::MaximumVlanDepth.mask();
        }
        if policy.expected_stp_bridge.is_some() || policy.expected_stp_root.is_some() {
            fields |= PolicyRequirement::ExpectedStpRoot.mask();
        }
        self.include_fields(fields, has_stp_root);
    }

    /// Merge one matched source while retaining partial and complete coverage
    const fn include_fields(&mut self, fields: u16, has_stp_root: bool) {
        self.any |= fields;
        if self.matched_source {
            self.all &= fields;
        } else {
            self.all = fields;
            self.matched_source = true;
        }
        // Only segments that assert an expected STP root require root-bearing BPDUs
        if fields & PolicyRequirement::ExpectedStpRoot.mask() != 0 {
            if self.expected_stp_root_sources == 0 {
                self.all_expected_stp_root_have_advertisements = has_stp_root;
            } else {
                self.all_expected_stp_root_have_advertisements &= has_stp_root;
            }
            self.expected_stp_root_sources += 1;
        }
    }

    /// Return whether any matched source supplies one policy requirement
    #[must_use]
    pub(super) const fn contains_any(self, requirement: PolicyRequirement) -> bool {
        self.any & requirement.mask() != 0
    }

    /// Return whether every matched source supplies one policy requirement
    #[must_use]
    pub(super) const fn contains_all(self, requirement: PolicyRequirement) -> bool {
        self.matched_source && self.all & requirement.mask() != 0
    }

    /// Return whether every source with an expected-STP-root policy supplied a root advertisement
    #[must_use]
    pub(super) const fn all_expected_stp_root_have_advertisements(self) -> bool {
        self.expected_stp_root_sources > 0 && self.all_expected_stp_root_have_advertisements
    }

    /// Return whether more than one source asserts an expected-STP-root policy
    #[must_use]
    pub(super) const fn has_multiple_expected_stp_root_sources(self) -> bool {
        self.expected_stp_root_sources > 1
    }

    /// Return whether any matched segment explicitly configures `MACsec` or MKA policy
    #[must_use]
    pub(super) const fn has_macsec_protocol_policy(self) -> bool {
        self.has_macsec_protocol_policy
    }
}
