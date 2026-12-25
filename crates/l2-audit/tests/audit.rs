//! Consolidated integration test suite for `l2-audit`

use l2_audit::InterfaceObservation;

#[path = "../../../tests/fixtures/captures.rs"]
pub mod captures;

#[must_use]
pub const fn blank_interface(section: u32, index: u32) -> InterfaceObservation {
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

mod audit {
    mod assessment;
    mod capture_collection;
    mod discovery;
    mod evidence_scaling;
    mod exposures;
    mod forensics;
    mod identities;
    mod inventory_limits;
    mod link_type;
    mod misconfigurations;
    mod network_model;
    mod network_model_guards;
    mod planner;
    mod policy_guards;
    mod policy_v2;
    mod policy_v3;
    mod regressions;
    mod role;
    mod survey;
    mod survey_guards;
    mod vlan_vid;
}
