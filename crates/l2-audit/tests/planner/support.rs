use l2_audit::{
    BridgeIdentity, CheckPlan, InterfaceObservation, PlanEntry, Policy, PortBinding,
    SegmentExpectations, StpObservation,
};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

pub type TestResult = Result<(), Box<dyn Error>>;

// Keep plan lookup failures at the test call site
#[track_caller]
pub fn entry<'a>(plan: &'a CheckPlan, check_id: &str) -> Result<&'a PlanEntry, Box<dyn Error>> {
    plan.entries
        .iter()
        .find(|entry| entry.check_id == check_id)
        .ok_or_else(|| format!("missing plan entry {check_id}").into())
}

// A small source with no protocol facts is enough for policy scope tests
pub const fn interface(index: u32) -> InterfaceObservation {
    InterfaceObservation {
        section: 0,
        index,
        frames: 1,
        macs: Vec::new(),
        vlans: Vec::new(),
        untagged_packet: Some(1),
        neighbors: Vec::new(),
        protocols: Vec::new(),
        identities: Vec::new(),
        stp_frames: 0,
        stp_packet: None,
        stp: Vec::new(),
        misconfigurations: Vec::new(),
    }
}

pub fn bridge() -> BridgeIdentity {
    BridgeIdentity {
        priority: 32_768,
        system_id_extension: 1,
        mac: "00:11:22:33:44:55".into(),
    }
}

pub fn v2_policy(
    segments: impl IntoIterator<Item = (&'static str, SegmentExpectations)>,
    ports: impl IntoIterator<Item = (u32, &'static str)>,
) -> Policy {
    Policy {
        schema_version: Some(2),
        segments: Some(
            segments
                .into_iter()
                .map(|(name, seg)| (name.into(), seg))
                .collect::<BTreeMap<_, _>>(),
        ),
        ports: Some(
            ports
                .into_iter()
                .map(|(index, segment)| PortBinding {
                    section: 0,
                    index,
                    segment: segment.into(),
                    role: "access".into(),
                })
                .collect(),
        ),
        ..Policy::default()
    }
}

// Policy fixtures describe only the guest/corporate relationship used here
pub fn segmentation_policy() -> Policy {
    let guest = SegmentExpectations {
        allowed_vlans: Some(BTreeSet::new()),
        isolation_from: BTreeSet::from(["corporate".into()]),
        ..SegmentExpectations::default()
    };
    v2_policy(
        [("corporate", guest.clone()), ("guest", guest)],
        [(0, "guest")],
    )
}

pub fn with_guest(mut f: impl FnMut(&mut SegmentExpectations)) -> Result<Policy, Box<dyn Error>> {
    let mut policy = segmentation_policy();
    let seg = policy
        .segments
        .as_mut()
        .and_then(|segments| segments.get_mut("guest"))
        .ok_or("missing guest segment")?;
    f(seg);
    Ok(policy)
}

pub fn root_interface(index: u32, root: BridgeIdentity, packet: u64) -> InterfaceObservation {
    let mut source = interface(index);
    source.stp_frames = 1;
    source.stp.push(StpObservation {
        root,
        version: "Rstp".into(),
        packet,
        frames: 1,
    });
    source
}
