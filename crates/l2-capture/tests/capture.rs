// Consolidated integration test binary for l2-capture
use l2_capture::InterfaceId;

const DEFAULT_INTERFACE: InterfaceId = InterfaceId {
    section: 0,
    index: 0,
};

#[path = "capture/error.rs"]
mod error;
#[path = "capture/evidence_reference.rs"]
mod evidence_reference;
#[path = "capture/link_type.rs"]
mod link_type;
#[path = "capture/metadata.rs"]
mod metadata;
#[path = "capture/source_identity.rs"]
mod source_identity;
#[path = "capture/types.rs"]
mod types;
