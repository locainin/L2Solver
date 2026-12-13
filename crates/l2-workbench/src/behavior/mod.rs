//! Bounded behavior summaries from captured and imported evidence

mod analyze;
mod events;
mod model;
mod network;
mod smb2;
mod visitor;

pub use analyze::analyze_case;
pub use events::{
    EndpointClock, EndpointEvent, EndpointEventError, EndpointEventKind, EndpointEventReport,
    FileIdentity, MAX_ENDPOINT_EVENT_BYTES, MAX_ENDPOINT_EVENTS, ProcessIdentity,
    SourceEventReference, TimestampComparison, parse_endpoint_events,
};
pub use model::{BehaviorConfig, BehaviorFinding, BehaviorKind, BehaviorReport};
pub use visitor::visit_case;
