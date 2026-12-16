//! Bounded, typed IEEE 802.1Q assessment primitives

mod qinq;
mod tagged_arp;

pub use qinq::{
    PROVIDER_QINQ_MAX_CELLS, ProviderQinQMatrix, ProviderQinQMonitor, ProviderQinQObservation,
    ProviderQinQProbe, ProviderQinQReport, QinQPlanError, QinQStack, QinQTag, QinQTpid,
    QinQTransformation,
};
pub use tagged_arp::{TAGGED_ARP_INTERVAL, TaggedArpAssessment, TaggedArpPlanError};
