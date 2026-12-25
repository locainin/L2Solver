//! Typed operation intents, admission metadata, and scope validation

mod builders;
mod extended;
mod types;
mod validate;

#[cfg(test)]
#[path = "../../tests/intent/fixture.rs"]
mod test_fixture;

#[cfg(test)]
#[path = "../../tests/intent/dhcp.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/intent/ndp.rs"]
mod ndp_tests;

#[cfg(test)]
#[path = "../../tests/intent/dot1x.rs"]
mod dot1x_tests;

#[cfg(test)]
#[path = "../../tests/intent/canary.rs"]
mod canary_tests;

#[cfg(test)]
#[path = "../../tests/intent/dtp.rs"]
mod dtp_probe_tests;

#[cfg(test)]
#[path = "../../tests/intent/stp.rs"]
mod stp_probe_tests;

#[cfg(test)]
#[path = "../../tests/intent/cdp.rs"]
mod cdp_probe_tests;

#[cfg(test)]
#[path = "../../tests/intent/hsrp.rs"]
mod hsrp_probe_tests;

#[cfg(test)]
#[path = "../../tests/intent/dhcp_release.rs"]
mod dhcp_release_tests;

#[cfg(test)]
#[path = "../../tests/intent/dhcp_active.rs"]
mod dhcp_active_tests;

#[cfg(test)]
#[path = "../../tests/intent/mpls.rs"]
mod mpls_probe_tests;

#[cfg(test)]
#[path = "../../tests/intent/vtp.rs"]
mod vtp_probe_tests;

#[cfg(test)]
#[path = "../../tests/intent/extended/mod.rs"]
mod extended_tests;

pub use extended::{
    ExtendedIntentKind, VrrpFamily, decode_open as decode_extended_open, tags_for_capability,
};
pub use types::{
    ActiveAssessmentAcknowledgement, Intent, IntentKind, ListenKind, MembershipPlan, MplsScope,
};
