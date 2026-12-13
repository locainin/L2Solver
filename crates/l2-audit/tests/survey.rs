#[path = "../../../tests/fixtures/captures.rs"]
pub mod captures;

#[path = "../../../tests/fixtures/cdp.rs"]
mod cdp_fixture;

#[path = "../../../tests/fixtures/lldp_limit.rs"]
mod lldp_limit;

#[path = "survey/cdp.rs"]
mod cdp;
#[path = "survey/common.rs"]
mod common;
#[path = "survey/errors.rs"]
mod errors;
#[path = "survey/evidence.rs"]
mod evidence;
#[path = "survey/lldp.rs"]
mod lldp;
#[path = "survey/malformed.rs"]
mod malformed;
#[path = "survey/policy.rs"]
mod policy;
#[path = "survey/profile.rs"]
mod profile;
#[path = "survey/quality.rs"]
mod quality;
#[path = "survey/stp.rs"]
mod stp;
#[path = "survey/vlan.rs"]
mod vlan;
