#[path = "cli/arguments.rs"]
mod arguments;

#[cfg(target_os = "linux")]
fn json_value<'a>(
    value: &'a serde_json::Value,
    pointer: &str,
) -> Result<&'a serde_json::Value, Box<dyn std::error::Error>> {
    value
        .pointer(pointer)
        .ok_or_else(|| format!("missing JSON value at {pointer}").into())
}

#[cfg(target_os = "linux")]
fn json_str<'a>(
    value: &'a serde_json::Value,
    pointer: &str,
) -> Result<&'a str, Box<dyn std::error::Error>> {
    json_value(value, pointer)?
        .as_str()
        .ok_or_else(|| format!("JSON value at {pointer} is not a string").into())
}

#[cfg(target_os = "linux")]
fn json_u64(value: &serde_json::Value, pointer: &str) -> Result<u64, Box<dyn std::error::Error>> {
    json_value(value, pointer)?
        .as_u64()
        .ok_or_else(|| format!("JSON value at {pointer} is not an unsigned integer").into())
}

#[cfg(target_os = "linux")]
fn json_bool(value: &serde_json::Value, pointer: &str) -> Result<bool, Box<dyn std::error::Error>> {
    json_value(value, pointer)?
        .as_bool()
        .ok_or_else(|| format!("JSON value at {pointer} is not a Boolean").into())
}

#[cfg(target_os = "linux")]
fn json_array<'a>(
    value: &'a serde_json::Value,
    pointer: &str,
) -> Result<&'a [serde_json::Value], Box<dyn std::error::Error>> {
    json_value(value, pointer)?
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| format!("JSON value at {pointer} is not an array").into())
}
#[path = "cli/cancellation.rs"]
mod cancellation;
#[path = "cli/capabilities.rs"]
mod capabilities;
#[path = "cli/coverage.rs"]
mod coverage;
#[path = "cli/dhcp.rs"]
mod dhcp;
#[cfg(target_os = "linux")]
#[path = "cli/discovery_extended.rs"]
mod discovery_extended;
#[path = "cli/dot1x.rs"]
mod dot1x;
#[path = "cli/errors.rs"]
mod errors;
#[cfg(target_os = "linux")]
#[path = "first_hop/namespace_cli.rs"]
mod first_hop;
#[cfg(target_os = "linux")]
#[path = "cli/first_hop_extended.rs"]
mod first_hop_extended;
#[cfg(target_os = "linux")]
#[path = "cli/helper_artifact.rs"]
mod helper_artifact;
#[path = "cli/helper_timeout.rs"]
mod helper_timeout;
#[cfg(target_os = "linux")]
#[path = "cli/link_control.rs"]
mod link_control;
#[path = "cli/listen.rs"]
mod listen;
#[cfg(target_os = "linux")]
#[path = "cli/mpls.rs"]
mod mpls;
#[cfg(target_os = "linux")]
#[path = "cli/namespace.rs"]
mod namespace;
#[cfg(target_os = "linux")]
#[path = "vlan_assessment/namespace.rs"]
mod namespace_tests;
#[path = "cli/ndp.rs"]
mod ndp;
#[path = "cli/new_commands.rs"]
mod new_commands;
#[path = "cli/new_commands_validation.rs"]
mod new_commands_validation;
#[path = "cli/output.rs"]
mod output;
#[cfg(target_os = "linux")]
#[path = "cli/pppoe.rs"]
mod pppoe;
#[cfg(target_os = "linux")]
#[path = "cli/state_assessments.rs"]
mod state_assessments;
#[cfg(target_os = "linux")]
#[path = "cli/stp_extended.rs"]
mod stp_extended;
#[cfg(target_os = "linux")]
#[path = "switching/namespace_cli.rs"]
mod switching;
#[cfg(target_os = "linux")]
#[path = "cli/vlan.rs"]
mod vlan;
#[path = "cli/vlan_assessment_args.rs"]
mod vlan_assessment_args;
