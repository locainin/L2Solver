//! Arguments for an explicitly scoped VLAN canary assessment

use std::net::Ipv4Addr;

use clap::{Args, Subcommand, ValueEnum};
use l2_active_linux::InterfaceSelector;
use l2_core::MacAddress;

use super::{
    SessionArgs,
    arguments::{interface_selector, ipv4_address, mac_address},
};

/// Supported bounded VLAN assessments
#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum VlanCommand {
    /// Compare an ARP canary across control and test interfaces
    Assess(Box<VlanAssessmentArgs>),
    /// Execute one through eight authenticated provider-QinQ matrix cells
    ProviderQinq(Box<ProviderQinQArgs>),
}

/// Expected provider-edge transformation for each authenticated matrix cell
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum QinQExpectedTransformation {
    /// Both outer and inner tags must arrive intact
    Intact,
    /// The outer tag must be removed while the inner tag remains
    OuterPopped,
    /// Both tags must be removed before the receiver
    AllPopped,
}

/// One parsed provider-QinQ tag profile
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QinQTagArgs {
    pub(crate) tpid: l2_active::dot1q::QinQTpid,
    pub(crate) vlan: u16,
    pub(crate) pcp: u8,
    pub(crate) dei: bool,
}

/// One parsed provider-QinQ matrix cell
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QinQCellArgs {
    pub(crate) outer: QinQTagArgs,
    pub(crate) inner: QinQTagArgs,
}

impl QinQCellArgs {
    pub(crate) fn stack(
        self,
    ) -> Result<l2_active::dot1q::QinQStack, l2_active::dot1q::QinQPlanError> {
        Ok(l2_active::dot1q::QinQStack::new(
            l2_active::dot1q::QinQTag::new(
                self.outer.tpid,
                self.outer.vlan,
                self.outer.pcp,
                self.outer.dei,
            )?,
            l2_active::dot1q::QinQTag::new(
                self.inner.tpid,
                self.inner.vlan,
                self.inner.pcp,
                self.inner.dei,
            )?,
        ))
    }
}

/// Two dedicated interfaces and a finite provider-QinQ matrix
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct ProviderQinQArgs {
    /// Physical interface that transmits each double-tagged authenticated canary
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub source_interface: InterfaceSelector,

    /// Physical interface that classifies each authenticated transformation
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub receive_interface: InterfaceSelector,

    /// Matrix cell as `OUTER_TPID:VID:PCP:DEI/INNER_TPID:VID:PCP:DEI`; repeat up to eight times
    #[arg(long = "cell", value_name = "TAG/TAG", required = true, value_parser = qinq_cell)]
    pub cells: Vec<QinQCellArgs>,

    /// Expected transformation applied independently to every matrix cell
    #[arg(long, value_enum, default_value = "intact")]
    pub expect: QinQExpectedTransformation,

    /// Acknowledge that double-tagged authenticated canaries will be transmitted
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub allow_provider_qinq: bool,

    /// Assert that both selected interfaces are dedicated to this assessment
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    pub dedicated_interfaces: bool,

    /// Shared helper selection and total finite budgets partitioned across matrix cells
    #[command(flatten)]
    pub session: SessionArgs,
}

/// Two explicit interfaces and an operator-supplied canary identity
#[derive(Clone, Debug, Eq, Args, PartialEq)]
pub struct VlanAssessmentArgs {
    /// Test interface on the segment being assessed
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub interface: InterfaceSelector,

    /// Control interface that can reach the same canary
    #[arg(long, value_name = "INTERFACE", value_parser = interface_selector)]
    pub control_interface: InterfaceSelector,

    /// One canary IPv4 address that is on-link for both interfaces
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub target: Ipv4Addr,

    /// Operator-supplied expected canary MAC address
    #[arg(long, value_name = "MAC", value_parser = mac_address)]
    pub expected_mac: MacAddress,

    /// Select an assigned test-interface source address when needed
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub source_ip: Option<Ipv4Addr>,

    /// Select an assigned control-interface source address when needed
    #[arg(long, value_name = "IPV4", value_parser = ipv4_address)]
    pub control_source_ip: Option<Ipv4Addr>,

    /// Include retained ARP reply frame bytes, which may contain sensitive padding
    #[arg(long)]
    pub include_raw: bool,

    /// One deadline and per-interface cumulative receive budgets for all three phases
    #[command(flatten)]
    pub session: SessionArgs,
}

fn qinq_cell(value: &str) -> Result<QinQCellArgs, String> {
    let (outer, inner) = value.split_once('/').ok_or_else(|| {
        "QinQ cell must contain exactly one '/' between outer and inner tags".to_owned()
    })?;
    if inner.contains('/') {
        return Err("QinQ cell must contain exactly one '/'".to_owned());
    }
    Ok(QinQCellArgs {
        outer: qinq_tag(outer)?,
        inner: qinq_tag(inner)?,
    })
}

fn qinq_tag(value: &str) -> Result<QinQTagArgs, String> {
    let parts = value.split(':').collect::<Vec<_>>();
    let [tpid, vlan, pcp, dei] = parts.as_slice() else {
        return Err("QinQ tag must be TPID:VID:PCP:DEI".to_owned());
    };
    let tpid = match tpid.to_ascii_lowercase().as_str() {
        "service" | "88a8" | "0x88a8" => l2_active::dot1q::QinQTpid::Service,
        "customer" | "8100" | "0x8100" => l2_active::dot1q::QinQTpid::Customer,
        _ => return Err("QinQ TPID must be service/88a8 or customer/8100".to_owned()),
    };
    let vlan = vlan
        .parse::<u16>()
        .map_err(|_| "QinQ VID must be a decimal integer".to_owned())?;
    let pcp = pcp
        .parse::<u8>()
        .map_err(|_| "QinQ PCP must be a decimal integer".to_owned())?;
    let dei = match dei.to_ascii_lowercase().as_str() {
        "0" | "false" => false,
        "1" | "true" => true,
        _ => return Err("QinQ DEI must be 0, 1, false, or true".to_owned()),
    };
    l2_active::dot1q::QinQTag::new(tpid, vlan, pcp, dei).map_err(|error| error.to_string())?;
    Ok(QinQTagArgs {
        tpid,
        vlan,
        pcp,
        dei,
    })
}
