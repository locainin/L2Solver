//! `DHCPv6` Advertise observations and server allowlist comparison

use std::{net::Ipv6Addr, sync::Arc};

use l2_capture::CapturedFrame;
use l2_core::MacAddress;

use crate::RunSummary;

/// Decoded fields of one RFC 8415 `DHCPv6` Advertise response
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Dhcpv6Advertise {
    pub server_mac: MacAddress,
    pub server_ip: Ipv6Addr,
    pub server_duid: Vec<u8>,
    pub preference: Option<u8>,
    pub dns_servers: Vec<Ipv6Addr>,
    pub status_code: Option<u16>,
}

/// One retained `DHCPv6` Advertise with its raw captured frame
#[derive(Clone, Debug)]
pub struct Dhcpv6Observation {
    pub(super) advertise: Dhcpv6Advertise,
    pub(super) frame: CapturedFrame,
}

impl Dhcpv6Observation {
    /// Return the decoded `DHCPv6` Advertise fields
    #[must_use]
    pub const fn advertise(&self) -> &Dhcpv6Advertise {
        &self.advertise
    }

    /// Return the exact captured Ethernet frame
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }
}

/// Outcome of comparing responding `DHCPv6` servers with an optional allowlist
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dhcpv6Status {
    NoOffer,
    Observed,
    MatchedExpected,
    UnexpectedServer,
}

/// Bounded result of one `DHCPv6` Solicit probe
#[derive(Debug)]
pub struct Dhcpv6Report {
    pub(super) expected: Option<Arc<[MacAddress]>>,
    pub(super) observations: Vec<Dhcpv6Observation>,
    pub(super) unmatched_packets: u32,
    pub(super) summary: RunSummary,
}

impl Dhcpv6Report {
    /// Classify observed `DHCPv6` servers against the operator allowlist if supplied
    #[must_use]
    pub fn status(&self) -> Dhcpv6Status {
        if self.observations.is_empty() {
            return Dhcpv6Status::NoOffer;
        }
        let Some(allowed) = &self.expected else {
            return Dhcpv6Status::Observed;
        };
        if self
            .observations
            .iter()
            .all(|obs| allowed.contains(&obs.advertise.server_mac))
        {
            Dhcpv6Status::MatchedExpected
        } else {
            Dhcpv6Status::UnexpectedServer
        }
    }

    /// Return all retained distinct `DHCPv6` Advertise observations
    #[must_use]
    pub fn observations(&self) -> &[Dhcpv6Observation] {
        &self.observations
    }

    /// Return frames admitted by the socket filter that did not validate as matching Advertises
    #[must_use]
    pub const fn unmatched_packets(&self) -> u32 {
        self.unmatched_packets
    }

    /// Return transport and budget accounting for this probe
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }
}
