//! Router Advertisement observations and allowlist comparison

use std::{net::Ipv6Addr, sync::Arc};

use l2_capture::CapturedFrame;
use l2_core::MacAddress;

use crate::RunSummary;

/// RFC 4191 default router preference bits
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouterPreference {
    High,
    Medium,
    Low,
    Reserved,
}

impl RouterPreference {
    /// Return the stable text label for reporting
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Reserved => "reserved",
        }
    }
}

/// One Prefix Information Option carried inside an IPv6 Router Advertisement
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdvertisedPrefix {
    pub prefix: Ipv6Addr,
    pub prefix_len: u8,
    pub on_link: bool,
    pub autonomous: bool,
    pub valid_lifetime_secs: u32,
    pub preferred_lifetime_secs: u32,
}

/// Decoded fields of one RFC 4861 Router Advertisement
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouterAdvertisement {
    pub ethernet_mac: MacAddress,
    pub source_ip: Ipv6Addr,
    pub cur_hop_limit: u8,
    pub managed: bool,
    pub other: bool,
    pub preference: RouterPreference,
    pub router_lifetime_secs: u16,
    pub source_lladdr: Option<MacAddress>,
    pub prefixes: Vec<AdvertisedPrefix>,
    pub rdnss: Vec<Ipv6Addr>,
}

impl RouterAdvertisement {
    /// Whether the Source Link-Layer Address option disagrees with the Ethernet source MAC
    #[must_use]
    pub fn has_lladdr_mismatch(&self) -> bool {
        self.source_lladdr
            .is_some_and(|lladdr| lladdr != self.ethernet_mac)
    }
}

/// One retained Router Advertisement with its raw captured frame
#[derive(Clone, Debug)]
pub struct RouterObservation {
    pub(super) advertisement: RouterAdvertisement,
    pub(super) frame: CapturedFrame,
}

impl RouterObservation {
    /// Return the decoded Router Advertisement fields
    #[must_use]
    pub const fn advertisement(&self) -> &RouterAdvertisement {
        &self.advertisement
    }

    /// Return the exact captured Ethernet frame
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        &self.frame
    }
}

/// Outcome of comparing observed IPv6 routers with an optional allowlist
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouterStatus {
    NoReply,
    Observed,
    MatchedExpected,
    UnexpectedRouter,
}

/// Bounded result of one IPv6 Router Solicitation probe
#[derive(Debug)]
pub struct RouterReport {
    pub(super) expected: Option<Arc<[MacAddress]>>,
    pub(super) observations: Vec<RouterObservation>,
    pub(super) unmatched_packets: u32,
    pub(super) summary: RunSummary,
}

impl RouterReport {
    /// Classify observed routers against the operator allowlist if supplied
    #[must_use]
    pub fn status(&self) -> RouterStatus {
        if self.observations.is_empty() {
            return RouterStatus::NoReply;
        }
        let Some(allowed) = &self.expected else {
            return RouterStatus::Observed;
        };
        if self
            .observations
            .iter()
            .all(|obs| allowed.contains(&obs.advertisement.ethernet_mac))
        {
            RouterStatus::MatchedExpected
        } else {
            RouterStatus::UnexpectedRouter
        }
    }

    /// Return whether any responding router was outside the allowlist or mismatched its SLLAO
    #[must_use]
    pub fn has_findings(&self) -> bool {
        self.status() == RouterStatus::UnexpectedRouter
            || self
                .observations
                .iter()
                .any(|obs| obs.advertisement.has_lladdr_mismatch())
    }

    /// Return all retained distinct Router Advertisements
    #[must_use]
    pub fn observations(&self) -> &[RouterObservation] {
        &self.observations
    }

    /// Return frames admitted by the socket filter that did not validate as RAs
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
