//! Bounded sequence of distinct DHCP Discover client identities

use std::{
    fmt,
    net::Ipv4Addr,
    num::NonZeroU32,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_capture::CapturedFrame;
use l2_onpath::MacAddress;

use crate::{
    ActiveLink, Limits, RunError, RunSummary,
    session::{CollectAction, MAX_OBSERVATIONS, collect_sequence_until, deadline_for},
    wire::derive_virtual_mac,
};

use super::{DhcpObservation, decode, encode};

/// Hard client-identity ceiling for one bounded Discover load assessment
pub const DHCP_DISCOVER_LOAD_MAX_CLIENTS: u8 = 16;
/// Fixed delay between distinct Discover client identities
pub const DHCP_DISCOVER_LOAD_INTERVAL: Duration = Duration::from_millis(50);
/// Fixed FCS-free size of every generated DHCP Discover frame
pub const DHCP_DISCOVER_FRAME_LEN: usize = encode::FRAME_LEN;

/// A bounded DHCP Discover load sequence could not be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum DhcpDiscoverLoadError {
    /// The assessment requires two through sixteen identities
    InvalidCount,
    /// Deterministic identity storage could not be reserved
    Allocation,
    /// A deterministic Discover frame could not be encoded
    Encoding,
}

impl fmt::Display for DhcpDiscoverLoadError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCount => write!(
                output,
                "DHCP Discover load assessment requires 2 through {DHCP_DISCOVER_LOAD_MAX_CLIENTS} clients",
            ),
            Self::Allocation => output.write_str("cannot reserve DHCP Discover client sequence"),
            Self::Encoding => output.write_str("cannot encode DHCP Discover client sequence"),
        }
    }
}

impl std::error::Error for DhcpDiscoverLoadError {}

/// One deterministic virtual client admitted by a load assessment
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DhcpDiscoverClient {
    source_mac: MacAddress,
    transaction: NonZeroU32,
}

impl DhcpDiscoverClient {
    /// Return the locally administered unicast Ethernet identity
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return this client's distinct nonzero transaction identifier
    #[must_use]
    pub const fn transaction(&self) -> NonZeroU32 {
        self.transaction
    }
}

/// One correlated offer and the virtual client that elicited it
#[derive(Debug)]
pub struct DhcpDiscoverLoadObservation {
    identity_index: u8,
    observation: DhcpObservation,
}

impl DhcpDiscoverLoadObservation {
    /// Return the zero-based virtual-client index
    #[must_use]
    pub const fn identity_index(&self) -> u8 {
        self.identity_index
    }

    /// Return the unauthenticated DHCP server identifier
    #[must_use]
    pub const fn server_identifier(&self) -> Ipv4Addr {
        self.observation.server_identifier()
    }

    /// Return the IPv4 address offered to this virtual client
    #[must_use]
    pub const fn offered_address(&self) -> Ipv4Addr {
        self.observation.offered_address()
    }

    /// Return the advertised lease duration in seconds
    #[must_use]
    pub const fn lease_seconds(&self) -> u32 {
        self.observation.lease_seconds()
    }

    /// Borrow the exact captured frame supporting this observation
    #[must_use]
    pub const fn frame(&self) -> &CapturedFrame {
        self.observation.frame()
    }
}

/// Exact execution accounting and correlated offers for a Discover sequence
#[derive(Debug)]
pub struct DhcpDiscoverLoadReport {
    summary: RunSummary,
    observations: Vec<DhcpDiscoverLoadObservation>,
    unmatched_packets: u32,
}

impl DhcpDiscoverLoadReport {
    /// Return exact send, receive, loss, and termination accounting
    #[must_use]
    pub const fn summary(&self) -> &RunSummary {
        &self.summary
    }

    /// Borrow distinct correlated offers in capture order
    #[must_use]
    pub fn observations(&self) -> &[DhcpDiscoverLoadObservation] {
        &self.observations
    }

    /// Return captured packets that did not correlate to an admitted client
    #[must_use]
    pub const fn unmatched_packets(&self) -> u32 {
        self.unmatched_packets
    }
}

/// Two through sixteen deterministic DHCP Discover virtual clients
#[derive(Clone, Debug)]
pub struct DhcpDiscoverLoadProbe {
    source_mac: MacAddress,
    transaction_seed: NonZeroU32,
    identity_count: u8,
    limits: Limits,
    clients: Vec<DhcpDiscoverClient>,
    frames: Vec<[u8; DHCP_DISCOVER_FRAME_LEN]>,
}

impl DhcpDiscoverLoadProbe {
    /// Build a finite sequence of valid DHCP Discover requests
    ///
    /// # Errors
    /// Rejects counts outside two through sixteen and allocation or encoding failures
    pub fn new(
        source_mac: MacAddress,
        transaction_seed: NonZeroU32,
        identity_count: u8,
        limits: Limits,
    ) -> Result<Self, DhcpDiscoverLoadError> {
        if !(2..=DHCP_DISCOVER_LOAD_MAX_CLIENTS).contains(&identity_count) {
            return Err(DhcpDiscoverLoadError::InvalidCount);
        }
        let capacity = usize::from(identity_count);
        let mut clients = Vec::new();
        clients
            .try_reserve_exact(capacity)
            .map_err(|_| DhcpDiscoverLoadError::Allocation)?;
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(capacity)
            .map_err(|_| DhcpDiscoverLoadError::Allocation)?;
        for index in 0..identity_count {
            let client = DhcpDiscoverClient {
                source_mac: derive_virtual_mac(source_mac, index.saturating_add(1)),
                transaction: indexed_transaction(transaction_seed, index)?,
            };
            frames.push(
                encode::discover(client.source_mac, client.transaction)
                    .map_err(|_| DhcpDiscoverLoadError::Encoding)?,
            );
            clients.push(client);
        }
        Ok(Self {
            source_mac,
            transaction_seed,
            identity_count,
            limits,
            clients,
            frames,
        })
    }

    /// Return the physical interface identity used to derive virtual clients
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Return the deterministic nonzero transaction seed
    #[must_use]
    pub const fn transaction_seed(&self) -> NonZeroU32 {
        self.transaction_seed
    }

    /// Return the exact admitted virtual-client count
    #[must_use]
    pub const fn identity_count(&self) -> u8 {
        self.identity_count
    }

    /// Return the admitted time and capture limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the complete deterministic client sequence
    #[must_use]
    pub fn clients(&self) -> &[DhcpDiscoverClient] {
        &self.clients
    }

    /// Borrow the complete deterministic frame sequence
    #[must_use]
    pub fn frames(&self) -> &[[u8; DHCP_DISCOVER_FRAME_LEN]] {
        &self.frames
    }

    /// Run under the configured timeout
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the operation begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<DhcpDiscoverLoadReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run under a shared absolute deadline
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the operation begins
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<DhcpDiscoverLoadReport, RunError> {
        let collected = collect_sequence_until(
            link,
            self.frames
                .iter()
                .map(<[u8; DHCP_DISCOVER_FRAME_LEN]>::as_slice),
            DHCP_DISCOVER_LOAD_INTERVAL,
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, observations| {
                // Parse Ethernet/IPv4/UDP/DHCP headers once per received frame across all clients
                let matched =
                    decode::offer_matching(frame.bytes(), |destination, client_mac, xid| {
                        self.clients.iter().enumerate().find_map(|(index, client)| {
                            ((destination == client.source_mac.bytes() || destination == [0xff; 6])
                                && client_mac == client.source_mac.bytes()
                                && xid == client.transaction.get())
                            .then_some(index)
                        })
                    });
                let Some((index, offer)) = matched else {
                    return CollectAction::Unmatched;
                };
                let Ok(identity_index) = u8::try_from(index) else {
                    return CollectAction::Unmatched;
                };
                if observations
                    .iter()
                    .any(|existing: &DhcpDiscoverLoadObservation| {
                        existing.identity_index == identity_index
                            && existing.observation.offer == offer
                    })
                {
                    return CollectAction::Ignore;
                }
                CollectAction::Retain(DhcpDiscoverLoadObservation {
                    identity_index,
                    observation: DhcpObservation { offer, frame },
                })
            },
        )?;
        Ok(DhcpDiscoverLoadReport {
            summary: collected.summary,
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
        })
    }
}

fn indexed_transaction(seed: NonZeroU32, index: u8) -> Result<NonZeroU32, DhcpDiscoverLoadError> {
    let nonzero_space = u64::from(u32::MAX);
    let value = ((u64::from(seed.get()) - 1 + u64::from(index)) % nonzero_space) + 1;
    NonZeroU32::new(u32::try_from(value).map_err(|_| DhcpDiscoverLoadError::Encoding)?)
        .ok_or(DhcpDiscoverLoadError::Encoding)
}
