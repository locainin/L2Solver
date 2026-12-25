use crate::{
    application::{
        ByteRange, ParseStatus,
        ftp::{FtpCommandAction, FtpEndpoint, FtpItem, FtpKind, FtpReply},
    },
    reconstruction::Endpoint,
};
use l2_audit::ForensicScope;
use l2_discovery::NetworkAddress;
use serde::Serialize;

pub const MAX_CONTROL_EVENTS: usize = 4_096;
pub const MAX_ASSOCIATED_SESSIONS: usize = 2_048;
pub const MAX_ENDPOINT_CANDIDATES: usize = 8_192;
pub const MAX_SESSION_CANDIDATES: usize = 8_192;

/// Direction of an observed data session relative to the advertised endpoint
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FtpDataDirection {
    ActiveControlPeerToEndpoint,
    PassiveControlPeerToEndpoint,
}

/// FTP transfer setup mode represented by a parsed endpoint fact
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FtpDataMode {
    Active,
    Passive,
}

/// Source used for the endpoint address when comparing a session tuple
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FtpEndpointAddressSource {
    Advertised,
    ControlPeer,
}

/// Transfer command observed on an FTP control stream
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FtpTransferAction {
    Retrieve,
    Store,
}

/// Parsed endpoint advertisement or transfer line with capture-local provenance
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FtpControlEvent {
    pub scope: ForensicScope,
    pub control_episode: u32,
    /// Earliest retained capture prefix covering this complete control line
    pub packet: u32,
    /// Offset in the source directional stream, including the caller's run base
    pub range: ByteRange,
    pub source: Endpoint,
    pub destination: Endpoint,
    pub status: ParseStatus,
    pub kind: FtpControlEventKind,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FtpControlEventKind {
    EndpointAdvertisement {
        mode: FtpDataMode,
        endpoint: FtpEndpoint,
        effective_address: NetworkAddress,
        address_source: FtpEndpointAddressSource,
    },
    Transfer {
        action: FtpTransferAction,
    },
}

impl FtpControlEvent {
    /// Convert one parsed line into a reusable correlation fact
    ///
    /// `stream_offset` is the base offset of the source contiguous run. A line
    /// without a supported endpoint or transfer action does not create an event.
    #[must_use]
    pub fn from_item(
        scope: ForensicScope,
        packet: u32,
        stream_offset: usize,
        control_episode: u32,
        source: Endpoint,
        destination: Endpoint,
        item: &FtpItem,
    ) -> Option<Self> {
        if !matches!(item.status, ParseStatus::Complete | ParseStatus::Ambiguous) {
            return None;
        }
        let offset = stream_offset.checked_add(item.range.offset)?;
        let range = ByteRange::new(offset, item.range.length);
        range.offset.checked_add(range.length)?;
        let kind = event_kind(&item.kind, &source)?;
        Some(Self {
            scope,
            control_episode,
            packet,
            range,
            source,
            destination,
            status: item.status,
            kind,
        })
    }
}

fn event_kind(kind: &FtpKind, source: &Endpoint) -> Option<FtpControlEventKind> {
    match kind {
        FtpKind::Command(command) => match command.action {
            FtpCommandAction::ActiveEndpoint => {
                let endpoint = command.endpoint?;
                let effective_address = endpoint.address?;
                Some(FtpControlEventKind::EndpointAdvertisement {
                    mode: FtpDataMode::Active,
                    endpoint,
                    effective_address,
                    address_source: FtpEndpointAddressSource::Advertised,
                })
            }
            FtpCommandAction::Retrieve => Some(FtpControlEventKind::Transfer {
                action: FtpTransferAction::Retrieve,
            }),
            FtpCommandAction::Store => Some(FtpControlEventKind::Transfer {
                action: FtpTransferAction::Store,
            }),
            _ => None,
        },
        FtpKind::Reply(reply) => passive_event(reply, source),
        FtpKind::Other => None,
    }
}

fn passive_event(reply: &FtpReply, source: &Endpoint) -> Option<FtpControlEventKind> {
    if !matches!(reply.code, 227 | 229) {
        return None;
    }
    let endpoint = reply.endpoint?;
    let (effective_address, address_source) = endpoint.address.map_or_else(
        || (source.address, FtpEndpointAddressSource::ControlPeer),
        |address| (address, FtpEndpointAddressSource::Advertised),
    );
    Some(FtpControlEventKind::EndpointAdvertisement {
        mode: FtpDataMode::Passive,
        endpoint,
        effective_address,
        address_source,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FtpAssociationStatus {
    Candidates,
    NoPriorEndpointFact,
    NoExactSession,
    UnresolvedLimit,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FtpAssociationReport {
    pub transfers: Vec<FtpTransferAssessment>,
    pub omitted_events: usize,
    pub omitted_sessions: usize,
    pub omitted_endpoint_candidates: usize,
    pub omitted_session_candidates: usize,
    pub complete: bool,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FtpTransferAssessment {
    pub packet: u32,
    pub range: ByteRange,
    pub action: FtpTransferAction,
    pub status: FtpAssociationStatus,
    pub boundary_ambiguous: bool,
    pub truncated: bool,
    pub endpoint_candidates: Vec<FtpEndpointCandidate>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FtpEndpointCandidate {
    pub mode: FtpDataMode,
    pub endpoint_packet: u32,
    pub endpoint_range: ByteRange,
    pub endpoint: FtpEndpoint,
    pub effective_address: NetworkAddress,
    pub address_source: FtpEndpointAddressSource,
    pub truncated: bool,
    pub sessions: Vec<FtpSessionCandidate>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FtpSessionAssociationStatus {
    Unique,
    ReusedAcrossTransfers,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct FtpSessionCandidate {
    pub session_index: usize,
    pub direction: FtpDataDirection,
    pub opened_before_transfer: bool,
    pub generation_ambiguous: bool,
    pub initiator_matches_expected: Option<bool>,
    pub direction_ambiguous: bool,
    pub association_status: FtpSessionAssociationStatus,
}
