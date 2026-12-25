//! Typed MPLS UDP, TCP SYN, and ICMP Echo probe implementations

use std::{net::Ipv4Addr, num::NonZeroU16, sync::atomic::AtomicBool, time::Instant};

use l2_canary::{Canary, CanaryIdentity, SessionKey};
use l2_core::MacAddress;

use crate::{ActiveLink, Limits, RunError, session::deadline_for, wire::valid_canary_payload};

use super::super::MplsReport;
use super::types::{
    MplsProbeBase, MplsProbeError, MplsProbeLabels, impl_mpls_base_methods, validate_endpoints,
};
use super::wire::{encode_icmp_echo, encode_tcp_syn, encode_udp};

#[derive(Clone, Debug)]
pub struct MplsUdpProbe {
    base: MplsProbeBase,
    source_port: NonZeroU16,
    destination_port: NonZeroU16,
    canary_identity: CanaryIdentity,
    payload: [u8; l2_canary::WIRE_LEN],
}

impl MplsUdpProbe {
    /// Encode one MPLS/IPv4/UDP packet carrying an HMAC-authenticated canary
    ///
    /// # Errors
    /// Rejects reserved labels, unusable addresses, key-scope failures, and encoding errors
    #[expect(
        clippy::too_many_arguments,
        reason = "MPLS, IPv4, UDP, and authentication scope are all explicit wire fields"
    )]
    pub fn new(
        source_mac: MacAddress,
        destination_mac: MacAddress,
        labels: MplsProbeLabels,
        source_ip: Ipv4Addr,
        destination_ip: Ipv4Addr,
        source_port: NonZeroU16,
        destination_port: NonZeroU16,
        canary: &Canary,
        key: &SessionKey,
        limits: Limits,
    ) -> Result<Self, MplsProbeError> {
        validate_endpoints(source_mac, destination_mac, source_ip, destination_ip)?;
        let payload = l2_canary::encode(canary, key).map_err(MplsProbeError::Key)?;
        Self::build(
            source_mac,
            destination_mac,
            labels,
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            canary.identity(),
            payload,
            limits,
            false,
        )
    }

    /// Reconstruct one probe from an already-authenticated fixed canary payload
    ///
    /// The privileged helper uses this boundary after receiving typed fields from the
    /// unprivileged frontend. The fixed payload version and identity fields are checked before
    /// the Ethernet frame is independently encoded.
    ///
    /// # Errors
    /// Rejects invalid labels, addresses, payload identity, or frame encoding failures
    #[expect(
        clippy::too_many_arguments,
        reason = "MPLS, IPv4, UDP, and authenticated payload scope remain explicit"
    )]
    pub fn from_authenticated_payload(
        source_mac: MacAddress,
        destination_mac: MacAddress,
        labels: MplsProbeLabels,
        source_ip: Ipv4Addr,
        destination_ip: Ipv4Addr,
        source_port: NonZeroU16,
        destination_port: NonZeroU16,
        canary_identity: CanaryIdentity,
        payload: [u8; l2_canary::WIRE_LEN],
        limits: Limits,
    ) -> Result<Self, MplsProbeError> {
        validate_endpoints(source_mac, destination_mac, source_ip, destination_ip)?;
        if !valid_canary_payload(&payload, canary_identity) {
            return Err(MplsProbeError::InvalidPayload);
        }
        Self::build(
            source_mac,
            destination_mac,
            labels,
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            canary_identity,
            payload,
            limits,
            false,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "MPLS, IPv4, UDP, and authenticated payload scope remain explicit"
    )]
    fn build(
        source_mac: MacAddress,
        destination_mac: MacAddress,
        labels: MplsProbeLabels,
        source_ip: Ipv4Addr,
        destination_ip: Ipv4Addr,
        source_port: NonZeroU16,
        destination_port: NonZeroU16,
        canary_identity: CanaryIdentity,
        payload: [u8; l2_canary::WIRE_LEN],
        limits: Limits,
        check_endpoints: bool,
    ) -> Result<Self, MplsProbeError> {
        let base = MplsProbeBase::new_inner(
            source_mac,
            destination_mac,
            labels,
            source_ip,
            destination_ip,
            limits,
            check_endpoints,
            |label_values| {
                encode_udp(
                    source_mac,
                    destination_mac,
                    label_values,
                    source_ip,
                    destination_ip,
                    source_port,
                    destination_port,
                    &payload,
                )
            },
        )?;
        Ok(Self {
            base,
            source_port,
            destination_port,
            canary_identity,
            payload,
        })
    }

    /// Return the inner UDP source port
    #[must_use]
    pub const fn source_port(&self) -> NonZeroU16 {
        self.source_port
    }

    /// Return the inner UDP destination port
    #[must_use]
    pub const fn destination_port(&self) -> NonZeroU16 {
        self.destination_port
    }

    /// Return the authenticated canary identity
    #[must_use]
    pub const fn canary_identity(&self) -> CanaryIdentity {
        self.canary_identity
    }

    /// Return the exact authenticated inner UDP payload
    #[must_use]
    pub const fn payload(&self) -> &[u8; l2_canary::WIRE_LEN] {
        &self.payload
    }
}

impl_mpls_base_methods!(MplsUdpProbe);

/// One minimal IPv4 TCP SYN beneath one or two MPLS labels
#[derive(Clone, Debug)]
pub struct MplsTcpSynProbe {
    base: MplsProbeBase,
    source_port: NonZeroU16,
    destination_port: NonZeroU16,
    sequence: u32,
}

impl MplsTcpSynProbe {
    /// Encode one MPLS/IPv4 TCP SYN with no TCP options or payload
    ///
    /// # Errors
    /// Rejects reserved labels, unusable addresses, and encoding failures
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor keeps each MPLS, IPv4, and TCP wire field explicit"
    )]
    pub fn new(
        source_mac: MacAddress,
        destination_mac: MacAddress,
        labels: MplsProbeLabels,
        source_ip: Ipv4Addr,
        destination_ip: Ipv4Addr,
        source_port: NonZeroU16,
        destination_port: NonZeroU16,
        sequence: u32,
        limits: Limits,
    ) -> Result<Self, MplsProbeError> {
        let base = MplsProbeBase::new(
            source_mac,
            destination_mac,
            labels,
            source_ip,
            destination_ip,
            limits,
            |label_values| {
                encode_tcp_syn(
                    source_mac,
                    destination_mac,
                    label_values,
                    source_ip,
                    destination_ip,
                    source_port,
                    destination_port,
                    sequence,
                )
            },
        )?;
        Ok(Self {
            base,
            source_port,
            destination_port,
            sequence,
        })
    }

    /// Return the TCP source port
    #[must_use]
    pub const fn source_port(&self) -> NonZeroU16 {
        self.source_port
    }

    /// Return the TCP destination port
    #[must_use]
    pub const fn destination_port(&self) -> NonZeroU16 {
        self.destination_port
    }

    /// Return the TCP initial sequence number
    #[must_use]
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }
}

impl_mpls_base_methods!(MplsTcpSynProbe);

/// One minimal IPv4 ICMP Echo Request beneath one or two MPLS labels
#[derive(Clone, Debug)]
pub struct MplsIcmpEchoProbe {
    base: MplsProbeBase,
    identifier: u16,
    sequence: u16,
}

impl MplsIcmpEchoProbe {
    /// Encode one MPLS/IPv4 ICMP Echo Request with no arbitrary payload
    ///
    /// # Errors
    /// Rejects reserved labels, unusable addresses, and encoding failures
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor keeps each MPLS, IPv4, and ICMP wire field explicit"
    )]
    pub fn new(
        source_mac: MacAddress,
        destination_mac: MacAddress,
        labels: MplsProbeLabels,
        source_ip: Ipv4Addr,
        destination_ip: Ipv4Addr,
        identifier: u16,
        sequence: u16,
        limits: Limits,
    ) -> Result<Self, MplsProbeError> {
        let base = MplsProbeBase::new(
            source_mac,
            destination_mac,
            labels,
            source_ip,
            destination_ip,
            limits,
            |label_values| {
                encode_icmp_echo(
                    source_mac,
                    destination_mac,
                    label_values,
                    source_ip,
                    destination_ip,
                    identifier,
                    sequence,
                )
            },
        )?;
        Ok(Self {
            base,
            identifier,
            sequence,
        })
    }

    /// Return the ICMP Echo identifier
    #[must_use]
    pub const fn identifier(&self) -> u16 {
        self.identifier
    }

    /// Return the ICMP Echo sequence number
    #[must_use]
    pub const fn sequence(&self) -> u16 {
        self.sequence
    }
}

impl_mpls_base_methods!(MplsIcmpEchoProbe);
