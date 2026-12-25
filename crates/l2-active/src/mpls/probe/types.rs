//! Shared MPLS probe label stacks, error types, and bounded runner base

use std::{fmt, net::Ipv4Addr, sync::atomic::AtomicBool, time::Instant};

use l2_core::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    session::{CollectAction, MAX_OBSERVATIONS, collect_single_until},
};

use super::super::{MplsObservation, MplsReport, wire};

pub const MPLS_PROBE_SENDS: u8 = 1;
const MAX_LABEL: u32 = 0x0f_ffff;
const MIN_UNRESERVED_LABEL: u32 = 16;
pub(super) const MPLS_TTL: u8 = 64;
pub(super) const MPLS_ETHER_TYPE: u16 = 0x8847;
pub(super) const TCP_HEADER_LEN: usize = 20;
pub(super) const ICMP_ECHO_HEADER_LEN: usize = 8;
pub(super) const TCP_WINDOW: u16 = 64_240;

/// Operator-selected MPLS label stack
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MplsProbeLabels {
    /// One ordinary, non-reserved label
    Single(u32),
    /// Outer and inner ordinary labels in wire order
    Double { outer: u32, inner: u32 },
}

/// An active typed MPLS packet could not be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum MplsProbeError {
    /// Labels must be ordinary 20-bit values outside the reserved range
    InvalidLabel,
    /// Source and destination addresses must be distinct usable unicast IPv4 addresses
    InvalidAddress,
    /// Canary authentication failed for the supplied key scope
    Key(l2_canary::KeyError),
    /// The Ethernet frame could not be encoded
    Encode(l2_core::EncodeError),
    /// A fixed protocol length could not be represented
    Length,
    /// The fixed canary payload does not match its typed identity fields
    InvalidPayload,
}

impl fmt::Display for MplsProbeError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLabel => output
                .write_str("MPLS probe labels must be ordinary values from 16 through 1048575"),
            Self::InvalidAddress => output.write_str(
                "MPLS source and destination must be distinct usable unicast IPv4 addresses",
            ),
            Self::Key(error) => write!(output, "cannot authenticate MPLS canary payload: {error}"),
            Self::Encode(error) => write!(output, "cannot encode MPLS Ethernet frame: {error}"),
            Self::Length => output.write_str("MPLS probe protocol length is not representable"),
            Self::InvalidPayload => {
                output.write_str("MPLS canary payload does not match its typed identity")
            }
        }
    }
}

impl std::error::Error for MplsProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Key(error) => Some(error),
            Self::Encode(error) => Some(error),
            Self::InvalidLabel | Self::InvalidAddress | Self::Length | Self::InvalidPayload => None,
        }
    }
}

/// Forward common Ethernet/MPLS/IPv4/limit accessors and bounded session runners to `self.base`
macro_rules! impl_mpls_base_methods {
    ($ty:ty) => {
        impl $ty {
            /// Return the selected Ethernet source
            #[must_use]
            pub const fn source_mac(&self) -> MacAddress {
                self.base.source_mac
            }

            /// Return the selected unicast Ethernet destination
            #[must_use]
            pub const fn destination_mac(&self) -> MacAddress {
                self.base.destination_mac
            }

            /// Borrow the label stack in wire order
            #[must_use]
            pub fn labels(&self) -> &[u32] {
                self.base.labels()
            }

            /// Return the inner IPv4 source
            #[must_use]
            pub const fn source_ip(&self) -> Ipv4Addr {
                self.base.source_ip
            }

            /// Return the inner IPv4 destination
            #[must_use]
            pub const fn destination_ip(&self) -> Ipv4Addr {
                self.base.destination_ip
            }

            /// Return the admitted limits
            #[must_use]
            pub const fn limits(&self) -> Limits {
                self.base.limits
            }

            /// Borrow the exact FCS-free Ethernet frame
            #[must_use]
            pub fn frame(&self) -> &[u8] {
                &self.base.frame
            }

            /// Send the exact frame once and collect scoped MPLS responses
            ///
            /// # Errors
            /// Returns an allocation or deadline error before the operation begins
            pub fn run(
                &self,
                link: &mut impl ActiveLink,
                cancelled: &AtomicBool,
            ) -> Result<MplsReport, RunError> {
                self.run_until(link, cancelled, deadline_for(self.base.limits)?)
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
            ) -> Result<MplsReport, RunError> {
                self.base.run_until(link, cancelled, deadline)
            }
        }
    };
}

/// One authenticated UDP payload beneath one or two MPLS labels

#[derive(Clone, Debug)]
pub(super) struct MplsProbeBase {
    pub(super) source_mac: MacAddress,
    pub(super) destination_mac: MacAddress,
    pub(super) labels: [u32; 2],
    pub(super) label_count: u8,
    pub(super) source_ip: Ipv4Addr,
    pub(super) destination_ip: Ipv4Addr,
    pub(super) limits: Limits,
    pub(super) frame: Vec<u8>,
}

impl MplsProbeBase {
    pub(super) fn new(
        source_mac: MacAddress,
        destination_mac: MacAddress,
        labels: MplsProbeLabels,
        source_ip: Ipv4Addr,
        destination_ip: Ipv4Addr,
        limits: Limits,
        encode_transport: impl FnOnce(&[u32]) -> Result<Vec<u8>, MplsProbeError>,
    ) -> Result<Self, MplsProbeError> {
        Self::new_inner(
            source_mac,
            destination_mac,
            labels,
            source_ip,
            destination_ip,
            limits,
            true,
            encode_transport,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "shared MPLS base constructor keeps endpoint validation and encoder explicit"
    )]
    pub(super) fn new_inner(
        source_mac: MacAddress,
        destination_mac: MacAddress,
        labels: MplsProbeLabels,
        source_ip: Ipv4Addr,
        destination_ip: Ipv4Addr,
        limits: Limits,
        check_endpoints: bool,
        encode_transport: impl FnOnce(&[u32]) -> Result<Vec<u8>, MplsProbeError>,
    ) -> Result<Self, MplsProbeError> {
        if check_endpoints {
            validate_endpoints(source_mac, destination_mac, source_ip, destination_ip)?;
        }
        let (labels, label_count) = label_values(labels)?;
        let label_slice = labels
            .get(..usize::from(label_count))
            .ok_or(MplsProbeError::InvalidLabel)?;
        let frame = encode_transport(label_slice)?;
        Ok(Self {
            source_mac,
            destination_mac,
            labels,
            label_count,
            source_ip,
            destination_ip,
            limits,
            frame,
        })
    }

    pub(super) fn labels(&self) -> &[u32] {
        self.labels
            .get(..usize::from(self.label_count))
            .unwrap_or(&[])
    }

    pub(super) fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<MplsReport, RunError> {
        let collected = collect_single_until(
            link,
            &self.frame,
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| {
                wire::classify(frame.bytes(), self.source_mac).map_or(
                    CollectAction::Unmatched,
                    |parsed| {
                        CollectAction::Retain(MplsObservation {
                            frame,
                            evidence: parsed.evidence,
                            label_count: parsed.label_count,
                        })
                    },
                )
            },
        )?;
        Ok(MplsReport {
            observations: collected.observations,
            unrelated_packets: collected.unmatched_packets,
            expected_top_label: self.labels().first().copied(),
            summary: collected.summary,
        })
    }
}

fn label_values(labels: MplsProbeLabels) -> Result<([u32; 2], u8), MplsProbeError> {
    let (values, count) = match labels {
        MplsProbeLabels::Single(value) => ([value, 0], 1_u8),
        MplsProbeLabels::Double { outer, inner } => ([outer, inner], 2_u8),
    };
    if values
        .iter()
        .take(usize::from(count))
        .any(|value| !(MIN_UNRESERVED_LABEL..=MAX_LABEL).contains(value))
    {
        return Err(MplsProbeError::InvalidLabel);
    }
    Ok((values, count))
}

pub(super) fn validate_endpoints(
    source_mac: MacAddress,
    destination_mac: MacAddress,
    source_ip: Ipv4Addr,
    destination_ip: Ipv4Addr,
) -> Result<(), MplsProbeError> {
    if source_mac == destination_mac
        || source_ip == destination_ip
        || crate::validate_ipv4_target(source_ip).is_err()
        || crate::validate_ipv4_target(destination_ip).is_err()
    {
        Err(MplsProbeError::InvalidAddress)
    } else {
        Ok(())
    }
}

pub(super) use impl_mpls_base_methods;
