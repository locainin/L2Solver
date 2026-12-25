use crate::{ABSOLUTE_MAX_INPUT_BYTES, WriterError};
use l2_capture::{FcsStatus, InterfaceId, LinkType, LinuxInterfaceIdentity, TimestampResolution};

/// Largest output addressable by signed file offsets
pub const MAX_EVIDENCE_OUTPUT_BYTES: u64 = ABSOLUTE_MAX_INPUT_BYTES;

/// Interface-scoped values required to interpret enhanced packet blocks
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InterfaceConfig {
    link_type: LinkType,
    snaplen: u32,
    timestamp_resolution: TimestampResolution,
    timestamp_offset_seconds: i64,
    fcs: FcsStatus,
    linux_interface: Option<LinuxInterfaceIdentity>,
}

impl InterfaceConfig {
    /// Construct one checked Ethernet interface declaration
    ///
    /// A zero snapshot length means that the source did not declare a limit
    ///
    /// # Errors
    /// Retained for source compatibility; any `u32` snapshot length is accepted
    pub const fn new(
        snaplen: u32,
        timestamp_resolution: TimestampResolution,
        timestamp_offset_seconds: i64,
        fcs: FcsStatus,
    ) -> Result<Self, WriterError> {
        Self::new_with_link_type(
            LinkType::Ethernet,
            snaplen,
            timestamp_resolution,
            timestamp_offset_seconds,
            fcs,
        )
    }

    /// Construct one checked interface declaration with its explicit data-link type
    ///
    /// # Errors
    /// Retained for source compatibility; any `u32` snapshot length is accepted
    pub const fn new_with_link_type(
        link_type: LinkType,
        snaplen: u32,
        timestamp_resolution: TimestampResolution,
        timestamp_offset_seconds: i64,
        fcs: FcsStatus,
    ) -> Result<Self, WriterError> {
        Ok(Self {
            link_type,
            snaplen,
            timestamp_resolution,
            timestamp_offset_seconds,
            fcs,
            linux_interface: None,
        })
    }

    /// Return the checked data-link type declared by this interface
    #[must_use]
    pub const fn link_type(self) -> LinkType {
        self.link_type
    }

    /// Set the checked data-link type while retaining the other interface values
    #[must_use]
    pub const fn with_link_type(self, link_type: LinkType) -> Self {
        Self { link_type, ..self }
    }

    /// Return the declared snapshot length
    #[must_use]
    pub const fn snaplen(self) -> u32 {
        self.snaplen
    }

    /// Return the timestamp resolution used by this interface
    #[must_use]
    pub const fn timestamp_resolution(self) -> TimestampResolution {
        self.timestamp_resolution
    }

    /// Return the signed timestamp offset used by this interface
    #[must_use]
    pub const fn timestamp_offset_seconds(self) -> i64 {
        self.timestamp_offset_seconds
    }

    /// Return the interface FCS declaration
    #[must_use]
    pub const fn fcs(self) -> FcsStatus {
        self.fcs
    }

    /// Retain the checked identity reported by the acquisition backend
    #[must_use]
    pub const fn with_linux_interface(self, identity: LinuxInterfaceIdentity) -> Self {
        Self {
            linux_interface: Some(identity),
            ..self
        }
    }

    /// Return the identity that packets on this interface must retain
    #[must_use]
    pub const fn linux_interface(self) -> Option<LinuxInterfaceIdentity> {
        self.linux_interface
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RegisteredInterface {
    pub(super) source: InterfaceId,
    pub(super) config: InterfaceConfig,
}
