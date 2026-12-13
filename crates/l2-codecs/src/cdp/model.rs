//! Borrowed CDP results and caller-selected parser limits

/// Maximum CDP bytes in an IEEE 802.3 payload after the eight-byte LLC/SNAP header
pub const MAX_CDP_BYTES: usize = 1_492;

/// Limits applied before retaining CDP identity values
///
/// The Ethernet payload ceiling bounds work even when a caller selects larger
/// values. Zero limits intentionally reject any nonempty identity-bearing PDU
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CdpLimits {
    pub(crate) max_tlvs: usize,
    pub(crate) max_identity_bytes: usize,
}

impl CdpLimits {
    /// Select the maximum TLV count and size of each identity value
    #[must_use]
    pub const fn new(max_tlvs: usize, max_identity_bytes: usize) -> Self {
        Self {
            max_tlvs,
            max_identity_bytes,
        }
    }
}

/// One identity value and its byte offset within the CDP packet
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CdpField<'a> {
    /// Raw value bytes, which are not assumed to be UTF-8
    pub value: &'a [u8],
    /// Byte offset to the first value byte, not the TLV header
    pub offset: usize,
}

/// Checksum-valid CDP fields borrowed from the supplied packet
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CdpFrame<'a> {
    /// CDP version 1 or 2
    pub version: u8,
    /// Advertised hold time; zero requests immediate withdrawal
    pub hold_seconds: u8,
    /// Unique nonempty device-ID value
    pub device: CdpField<'a>,
    /// Unique nonempty port-ID value
    pub port: CdpField<'a>,
    /// Raw capabilities when exactly one four-byte capabilities TLV is present
    pub capabilities_raw: Option<u32>,
    /// Total number of parsed TLVs, including unknown types
    pub tlv_count: usize,
}

impl<'a> CdpFrame<'a> {
    /// Update the CDP version byte
    pub const fn set_version(&mut self, version: u8) {
        self.version = version;
    }

    /// Update the advertised hold time in seconds
    pub const fn set_hold_seconds(&mut self, hold_seconds: u8) {
        self.hold_seconds = hold_seconds;
    }

    /// Replace the device-ID value slice
    pub const fn set_device(&mut self, value: &'a [u8]) {
        self.device = CdpField { value, offset: 0 };
    }

    /// Replace the port-ID value slice
    pub const fn set_port(&mut self, value: &'a [u8]) {
        self.port = CdpField { value, offset: 0 };
    }

    /// Set or clear the optional four-byte capabilities TLV
    pub const fn set_capabilities(&mut self, capabilities_raw: Option<u32>) {
        let had = self.capabilities_raw.is_some();
        let has = capabilities_raw.is_some();
        self.capabilities_raw = capabilities_raw;
        if !had && has {
            self.tlv_count = self.tlv_count.saturating_add(1);
        } else if had && !has {
            self.tlv_count = self.tlv_count.saturating_sub(1);
        }
    }
}
