mod channel;

pub use channel::{Band, BandKind, ChannelCapability, MAX_CHANNEL_RECORDS, MAX_UNIQUE_CHANNELS};

use crate::DiscoveryError;
use serde::Serialize;

pub const MAX_PHYS: usize = 256;
pub const MAX_INTERFACES: usize = 4_096;
pub const MAX_BANDS_PER_PHY: usize = 16;
pub const MAX_MODES_PER_PHY: usize = 32;
const MAX_INTERFACE_NAME: usize = 15;
const MAX_PHY_NAME: usize = 64;

/// Capability state that distinguishes unknown from unsupported
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum CapabilityState {
    Supported,
    Unsupported,
    Unknown,
}

impl CapabilityState {
    /// Stable operator-facing capability label
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "yes",
            Self::Unsupported => "no",
            Self::Unknown => "unknown",
        }
    }
}

/// Linux wireless interface mode
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum WirelessMode {
    Unspecified,
    Adhoc,
    Station,
    AccessPoint,
    AccessPointVlan,
    WirelessDistribution,
    Monitor,
    Mesh,
    P2pClient,
    P2pGroupOwner,
    P2pDevice,
    OutsideBss,
    NeighborAwareness,
    Other(u32),
}

impl WirelessMode {
    /// Stable operator-facing interface-mode label
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::Adhoc => "adhoc",
            Self::Station => "station",
            Self::AccessPoint => "ap",
            Self::AccessPointVlan => "ap-vlan",
            Self::WirelessDistribution => "wds",
            Self::Monitor => "monitor",
            Self::Mesh => "mesh",
            Self::P2pClient => "p2p-client",
            Self::P2pGroupOwner => "p2p-go",
            Self::P2pDevice => "p2p-device",
            Self::OutsideBss => "ocb",
            Self::NeighborAwareness => "nan",
            Self::Other(_) => "other",
        }
    }
}

/// Checked capabilities for one physical radio
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PhyCapabilities {
    id: u32,
    name: Option<String>,
    modes: Vec<WirelessMode>,
    bands: Vec<Band>,
    monitor_mode: CapabilityState,
    injection: CapabilityState,
}

impl PhyCapabilities {
    /// Build one bounded physical-radio record
    ///
    /// # Errors
    ///
    /// Returns [`DiscoveryError`] for invalid names or oversized collections
    ///
    /// Monitor support remains [`CapabilityState::Unknown`] when the normalized
    /// modes do not include monitor because this constructor has no attribute
    /// presence evidence for an explicit unsupported result
    pub fn new(
        id: u32,
        name: Option<String>,
        modes: Vec<WirelessMode>,
        bands: Vec<Band>,
        injection: CapabilityState,
    ) -> Result<Self, DiscoveryError> {
        let monitor_mode = if modes.contains(&WirelessMode::Monitor) {
            CapabilityState::Supported
        } else {
            // A caller that has no source-level iftype evidence cannot claim
            // that monitor mode is unsupported
            CapabilityState::Unknown
        };
        Self::new_with_monitor_mode(id, name, modes, bands, monitor_mode, injection)
    }

    /// Build a record when nl80211 supplied explicit monitor-mode evidence
    pub(crate) fn new_with_monitor_mode(
        id: u32,
        name: Option<String>,
        mut modes: Vec<WirelessMode>,
        mut bands: Vec<Band>,
        monitor_mode: CapabilityState,
        injection: CapabilityState,
    ) -> Result<Self, DiscoveryError> {
        if let Some(value) = name.as_deref() {
            validate_phy_name(value)?;
        }
        validate_count("modes per physical radio", modes.len(), MAX_MODES_PER_PHY)?;
        validate_count("bands per physical radio", bands.len(), MAX_BANDS_PER_PHY)?;
        let monitor_present = modes.contains(&WirelessMode::Monitor);
        let monitor_consistent = match monitor_mode {
            CapabilityState::Supported => monitor_present,
            CapabilityState::Unsupported | CapabilityState::Unknown => !monitor_present,
        };
        if !monitor_consistent {
            return Err(DiscoveryError::InvalidValue {
                field: "monitor capability",
                reason: "monitor state must match normalized iftype evidence",
            });
        }
        modes.sort_unstable();
        modes.dedup();
        bands.sort_by_key(Band::kind);
        let mut merged_bands: Vec<Band> = Vec::with_capacity(bands.len());
        for band in bands {
            if let Some(existing) = merged_bands.last_mut()
                && existing.kind() == band.kind()
            {
                existing.merge(&band)?;
            } else {
                merged_bands.push(band);
            }
        }
        Ok(Self {
            id,
            name,
            modes,
            bands: merged_bands,
            monitor_mode,
            injection,
        })
    }

    #[must_use]
    pub const fn id(&self) -> u32 {
        self.id
    }

    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    #[must_use]
    pub fn modes(&self) -> &[WirelessMode] {
        &self.modes
    }

    #[must_use]
    pub fn bands(&self) -> &[Band] {
        &self.bands
    }

    #[must_use]
    pub const fn monitor_mode(&self) -> CapabilityState {
        self.monitor_mode
    }

    /// Injection stays unknown until a bounded hardware qualification succeeds
    #[must_use]
    pub const fn injection(&self) -> CapabilityState {
        self.injection
    }
}

/// Checked identity for one kernel wireless interface
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InterfaceInfo {
    index: u32,
    name: String,
    phy: u32,
    mode: WirelessMode,
}

impl InterfaceInfo {
    /// Build one checked kernel interface identity
    ///
    /// # Errors
    ///
    /// Returns [`DiscoveryError`] for index zero or an invalid interface name
    pub fn new(
        index: u32,
        name: String,
        phy: u32,
        mode: WirelessMode,
    ) -> Result<Self, DiscoveryError> {
        if index == 0 {
            return Err(DiscoveryError::InvalidValue {
                field: "interface index",
                reason: "index must be nonzero",
            });
        }
        if name.is_empty() || name.len() > MAX_INTERFACE_NAME || name.contains('\0') {
            return Err(DiscoveryError::InvalidValue {
                field: "interface name",
                reason: "name must be 1..=15 bytes without NUL",
            });
        }
        Ok(Self {
            index,
            name,
            phy,
            mode,
        })
    }

    #[must_use]
    pub const fn index(&self) -> u32 {
        self.index
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub const fn phy(&self) -> u32 {
        self.phy
    }

    #[must_use]
    pub const fn mode(&self) -> WirelessMode {
        self.mode
    }
}

/// Deterministic read-only snapshot of Linux wireless state
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct WirelessInventory {
    phys: Vec<PhyCapabilities>,
    interfaces: Vec<InterfaceInfo>,
}

impl WirelessInventory {
    /// Build a sorted inventory with unique kernel identities
    ///
    /// # Errors
    ///
    /// Returns [`DiscoveryError`] for oversized collections or duplicate IDs
    pub fn new(
        mut phys: Vec<PhyCapabilities>,
        mut interfaces: Vec<InterfaceInfo>,
    ) -> Result<Self, DiscoveryError> {
        validate_count("physical radios", phys.len(), MAX_PHYS)?;
        validate_count("interfaces", interfaces.len(), MAX_INTERFACES)?;
        phys.sort_by_key(PhyCapabilities::id);
        interfaces.sort_by_key(InterfaceInfo::index);
        reject_duplicate_ids(&phys, PhyCapabilities::id, "physical radio")?;
        reject_duplicate_ids(&interfaces, InterfaceInfo::index, "interface")?;
        for interface in &interfaces {
            if phys
                .binary_search_by_key(&interface.phy(), PhyCapabilities::id)
                .is_err()
            {
                return Err(DiscoveryError::UnknownPhy {
                    interface: interface.index(),
                    phy: interface.phy(),
                });
            }
        }
        Ok(Self { phys, interfaces })
    }

    #[must_use]
    pub fn phys(&self) -> &[PhyCapabilities] {
        &self.phys
    }

    #[must_use]
    pub fn interfaces(&self) -> &[InterfaceInfo] {
        &self.interfaces
    }
}

fn reject_duplicate_ids<T>(
    values: &[T],
    id: impl Fn(&T) -> u32,
    field: &'static str,
) -> Result<(), DiscoveryError> {
    for pair in values.windows(2) {
        let Some(first) = pair.first() else {
            continue;
        };
        let Some(second) = pair.get(1) else {
            continue;
        };
        if id(first) == id(second) {
            return Err(DiscoveryError::DuplicateIdentity {
                field,
                value: id(first),
            });
        }
    }
    Ok(())
}

pub fn validate_phy_name(value: &str) -> Result<(), DiscoveryError> {
    if value.is_empty() || value.len() > MAX_PHY_NAME || value.contains('\0') {
        return Err(DiscoveryError::InvalidValue {
            field: "physical radio name",
            reason: "name must be 1..=64 bytes without NUL",
        });
    }
    Ok(())
}

pub const fn validate_count(
    field: &'static str,
    count: usize,
    maximum: usize,
) -> Result<(), DiscoveryError> {
    if count > maximum {
        return Err(DiscoveryError::ResourceLimit {
            field,
            count,
            maximum,
        });
    }
    Ok(())
}
