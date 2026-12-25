use std::future::Future;

use crate::model::{
    MAX_BANDS_PER_PHY, MAX_INTERFACES, MAX_MODES_PER_PHY, MAX_PHYS, MAX_UNIQUE_CHANNELS,
    validate_count, validate_phy_name,
};
use crate::{
    CapabilityState, DiscoveryError, InterfaceInfo, PhyCapabilities, WirelessInventory,
    WirelessMode,
    normalize::{band, interface_mode, supported_mode},
};
use futures::TryStreamExt;
use tokio::task::{AbortHandle, JoinHandle};
use wl_nl80211::{
    Nl80211Attr, Nl80211Error, Nl80211Message,
    packet_core::{NLM_F_DUMP_INTR, NetlinkPayload},
};

const MAX_PHYSICAL_DUMP_RECORDS: usize = 4_096;
// The current kernel UAPI assigns this value to the non-netdev PD interface
const NL80211_IFTYPE_PD: u32 = 14;

/// Query Linux `nl80211` without changing radio or interface state
///
/// Injection remains [`CapabilityState::Unknown`] until a separate physical
/// qualification proves that the driver and hardware transmit injected frames
///
/// # Errors
///
/// Returns [`DiscoveryError`] when netlink I/O fails or kernel state cannot be
/// normalized within the resource limits
pub async fn discover() -> Result<WirelessInventory, DiscoveryError> {
    let (mut connection, handle, _) =
        wl_nl80211::new_connection().map_err(|error| DiscoveryError::Netlink(error.to_string()))?;
    // A dump is complete only after its explicit kernel terminator is checked
    connection.set_forward_done(true);
    let connection_task = tokio::spawn(connection);

    collect_with_connection(connection_task, collect(&handle)).await
}

async fn collect_with_connection<T>(
    task: JoinHandle<()>,
    collection: impl Future<Output = Result<T, DiscoveryError>>,
) -> Result<T, DiscoveryError> {
    // Abort the worker if the caller drops discovery before cleanup can finish
    let _abort_on_drop = AbortOnDrop(task.abort_handle());
    let result = collection.await;
    finish_connection(task).await?;
    result
}

async fn finish_connection(task: JoinHandle<()>) -> Result<(), DiscoveryError> {
    task.abort();
    match task.await {
        Ok(()) => Ok(()),
        // Discovery owns this task and deliberately stops it after collection
        Err(error) if error.is_cancelled() => Ok(()),
        Err(error) => Err(DiscoveryError::Netlink(format!(
            "connection worker failed: {error}"
        ))),
    }
}

struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn collect(handle: &wl_nl80211::Nl80211Handle) -> Result<WirelessInventory, DiscoveryError> {
    // Split wiphy dumps may emit several records for one physical radio
    let mut physical = PhysicalAccumulator::new();
    let mut physical_stream = handle.wireless_physic().get().execute().await;
    loop {
        match physical_stream.try_next().await {
            Ok(Some(message)) => physical.merge(message.payload.attributes)?,
            Ok(None) => {
                validate_dump_termination(None)?;
                break;
            }
            Err(error) => {
                validate_dump_termination(Some(error))?;
                break;
            }
        }
    }

    // Interface dumps are one record per interface and have a direct ceiling
    let mut interfaces = InterfaceAccumulator::new();
    let mut interface_stream = handle.interface().get(Vec::new()).execute().await;
    loop {
        match interface_stream.try_next().await {
            Ok(Some(message)) => interfaces.push(message.payload)?,
            Ok(None) => {
                validate_dump_termination(None)?;
                break;
            }
            Err(error) => {
                validate_dump_termination(Some(error))?;
                break;
            }
        }
    }

    let physical = physical.finish()?;
    let interfaces = interfaces.finish(&physical)?;
    WirelessInventory::new(physical, interfaces)
}

fn validate_dump_termination(error: Option<Nl80211Error>) -> Result<(), DiscoveryError> {
    let Some(Nl80211Error::UnexpectedMessage(message)) = error else {
        return Err(DiscoveryError::Netlink(error.map_or_else(
            || String::from("response stream ended without NLMSG_DONE"),
            |error| error.to_string(),
        )));
    };
    let (header, payload) = message.into_parts();
    let NetlinkPayload::Done(done) = payload else {
        return Err(DiscoveryError::Netlink(format!(
            "unexpected netlink response while awaiting NLMSG_DONE: {payload:?}"
        )));
    };
    if header.flags & NLM_F_DUMP_INTR != 0 {
        return Err(DiscoveryError::Netlink(String::from(
            "kernel marked the netlink dump interrupted",
        )));
    }
    if done.code != 0 {
        return Err(DiscoveryError::Netlink(format!(
            "netlink dump completed with status {}",
            done.code
        )));
    }
    Ok(())
}

struct RawPhy {
    id: u32,
    name: Option<String>,
    modes: Vec<WirelessMode>,
    bands: Vec<crate::Band>,
    supported_iftypes_seen: bool,
}

struct PhysicalAccumulator {
    records: Vec<RawPhy>,
    fragments: usize,
}

impl PhysicalAccumulator {
    const fn new() -> Self {
        // Avoid pre-allocating MAX_PHYS upfront when typical systems have 1-4 radios
        Self {
            records: Vec::new(),
            fragments: 0,
        }
    }

    fn merge(&mut self, attributes: Vec<Nl80211Attr>) -> Result<(), DiscoveryError> {
        let next_fragments =
            self.fragments
                .checked_add(1)
                .ok_or(DiscoveryError::ResourceLimit {
                    field: "physical dump records",
                    count: usize::MAX,
                    maximum: MAX_PHYSICAL_DUMP_RECORDS,
                })?;
        validate_count(
            "physical dump records",
            next_fragments,
            MAX_PHYSICAL_DUMP_RECORDS,
        )?;
        let id = unique_attribute_u32(
            &attributes,
            |attribute| match attribute {
                Nl80211Attr::Wiphy(value) => Some(*value),
                _ => None,
            },
            "physical radio ID",
        )?
        .ok_or(DiscoveryError::MissingAttribute("physical radio ID"))?;
        // Parse and validate the incoming fragment before mutating any accumulated record
        if let Some(existing) = self.records.iter_mut().find(|item| item.id == id) {
            existing.merge(attributes)?;
        } else {
            validate_count("physical radios", self.records.len() + 1, MAX_PHYS)?;
            let mut record = RawPhy::new(id);
            record.merge(attributes)?;
            self.records.push(record);
        }
        self.fragments = next_fragments;
        Ok(())
    }

    fn finish(self) -> Result<Vec<PhyCapabilities>, DiscoveryError> {
        self.records.into_iter().map(RawPhy::finish).collect()
    }
}

struct InterfaceAccumulator {
    records: Vec<InterfaceRecord>,
}

enum InterfaceRecord {
    Netdev(InterfaceInfo),
    NonNetdev(u32),
}

impl InterfaceAccumulator {
    const fn new() -> Self {
        // Avoid pre-allocating MAX_INTERFACES (~200 KB) upfront on every discovery call
        Self {
            records: Vec::new(),
        }
    }

    fn push(&mut self, record: Nl80211Message) -> Result<(), DiscoveryError> {
        validate_count("interfaces", self.records.len() + 1, MAX_INTERFACES)?;
        self.records.push(interface(record.attributes)?);
        Ok(())
    }

    fn finish(self, physical: &[PhyCapabilities]) -> Result<Vec<InterfaceInfo>, DiscoveryError> {
        let mut interfaces = Vec::new();
        for record in self.records {
            match record {
                InterfaceRecord::Netdev(interface) => interfaces.push(interface),
                InterfaceRecord::NonNetdev(phy) => {
                    if !physical.iter().any(|radio| radio.id() == phy) {
                        return Err(DiscoveryError::InvalidValue {
                            field: "physical radio ID",
                            reason: "non-netdev interface refers to an unknown physical radio",
                        });
                    }
                }
            }
        }
        Ok(interfaces)
    }
}

impl RawPhy {
    const fn new(id: u32) -> Self {
        Self {
            id,
            name: None,
            modes: Vec::new(),
            bands: Vec::new(),
            supported_iftypes_seen: false,
        }
    }

    fn merge(&mut self, attributes: Vec<Nl80211Attr>) -> Result<(), DiscoveryError> {
        let fragment = Self::parse_fragment(attributes)?;
        self.validate_fragment(&fragment)?;
        self.apply_fragment(fragment)
    }

    fn parse_fragment(attributes: Vec<Nl80211Attr>) -> Result<Self, DiscoveryError> {
        let mut fragment = Self::new(0);
        for attribute in attributes {
            match attribute {
                Nl80211Attr::WiphyName(value) => {
                    validate_phy_name(&value)?;
                    // Split records describe one snapshot, not a last-writer-wins rename
                    if fragment.name.as_ref().is_some_and(|name| name != &value) {
                        return Err(DiscoveryError::InvalidValue {
                            field: "physical radio name",
                            reason: "conflicting names for one physical radio",
                        });
                    }
                    fragment.name = Some(value);
                }
                Nl80211Attr::SupportedIftypes(values) => {
                    fragment.supported_iftypes_seen = true;
                    for mode in values.into_iter().map(supported_mode) {
                        add_mode(&mut fragment.modes, mode)?;
                    }
                }
                Nl80211Attr::SoftwareIftypes(values) => {
                    // Software-managed modes are a subset, not a complete list
                    for mode in values.into_iter().map(interface_mode) {
                        add_mode(&mut fragment.modes, mode)?;
                    }
                }
                Nl80211Attr::WiphyBands(values) => {
                    for value in values {
                        let value = band(value)?;
                        if let Some(existing) = fragment
                            .bands
                            .iter_mut()
                            .find(|existing| existing.kind() == value.kind())
                        {
                            existing.merge(&value)?;
                        } else {
                            validate_count(
                                "bands per physical radio",
                                fragment.bands.len() + 1,
                                MAX_BANDS_PER_PHY,
                            )?;
                            fragment.bands.push(value);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(fragment)
    }

    /// Check all merge invariants up front so a rejected fragment leaves `self` untouched
    fn validate_fragment(&self, fragment: &Self) -> Result<(), DiscoveryError> {
        if let (Some(existing), Some(incoming)) = (self.name.as_deref(), fragment.name.as_deref())
            && existing != incoming
        {
            return Err(DiscoveryError::InvalidValue {
                field: "physical radio name",
                reason: "conflicting names for one physical radio",
            });
        }
        let added_modes = fragment
            .modes
            .iter()
            .filter(|mode| !self.modes.contains(mode))
            .count();
        validate_count(
            "modes per physical radio",
            self.modes.len() + added_modes,
            MAX_MODES_PER_PHY,
        )?;
        let mut added_bands = 0_usize;
        for incoming in &fragment.bands {
            if let Some(existing) = self.bands.iter().find(|b| b.kind() == incoming.kind()) {
                let added_channels = existing.count_new_channels(incoming);
                validate_count(
                    "unique channel frequencies per band",
                    existing.channels().len() + added_channels,
                    MAX_UNIQUE_CHANNELS,
                )?;
            } else {
                added_bands += 1;
            }
        }
        validate_count(
            "bands per physical radio",
            self.bands.len() + added_bands,
            MAX_BANDS_PER_PHY,
        )
    }

    fn apply_fragment(&mut self, fragment: Self) -> Result<(), DiscoveryError> {
        if let Some(name) = fragment.name {
            self.name = Some(name);
        }
        self.supported_iftypes_seen |= fragment.supported_iftypes_seen;
        for mode in fragment.modes {
            if !self.modes.contains(&mode) {
                self.modes.push(mode);
            }
        }
        for incoming in fragment.bands {
            if let Some(existing) = self
                .bands
                .iter_mut()
                .find(|existing| existing.kind() == incoming.kind())
            {
                existing.merge(&incoming)?;
            } else {
                self.bands.push(incoming);
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<PhyCapabilities, DiscoveryError> {
        let monitor_mode = if self.modes.contains(&WirelessMode::Monitor) {
            CapabilityState::Supported
        } else if self.supported_iftypes_seen {
            CapabilityState::Unsupported
        } else {
            CapabilityState::Unknown
        };
        PhyCapabilities::new_with_monitor_mode(
            self.id,
            self.name,
            self.modes,
            self.bands,
            monitor_mode,
            CapabilityState::Unknown,
        )
    }
}

fn add_mode(modes: &mut Vec<WirelessMode>, mode: WirelessMode) -> Result<(), DiscoveryError> {
    if modes.contains(&mode) {
        return Ok(());
    }
    validate_count(
        "modes per physical radio",
        modes.len() + 1,
        MAX_MODES_PER_PHY,
    )?;
    modes.push(mode);
    Ok(())
}

fn interface(attributes: Vec<Nl80211Attr>) -> Result<InterfaceRecord, DiscoveryError> {
    let mut index = None;
    let mut name = None;
    let mut phy = None;
    let mut mode = None;
    let mut wdev = None;
    for attribute in attributes {
        match attribute {
            Nl80211Attr::IfIndex(value) => set_once(&mut index, value, "interface index")?,
            Nl80211Attr::IfName(value) => set_once(&mut name, value, "interface name")?,
            Nl80211Attr::Wiphy(value) => set_once(&mut phy, value, "physical radio ID")?,
            Nl80211Attr::Wdev(value) => set_once(&mut wdev, value, "wireless device ID")?,
            Nl80211Attr::IfType(value) => {
                set_once(&mut mode, interface_mode(value), "interface mode")?;
            }
            _ => {}
        }
    }
    // These kernel interface types represent wireless devices without a netdev
    if matches!(
        mode,
        Some(
            WirelessMode::P2pDevice
                | WirelessMode::NeighborAwareness
                | WirelessMode::Other(NL80211_IFTYPE_PD)
        )
    ) {
        if index.is_some() || name.is_some() {
            return Err(DiscoveryError::InvalidValue {
                field: "non-netdev interface",
                reason: "non-netdev interface has a network-device identity",
            });
        }
        let phy = phy.ok_or(DiscoveryError::MissingAttribute("physical radio ID"))?;
        wdev.ok_or(DiscoveryError::MissingAttribute("wireless device ID"))?;
        return Ok(InterfaceRecord::NonNetdev(phy));
    }
    Ok(InterfaceRecord::Netdev(InterfaceInfo::new(
        index.ok_or(DiscoveryError::MissingAttribute("interface index"))?,
        name.ok_or(DiscoveryError::MissingAttribute("interface name"))?,
        phy.ok_or(DiscoveryError::MissingAttribute("physical radio ID"))?,
        mode.ok_or(DiscoveryError::MissingAttribute("interface mode"))?,
    )?))
}

fn unique_attribute_u32(
    attributes: &[Nl80211Attr],
    predicate: impl Fn(&Nl80211Attr) -> Option<u32>,
    field: &'static str,
) -> Result<Option<u32>, DiscoveryError> {
    let mut output = None;
    for value in attributes.iter().filter_map(&predicate) {
        set_once(&mut output, value, field)?;
    }
    Ok(output)
}

fn set_once<T>(
    target: &mut Option<T>,
    value: T,
    field: &'static str,
) -> Result<(), DiscoveryError> {
    if target.is_some() {
        return Err(DiscoveryError::InvalidValue {
            field,
            reason: "attribute appears more than once",
        });
    }
    *target = Some(value);
    Ok(())
}

#[cfg(test)]
#[path = "../tests/discover/mod.rs"]
mod tests;
