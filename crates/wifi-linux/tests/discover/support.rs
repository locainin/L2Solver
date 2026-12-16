use super::discover;
use crate::{DiscoveryError, WirelessInventory};
use wl_nl80211::{
    Nl80211Attr as A, Nl80211Band, Nl80211BandInfo, Nl80211BandType, Nl80211Command,
    Nl80211Frequency, Nl80211FrequencyInfo, Nl80211Message,
};

pub(super) type TestResult = Result<(), Box<dyn std::error::Error>>;

pub(super) const fn msg(attributes: Vec<A>) -> Nl80211Message {
    Nl80211Message {
        cmd: Nl80211Command::NewWiphy,
        attributes,
    }
}

pub(super) fn band(frequencies: &[u32]) -> Nl80211Band {
    Nl80211Band {
        kind: Nl80211BandType::Band5GHz,
        info: vec![Nl80211BandInfo::Freqs(
            frequencies
                .iter()
                .map(|&f| Nl80211Frequency {
                    index: 1,
                    info: vec![Nl80211FrequencyInfo::Freq(f)],
                })
                .collect(),
        )],
    }
}

#[track_caller]
pub(super) fn assert_invalid<T: std::fmt::Debug>(res: &Result<T, DiscoveryError>, expected: &str) {
    assert!(matches!(res, Err(DiscoveryError::InvalidValue { field, .. }) if *field == expected));
}

#[track_caller]
pub(super) fn assert_limit<T: PartialEq + std::fmt::Debug>(
    res: &Result<T, DiscoveryError>,
    field: &'static str,
    count: usize,
    maximum: usize,
) {
    assert_eq!(
        *res,
        Err(DiscoveryError::ResourceLimit {
            field,
            count,
            maximum,
        })
    );
}

// Synthetic records follow the same accumulators and final validation as live dumps
pub(super) fn normalize_messages(
    physical_records: Vec<Nl80211Message>,
    interface_records: Vec<Nl80211Message>,
) -> Result<WirelessInventory, DiscoveryError> {
    let mut physical = discover::PhysicalAccumulator::new();
    for record in physical_records {
        physical.merge(record.attributes)?;
    }
    let mut interfaces = discover::InterfaceAccumulator::new();
    for record in interface_records {
        interfaces.push(record)?;
    }
    let physical = physical.finish()?;
    let interfaces = interfaces.finish(&physical)?;
    WirelessInventory::new(physical, interfaces)
}
