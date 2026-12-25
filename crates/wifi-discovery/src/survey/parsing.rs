//! Small bounded parsers used by the observation flow

use crate::ObservationStatus;
use serde::{Deserialize, Serialize};
use wifi_codecs::{ElementIter, ElementKind};

const HT_OPERATION_MIN_LENGTH: usize = 22;

/// Operating frequency band derived from an 802.11 center frequency
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub enum FrequencyBand {
    Ghz2,
    Ghz5,
    Ghz6,
}

/// Advertised operating channel plus whether it came from DS Parameter Set (2.4 GHz IE 3)
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct AdvertisedChannel {
    pub channel: u16,
    pub from_ds: bool,
}

pub(super) fn ssid(elements: ElementIter<'_>) -> Result<Option<&[u8]>, &'static str> {
    let mut matches = elements
        .flatten()
        .filter(|element| element.kind() == ElementKind::Ssid);
    let Some(element) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        return Err("SSID element appears more than once");
    }
    if element.bytes().len() > 32 {
        return Err("SSID exceeds the 32-octet protocol limit");
    }
    if element.bytes().is_empty() {
        return Ok(None);
    }
    Ok(Some(element.bytes()))
}

pub(super) fn advertised_channel(
    elements: ElementIter<'_>,
) -> Result<Option<AdvertisedChannel>, &'static str> {
    let mut ds: Option<u16> = None;
    let mut ht: Option<u16> = None;
    for element in elements.flatten() {
        match element.kind() {
            ElementKind::DsParameter => {
                if ds.is_some() {
                    return Err("DS Parameter Set appears more than once");
                }
                let [channel] = element.bytes() else {
                    return Err("DS Parameter Set must contain exactly one channel octet");
                };
                if *channel == 0 || *channel > 233 {
                    return Err("DS Parameter Set channel is outside 1..=233");
                }
                ds = Some(u16::from(*channel));
            }
            ElementKind::HtOperation => {
                if ht.is_some() {
                    return Err("HT Operation appears more than once");
                }
                if element.bytes().len() < HT_OPERATION_MIN_LENGTH {
                    return Err("HT Operation must contain at least 22 octets");
                }
                let Some(&primary) = element.bytes().first() else {
                    return Err("HT Operation primary channel is missing");
                };
                if primary == 0 || primary > 233 {
                    return Err("HT Operation primary channel is outside 1..=233");
                }
                ht = Some(u16::from(primary));
            }
            _ => {}
        }
    }
    match (ds, ht) {
        (Some(ds_ch), Some(ht_ch)) if ds_ch != ht_ch => {
            Err("DS Parameter Set and HT Operation disagree on primary channel")
        }
        (Some(channel), _) => Ok(Some(AdvertisedChannel {
            channel,
            from_ds: true,
        })),
        (None, Some(channel)) => Ok(Some(AdvertisedChannel {
            channel,
            from_ds: false,
        })),
        (None, None) => Ok(None),
    }
}

/// Map an 802.11 center frequency in MHz to its `(FrequencyBand, channel)` pair
///
/// Rejects off-grid frequencies including invalid 6 GHz channels (6 GHz uses
/// 5935 MHz for channel 2 and 20 MHz stride 5955..=7115 for channels 1, 5, ..., 233)
#[must_use]
pub const fn band_channel_from_frequency(frequency_mhz: u16) -> Option<(FrequencyBand, u16)> {
    if frequency_mhz == 2_484 {
        return Some((FrequencyBand::Ghz2, 14));
    }
    if frequency_mhz == 5_935 {
        return Some((FrequencyBand::Ghz6, 2));
    }
    match frequency_mhz {
        2_412..=2_472 => {
            let delta = frequency_mhz - 2_407;
            if delta.is_multiple_of(5) {
                Some((FrequencyBand::Ghz2, delta / 5))
            } else {
                None
            }
        }
        5_005..=5_895 => {
            let delta = frequency_mhz - 5_000;
            if delta.is_multiple_of(5) {
                Some((FrequencyBand::Ghz5, delta / 5))
            } else {
                None
            }
        }
        5_955..=7_115 => {
            // 6 GHz 20 MHz operating classes place channels on 5955 + 20*k (ch = 1, 5, ..., 233)
            if (frequency_mhz - 5_955).is_multiple_of(20) {
                Some((FrequencyBand::Ghz6, (frequency_mhz - 5_950) / 5))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Map an 802.11 center frequency in MHz to its operating channel number
#[must_use]
pub const fn channel_from_frequency(frequency_mhz: u16) -> Option<u16> {
    match band_channel_from_frequency(frequency_mhz) {
        Some((_, channel)) => Some(channel),
        None => None,
    }
}

pub(super) const fn combine_status(
    left: ObservationStatus,
    right: ObservationStatus,
) -> ObservationStatus {
    if status_rank(left) >= status_rank(right) {
        left
    } else {
        right
    }
}

const fn status_rank(status: ObservationStatus) -> u8 {
    match status {
        ObservationStatus::Observed => 0,
        ObservationStatus::Protected => 1,
        ObservationStatus::Unsupported => 2,
        ObservationStatus::NonCanonical => 3,
        ObservationStatus::Incomplete => 4,
        ObservationStatus::Malformed => 5,
        ObservationStatus::ResourceLimited => 6,
    }
}
