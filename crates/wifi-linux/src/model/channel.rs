use super::validate_count;
use crate::DiscoveryError;
use serde::Serialize;

/// Maximum raw channel records accepted for one band before normalization
pub const MAX_CHANNEL_RECORDS: usize = 1_024;

/// Maximum distinct channel frequencies retained for one band after normalization
pub const MAX_UNIQUE_CHANNELS: usize = 1_024;

/// Physical radio band reported by `nl80211`
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum BandKind {
    Ghz2,
    Ghz5,
    Ghz6,
    Ghz60,
    SubGhz,
    LightCommunication,
    Other(u16),
}

/// One frequency and its current regulatory restrictions and capabilities
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ChannelCapability {
    frequency_mhz: u32,
    // Restriction evidence accumulates when kernel fragments describe one frequency
    restrictions: ChannelRestrictions,
    // Monitor permission is positive capability evidence, kept separate from restrictions
    monitor_permitted: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct ChannelRestrictions {
    disabled: bool,
    no_initiate_radiation: bool,
    radar_required: bool,
}

impl ChannelRestrictions {
    const NONE: Self = Self {
        disabled: false,
        no_initiate_radiation: false,
        radar_required: false,
    };

    const fn merge(&mut self, other: Self) {
        // Every observed restriction remains set after normalization
        self.disabled |= other.disabled;
        self.no_initiate_radiation |= other.no_initiate_radiation;
        self.radar_required |= other.radar_required;
    }
}

impl ChannelCapability {
    /// Build a checked frequency record
    ///
    /// # Errors
    ///
    /// Returns [`DiscoveryError`] when the frequency is zero
    pub const fn new(frequency_mhz: u32) -> Result<Self, DiscoveryError> {
        if frequency_mhz == 0 {
            return Err(DiscoveryError::InvalidValue {
                field: "frequency",
                reason: "frequency must be nonzero",
            });
        }
        Ok(Self {
            frequency_mhz,
            restrictions: ChannelRestrictions::NONE,
            monitor_permitted: false,
        })
    }

    #[must_use]
    pub const fn with_disabled(mut self) -> Self {
        self.restrictions.disabled = true;
        self
    }

    #[must_use]
    pub const fn with_no_initiate_radiation(mut self) -> Self {
        self.restrictions.no_initiate_radiation = true;
        self
    }

    #[must_use]
    pub const fn with_radar_required(mut self) -> Self {
        self.restrictions.radar_required = true;
        self
    }

    #[must_use]
    pub const fn with_monitor_permitted(mut self) -> Self {
        self.monitor_permitted = true;
        self
    }

    #[must_use]
    pub const fn frequency_mhz(self) -> u32 {
        self.frequency_mhz
    }

    #[must_use]
    pub const fn disabled(self) -> bool {
        self.restrictions.disabled
    }

    #[must_use]
    pub const fn no_initiate_radiation(self) -> bool {
        self.restrictions.no_initiate_radiation
    }

    #[must_use]
    pub const fn radar_required(self) -> bool {
        self.restrictions.radar_required
    }

    #[must_use]
    pub const fn monitor_permitted(self) -> bool {
        self.monitor_permitted
    }

    const fn merge(&mut self, other: Self) {
        // A restriction observed in any equivalent record remains visible
        self.restrictions.merge(other.restrictions);
        // Positive monitor evidence also survives record normalization
        self.monitor_permitted |= other.monitor_permitted;
    }
}

/// Checked channel set for one radio band
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Band {
    kind: BandKind,
    channels: Vec<ChannelCapability>,
}

impl Band {
    /// Build a bounded, sorted channel set
    ///
    /// Raw records are limited by [`MAX_CHANNEL_RECORDS`] before equivalent
    /// frequencies are merged. The normalized set is limited by
    /// [`MAX_UNIQUE_CHANNELS`] afterward
    ///
    /// # Errors
    ///
    /// Returns [`DiscoveryError`] when the channel budget is exceeded
    pub fn new(kind: BandKind, channels: Vec<ChannelCapability>) -> Result<Self, DiscoveryError> {
        Ok(Self {
            kind,
            channels: normalize_channels(channels)?,
        })
    }

    #[must_use]
    pub const fn kind(&self) -> BandKind {
        self.kind
    }

    #[must_use]
    pub fn channels(&self) -> &[ChannelCapability] {
        &self.channels
    }

    pub(crate) fn merge(&mut self, other: &Self) -> Result<(), DiscoveryError> {
        // Both channel slices are already sorted and deduplicated by frequency_mhz
        let merged = merge_sorted_channels(&self.channels, &other.channels)?;
        self.channels = merged;
        Ok(())
    }

    /// Count frequencies in `other` that do not already appear in `self`
    pub(crate) fn count_new_channels(&self, other: &Self) -> usize {
        let mut left = self.channels.iter().peekable();
        let mut right = other.channels.iter().peekable();
        let mut added = 0_usize;
        while let Some(&rhs) = right.peek() {
            match left.peek() {
                Some(&lhs) if lhs.frequency_mhz < rhs.frequency_mhz => {
                    left.next();
                }
                Some(&lhs) if lhs.frequency_mhz == rhs.frequency_mhz => {
                    left.next();
                    right.next();
                }
                _ => {
                    added += 1;
                    right.next();
                }
            }
        }
        added
    }
}

fn merge_sorted_channels(
    left: &[ChannelCapability],
    right: &[ChannelCapability],
) -> Result<Vec<ChannelCapability>, DiscoveryError> {
    let mut merged = Vec::with_capacity(left.len().max(right.len()));
    let mut left_iter = left.iter().copied().peekable();
    let mut right_iter = right.iter().copied().peekable();
    loop {
        let next = match (left_iter.peek(), right_iter.peek()) {
            (Some(lhs), Some(rhs)) => match lhs.frequency_mhz.cmp(&rhs.frequency_mhz) {
                std::cmp::Ordering::Less => left_iter.next(),
                std::cmp::Ordering::Greater => right_iter.next(),
                std::cmp::Ordering::Equal => {
                    let Some(mut combined) = left_iter.next() else {
                        break;
                    };
                    if let Some(duplicate) = right_iter.next() {
                        combined.merge(duplicate);
                    }
                    Some(combined)
                }
            },
            (Some(_), None) => left_iter.next(),
            (None, Some(_)) => right_iter.next(),
            (None, None) => break,
        };
        if let Some(channel) = next {
            merged.push(channel);
        }
    }
    validate_count(
        "unique channel frequencies per band",
        merged.len(),
        MAX_UNIQUE_CHANNELS,
    )?;
    Ok(merged)
}

fn normalize_channels(
    mut channels: Vec<ChannelCapability>,
) -> Result<Vec<ChannelCapability>, DiscoveryError> {
    validate_count(
        "channel records per band",
        channels.len(),
        MAX_CHANNEL_RECORDS,
    )?;
    channels.sort_by_key(|channel| channel.frequency_mhz);
    let mut normalized: Vec<ChannelCapability> = Vec::with_capacity(channels.len());
    for channel in channels {
        if let Some(existing) = normalized.last_mut()
            && existing.frequency_mhz == channel.frequency_mhz
        {
            existing.merge(channel);
            continue;
        }
        normalized.push(channel);
    }
    validate_count(
        "unique channel frequencies per band",
        normalized.len(),
        MAX_UNIQUE_CHANNELS,
    )?;
    Ok(normalized)
}
