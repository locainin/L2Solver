use std::error::Error;

use proptest::prelude::*;
use wifi_linux::{
    Band, BandKind, CapabilityState, ChannelCapability, DiscoveryError, InterfaceInfo,
    MAX_CHANNEL_RECORDS, MAX_UNIQUE_CHANNELS, PhyCapabilities, WirelessInventory, WirelessMode,
};

type TestResult = Result<(), Box<dyn Error>>;

fn phy(
    id: u32,
    name: Option<&str>,
    modes: Vec<WirelessMode>,
    bands: Vec<Band>,
) -> Result<PhyCapabilities, DiscoveryError> {
    PhyCapabilities::new(
        id,
        name.map(String::from),
        modes,
        bands,
        CapabilityState::Unknown,
    )
}

fn channel_for_bits(freq: u32, bits: u8) -> Result<ChannelCapability, DiscoveryError> {
    let mut ch = ChannelCapability::new(freq)?;
    if bits & 0b0001 != 0 {
        ch = ch.with_disabled();
    }
    if bits & 0b0010 != 0 {
        ch = ch.with_no_initiate_radiation();
    }
    if bits & 0b0100 != 0 {
        ch = ch.with_radar_required();
    }
    if bits & 0b1000 != 0 {
        ch = ch.with_monitor_permitted();
    }
    Ok(ch)
}

#[track_caller]
fn assert_flags(channel: ChannelCapability, expected: [bool; 4]) {
    assert_eq!(
        [
            channel.disabled(),
            channel.no_initiate_radiation(),
            channel.radar_required(),
            channel.monitor_permitted(),
        ],
        expected
    );
}

fn permutations(values: &[ChannelCapability]) -> Vec<Vec<ChannelCapability>> {
    let Some((&first, rest)) = values.split_first() else {
        return vec![Vec::new()];
    };
    let mut output = Vec::new();
    for perm in permutations(rest) {
        for pos in 0..=perm.len() {
            let mut candidate = perm.clone();
            candidate.insert(pos, first);
            output.push(candidate);
        }
    }
    output
}

#[test]
fn operator_labels_and_errors_are_stable() {
    for (state, label) in [
        (CapabilityState::Supported, "yes"),
        (CapabilityState::Unsupported, "no"),
        (CapabilityState::Unknown, "unknown"),
    ] {
        assert_eq!(state.as_str(), label);
    }
    for (mode, label) in [
        (WirelessMode::Station, "station"),
        (WirelessMode::AccessPoint, "ap"),
        (WirelessMode::Other(99), "other"),
    ] {
        assert_eq!(mode.as_str(), label);
    }
    let errors = [
        (
            DiscoveryError::Netlink("permission denied".into()),
            "nl80211 discovery failed: permission denied",
        ),
        (
            DiscoveryError::MissingAttribute("interface index"),
            "nl80211 response lacks interface index",
        ),
        (
            DiscoveryError::InvalidValue {
                field: "frequency",
                reason: "frequency must be nonzero",
            },
            "invalid nl80211 frequency: frequency must be nonzero",
        ),
        (
            DiscoveryError::ResourceLimit {
                field: "interfaces",
                count: 4_097,
                maximum: 4_096,
            },
            "nl80211 interfaces count 4097 exceeds limit 4096",
        ),
        (
            DiscoveryError::DuplicateIdentity {
                field: "interface",
                value: 3,
            },
            "duplicate nl80211 interface identity 3",
        ),
        (
            DiscoveryError::UnknownPhy {
                interface: 7,
                phy: 9,
            },
            "nl80211 interface 7 refers to unknown physical radio 9",
        ),
    ];
    for (err, expected) in errors {
        assert_eq!(err.to_string(), expected);
    }
}

#[test]
fn normalized_inventory_and_split_bands() -> TestResult {
    let bands = vec![
        Band::new(
            BandKind::Ghz5,
            vec![
                ChannelCapability::new(5_180)?,
                ChannelCapability::new(5_180)?,
            ],
        )?,
        Band::new(BandKind::Ghz2, vec![ChannelCapability::new(2_412)?])?,
    ];
    let p = phy(
        2,
        Some("phy2"),
        vec![WirelessMode::Station, WirelessMode::Monitor],
        bands,
    )?;
    let iface = InterfaceInfo::new(9, "wlp2s0".into(), 2, WirelessMode::Station)?;
    let inv = WirelessInventory::new(vec![p], vec![iface])?;
    let p = inv.phys().first().ok_or("missing phy")?;
    let b0 = p.bands().first().ok_or("missing b0")?;
    let b1 = p.bands().get(1).ok_or("missing b1")?;
    let i = inv.interfaces().first().ok_or("missing iface")?;

    assert_eq!(
        (inv.phys().len(), b0.kind(), b1.channels().len()),
        (1, BandKind::Ghz2, 1)
    );
    assert_eq!(
        (i.name(), i.index(), i.phy(), i.mode()),
        ("wlp2s0", 9, 2, WirelessMode::Station)
    );
    assert_eq!((p.id(), p.name()), (2, Some("phy2")));
    assert_eq!(p.modes(), &[WirelessMode::Station, WirelessMode::Monitor]);
    assert_eq!(
        (p.monitor_mode(), p.injection()),
        (CapabilityState::Supported, CapabilityState::Unknown)
    );

    let merged_phy = phy(
        1,
        None,
        vec![],
        vec![
            Band::new(BandKind::Ghz5, vec![ChannelCapability::new(5_180)?])?,
            Band::new(BandKind::Ghz5, vec![ChannelCapability::new(5_200)?])?,
        ],
    )?;
    let band = merged_phy.bands().first().ok_or("missing merged band")?;
    let freqs: Vec<_> = band
        .channels()
        .iter()
        .copied()
        .map(ChannelCapability::frequency_mhz)
        .collect();
    assert_eq!((merged_phy.bands().len(), freqs), (1, vec![5_180, 5_200]));
    Ok(())
}

#[test]
fn channel_flags_merge_and_monotonicity() -> TestResult {
    let flag_cases = [
        (5_240, 0b0000, [false, false, false, false]),
        (5_245, 0b0001, [true, false, false, false]),
        (5_250, 0b0010, [false, true, false, false]),
        (5_255, 0b0100, [false, false, true, false]),
        (5_260, 0b1000, [false, false, false, true]),
        (5_265, 0b1111, [true, true, true, true]),
    ];
    for (freq, bits, expected) in flag_cases {
        let ch = channel_for_bits(freq, bits)?;
        assert_eq!(ch.frequency_mhz(), freq);
        assert_flags(ch, expected);
    }

    let records = [
        channel_for_bits(5_265, 0b0001)?,
        channel_for_bits(5_265, 0b0010)?,
        channel_for_bits(5_265, 0b0100)?,
        channel_for_bits(5_265, 0b1000)?,
    ];
    let expected = Band::new(BandKind::Ghz5, records.to_vec())?;
    for perm in permutations(&records) {
        assert_eq!(Band::new(BandKind::Ghz5, perm)?, expected);
    }
    assert_flags(*expected.channels().first().ok_or("missing")?, [true; 4]);

    let plain = ChannelCapability::new(5_270)?;
    let restricted = channel_for_bits(5_270, 0b0111)?;
    let before = Band::new(BandKind::Ghz5, vec![plain])?;
    let after = Band::new(BandKind::Ghz5, vec![plain, restricted])?;
    assert_flags(*before.channels().first().ok_or("missing")?, [false; 4]);
    assert_flags(
        *after.channels().first().ok_or("missing")?,
        [true, true, true, false],
    );
    Ok(())
}

#[test]
fn split_band_deduplication_and_channel_limits() -> TestResult {
    let ch = ChannelCapability::new(5_280)?.with_disabled();
    let b1 = Band::new(BandKind::Ghz5, vec![ch; MAX_CHANNEL_RECORDS])?;
    let b2 = Band::new(BandKind::Ghz5, vec![ch; MAX_CHANNEL_RECORDS])?;
    let p = phy(1, None, vec![], vec![b1, b2])?;
    let band = p.bands().first().ok_or("missing merged band")?;
    assert_eq!(band.channels().len(), 1);
    assert_eq!(
        band.channels()
            .first()
            .copied()
            .map(ChannelCapability::disabled),
        Some(true)
    );

    let dup = ChannelCapability::new(5_285)?;
    assert_eq!(
        Band::new(BandKind::Ghz5, vec![dup; MAX_CHANNEL_RECORDS + 1]),
        Err(DiscoveryError::ResourceLimit {
            field: "channel records per band",
            count: MAX_CHANNEL_RECORDS + 1,
            maximum: MAX_CHANNEL_RECORDS,
        })
    );

    let channels = (0..MAX_UNIQUE_CHANNELS)
        .map(|o| ChannelCapability::new(5_000 + u32::try_from(o).unwrap_or(0)))
        .collect::<Result<Vec<_>, _>>()?;
    let first = Band::new(BandKind::Ghz5, channels)?;
    let second = Band::new(BandKind::Ghz5, vec![ChannelCapability::new(7_000)?])?;
    assert_eq!(
        phy(1, None, vec![], vec![first, second]),
        Err(DiscoveryError::ResourceLimit {
            field: "unique channel frequencies per band",
            count: MAX_UNIQUE_CHANNELS + 1,
            maximum: MAX_UNIQUE_CHANNELS,
        })
    );
    Ok(())
}

#[test]
fn identity_validation_and_mode_inference() -> TestResult {
    assert!(InterfaceInfo::new(0, "wlan0".into(), 1, WirelessMode::Station).is_err());
    assert!(InterfaceInfo::new(1, "bad\0name".into(), 1, WirelessMode::Station).is_err());
    assert!(phy(1, Some(""), vec![], vec![]).is_err());

    let p = phy(1, None, vec![], vec![])?;
    let iface = InterfaceInfo::new(1, "mon0".into(), 1, WirelessMode::Monitor)?;
    assert!(WirelessInventory::new(vec![p.clone(), p], vec![]).is_err());
    assert!(WirelessInventory::new(vec![], vec![iface.clone(), iface]).is_err());

    for (mode, expected_monitor) in [
        (WirelessMode::Monitor, CapabilityState::Supported),
        (WirelessMode::Station, CapabilityState::Unknown),
    ] {
        let p = phy(1, None, vec![mode], vec![])?;
        assert_eq!(
            (p.monitor_mode(), p.injection()),
            (expected_monitor, CapabilityState::Unknown)
        );
    }

    let p2 = phy(2, None, vec![], vec![])?;
    let orphan = InterfaceInfo::new(7, "wlan0".into(), 9, WirelessMode::Station)?;
    assert_eq!(
        WirelessInventory::new(vec![p2], vec![orphan]),
        Err(DiscoveryError::UnknownPhy {
            interface: 7,
            phy: 9
        })
    );
    Ok(())
}

#[test]
fn capability_limits() -> TestResult {
    let ch = ChannelCapability::new(2_412)?;
    assert!(Band::new(BandKind::Ghz2, vec![ch; 1_024]).is_ok());
    assert!(Band::new(BandKind::Ghz2, vec![ch; 1_025]).is_err());

    let band = Band::new(BandKind::Ghz2, vec![ch])?;
    assert!(phy(1, None, vec![WirelessMode::Station; 32], vec![]).is_ok());
    assert!(phy(1, None, vec![WirelessMode::Station; 33], vec![]).is_err());
    assert!(phy(1, None, vec![], vec![band.clone(); 16]).is_ok());
    assert!(phy(1, None, vec![], vec![band; 17]).is_err());

    let make_phys = |n| {
        (0..n)
            .map(|id| phy(id, None, vec![], vec![]))
            .collect::<Result<Vec<_>, _>>()
    };
    assert!(WirelessInventory::new(make_phys(256)?, vec![]).is_ok());
    assert!(WirelessInventory::new(make_phys(257)?, vec![]).is_err());

    let base_phy = phy(1, None, vec![], vec![])?;
    let make_ifaces = |n| {
        (1..=n)
            .map(|i| InterfaceInfo::new(i, format!("w{i}"), 1, WirelessMode::Station))
            .collect::<Result<Vec<_>, _>>()
    };
    assert!(WirelessInventory::new(vec![base_phy.clone()], make_ifaces(4_096)?).is_ok());
    assert!(WirelessInventory::new(vec![base_phy], make_ifaces(4_097)?).is_err());
    Ok(())
}

proptest! {
    #[test]
    fn equivalent_channel_records_order_independent(bits in prop::collection::vec(any::<u8>(), 1..=12)) {
        let Ok(records) = bits.iter().map(|&b| channel_for_bits(5_290, b)).collect::<Result<Vec<_>, _>>() else {
            prop_assert!(false, "fixed frequency must be valid");
            return Ok(());
        };
        let mut reversed = records.clone();
        reversed.reverse();
        prop_assert_eq!(Band::new(BandKind::Ghz5, records), Band::new(BandKind::Ghz5, reversed));
    }

    #[test]
    fn restriction_observations_are_monotonic(base_bits in any::<u8>(), added_bits in any::<u8>()) {
        let (Ok(base), Ok(added)) = (channel_for_bits(5_290, base_bits), channel_for_bits(5_290, added_bits)) else {
            prop_assert!(false, "fixed frequency must be valid");
            return Ok(());
        };
        let (Ok(before), Ok(after)) = (
            Band::new(BandKind::Ghz5, vec![base]),
            Band::new(BandKind::Ghz5, vec![base, added]),
        ) else {
            prop_assert!(false, "records stay below limit");
            return Ok(());
        };
        let (Some(b), Some(a)) = (before.channels().first(), after.channels().first()) else {
            prop_assert!(false, "merged band must have one channel");
            return Ok(());
        };
        prop_assert!(!b.disabled() || a.disabled());
        prop_assert!(!b.no_initiate_radiation() || a.no_initiate_radiation());
        prop_assert!(!b.radar_required() || a.radar_required());
        prop_assert!(!b.monitor_permitted() || a.monitor_permitted());
    }
}
