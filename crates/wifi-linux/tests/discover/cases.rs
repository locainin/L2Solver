use super::{TestResult, assert_invalid, assert_limit, band, discover, msg, normalize_messages};
use crate::{CapabilityState, MAX_CHANNEL_RECORDS, WirelessMode};
use proptest::prelude::*;
use wl_nl80211::{
    Nl80211Attr as A, Nl80211Band, Nl80211BandInfo, Nl80211BandType, Nl80211Frequency,
    Nl80211FrequencyInfo, Nl80211IfMode, Nl80211InterfaceType as IfType,
};

#[test]
fn wiphy_dump_merges_fragments_and_monitor_evidence() -> TestResult {
    let first = msg(vec![
        A::Wiphy(7),
        A::WiphyName("phy7".into()),
        A::SupportedIftypes(vec![Nl80211IfMode::Station]),
        A::WiphyBands(vec![band(&[5_180])]),
    ]);
    let second = msg(vec![A::Wiphy(7), A::WiphyBands(vec![band(&[5_200])])]);
    let inv = normalize_messages(vec![first, second], vec![])?;
    let phy = inv.phys().first().ok_or("missing phy")?;
    let chans = phy.bands().first().ok_or("missing band")?.channels();
    assert_eq!((inv.phys().len(), chans.len()), (1, 2));
    assert_eq!(phy.modes(), &[WirelessMode::Station]);

    let full_sta = msg(vec![
        A::Wiphy(7),
        A::SupportedIftypes(vec![Nl80211IfMode::Station]),
    ]);
    let sw_mon = msg(vec![A::Wiphy(7), A::SoftwareIftypes(vec![IfType::Monitor])]);
    let cases = [
        (
            vec![msg(vec![
                A::Wiphy(7),
                A::SoftwareIftypes(vec![IfType::ApVlan]),
            ])],
            CapabilityState::Unknown,
        ),
        (vec![full_sta.clone()], CapabilityState::Unsupported),
        (vec![sw_mon.clone()], CapabilityState::Supported),
        (
            vec![full_sta.clone(), sw_mon.clone()],
            CapabilityState::Supported,
        ),
        (vec![sw_mon, full_sta], CapabilityState::Supported),
        (
            vec![msg(vec![
                A::Wiphy(7),
                A::SupportedIftypes(vec![Nl80211IfMode::Monitor]),
            ])],
            CapabilityState::Supported,
        ),
    ];
    for (records, expected) in cases {
        let inv = normalize_messages(records, vec![])?;
        assert_eq!(
            inv.phys().first().map(crate::PhyCapabilities::monitor_mode),
            Some(expected)
        );
    }
    Ok(())
}

#[test]
fn conflicting_and_duplicate_attributes_rejected() {
    for names in [["phy-old", "phy-new"], ["phy-new", "phy-old"]] {
        let recs = names
            .into_iter()
            .map(|n| msg(vec![A::Wiphy(7), A::WiphyName(n.into())]))
            .collect();
        assert_invalid(&normalize_messages(recs, vec![]), "physical radio name");
    }
    for [a, b] in [[1, 2], [2, 1]] {
        let iface = msg(vec![
            A::IfIndex(a),
            A::IfIndex(b),
            A::IfName("wlan0".into()),
            A::Wiphy(7),
            A::IfType(IfType::Station),
        ]);
        assert_invalid(&normalize_messages(vec![], vec![iface]), "interface index");
    }
    for [a, b] in [[7, 8], [8, 7]] {
        assert_invalid(
            &normalize_messages(vec![msg(vec![A::Wiphy(a), A::Wiphy(b)])], vec![]),
            "physical radio ID",
        );
    }
    for [a, b] in [[5_180, 5_200], [5_200, 5_180]] {
        let physical = msg(vec![
            A::Wiphy(7),
            A::WiphyBands(vec![Nl80211Band {
                kind: Nl80211BandType::Band5GHz,
                info: vec![Nl80211BandInfo::Freqs(vec![Nl80211Frequency {
                    index: 1,
                    info: vec![Nl80211FrequencyInfo::Freq(a), Nl80211FrequencyInfo::Freq(b)],
                }])],
            }]),
        ]);
        assert_invalid(
            &normalize_messages(vec![physical], vec![]),
            "channel frequency",
        );
    }
}

#[test]
fn dump_and_band_limits_enforced_while_collecting() {
    let mut phys = discover::PhysicalAccumulator::new();
    let res = (0..=256)
        .map(|id| phys.merge(vec![A::Wiphy(id)]))
        .find(Result::is_err)
        .unwrap_or(Ok(()));
    assert_limit(&res, "physical radios", 257, 256);

    let mut frags = discover::PhysicalAccumulator::new();
    let res = (0..=4_096)
        .map(|_| frags.merge(vec![A::Wiphy(7)]))
        .find(Result::is_err)
        .unwrap_or(Ok(()));
    assert_limit(&res, "physical dump records", 4_097, 4_096);

    let freqs: Vec<_> = (0..=MAX_CHANNEL_RECORDS)
        .map(|o| 5_000_u32 + u32::try_from(o).unwrap_or_default())
        .collect();
    assert_limit(
        &normalize_messages(
            vec![msg(vec![A::Wiphy(7), A::WiphyBands(vec![band(&freqs)])])],
            vec![],
        ),
        "channel records per band",
        MAX_CHANNEL_RECORDS + 1,
        MAX_CHANNEL_RECORDS,
    );

    let mut ifaces = discover::InterfaceAccumulator::new();
    let res = (1..=4_097)
        .map(|i| {
            ifaces.push(msg(vec![
                A::IfIndex(i),
                A::IfName(format!("w{i}")),
                A::Wiphy(1),
                A::IfType(IfType::Station),
            ]))
        })
        .find(Result::is_err)
        .unwrap_or(Ok(()));
    assert_limit(&res, "interfaces", 4_097, 4_096);

    let mut non_netdev = discover::InterfaceAccumulator::new();
    let res = (0..=4_096)
        .map(|_| {
            non_netdev.push(msg(vec![
                A::Wiphy(7),
                A::Wdev(2),
                A::IfType(IfType::P2pDevice),
            ]))
        })
        .find(Result::is_err)
        .unwrap_or(Ok(()));
    assert_limit(&res, "interfaces", 4_097, 4_096);
}

#[test]
fn non_netdev_records_handling_and_rejection() -> TestResult {
    let physical = vec![msg(vec![A::Wiphy(7)])];
    let mut devices: Vec<_> = [IfType::P2pDevice, IfType::Nan, IfType::Other(14)]
        .into_iter()
        .enumerate()
        .map(|(i, mode)| {
            msg(vec![
                A::Wiphy(7),
                A::Wdev(u64::try_from(i).unwrap_or_default() + 1),
                A::IfType(mode),
            ])
        })
        .collect();
    devices.push(msg(vec![
        A::Wiphy(7),
        A::IfIndex(9),
        A::IfName("wlan0".into()),
        A::IfType(IfType::Station),
    ]));
    let inv = normalize_messages(physical.clone(), devices)?;
    assert_eq!(inv.interfaces().len(), 1);
    assert_eq!(
        inv.interfaces().first().map(crate::InterfaceInfo::index),
        Some(9)
    );

    let bad_cases = [
        vec![A::Wiphy(7), A::IfType(IfType::P2pDevice)],
        vec![A::Wdev(2), A::IfType(IfType::Nan)],
        vec![
            A::Wiphy(7),
            A::Wdev(2),
            A::Wdev(3),
            A::IfType(IfType::Other(14)),
        ],
        vec![
            A::Wiphy(7),
            A::Wdev(2),
            A::IfIndex(9),
            A::IfType(IfType::P2pDevice),
        ],
        vec![
            A::Wiphy(7),
            A::Wdev(2),
            A::IfName("unexpected".into()),
            A::IfType(IfType::Nan),
        ],
        vec![A::Wiphy(7), A::Wdev(2), A::IfType(IfType::Other(13))],
    ];
    for attrs in bad_cases {
        assert!(
            discover::InterfaceAccumulator::new()
                .push(msg(attrs))
                .is_err()
        );
    }

    let unknown = vec![msg(vec![
        A::Wiphy(9),
        A::Wdev(2),
        A::IfType(IfType::P2pDevice),
    ])];
    assert_invalid(&normalize_messages(physical, unknown), "physical radio ID");
    Ok(())
}

#[test]
fn rejected_physical_not_partial_state() -> TestResult {
    let mut physical = discover::PhysicalAccumulator::new();
    assert_invalid(
        &physical.merge(vec![
            A::Wiphy(7),
            A::SupportedIftypes(vec![Nl80211IfMode::Station]),
            A::WiphyName(String::new()),
        ]),
        "physical radio name",
    );
    physical.merge(vec![A::Wiphy(7), A::WiphyName("phy7".into())])?;
    let normalized = physical.finish()?;
    assert_eq!(normalized.first().ok_or("missing phy")?.modes(), []);
    Ok(())
}

proptest! {
    #[test]
    fn radio_fragments_independent_arrival(
        inputs in prop::collection::vec((any::<u8>(), any::<u8>()), 1..24)
    ) {
        let records: Vec<_> = inputs.iter().map(|(_, ch)| msg(vec![
            A::Wiphy(7),
            A::WiphyName("phy7".into()),
            A::SupportedIftypes(vec![Nl80211IfMode::Station]),
            A::WiphyBands(vec![band(&[5_000 + u32::from(*ch) * 5])]),
        ])).collect();
        let expected = normalize_messages(records.clone(), vec![]);
        prop_assert!(expected.is_ok());
        let mut reordered: Vec<_> = inputs.iter().zip(records).collect();
        reordered.sort_by_key(|((rank, _), _)| *rank);
        let actual = normalize_messages(reordered.into_iter().map(|(_, v)| v).collect(), vec![]);
        prop_assert_eq!(actual, expected);
    }
}

#[test]
fn split_records_enforce_limits_before_finalization() -> TestResult {
    use crate::model::{MAX_BANDS_PER_PHY, MAX_MODES_PER_PHY};

    let mut radio = discover::RawPhy::new(7);
    let modes = |id| A::SupportedIftypes(vec![Nl80211IfMode::Other(id)]);
    let bands = |id| {
        A::WiphyBands(vec![Nl80211Band {
            kind: Nl80211BandType::Other(id),
            info: vec![],
        }])
    };
    for index in 0..MAX_MODES_PER_PHY {
        radio.merge(vec![modes(u16::try_from(index)?)])?;
    }
    for index in 0..MAX_BANDS_PER_PHY {
        radio.merge(vec![bands(u16::try_from(index)?)])?;
    }
    // Repeated records consume no extra slots, even at capacity
    radio.merge(vec![modes(0), bands(0)])?;
    assert_limit(
        &radio.merge(vec![modes(u16::MAX)]),
        "modes per physical radio",
        MAX_MODES_PER_PHY + 1,
        MAX_MODES_PER_PHY,
    );
    assert_limit(
        &radio.merge(vec![bands(u16::MAX)]),
        "bands per physical radio",
        MAX_BANDS_PER_PHY + 1,
        MAX_BANDS_PER_PHY,
    );
    let retained = radio.finish()?;
    assert_eq!(retained.modes().len(), MAX_MODES_PER_PHY);
    assert_eq!(retained.bands().len(), MAX_BANDS_PER_PHY);
    Ok(())
}

#[test]
fn radio_name_limit_counts_bytes() -> TestResult {
    for invalid in ["", "phy\0suffix"] {
        let mut radio = discover::RawPhy::new(7);
        assert_invalid(
            &radio.merge(vec![A::WiphyName(invalid.into())]),
            "physical radio name",
        );
        assert_eq!(radio.finish()?.name(), None);
    }
    let name = "é".repeat(32);
    let inventory = normalize_messages(
        vec![msg(vec![A::Wiphy(7), A::WiphyName(name.clone())])],
        vec![],
    )?;
    assert_eq!(
        inventory
            .phys()
            .first()
            .and_then(crate::PhyCapabilities::name),
        Some(name.as_str())
    );
    let over = msg(vec![A::Wiphy(7), A::WiphyName(format!("{name}x"))]);
    assert_invalid(
        &normalize_messages(vec![over], vec![]),
        "physical radio name",
    );
    Ok(())
}
