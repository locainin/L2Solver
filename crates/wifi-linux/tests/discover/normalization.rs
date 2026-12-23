use super::{TestResult, assert_limit, band};
use crate::{BandKind, ChannelCapability, MAX_CHANNEL_RECORDS, WirelessMode as Mode, normalize};
use wl_nl80211::{
    Nl80211Band, Nl80211BandInfo as Info, Nl80211BandType as Kind, Nl80211Frequency,
    Nl80211FrequencyInfo as F,
};

#[test]
fn mode_ids_preserve_identity_and_labels() {
    // Both nl80211 attributes use the same Linux interface type IDs at different widths
    for (id, expected, label) in [
        (1_u16, Mode::Adhoc, "adhoc"),
        (2, Mode::Station, "station"),
        (3, Mode::AccessPoint, "ap"),
        (4, Mode::AccessPointVlan, "ap-vlan"),
        (5, Mode::WirelessDistribution, "wds"),
        (6, Mode::Monitor, "monitor"),
        (7, Mode::Mesh, "mesh"),
        (8, Mode::P2pClient, "p2p-client"),
        (9, Mode::P2pGroupOwner, "p2p-go"),
        (10, Mode::P2pDevice, "p2p-device"),
        (11, Mode::OutsideBss, "ocb"),
        (12, Mode::NeighborAwareness, "nan"),
        (u16::MAX, Mode::Other(65_535), "other"),
    ] {
        assert_eq!(normalize::supported_mode(id.into()), expected);
        assert_eq!(normalize::interface_mode(u32::from(id).into()), expected);
        assert_eq!(expected.as_str(), label);
    }
    let unspecified = normalize::interface_mode(0_u32.into());
    assert_eq!(unspecified, Mode::Unspecified);
    assert_eq!(unspecified.as_str(), "unspecified");
    assert_eq!(
        normalize::interface_mode(u32::MAX.into()),
        Mode::Other(u32::MAX)
    );
}

#[test]
fn band_identity_survives_without_frequencies() -> TestResult {
    for (kind, expected) in [
        (Kind::Band2GHz, BandKind::Ghz2),
        (Kind::Band5GHz, BandKind::Ghz5),
        (Kind::Band6GHz, BandKind::Ghz6),
        (Kind::Band60GHz, BandKind::Ghz60),
        (Kind::BandS1GHz, BandKind::SubGhz),
        (Kind::BandLc, BandKind::LightCommunication),
        (Kind::Other(u16::MAX), BandKind::Other(u16::MAX)),
    ] {
        let result = normalize::band(Nl80211Band {
            kind,
            info: vec![Info::Rates(vec![])],
        })?;
        assert_eq!(result.kind(), expected);
        assert_eq!(result.channels(), []);
    }
    Ok(())
}

#[test]
fn frequency_flags_stay_on_their_own_channel() -> TestResult {
    let record = |index, info| Nl80211Frequency { index, info };
    let raw = Nl80211Band {
        kind: Kind::Band5GHz,
        info: vec![Info::Freqs(vec![
            record(1, vec![F::Disabled]),
            record(2, vec![F::NoIbss, F::Freq(5180)]),
            record(3, vec![F::Freq(5200), F::Radar]),
            record(4, vec![F::Freq(5220), F::CanMonitor]),
            record(5, vec![F::Freq(5240), F::Disabled]),
            record(6, vec![F::Freq(5260), F::NoIr]),
        ])],
    };
    assert_eq!(
        normalize::band(raw)?.channels(),
        &[
            ChannelCapability::new(5180)?.with_no_initiate_radiation(),
            ChannelCapability::new(5200)?.with_radar_required(),
            ChannelCapability::new(5220)?.with_monitor_permitted(),
            ChannelCapability::new(5240)?.with_disabled(),
            ChannelCapability::new(5260)?.with_no_initiate_radiation(),
        ]
    );
    Ok(())
}

#[test]
fn record_limit_counts_duplicates_across_frequency_groups() -> TestResult {
    let mut raw = band(&[5180; MAX_CHANNEL_RECORDS]);
    raw.info.push(Info::Freqs(vec![Nl80211Frequency {
        index: 2,
        info: vec![F::Radar],
    }]));
    // Missing frequencies consume no slot, but each valid duplicate counts before merging
    assert_eq!(
        normalize::band(raw.clone())?.channels(),
        &[ChannelCapability::new(5180)?]
    );
    raw.info.extend(band(&[5180]).info);
    assert_limit(
        &normalize::band(raw),
        "channel records per band",
        MAX_CHANNEL_RECORDS + 1,
        MAX_CHANNEL_RECORDS,
    );
    Ok(())
}
