use std::{error::Error, io::Write, process::Command};
use tempfile::NamedTempFile;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn capture(link: u32, records: impl IntoIterator<Item = (u32, Vec<u8>)>) -> Result<NamedTempFile> {
    let mut file = NamedTempFile::new()?;
    for word in [0xa1b2_c3d4, 0x0004_0002, 0, 0, 65535, link] {
        file.write_all(&word.to_le_bytes())?;
    }
    for (ms, packet) in records {
        let len = u32::try_from(packet.len())?;
        for word in [ms / 1000, (ms % 1000) * 1000, len, len] {
            file.write_all(&word.to_le_bytes())?;
        }
        file.write_all(&packet)?;
    }
    Ok(file)
}

fn report(file: &NamedTempFile, args: &[&str]) -> Result<String> {
    let result = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("air-history")
        .arg(file.path())
        .args(args)
        .output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let text = String::from_utf8(result.stdout)?;
    assert!(!text.contains(file.path().to_str().ok_or("path")?));
    Ok(text)
}

fn beacon() -> Vec<u8> {
    let mut packet = vec![0x80, 0, 0, 0];
    packet.extend([0xff; 6]);
    packet.extend([2, 3, 4, 5, 6, 7].repeat(2));
    packet.extend([0; 14]);
    packet.extend(b"\x00\x07private\x0b\x05\x00\x00\x80\x00\x00");
    // RSN with management frame protection required
    packet.extend([
        48, 20, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 2, 192, 0,
    ]);
    packet
}

#[test]
fn aggregates_without_identifiers() -> Result<()> {
    let mut radio = vec![0, 0, 9, 0, 32, 0, 0, 0, 216];
    radio.extend(beacon());
    let file = capture(
        127,
        [(250, radio.clone()), (1250, radio.clone()), (1249, radio)],
    )?;
    let text = report(&file, &[])?;
    for expected in [
        "window_ms=1000",
        "timestamp_regressions=1",
        "start_ms=0 frames=2",
        "start_ms=1000 frames=1",
        "signal_dbm_mean=-40",
        "utilization_255_mean=128",
        "beacon=2",
        "rsn=2",
        "pmf_required=2",
        "acquisition_quality=unverified",
    ] {
        assert!(text.contains(expected), "{expected} in {text}");
    }
    for private in ["private", "02:03:04:05:06:07", "020304050607"] {
        assert!(!text.contains(private));
    }
    Ok(())
}

#[test]
fn sorts_earlier_frames_and_counts_decode_errors() -> Result<()> {
    let file = capture(105, [(100, beacon()), (99, vec![0]), (109, beacon())])?;
    let text = report(&file, &["--window-ms", "10"])?;
    assert!(text.contains("start_ms=-10 frames=1"));
    assert!(text.contains("malformed=1"));
    assert!(text.contains("start_ms=0 frames=2"));
    assert!(text.contains("signal_dbm_samples=0"));
    Ok(())
}

#[test]
fn bounds_sparse_history() -> Result<()> {
    let file = capture(1, (0..4097).map(|i| (i * 1000, vec![0; 14])))?;
    let text = report(&file, &[])?;
    assert_eq!(text.matches("start_ms=").count(), 4096);
    assert!(text.contains("overflow_frames=1"));
    for (window, code) in [("1000", 3), ("2000", 0)] {
        let strict = Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .arg("air-history")
            .arg(file.path())
            .args(["--strict-windows", "--window-ms", window])
            .output()?;
        assert_eq!(strict.status.code(), Some(code), "{strict:?}");
        if code == 3 {
            assert_eq!(strict.stdout, text.as_bytes());
        }
    }
    assert!(text.contains("unsupported_link=1"));
    Ok(())
}

#[test]
fn separates_untimed_frames() -> Result<()> {
    let mut file = NamedTempFile::new()?;
    // PCAPNG section, raw wireless interface and untimed simple packet
    for word in [
        0x0a0d_0d0a_u32,
        28,
        0x1a2b_3c4d,
        1,
        u32::MAX,
        u32::MAX,
        28,
        1,
        20,
        105,
        65535,
        20,
        3,
        20,
        4,
        0,
        20,
    ] {
        file.write_all(&word.to_le_bytes())?;
    }
    let text = report(&file, &[])?;
    assert!(text.contains("missing_timestamps=1"));
    assert!(text.contains("untimed frames=1"));
    assert!(!text.contains("start_ms="));
    Ok(())
}

#[test]
fn rejects_stdin_and_zero_window() -> Result<()> {
    let file = capture(105, [])?;
    for args in [
        vec!["-"],
        vec![file.path().to_str().ok_or("path")?, "--window-ms", "0"],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .arg("air-history")
            .args(args)
            .output()?;
        assert!(!result.status.success());
        assert_eq!(result.stdout, b"");
    }
    Ok(())
}

#[test]
fn excludes_ambiguous_measurements_and_bad_checksums() -> Result<()> {
    let mut packet = beacon();
    packet.extend([11, 5, 0, 0, 10, 0, 0, 48, 1, 0]);
    for _ in 0..2 {
        packet.extend([45, 26]);
        packet.extend([0; 26]);
    }
    let mut valid = vec![0, 0, 9, 0, 2, 0, 0, 0, 16];
    valid.extend(packet);
    valid.extend([0; 4]);
    let mut bad = vec![0, 0, 9, 0, 2, 0, 0, 0, 64];
    bad.extend(beacon());
    let file = capture(127, [(0, valid), (1, bad)])?;
    let text = report(&file, &[])?;
    for expected in [
        "ht=1",
        "bad_fcs=1",
        "invalid_elements=2",
        "utilization_255_samples=0",
    ] {
        assert!(text.contains(expected), "{expected} in {text}");
    }
    assert!(!text.contains("pmf_"));
    Ok(())
}

#[test]
fn ignores_non_advertisement_payloads() -> Result<()> {
    let mut packet = vec![0xb0];
    packet.extend([0; 23]);
    packet.extend(b"private payload");
    let file = capture(105, [(0, packet)])?;
    let text = report(&file, &[])?;
    assert!(text.contains("authentication=1"));
    assert!(!text.contains("private"));
    assert!(!text.contains("pmf_"));
    Ok(())
}

#[test]
fn compares_declaration_shares_in_time_order() -> Result<()> {
    let mut sae = beacon();
    sae.truncate(sae.len() - 3);
    sae.extend([8, 192, 0]);
    let mut mixed = beacon();
    mixed.truncate(mixed.len() - 8);
    mixed.extend([2, 0, 0, 15, 172, 2, 0, 15, 172, 8, 128, 0]);
    *mixed.get_mut(53).ok_or("RSN length")? = 24;
    let file = capture(
        105,
        [
            (2000, sae),
            (0, beacon()),
            (1, beacon()),
            (1000, beacon()),
            (3000, mixed),
        ],
    )?;
    let text = report(&file, &[])?;
    let windows: Vec<_> = text.lines().filter(|s| s.starts_with("start_ms")).collect();
    let [first, second, third, fourth] = windows.as_slice() else {
        return Err(text.into());
    };
    assert!(first.contains("wpa2_psk=2"), "{text}");
    assert!(!second.contains("drift_"));
    assert!(third.contains("wpa3_sae=1"));
    assert!(third.contains("drift_wpa2_psk=down"));
    assert!(third.contains("drift_wpa3_sae=up"));
    assert!(fourth.contains("wpa2_wpa3_transition=1"), "{text}");
    assert!(fourth.contains("pmf_capable=1"));
    assert!(fourth.contains("drift_pmf_required=down"));
    assert!(fourth.contains("bip_cmac128=1"));
    Ok(())
}

#[test]
fn separates_radio_and_advertised_channels() -> Result<()> {
    let records = [
        (2412_u16, -81_i8),
        (2412, -80),
        (5180, -60),
        (5935, -40),
        (2413, -30),
    ]
    .map(|(freq, signal)| {
        let mut packet = vec![0, 0, 16, 0, 108, 0, 0, 0, 12, 0];
        packet.extend(freq.to_le_bytes());
        packet.extend([0, 0, signal.to_le_bytes()[0], 166]);
        packet.extend(beacon());
        packet.extend([3, 1, 6]);
        (0, packet)
    });
    let text = report(&capture(127, records)?, &[])?;
    for field in [
        "frequency_mhz_2412=2",
        "radio_channel_1=2",
        "radio_channel_36=1",
        "radio_channel_2=1",
        "unmapped_frequency=1",
        "ds_channel_6=5",
        "noise_dbm_mean=-90.0",
        "rate_500kbps_mean=12.0",
        "signal_lt_m80=1",
        "signal_m80_to_m61=1",
        "signal_m60_to_m41=1",
        "signal_ge_m40=2",
    ] {
        assert!(text.contains(field), "{field} in {text}");
    }
    Ok(())
}

#[test]
fn checks_optional_operation_and_capability_lengths() -> Result<()> {
    let mut valid = beacon();
    valid.extend([255, 22, 35]);
    valid.extend([0; 21]);
    valid.extend([255, 15, 108]);
    valid.extend([0; 14]);
    valid.extend([255, 12, 36, 0, 0, 2, 0, 0, 0, 5, 0, 5, 0, 0]);
    valid.extend([255, 9, 106, 1, 0, 0, 0, 0, 4, 31, 63]);
    let mut invalid = beacon();
    invalid.extend([
        255, 1, 35, 255, 1, 108, 255, 7, 36, 0, 0, 2, 0, 0, 0, 255, 9, 106, 3, 0, 0, 0, 0, 4, 31,
        63,
    ]);
    let text = report(&capture(105, [(0, valid), (1, invalid)])?, &[])?;
    for field in [
        "he=1",
        "eht=1",
        "he_operation=1",
        "he_6ghz_channel_5=1",
        "eht_operation=1",
        "eht_width_320mhz=1",
        "invalid_elements=4",
    ] {
        assert!(
            text.split_whitespace().any(|word| word == field),
            "{field} in {text}"
        );
    }
    Ok(())
}

#[test]
fn invalid_rsn_breaks_comparison() -> Result<()> {
    let mut invalid = beacon();
    invalid.truncate(invalid.len() - 2);
    invalid.extend([64, 0]);
    let mut disabled = beacon();
    disabled.truncate(disabled.len() - 2);
    disabled.extend([0, 0]);
    let text = report(
        &capture(105, [(0, beacon()), (1000, invalid), (2000, disabled)])?,
        &[],
    )?;
    assert!(text.contains("invalid_elements=1"));
    assert!(text.contains("pmf_disabled=1"));
    assert!(!text.contains("drift_"));
    assert_eq!(text.matches("bip_cmac128=1").count(), 1);
    Ok(())
}

#[test]
fn validates_thresholds_and_tracks_width_changes() -> Result<()> {
    let mut packet = beacon();
    // HE 80/160 MHz with two MCS maps and one stream/RU threshold pair
    packet.extend([255, 28, 35]);
    packet.extend([0; 6]);
    packet.extend([12, 0, 0, 0, 0, 0, 128, 0, 0, 0, 0]);
    packet.extend([0; 8]);
    packet.extend([8, 0]);
    // EHT adds a third map for 320 MHz and a nine-bit threshold header
    packet.extend([255, 23, 108, 0, 0, 2, 0, 0, 0, 0, 8, 0, 0, 0]);
    packet.extend([0; 9]);
    packet.extend([16, 0]);
    let mut truncated = packet.clone();
    truncated.pop();
    let position = truncated.len() - 23;
    *truncated.get_mut(position).ok_or("EHT length")? = 22;
    let text = report(
        &capture(105, [(0, beacon()), (1000, packet), (2000, truncated)])?,
        &[],
    )?;
    for field in [
        "he_160mhz=1",
        "eht_320mhz=1",
        "drift_he_160mhz=up",
        "drift_eht_320mhz=up",
        "invalid_elements=1",
    ] {
        assert!(
            text.split_whitespace().any(|word| word == field),
            "{field} in {text}"
        );
    }
    assert_eq!(text.matches(" eht=1").count(), 1);
    Ok(())
}
