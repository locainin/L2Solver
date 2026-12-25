//! Exercise change counters through the saved-file command and its JSON boundary

use serde_json::{Value, json};
use std::{error::Error, fs, process::Command};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn report(frames: impl IntoIterator<Item = Vec<u8>>) -> Result<Value> {
    let mut data = vec![
        212, 195, 178, 161, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0,
    ];
    for (index, frame) in frames.into_iter().enumerate() {
        let len = u32::try_from(frame.len())?;
        for word in [u32::try_from(index.min(10))?, 0, len, len] {
            data.extend(word.to_le_bytes());
        }
        data.extend(frame);
    }
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("changes.pcap");
    fs::write(&path, data)?;
    let out = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(["history", "--window-ms", "1000"])
        .arg(path)
        .output()?;
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout)?;
    for private in ["secret", "3735928559", "222,173,190,239", "3987", "fe80:"] {
        assert!(!text.contains(private), "{text}");
    }
    Ok(serde_json::from_str(&text)?)
}

fn ethernet(source: u16, tags: &[u16], kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![1, 0, 12, 204, 204, 204, 2, 1, 2, 3];
    frame.extend(source.to_be_bytes());
    for tag in tags {
        frame.extend([129, 0]);
        frame.extend(tag.to_be_bytes());
    }
    frame.extend(kind.to_be_bytes());
    frame.extend(payload);
    frame
}

fn snap(pid: u8, body: &[u8]) -> Result<Vec<u8>> {
    let mut data = vec![170, 170, 3, 0, 0, 12, 32, pid];
    data.extend(body);
    Ok(ethernet(1, &[], u16::try_from(data.len())?, &data))
}

fn stats(comparisons: u64, changed: u64) -> Value {
    json!({"comparisons": comparisons, "changed": changed, "limit": 0})
}

#[test]
fn discovery_compares_interface_names_only() -> Result<()> {
    let lldp = |subtype, port, ttl| {
        ethernet(
            1,
            &[],
            0x88cc,
            &[2, 2, 7, 65, 4, 2, subtype, port, 6, 2, 0, ttl, 0, 0],
        )
    };
    let cdp = snap(
        0,
        &[
            2, 120, 0x63, 0x2e, 0, 1, 0, 5, 65, 0, 3, 0, 5, 66, 0, 11, 0, 5, 1, 0, 10, 0, 6, 0, 42,
            0, 16, 0, 6, 0, 1,
        ],
    )?;
    let value = report([
        lldp(7, 65, 120),
        cdp.clone(),
        lldp(5, 66, 120),
        cdp.clone(),
        lldp(5, 67, 120),
        lldp(5, 67, 0),
        cdp,
    ])?;
    assert_eq!(value.pointer("/changes/lldp_cdp_port"), Some(&stats(3, 1)));
    assert_eq!(
        value.pointer("/events/lldp_cdp_port_mismatch"),
        Some(&json!(1))
    );
    Ok(())
}

#[test]
fn revision_is_scoped_to_domain() -> Result<()> {
    let vtp = |domain: &[u8], revision: u32| {
        let mut body = vec![2, 1, 0, 6];
        body.extend(domain);
        body.resize(36, 0);
        body.extend(revision.to_be_bytes());
        body.extend([0; 32]);
        snap(3, &body)
    };
    let value = report([
        vtp(b"secret", 0xdead_beef)?,
        vtp(b"second", 4)?,
        vtp(b"secret", 5)?,
        vtp(b"secret", 5)?,
    ])?;
    assert_eq!(value.pointer("/changes/vtp_revision"), Some(&stats(2, 1)));
    assert_eq!(
        value.pointer("/bins/2/events/vtp_revision_change"),
        Some(&json!(1))
    );
    Ok(())
}

#[test]
fn lacp_compares_both_states_per_actor_port() -> Result<()> {
    let lacp = |port, actor, partner| {
        let mut body = vec![1, 1, 1, 20];
        body.resize(17, 0);
        body.extend([port, actor, 0, 0, 0, 2, 20]);
        body.resize(38, 0);
        body.extend([partner, 0, 0, 0, 3, 16]);
        body.resize(60, 0);
        ethernet(1, &[], 0x8809, &body)
    };
    let value = report([lacp(1, 4, 4), lacp(2, 8, 8), lacp(1, 4, 8), lacp(1, 8, 8)])?;
    assert_eq!(value.pointer("/changes/lacp_state"), Some(&stats(2, 2)));
    Ok(())
}

#[test]
fn router_changes_ignore_other_sources_and_invalid_options() -> Result<()> {
    let ra = |source, lifetime, flags, tags: &[u16], extra: &[u8]| -> Result<Vec<u8>> {
        let mut body = vec![
            96,
            0,
            0,
            0,
            0,
            16 + u8::try_from(extra.len())?,
            58,
            255,
            254,
            128,
        ];
        body.resize(23, 0);
        body.push(source);
        body.resize(40, 0);
        body.extend([134, 0, 0, 0, 64, flags, 0, lifetime]);
        body.resize(56, 0);
        body.extend(extra);
        Ok(ethernet(1, tags, 0x86dd, &body))
    };
    let value = report([
        ra(1, 60, 0, &[], &[])?,
        ra(2, 30, 0, &[], &[])?,
        ra(1, 30, 0, &[3987], &[])?,
        ra(1, 30, 0, &[], &[1, 0])?,
        ra(1, 60, 0, &[], &[])?,
        ra(1, 0, 0, &[], &[])?,
        ra(1, 0, 128, &[], &[])?,
    ])?;
    assert_eq!(value.pointer("/changes/ipv6_ra"), Some(&stats(3, 2)));
    assert_eq!(value.pointer("/events/ipv6_ra_change"), Some(&json!(2)));
    Ok(())
}

#[test]
fn stack_ignores_qos_and_separates_senders() -> Result<()> {
    let tagged = |source, tags: &[u16]| ethernet(source, tags, 0x88b5, &[]);
    let value = report([
        tagged(1, &[]),
        tagged(1, &[3987]),
        tagged(2, &[1]),
        tagged(1, &[0x0f93 | 0xf000]),
        tagged(1, &[2, 3987]),
        tagged(1, &[3, 3987]),
    ])?;
    assert_eq!(value.pointer("/changes/vlan_stack"), Some(&stats(4, 3)));
    Ok(())
}

#[test]
fn invalid_lldp_does_not_compare_or_overwrite_baseline() -> Result<()> {
    let valid_lldp = ethernet(
        1,
        &[],
        0x88cc,
        &[2, 2, 7, 65, 4, 2, 5, 66, 6, 2, 0, 120, 0, 0],
    );
    // Duplicate mandatory TTL TLV makes the LLDP frame semantically invalid
    let invalid_lldp = ethernet(
        1,
        &[],
        0x88cc,
        &[2, 2, 7, 65, 4, 2, 5, 67, 6, 2, 0, 120, 6, 2, 0, 120, 0, 0],
    );
    let cdp = snap(
        0,
        &[
            2, 120, 0x63, 0x2e, 0, 1, 0, 5, 65, 0, 3, 0, 5, 66, 0, 11, 0, 5, 1, 0, 10, 0, 6, 0, 42,
            0, 16, 0, 6, 0, 1,
        ],
    )?;
    // Invalid LLDP alone after CDP must produce zero comparisons; prior valid LLDP stays intact
    let after_cdp = report([cdp.clone(), invalid_lldp.clone()])?;
    assert_eq!(
        after_cdp.pointer("/changes/lldp_cdp_port"),
        Some(&stats(0, 0))
    );
    assert_eq!(after_cdp.pointer("/events/lldp_cdp_port_mismatch"), None);

    let preserved = report([valid_lldp, invalid_lldp, cdp])?;
    assert_eq!(
        preserved.pointer("/changes/lldp_cdp_port"),
        Some(&stats(1, 0))
    );
    assert_eq!(preserved.pointer("/events/lldp_cdp_port_mismatch"), None);
    Ok(())
}

#[test]
fn inline_vlan_stacks_distinguish_zero_vid_and_fourth_tag() -> Result<()> {
    let tagged = |tags: &[u16]| ethernet(1, tags, 0x88b5, &[]);
    let value = report([
        tagged(&[]),
        tagged(&[0]),
        tagged(&[1, 2, 3, 4]),
        tagged(&[1, 2, 3, 5]),
        tagged(&[1, 2, 3, 5]),
    ])?;
    assert_eq!(value.pointer("/changes/vlan_stack"), Some(&stats(4, 3)));
    Ok(())
}

#[test]
fn capacity_preserves_existing_baselines() -> Result<()> {
    let frames = (0..=4096)
        .chain([0])
        .map(|source| ethernet(source, &[], 0x88b5, &[]));
    let value = report(frames)?;
    assert_eq!(
        value.pointer("/changes/vlan_stack"),
        Some(&json!({"comparisons":1,"changed":0,"limit":1}))
    );
    Ok(())
}
