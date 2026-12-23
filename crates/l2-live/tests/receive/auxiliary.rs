use super::{decode_vlan, link_type, restore};
use l2_capture::{LinkType, MAX_FRAME_LENGTH};
use nix::libc;
use std::io;

fn data(flags: u32, tci: u16, tpid: u16) -> Vec<u8> {
    let mut bytes = flags.to_ne_bytes().to_vec();
    bytes.extend([0; 12]);
    bytes.extend(tci.to_ne_bytes());
    bytes.extend(tpid.to_ne_bytes());
    bytes
}

#[test]
fn vlan_validity_and_byte_order() -> io::Result<()> {
    let valid = libc::TP_STATUS_VLAN_VALID;
    assert_eq!(decode_vlan(&data(0, 0, 0))?, None);
    assert_eq!(decode_vlan(&data(valid, 0, 0))?, Some([0x81, 0, 0, 0]));
    let tagged = data(valid | libc::TP_STATUS_VLAN_TPID_VALID, 0xb123, 0x88a8);
    assert_eq!(decode_vlan(&tagged)?, Some([0x88, 0xa8, 0xb1, 0x23]));
    assert!(decode_vlan(&[0; 19]).is_err());
    assert!(decode_vlan(&data(libc::TP_STATUS_VLAN_TPID_VALID, 0, 0)).is_err());
    Ok(())
}

#[test]
fn stripped_outer_tag_preserves_inner_tag_and_wire_length() -> io::Result<()> {
    let mut bytes = vec![0; MAX_FRAME_LENGTH];
    bytes
        .get_mut(12..16)
        .ok_or_else(|| io::Error::other("fixture"))?
        .copy_from_slice(&[0x81, 0, 0, 1]);
    let tag = Some([0x88, 0xa8, 0, 2]);
    assert_eq!(
        restore(&mut bytes, 70_000, LinkType::Ethernet, tag)?,
        (MAX_FRAME_LENGTH, 70_004)
    );
    assert_eq!(
        bytes.get(12..20),
        Some([0x88, 0xa8, 0, 2, 0x81, 0, 0, 1].as_slice())
    );
    assert_eq!(
        restore(&mut bytes, 70_000, LinkType::Ethernet, None)?,
        (MAX_FRAME_LENGTH, 70_000)
    );
    assert!(restore(&mut bytes, 10, LinkType::Ethernet, tag).is_err());
    assert!(restore(&mut bytes, 20, LinkType::Ieee80211, tag).is_err());
    Ok(())
}

#[test]
fn raw_layout_requires_known_hardware() -> io::Result<()> {
    assert_eq!(link_type(libc::ARPHRD_LOOPBACK)?, LinkType::Ethernet);
    assert_eq!(link_type(libc::ARPHRD_ETHER)?, LinkType::Ethernet);
    assert_eq!(link_type(libc::ARPHRD_IEEE80211)?, LinkType::Ieee80211);
    assert_eq!(
        link_type(libc::ARPHRD_IEEE80211_RADIOTAP)?,
        LinkType::Ieee80211Radiotap
    );
    assert!(link_type(libc::ARPHRD_NONE).is_err());
    Ok(())
}

#[test]
fn restored_tag_only_truncates_past_snaplen() -> io::Result<()> {
    let mut bytes = [0; 18];
    let Some(field) = bytes.get_mut(12..14) else {
        return Err(io::Error::other("missing fixture EtherType"));
    };
    field.copy_from_slice(&[8, 0]);
    let tag = Some([0x81, 0, 0, 0]);
    assert_eq!(restore(&mut bytes, 14, LinkType::Ethernet, tag)?, (18, 18));
    assert_eq!(bytes.get(12..), Some([0x81, 0, 0, 0, 8, 0].as_slice()));
    assert_eq!(restore(&mut bytes, 15, LinkType::Ethernet, tag)?, (18, 19));
    assert!(restore(&mut bytes, usize::MAX, LinkType::Ethernet, tag).is_err());
    Ok(())
}

#[test]
fn snaplen_ends_exactly_after_vlan_tag() -> io::Result<()> {
    let mut bytes = [0x42; 16];
    let tag = Some([0x81, 0, 0, 7]);
    assert_eq!(restore(&mut bytes, 14, LinkType::Ethernet, tag)?, (16, 18));
    assert_eq!(bytes.get(12..), Some([0x81, 0, 0, 7].as_slice()));
    let mut short = [0x42; 15];
    assert!(restore(&mut short, 14, LinkType::Ethernet, tag).is_err());
    assert_eq!(short, [0x42; 15]);
    Ok(())
}

#[test]
fn vlan_wire_length_overflow_preserves_scratch() -> io::Result<()> {
    let tag = Some([0x81, 0, 0, 7]);
    let mut bytes = [0x42; 18];
    // The kernel length fits u32 but the restored frame needs four more bytes
    let limit = usize::try_from(u32::MAX).map_err(io::Error::other)? - 4;
    assert!(restore(&mut bytes, limit + 1, LinkType::Ethernet, tag).is_err());
    assert_eq!(bytes, [0x42; 18]);
    assert_eq!(
        restore(&mut bytes, limit, LinkType::Ethernet, tag)?,
        (18, u32::MAX)
    );
    Ok(())
}
