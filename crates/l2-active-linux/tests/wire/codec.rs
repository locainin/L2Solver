use super::{
    ERROR, Reader, Writer, error_record, read_error, read_identity, read_vlan, write_identity,
    write_vlan,
};
use crate::{VlanInfo, VlanProtocol};
use l2_capture::LinuxInterfaceIdentity;
use l2_onpath::MacAddress;
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    num::{NonZeroU16, NonZeroU32},
};

fn identities() -> io::Result<(LinuxInterfaceIdentity, LinuxInterfaceIdentity)> {
    Ok((
        LinuxInterfaceIdentity::new(1, 2, 3, 4, 5).map_err(io::Error::other)?,
        LinuxInterfaceIdentity::new(1, 2, 3, 6, 7).map_err(io::Error::other)?,
    ))
}

#[test]
fn vlan_snapshots_round_trip_with_the_parent_identity() -> io::Result<()> {
    let (selected, parent) = identities()?;
    for vlan in [
        None,
        Some(VlanInfo {
            id: 0,
            protocol: VlanProtocol::Ieee8021Q,
            parent,
            reorders_headers: true,
        }),
        Some(VlanInfo {
            id: 4094,
            protocol: VlanProtocol::Ieee8021Ad,
            parent,
            reorders_headers: false,
        }),
    ] {
        let mut writer = Writer::new(0);
        write_vlan(&mut writer, vlan);
        let bytes = writer.finish();
        let mut reader = Reader::new(&bytes);
        assert_eq!(reader.u8()?, 0);
        assert_eq!(read_vlan(&mut reader, selected)?, vlan);
        reader.finish()?;
    }
    Ok(())
}

#[test]
fn vlan_snapshot_rejects_invalid_scope_fields_and_cross_namespace_parent() -> io::Result<()> {
    let (selected, parent) = identities()?;
    for (id, protocol, actual_parent, reorder) in [
        (4095, 1, parent, 1),
        (37, 0, parent, 1),
        (37, 3, parent, 1),
        (37, 1, parent, 2),
        (37, 1, selected, 1),
        (
            37,
            1,
            LinuxInterfaceIdentity::new(1, 8, 3, 6, 7).map_err(io::Error::other)?,
            1,
        ),
    ] {
        let mut writer = Writer::new(1);
        writer.u16(id);
        writer.u8(protocol);
        super::write_identity(&mut writer, actual_parent);
        writer.u8(reorder);
        assert_eq!(
            read_vlan(&mut Reader::new(&writer.finish()), selected)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidData)
        );
    }
    assert_eq!(
        read_vlan(&mut Reader::new(&[2]), selected)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    assert_eq!(
        read_vlan(&mut Reader::new(&[1, 0]), selected)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    Ok(())
}

#[test]
fn vlan_scope_change_keeps_its_typed_source_across_the_helper_channel() -> io::Result<()> {
    let original = io::Error::new(io::ErrorKind::InvalidData, crate::VlanScopeChanged);
    let encoded = error_record(&original);
    let mut reader = Reader::new(&encoded);
    assert_eq!(reader.u8()?, ERROR);
    let decoded = read_error(&mut reader)?;
    assert_eq!(decoded.kind(), io::ErrorKind::InvalidData);
    assert!(
        decoded
            .get_ref()
            .and_then(|source| source.downcast_ref::<crate::VlanScopeChanged>())
            .is_some()
    );
    Ok(())
}

#[test]
fn route_unreachable_errors_keep_their_kind_across_the_helper_channel() -> io::Result<()> {
    for kind in [
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::HostUnreachable,
    ] {
        let encoded = error_record(&io::Error::new(kind, "route unavailable"));
        let mut reader = Reader::new(&encoded);
        assert_eq!(reader.u8()?, ERROR);
        assert_eq!(read_error(&mut reader)?.kind(), kind);
    }
    Ok(())
}

#[test]
fn finite_wire_values_round_trip_and_require_full_consumption() -> io::Result<()> {
    let mut writer = Writer::new(7);
    writer.u8(42);
    writer.u16(1025);
    writer.u32(123_456);
    writer.u64(789_123_456);
    writer.bytes(b"ok");
    let bytes = writer.finish();
    let mut reader = Reader::new(&bytes);
    assert_eq!(reader.u8()?, 7);
    assert_eq!(reader.u8()?, 42);
    assert_eq!(reader.u16()?, 1025);
    assert_eq!(reader.u32()?, 123_456);
    assert_eq!(reader.u64()?, 789_123_456);
    assert_eq!(reader.take(2)?, b"ok");
    reader.finish()?;
    Ok(())
}

#[test]
fn incomplete_or_trailing_wire_values_are_rejected() -> io::Result<()> {
    let mut short = Reader::new(&[0]);
    assert_eq!(
        short.u32().err().map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    let mut extra = Reader::new(&[0, 1]);
    assert_eq!(extra.u8()?, 0);
    assert_eq!(
        extra.finish().err().map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    Ok(())
}

#[test]
fn helper_error_codes_preserve_their_meaning() -> io::Result<()> {
    for (code, kind) in [
        (0, io::ErrorKind::Other),
        (1, io::ErrorKind::InvalidInput),
        (2, io::ErrorKind::PermissionDenied),
        (3, io::ErrorKind::NotFound),
        (4, io::ErrorKind::Unsupported),
        (5, io::ErrorKind::Interrupted),
        (6, io::ErrorKind::TimedOut),
        (7, io::ErrorKind::NotConnected),
        (8, io::ErrorKind::NetworkUnreachable),
        (9, io::ErrorKind::HostUnreachable),
    ] {
        let decoded = read_error(&mut Reader::new(&[code, b'x']))?;
        assert_eq!(decoded.kind(), kind, "error code {code}");
        assert_eq!(decoded.to_string(), "x", "error code {code}");
    }
    Ok(())
}

#[test]
fn helper_error_rejects_unknown_codes_invalid_text_and_oversized_messages() -> io::Result<()> {
    for record in [vec![11], vec![2, 0xff], {
        let mut bytes = vec![2];
        bytes.extend(vec![b'x'; 513]);
        bytes
    }] {
        assert_eq!(
            read_error(&mut Reader::new(&record))
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidData),
            "record length {}",
            record.len()
        );
    }

    // The largest valid message remains usable at the wire boundary
    let mut record = vec![2];
    record.extend(vec![b'x'; 512]);
    let decoded = read_error(&mut Reader::new(&record))?;
    assert_eq!(decoded.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(decoded.to_string().len(), 512);
    Ok(())
}

#[test]
fn typed_wire_primitives_round_trip() -> io::Result<()> {
    let mut writer = Writer::with_capacity(9, 128)?;
    writer.bool(false);
    writer.bool(true);
    writer.ipv4(Ipv4Addr::new(192, 0, 2, 10));
    let ipv6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    writer.ipv6(ipv6);
    writer.bytes(&[2, 0, 0, 0, 0, 1]);
    writer.u16(42);
    writer.u32(70_000);
    writer.u8_bytes(b"")?;
    writer.u8_bytes(&[0x5a; 255])?;
    let bytes = writer.finish();

    let mut reader = Reader::new(&bytes);
    assert_eq!(reader.u8()?, 9);
    assert!(!reader.bool()?);
    assert!(reader.bool()?);
    assert_eq!(reader.ipv4()?, Ipv4Addr::new(192, 0, 2, 10));
    assert_eq!(reader.ipv6()?, ipv6);
    assert_eq!(
        reader.mac()?,
        MacAddress::new([2, 0, 0, 0, 0, 1]).map_err(io::Error::other)?
    );
    assert_eq!(reader.non_zero_u16()?, NonZeroU16::MIN.saturating_add(41));
    assert_eq!(
        reader.non_zero_u32()?,
        NonZeroU32::MIN.saturating_add(69_999)
    );
    assert_eq!(reader.u8_slice()?, b"");
    assert_eq!(reader.u8_slice()?, [0x5a; 255].as_slice());
    reader.finish()
}

#[test]
fn typed_wire_primitives_reject_overflow_and_invalid_values() -> io::Result<()> {
    assert_eq!(
        Writer::with_capacity(1, usize::MAX)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::Other)
    );
    let mut oversized = Writer::new(1);
    assert_eq!(
        oversized
            .u8_bytes(&[0; 256])
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::Other)
    );
    assert_eq!(
        Reader::new(&[2]).bool().err().map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    assert_eq!(
        Reader::new(&[0, 0])
            .non_zero_u16()
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    assert_eq!(
        Reader::new(&[0, 0, 0, 0])
            .non_zero_u32()
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    assert_eq!(
        Reader::new(&[5, 1, 2])
            .u8_slice()
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    assert_eq!(
        Reader::new(&[1, 0, 0, 0, 0, 0])
            .mac()
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    assert_eq!(
        Reader::new(&[2, 0, 0, 0, 0])
            .mac()
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    let mut overflow = Reader::new(&[1, 2, 3]);
    assert_eq!(overflow.u8()?, 1);
    assert_eq!(
        overflow.take(usize::MAX).err().map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    Ok(())
}

#[test]
fn identity_and_vlan_reject_zero_ifindex_and_different_namespace_device() -> io::Result<()> {
    let (selected, _) = identities()?;
    let mut zero_ifindex = Writer::new(0);
    zero_ifindex.u64(1);
    zero_ifindex.u64(2);
    zero_ifindex.u64(3);
    zero_ifindex.u64(4);
    zero_ifindex.u32(0);
    let bytes = zero_ifindex.finish();
    let mut reader = Reader::new(&bytes);
    assert_eq!(reader.u8()?, 0);
    assert_eq!(
        read_identity(&mut reader).err().map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );

    let other_device_parent =
        LinuxInterfaceIdentity::new(9, 2, 3, 6, 7).map_err(io::Error::other)?;
    let mut writer = Writer::new(1);
    writer.u16(37);
    writer.u8(1);
    write_identity(&mut writer, other_device_parent);
    writer.u8(1);
    assert_eq!(
        read_vlan(&mut Reader::new(&writer.finish()), selected)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    Ok(())
}

#[test]
fn error_record_maps_all_kinds_and_truncates_utf8_cleanly() -> io::Result<()> {
    for (input_kind, expected_kind) in [
        (io::ErrorKind::InvalidInput, io::ErrorKind::InvalidInput),
        (
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::PermissionDenied,
        ),
        (io::ErrorKind::NotFound, io::ErrorKind::NotFound),
        (io::ErrorKind::Unsupported, io::ErrorKind::Unsupported),
        (io::ErrorKind::Interrupted, io::ErrorKind::Interrupted),
        (io::ErrorKind::TimedOut, io::ErrorKind::TimedOut),
        (io::ErrorKind::NotConnected, io::ErrorKind::NotConnected),
        (
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::NetworkUnreachable,
        ),
        (
            io::ErrorKind::HostUnreachable,
            io::ErrorKind::HostUnreachable,
        ),
        (io::ErrorKind::BrokenPipe, io::ErrorKind::Other),
    ] {
        let encoded = error_record(&io::Error::new(input_kind, "msg"));
        let mut reader = Reader::new(&encoded);
        assert_eq!(reader.u8()?, ERROR);
        let decoded = read_error(&mut reader)?;
        assert_eq!(decoded.kind(), expected_kind);
        assert_eq!(decoded.to_string(), "msg");
    }

    // Multi-byte UTF-8 characters truncate at 128 scalar values without splitting codepoints
    let long = "\u{00e9}".repeat(200);
    let encoded = error_record(&io::Error::new(io::ErrorKind::InvalidInput, long));
    let mut reader = Reader::new(&encoded);
    assert_eq!(reader.u8()?, ERROR);
    let decoded = read_error(&mut reader)?;
    assert_eq!(decoded.to_string().chars().count(), 128);

    assert_eq!(
        read_error(&mut Reader::new(&[]))
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    Ok(())
}
