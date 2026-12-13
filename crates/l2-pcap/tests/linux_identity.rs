pub mod common;

use common::pcapng::{
    BE, LE, TestResult, concat, enhanced_packet, read_one, shb_idb, simple_packet,
};
use l2_capture::LinuxInterfaceIdentity;
use l2_pcap::{Error, PcapNgReader};
use std::io::Cursor;

#[test]
fn linux_identity_declared_byte() -> TestResult {
    for order in [LE, BE] {
        let capture = concat(&[
            shb_idb(
                order,
                65_535,
                &[(3, b"l2solver:linux-interface:v1:1:2:3:4:5")],
            ),
            enhanced_packet(order, 0, 12, &[1, 2], 2, &[]),
        ]);
        let mut reader = PcapNgReader::new(Cursor::new(capture))?;
        let frame = common::pcapng::first_frame(&mut reader)?;
        assert_eq!(
            frame.metadata().linux_interface(),
            Some(LinuxInterfaceIdentity::new(1, 2, 3, 4, 5)?)
        );
        assert_eq!(frame.bytes(), [1, 2]);
        assert!(reader.next_packet()?.is_none());
    }
    Ok(())
}

#[test]
fn malformed_linux_without_raw_source() -> TestResult {
    for desc in [
        "l2solver:linux-interface:v1:1:2:3:4:0",
        "l2solver:linux-interface:v1:1:2:3:4:4294967296",
        "l2solver:linux-interface:v1:1:2:3:4",
        "l2solver:linux-interface:v1:1:2:3:4:5:6",
        "l2solver:linux-interface:v1:1:2:3:4:+5",
        "l2solver:linux-interface:v1:01:2:3:4:5",
        "l2solver:linux-interface:v1:1:2:3:4:5 ",
    ] {
        let mut reader =
            PcapNgReader::new(Cursor::new(shb_idb(LE, 65_535, &[(3, desc.as_bytes())])))?;
        assert!(
            matches!(
                reader.next_packet(),
                Err(Error::InvalidLinuxInterfaceIdentity)
            ),
            "{desc}"
        );
    }
    Ok(())
}

#[test]
fn ordinary_interface_not_linux_identity() -> TestResult {
    let capture = concat(&[
        shb_idb(LE, 65_535, &[(3, b"Ethernet adapter")]),
        simple_packet(LE, &[1], 1),
    ]);
    assert_eq!(read_one(capture)?.metadata().linux_interface(), None);
    Ok(())
}
