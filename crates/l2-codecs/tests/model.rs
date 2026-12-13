use l2_codecs::{BridgeId, PortId, PortRole, StpFlags};

#[test]
fn preserves_bridge_identity_fields() {
    let bridge = BridgeId::from_wire(0xa123, [1, 2, 3, 4, 5, 6]);

    assert_eq!(bridge.priority, 0xa000);
    assert_eq!(bridge.system_id_extension, 0x0123);
    assert_eq!(bridge.wire_priority_and_extension(), 0xa123);
    assert_eq!(bridge.mac, [1, 2, 3, 4, 5, 6]);
}

#[test]
fn bridge_id_reconstruction_preserves_fields() {
    let bridge = BridgeId {
        priority: 0x0f00,
        system_id_extension: 0x0ff0,
        mac: [0; 6],
    };

    assert_eq!(bridge.wire_priority_and_extension(), 0x0ff0);
}

#[test]
fn port_id_extract_wire_field() {
    let port = PortId::from_wire(0xa123);

    assert_eq!(port.raw, 0xa123);
    assert_eq!(port.priority(), 0x0a);
    assert_eq!(port.number(), 0x0123);
}

#[test]
fn rstp_flag_masks() {
    for (bit, getter) in [
        (0x01, StpFlags::topology_change as fn(StpFlags) -> bool),
        (0x02, StpFlags::proposal),
        (0x10, StpFlags::learning),
        (0x20, StpFlags::forwarding),
        (0x40, StpFlags::agreement),
        (0x80, StpFlags::topology_change_ack),
    ] {
        assert!(getter(StpFlags::from_wire(bit)), "bit {bit:#04x}");
        assert!(!getter(StpFlags::from_wire(!bit)), "bit {bit:#04x}");
    }
}

#[test]
fn decodes_all_rstp_port_roles() {
    assert_eq!(
        StpFlags::from_wire(0x04).port_role(),
        PortRole::AlternateBackup
    );
    assert_eq!(StpFlags::from_wire(0x08).port_role(), PortRole::Root);
    assert_eq!(StpFlags::from_wire(0x0c).port_role(), PortRole::Designated);
    assert_eq!(StpFlags::from_wire(0x00).port_role(), PortRole::Unknown);
}
