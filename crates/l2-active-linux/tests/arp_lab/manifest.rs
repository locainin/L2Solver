use super::{Manifest, NamespaceId, RoleIdentity};
use std::io;

const fn ns(device: u64, inode: u64) -> NamespaceId {
    NamespaceId { device, inode }
}

const PARENT: NamespaceId = ns(1, 1);

// This fixed record checks the byte order and field order independently
const VALID_RECORD: &[u8] = b"\x01\
\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x08\
\x00\x00\x00\x65\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x0a\x00\x00\x00\x02\x00\x00\x00\x02\x00\x00\x00\x0a\x02\x00\x00\x00\x10\x01\
\x00\x00\x00\x66\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x0b\x00\x00\x00\x02\x00\x00\x00\x02\x00\x00\x00\x0b\x02\x00\x00\x00\x10\x02\
\x00\x00\x00\x67\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x0c\x00\x00\x00\x02\x00\x00\x00\x02\x00\x00\x00\x0c\x02\x00\x00\x00\x10\x03";

const fn role_fixture(pid: u32, device: u64, inode: u64, port: u32, mac_last: u8) -> RoleIdentity {
    RoleIdentity {
        pid,
        namespace: ns(device, inode),
        port_index: port,
        interface_index: 2,
        port_peer: 2,
        interface_peer: port,
        mac: [2, 0, 0, 0, 0x10, mac_last],
    }
}

const fn fixture() -> Manifest {
    Manifest {
        namespace: ns(1, 2),
        bridge_index: 8,
        roles: [
            role_fixture(101, 1, 3, 10, 1),
            role_fixture(102, 2, 3, 11, 2),
            role_fixture(103, 1, 4, 12, 3),
        ],
    }
}

fn assert_rejected(record: &[u8], parent: NamespaceId) {
    assert_eq!(
        Manifest::decode(record, parent).err().map(|e| e.kind()),
        Some(io::ErrorKind::InvalidData)
    );
}

fn assert_manifest_mutation(change: impl FnOnce(&mut Manifest)) {
    let mut manifest = fixture();
    change(&mut manifest);
    assert_rejected(&manifest.encode(), PARENT);
}

fn assert_role_mutations(change: impl Fn(&mut RoleIdentity)) {
    for index in 0..3 {
        assert_manifest_mutation(|manifest| {
            for role in manifest.roles.iter_mut().skip(index).take(1) {
                change(role);
            }
        });
    }
}

fn assert_duplicates(change: impl Fn(&RoleIdentity, &mut RoleIdentity)) {
    let original = fixture();
    for (first_index, first) in original.roles.iter().enumerate() {
        for second_index in first_index + 1..3 {
            assert_manifest_mutation(|manifest| {
                for second in manifest.roles.iter_mut().skip(second_index).take(1) {
                    change(first, second);
                }
            });
        }
    }
}

#[test]
fn valid_record() -> io::Result<()> {
    let expected = fixture();
    assert_eq!(expected.encode(), VALID_RECORD);
    assert_eq!(Manifest::decode(VALID_RECORD, PARENT)?, expected);
    Ok(())
}

#[test]
fn duplicate_pids() {
    assert_duplicates(|first, second| second.pid = first.pid);
}

#[test]
fn duplicate_namespaces() {
    assert_duplicates(|first, second| second.namespace = first.namespace);
}

#[test]
fn namespace_collisions() {
    assert_manifest_mutation(|m| m.namespace = PARENT);
    assert_role_mutations(|role| role.namespace = fixture().namespace);
    assert_role_mutations(|role| role.namespace = PARENT);
}

#[test]
fn duplicate_ports() {
    // Keep the peer pair valid so the duplicate is the only fault
    assert_duplicates(|first, second| {
        (second.port_index, second.interface_peer) = (first.port_index, first.port_index);
    });
}

#[test]
fn bridge_port_conflict() {
    assert_role_mutations(|role| {
        (role.port_index, role.interface_peer) = (fixture().bridge_index, fixture().bridge_index);
    });
}

#[test]
fn incorrect_peers() {
    assert_role_mutations(|role| role.port_peer += 1);
    assert_role_mutations(|role| role.interface_peer += 1);
}

#[test]
fn wrong_role_mac() {
    // Every role is checked against another role's valid MAC
    for (index, last) in [2, 3, 1].into_iter().enumerate() {
        assert_manifest_mutation(|manifest| {
            for role in manifest.roles.iter_mut().skip(index).take(1) {
                role.mac = [2, 0, 0, 0, 0x10, last];
            }
        });
    }
    assert_role_mutations(|role| role.mac = [0, 0, 0, 0, 0x10, 1]);
}

#[test]
fn zero_values() {
    assert_manifest_mutation(|m| m.namespace.device = 0);
    assert_manifest_mutation(|m| m.namespace.inode = 0);
    assert_manifest_mutation(|m| m.bridge_index = 0);
    for parent in [ns(0, 1), ns(1, 0)] {
        assert_rejected(VALID_RECORD, parent);
    }
    assert_role_mutations(|r| r.pid = 0);
    assert_role_mutations(|r| r.namespace.device = 0);
    assert_role_mutations(|r| r.namespace.inode = 0);
    assert_role_mutations(|r| (r.port_index, r.interface_peer) = (0, 0));
    assert_role_mutations(|r| (r.interface_index, r.port_peer) = (0, 0));
}

#[test]
fn truncated_records() {
    for length in 0..VALID_RECORD.len() {
        assert_rejected(VALID_RECORD.get(..length).unwrap_or_default(), PARENT);
    }
}

#[test]
fn malformed_records() {
    for version in [0, 2] {
        let mut record = VALID_RECORD.to_vec();
        if let Some(first) = record.first_mut() {
            *first = version;
        }
        assert_rejected(&record, PARENT);
    }
    let mut record = VALID_RECORD.to_vec();
    record.push(0);
    assert_rejected(&record, PARENT);
    record.resize(1024 * 1024, 0);
    assert_rejected(&record, PARENT);
}
