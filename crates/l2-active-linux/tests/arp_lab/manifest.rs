use super::{Manifest, NamespaceId, RoleIdentity};
use std::io;

const PARENT: NamespaceId = NamespaceId {
    device: 1,
    inode: 1,
};

// This fixed record checks the byte order and field order independently
const VALID_RECORD: &[u8] = b"\
\x01\
\x00\x00\x00\x00\x00\x00\x00\x01\
\x00\x00\x00\x00\x00\x00\x00\x02\
\x00\x00\x00\x08\
\x00\x00\x00\x65\
\x00\x00\x00\x00\x00\x00\x00\x01\
\x00\x00\x00\x00\x00\x00\x00\x03\
\x00\x00\x00\x0a\
\x00\x00\x00\x02\
\x00\x00\x00\x02\
\x00\x00\x00\x0a\
\x02\x00\x00\x00\x10\x01\
\x00\x00\x00\x66\
\x00\x00\x00\x00\x00\x00\x00\x02\
\x00\x00\x00\x00\x00\x00\x00\x03\
\x00\x00\x00\x0b\
\x00\x00\x00\x02\
\x00\x00\x00\x02\
\x00\x00\x00\x0b\
\x02\x00\x00\x00\x10\x02\
\x00\x00\x00\x67\
\x00\x00\x00\x00\x00\x00\x00\x01\
\x00\x00\x00\x00\x00\x00\x00\x04\
\x00\x00\x00\x0c\
\x00\x00\x00\x02\
\x00\x00\x00\x02\
\x00\x00\x00\x0c\
\x02\x00\x00\x00\x10\x03";

fn fixture() -> Manifest {
    Manifest {
        namespace: NamespaceId {
            device: 1,
            inode: 2,
        },
        bridge_index: 8,
        roles: [
            RoleIdentity {
                pid: 101,
                namespace: NamespaceId {
                    device: 1,
                    inode: 3,
                },
                port_index: 10,
                interface_index: 2,
                port_peer: 2,
                interface_peer: 10,
                mac: [2, 0, 0, 0, 0x10, 1],
            },
            RoleIdentity {
                pid: 102,
                namespace: NamespaceId {
                    device: 2,
                    inode: 3,
                },
                port_index: 11,
                interface_index: 2,
                port_peer: 2,
                interface_peer: 11,
                mac: [2, 0, 0, 0, 0x10, 2],
            },
            RoleIdentity {
                pid: 103,
                namespace: NamespaceId {
                    device: 1,
                    inode: 4,
                },
                port_index: 12,
                interface_index: 2,
                port_peer: 2,
                interface_peer: 12,
                mac: [2, 0, 0, 0, 0x10, 3],
            },
        ],
    }
}

fn assert_rejected(record: &[u8], parent: NamespaceId) {
    assert_eq!(
        Manifest::decode(record, parent)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
}

fn assert_role_mutations(change: impl Fn(&mut RoleIdentity)) {
    for index in 0..3 {
        let mut manifest = fixture();
        for role in manifest.roles.iter_mut().skip(index).take(1) {
            change(role);
        }
        assert_rejected(&manifest.encode(), PARENT);
    }
}

fn assert_duplicates(change: impl Fn(&RoleIdentity, &mut RoleIdentity)) {
    let original = fixture();
    for (first_index, first) in original.roles.iter().enumerate() {
        for second_index in first_index + 1..3 {
            let mut manifest = fixture();
            for second in manifest.roles.iter_mut().skip(second_index).take(1) {
                change(first, second);
            }
            assert_rejected(&manifest.encode(), PARENT);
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
    let mut manifest = fixture();
    manifest.namespace = PARENT;
    assert_rejected(&manifest.encode(), PARENT);

    assert_role_mutations(|role| role.namespace = fixture().namespace);
    assert_role_mutations(|role| role.namespace = PARENT);
}

#[test]
fn duplicate_ports() {
    // Keep the peer pair valid so the duplicate is the only fault
    assert_duplicates(|first, second| {
        second.port_index = first.port_index;
        second.interface_peer = first.port_index;
    });
}

#[test]
fn bridge_port_conflict() {
    assert_role_mutations(|role| {
        role.port_index = fixture().bridge_index;
        role.interface_peer = fixture().bridge_index;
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
    for (index, mac) in [
        [2, 0, 0, 0, 0x10, 2],
        [2, 0, 0, 0, 0x10, 3],
        [2, 0, 0, 0, 0x10, 1],
    ]
    .into_iter()
    .enumerate()
    {
        let mut manifest = fixture();
        for role in manifest.roles.iter_mut().skip(index).take(1) {
            role.mac = mac;
        }
        assert_rejected(&manifest.encode(), PARENT);
    }
    assert_role_mutations(|role| role.mac = [0, 0, 0, 0, 0x10, 1]);
}

#[test]
fn zero_values() {
    let mut manifest = fixture();
    manifest.namespace.device = 0;
    assert_rejected(&manifest.encode(), PARENT);
    manifest = fixture();
    manifest.namespace.inode = 0;
    assert_rejected(&manifest.encode(), PARENT);
    manifest = fixture();
    manifest.bridge_index = 0;
    assert_rejected(&manifest.encode(), PARENT);

    for parent in [
        NamespaceId {
            device: 0,
            inode: 1,
        },
        NamespaceId {
            device: 1,
            inode: 0,
        },
    ] {
        assert_rejected(VALID_RECORD, parent);
    }

    assert_role_mutations(|role| role.pid = 0);
    assert_role_mutations(|role| role.namespace.device = 0);
    assert_role_mutations(|role| role.namespace.inode = 0);
    assert_role_mutations(|role| {
        role.port_index = 0;
        role.interface_peer = 0;
    });
    assert_role_mutations(|role| {
        role.interface_index = 0;
        role.port_peer = 0;
    });
}

#[test]
fn truncated_records() {
    for length in 0..VALID_RECORD.len() {
        let record: Vec<_> = VALID_RECORD.iter().copied().take(length).collect();
        assert_rejected(&record, PARENT);
    }
}

#[test]
fn malformed_records() {
    for version in [0, 2] {
        let record: Vec<_> = std::iter::once(version)
            .chain(VALID_RECORD.iter().copied().skip(1))
            .collect();
        assert_rejected(&record, PARENT);
    }

    let mut record = VALID_RECORD.to_vec();
    record.push(0);
    assert_rejected(&record, PARENT);
    record.resize(1024 * 1024, 0);
    assert_rejected(&record, PARENT);
}
