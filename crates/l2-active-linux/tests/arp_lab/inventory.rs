use super::{Bridge, Endpoint, bridge, ipv4, loopback_only, role};
use serde_json::{Value, json};
use std::{error::Error, io};

const BRIDGE_JSON: &[u8] = br#"[
  {"ifindex":1,"ifname":"lo","flags":["LOOPBACK"]},
  {"ifindex":8,"ifname":"l2br","flags":["UP"],"linkinfo":{"info_kind":"bridge"}},
  {"ifindex":10,"ifname":"l2p0","link_index":2,"master":"l2br","flags":["UP"],"linkinfo":{"info_kind":"veth"}},
  {"ifindex":11,"ifname":"l2p1","link_index":2,"master":"l2br","flags":["UP"],"linkinfo":{"info_kind":"veth"}},
  {"ifindex":12,"ifname":"l2p2","link_index":2,"master":"l2br","flags":["UP"],"linkinfo":{"info_kind":"veth"}}
]"#;

const ROLE_JSON: [&[u8]; 3] = [
    br#"[{"ifindex":1,"ifname":"lo"},{"ifindex":2,"ifname":"l2r0","link_index":10,"flags":["UP"],"address":"02:00:00:00:10:01","linkinfo":{"info_kind":"veth"}}]"#,
    br#"[{"ifindex":1,"ifname":"lo"},{"ifindex":2,"ifname":"l2r1","link_index":11,"flags":["UP"],"address":"02:00:00:00:10:02","linkinfo":{"info_kind":"veth"}}]"#,
    br#"[{"ifindex":1,"ifname":"lo"},{"ifindex":2,"ifname":"l2r2","link_index":12,"flags":["UP"],"address":"02:00:00:00:10:03","linkinfo":{"info_kind":"veth"}}]"#,
];

const IPV4_JSON: [&[u8]; 3] = [
    br#"[{"ifindex":2,"ifname":"l2r0","addr_info":[{"family":"inet","local":"192.0.2.1","prefixlen":24}]}]"#,
    br#"[{"ifindex":2,"ifname":"l2r1","addr_info":[{"family":"inet","local":"192.0.2.2","prefixlen":24}]}]"#,
    br#"[{"ifindex":2,"ifname":"l2r2","addr_info":[{"family":"inet","local":"192.0.2.3","prefixlen":24}]}]"#,
];

fn changed(input: &[u8], path: &str, replacement: Value) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut value: Value = serde_json::from_slice(input)?;
    *value.pointer_mut(path).ok_or("fixture field missing")? = replacement;
    Ok(serde_json::to_vec(&value)?)
}

fn removed(input: &[u8], path: &str, field: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut value: Value = serde_json::from_slice(input)?;
    value
        .pointer_mut(path)
        .and_then(Value::as_object_mut)
        .ok_or("fixture object missing")?
        .remove(field)
        .ok_or("fixture field missing")?;
    Ok(serde_json::to_vec(&value)?)
}

fn reject<T>(result: io::Result<T>) {
    assert_eq!(
        result.err().map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
}

#[test]
fn bridge_inventory() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        bridge(BRIDGE_JSON)?,
        Bridge {
            index: 8,
            ports: [
                Endpoint { index: 10, peer: 2 },
                Endpoint { index: 11, peer: 2 },
                Endpoint { index: 12, peer: 2 },
            ],
        }
    );

    // Kernel listing order must not change role-to-port mapping
    let mut value: Value = serde_json::from_slice(BRIDGE_JSON)?;
    value
        .as_array_mut()
        .ok_or("fixture array missing")?
        .reverse();
    assert_eq!(bridge(&serde_json::to_vec(&value)?)?, bridge(BRIDGE_JSON)?);
    Ok(())
}

#[test]
fn loopback_inventory() -> io::Result<()> {
    loopback_only(br#"[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK"]}]"#)
}

#[test]
fn loopback_rejections() {
    for record in [
        b"[]".as_slice(),
        br#"[{"ifindex":0,"ifname":"lo"}]"#,
        br#"[{"ifindex":2,"ifname":"lo"}]"#,
        br#"[{"ifindex":1,"ifname":"other"}]"#,
        br#"[{"ifindex":1,"ifname":"lo"},{"ifindex":2,"ifname":"extra"}]"#,
    ] {
        reject(loopback_only(record));
    }
}

#[test]
fn role_inventories() -> Result<(), Box<dyn Error>> {
    for (index, (record, peer)) in ROLE_JSON.iter().zip([10, 11, 12]).enumerate() {
        assert_eq!(role(record, index)?, Endpoint { index: 2, peer });
    }
    Ok(())
}

#[test]
fn ipv4_inventories() -> Result<(), Box<dyn Error>> {
    for (index, record) in IPV4_JSON.iter().enumerate() {
        ipv4(record, index)?;
    }
    Ok(())
}

#[test]
fn ipv4_with_ipv6() -> Result<(), Box<dyn Error>> {
    let record = IPV4_JSON.first().ok_or("fixture missing")?;
    let mut value: Value = serde_json::from_slice(record)?;
    value
        .pointer_mut("/0/addr_info")
        .and_then(Value::as_array_mut)
        .ok_or("fixture address list missing")?
        .push(json!({"family":"inet6","local":"fe80::1","prefixlen":64}));
    ipv4(&serde_json::to_vec(&value)?, 0)?;
    Ok(())
}

#[test]
fn invalid_role_number() {
    assert!(role(ROLE_JSON.first().copied().unwrap_or_default(), 3).is_err());
    assert!(ipv4(IPV4_JSON.first().copied().unwrap_or_default(), 3).is_err());
    assert!(role(b"[]", usize::MAX).is_err());
    assert!(ipv4(b"[]", usize::MAX).is_err());
}

#[test]
fn bridge_names_and_indices() -> Result<(), Box<dyn Error>> {
    for (path, value) in [
        ("/0/ifindex", json!(2)),
        ("/1/ifindex", json!(0)),
        ("/1/ifindex", json!(1)),
        ("/2/ifindex", json!(8)),
        ("/3/ifindex", json!(10)),
        ("/4/ifindex", json!(4_294_967_296_u64)),
        ("/2/ifindex", json!("10")),
        ("/2/link_index", json!(0)),
        ("/2/ifname", json!("other")),
        ("/3/ifname", json!("l2p0")),
        ("/1/ifname", json!("lo")),
    ] {
        reject(bridge(&changed(BRIDGE_JSON, path, value)?));
    }
    for (path, field) in [("/0", "ifindex"), ("/2", "link_index"), ("/2", "ifname")] {
        reject(bridge(&removed(BRIDGE_JSON, path, field)?));
    }
    Ok(())
}

#[test]
fn bridge_links() -> Result<(), Box<dyn Error>> {
    for (path, value) in [
        ("/1/linkinfo/info_kind", json!("veth")),
        ("/2/linkinfo/info_kind", json!("bridge")),
        ("/2/master", json!("other")),
        ("/1/flags", json!([])),
        ("/3/flags", json!(["DOWN"])),
        ("/4/flags", json!(["UP", null])),
    ] {
        reject(bridge(&changed(BRIDGE_JSON, path, value)?));
    }
    for (path, field) in [("/2", "master"), ("/2", "flags"), ("/2", "linkinfo")] {
        reject(bridge(&removed(BRIDGE_JSON, path, field)?));
    }
    Ok(())
}

#[test]
fn bridge_count() -> Result<(), Box<dyn Error>> {
    let mut value: Value = serde_json::from_slice(BRIDGE_JSON)?;
    let entries = value.as_array_mut().ok_or("fixture array missing")?;
    entries.push(json!({"ifindex":13,"ifname":"foreign"}));
    reject(bridge(&serde_json::to_vec(&value)?));

    let mut value: Value = serde_json::from_slice(BRIDGE_JSON)?;
    value.as_array_mut().ok_or("fixture array missing")?.pop();
    reject(bridge(&serde_json::to_vec(&value)?));
    Ok(())
}

#[test]
fn role_links() -> Result<(), Box<dyn Error>> {
    for (index, record) in ROLE_JSON.iter().enumerate() {
        for (path, value) in [
            ("/0/ifindex", json!(2)),
            ("/0/ifname", json!("other")),
            ("/1/ifindex", json!(0)),
            ("/1/ifindex", json!(1)),
            ("/1/ifindex", json!(4_294_967_296_u64)),
            ("/1/link_index", json!(0)),
            ("/1/ifname", json!("other")),
            ("/1/address", json!("02:00:00:00:10:ff")),
            ("/1/address", json!("2:00:00:00:10:01")),
            ("/1/flags", json!([])),
            ("/1/linkinfo/info_kind", json!("bridge")),
        ] {
            reject(role(&changed(record, path, value)?, index));
        }
        for field in [
            "ifindex",
            "link_index",
            "ifname",
            "address",
            "flags",
            "linkinfo",
        ] {
            reject(role(&removed(record, "/1", field)?, index));
        }
        reject(role(record, (index + 1) % 3));
    }
    Ok(())
}

#[test]
fn role_count() -> Result<(), Box<dyn Error>> {
    let record = ROLE_JSON.first().ok_or("fixture missing")?;
    let mut value: Value = serde_json::from_slice(record)?;
    value
        .as_array_mut()
        .ok_or("fixture array missing")?
        .push(json!({
            "ifindex":3,
            "ifname":"foreign"
        }));
    reject(role(&serde_json::to_vec(&value)?, 0));
    reject(role(b"[]", 0));
    Ok(())
}

#[test]
fn ipv4_addresses() -> Result<(), Box<dyn Error>> {
    for (index, record) in IPV4_JSON.iter().enumerate() {
        for (path, value) in [
            ("/0/ifindex", json!(0)),
            ("/0/ifname", json!("other")),
            ("/0/addr_info/0/family", json!("inet6")),
            ("/0/addr_info/0/local", json!("192.0.2.99")),
            ("/0/addr_info/0/prefixlen", json!(25)),
            ("/0/addr_info/0/prefixlen", json!("24")),
        ] {
            reject(ipv4(&changed(record, path, value)?, index));
        }
        for (path, field) in [
            ("/0", "ifindex"),
            ("/0", "ifname"),
            ("/0", "addr_info"),
            ("/0/addr_info/0", "local"),
        ] {
            reject(ipv4(&removed(record, path, field)?, index));
        }
        reject(ipv4(record, (index + 1) % 3));

        let mut value: Value = serde_json::from_slice(record)?;
        value
            .pointer_mut("/0/addr_info")
            .and_then(Value::as_array_mut)
            .ok_or("fixture address list missing")?
            .push(json!({"family":"inet","local":"192.0.2.99","prefixlen":24}));
        reject(ipv4(&serde_json::to_vec(&value)?, index));
    }
    Ok(())
}

#[test]
fn malformed_json() {
    for record in [
        b"".as_slice(),
        b"{}",
        b"[",
        b"[]x",
        b"[] []",
        b"null",
        b"[null]",
    ] {
        reject(bridge(record));
        reject(role(record, 0));
        reject(ipv4(record, 0));
        reject(loopback_only(record));
    }
}
