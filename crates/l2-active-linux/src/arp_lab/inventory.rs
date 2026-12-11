use std::io;

use serde_json::Value;

use super::manifest::ROLE_MACS;

#[cfg(test)]
#[path = "../../tests/arp_lab/inventory.rs"]
mod tests;

pub(super) const BRIDGE: &str = "l2br";
pub(super) const PORTS: [&str; 3] = ["l2p0", "l2p1", "l2p2"];
pub(super) const INTERFACES: [&str; 3] = ["l2r0", "l2r1", "l2r2"];
pub(super) const ROLE_IPS: [&str; 3] = ["192.0.2.1/24", "192.0.2.2/24", "192.0.2.3/24"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Endpoint {
    pub(super) index: u32,
    pub(super) peer: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Bridge {
    pub(super) index: u32,
    pub(super) ports: [Endpoint; 3],
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid ARP lab inventory")
}

fn invalid_role() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid ARP lab role")
}

fn records(bytes: &[u8]) -> io::Result<Vec<Value>> {
    serde_json::from_slice(bytes).map_err(|_| invalid())
}

fn index(link: &Value, key: &str) -> io::Result<u32> {
    link.get(key)
        .and_then(Value::as_u64)
        .and_then(|number| u32::try_from(number).ok())
        .filter(|number| *number != 0)
        .ok_or_else(invalid)
}

fn name(link: &Value) -> Option<&str> {
    link.get("ifname").and_then(Value::as_str)
}

fn check_links(links: &[Value]) -> io::Result<()> {
    for (position, link) in links.iter().enumerate() {
        let current_index = index(link, "ifindex")?;
        let current_name = name(link).ok_or_else(invalid)?;
        // Names and indices must each identify exactly one link in a namespace
        if links.iter().take(position).any(|previous| {
            previous.get("ifindex").and_then(Value::as_u64) == Some(u64::from(current_index))
                || name(previous) == Some(current_name)
        }) {
            return Err(invalid());
        }
    }
    Ok(())
}

fn find<'a>(links: &'a [Value], wanted: &str) -> io::Result<&'a Value> {
    links
        .iter()
        .find(|link| name(link) == Some(wanted))
        .ok_or_else(invalid)
}

fn loopback(links: &[Value]) -> io::Result<()> {
    if index(find(links, "lo")?, "ifindex")? == 1 {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn up(link: &Value) -> bool {
    link.get("flags")
        .and_then(Value::as_array)
        .is_some_and(|flags| {
            flags.iter().all(Value::is_string)
                && flags.iter().any(|flag| flag.as_str() == Some("UP"))
        })
}

fn kind(link: &Value, expected: &str) -> bool {
    link.get("linkinfo")
        .and_then(|info| info.get("info_kind"))
        .and_then(Value::as_str)
        == Some(expected)
}

fn endpoint(link: &Value) -> io::Result<Endpoint> {
    if !up(link) || !kind(link, "veth") {
        return Err(invalid());
    }
    Ok(Endpoint {
        index: index(link, "ifindex")?,
        peer: index(link, "link_index")?,
    })
}

pub(super) fn loopback_only(bytes: &[u8]) -> io::Result<()> {
    let links = records(bytes)?;
    if links.len() != 1 {
        return Err(invalid());
    }
    check_links(&links)?;
    loopback(&links)
}

pub(super) fn bridge(bytes: &[u8]) -> io::Result<Bridge> {
    let links = records(bytes)?;
    if links.len() != 5 {
        return Err(invalid());
    }
    check_links(&links)?;
    loopback(&links)?;
    let bridge = find(&links, BRIDGE)?;
    if !up(bridge) || !kind(bridge, "bridge") {
        return Err(invalid());
    }

    let port = |name| {
        let link = find(&links, name)?;
        if link.get("master").and_then(Value::as_str) != Some(BRIDGE) {
            return Err(invalid());
        }
        endpoint(link)
    };
    let [port0, port1, port2] = PORTS;
    Ok(Bridge {
        index: index(bridge, "ifindex")?,
        ports: [port(port0)?, port(port1)?, port(port2)?],
    })
}

pub(super) fn role(bytes: &[u8], role_index: usize) -> io::Result<Endpoint> {
    let expected_name = INTERFACES.get(role_index).ok_or_else(invalid_role)?;
    let [first, second, third, fourth, fifth, sixth] = ROLE_MACS
        .get(role_index)
        .copied()
        .ok_or_else(invalid_role)?;
    let expected_mac =
        format!("{first:02x}:{second:02x}:{third:02x}:{fourth:02x}:{fifth:02x}:{sixth:02x}");
    let links = records(bytes)?;
    if links.len() != 2 {
        return Err(invalid());
    }
    check_links(&links)?;
    loopback(&links)?;
    let link = find(&links, expected_name)?;
    if !link
        .get("address")
        .and_then(Value::as_str)
        .is_some_and(|address| address.eq_ignore_ascii_case(&expected_mac))
    {
        return Err(invalid());
    }
    endpoint(link)
}

pub(super) fn ipv4(bytes: &[u8], role_index: usize) -> io::Result<()> {
    let expected_name = INTERFACES.get(role_index).ok_or_else(invalid_role)?;
    let expected_ip = ROLE_IPS.get(role_index).ok_or_else(invalid_role)?;
    let links = records(bytes)?;
    if links.len() != 1 {
        return Err(invalid());
    }
    check_links(&links)?;
    let link = find(&links, expected_name)?;
    let addresses = link
        .get("addr_info")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    let mut selected = None;
    for address in addresses {
        match address.get("family").and_then(Value::as_str) {
            Some("inet") if selected.is_none() => selected = Some(address),
            Some("inet6") => {}
            _ => return Err(invalid()),
        }
    }
    let address = selected.ok_or_else(invalid)?;
    let local = address
        .get("local")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    let prefix = address
        .get("prefixlen")
        .and_then(Value::as_u64)
        .ok_or_else(invalid)?;
    if format!("{local}/{prefix}") != *expected_ip {
        return Err(invalid());
    }
    Ok(())
}
