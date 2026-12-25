use crate::{
    InterfaceInfo, InterfaceSelector, Ipv4Assignment, Ipv6PrefixAssignment, invalid_data, netlink,
    vlan,
};
use nix::{errno::Errno, ifaddrs::getifaddrs, net::if_::if_nametoindex};
use rustix::{
    fd::OwnedFd,
    fs::{self, CWD, Mode, OFlags},
};
use std::{
    fs::File,
    io::{self, Read},
    net::Ipv6Addr,
    path::Path,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

const NSFS_MAGIC: u64 = 0x6e73_6673;
const SYSFS_MAGIC: u64 = 0x6265_6572;
const MAX_IPV4_ASSIGNMENTS: usize = 256;
const MAX_IPV6_ASSIGNMENTS: usize = 256;
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub struct InterfaceIdentityChanged;

impl std::fmt::Display for InterfaceIdentityChanged {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str("selected interface identity changed")
    }
}

impl std::error::Error for InterfaceIdentityChanged {}

// The held descriptors prevent their identities from being recycled mid-session
pub struct PinnedInterface {
    pub namespace: OwnedFd,
    pub interface: OwnedFd,
    pub identity: l2_capture::LinuxInterfaceIdentity,
}

impl PinnedInterface {
    pub fn is_up(&self) -> io::Result<bool> {
        Ok(read_flags(&self.interface)? & 1 != 0)
    }

    pub fn is_running(&self) -> io::Result<bool> {
        with_property(&self.interface, "carrier", |value| match value {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "interface carrier has an unexpected value",
            )),
        })
    }

    pub fn open(selector: &InterfaceSelector) -> io::Result<Self> {
        let namespace = fs::openat(
            CWD,
            Path::new("/proc/thread-self/ns/net"),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        require_filesystem(&namespace, NSFS_MAGIC)?;
        let namespace_metadata = fs::fstat(&namespace)?;
        let interface = fs::openat(
            CWD,
            Path::new("/sys/class/net").join(selector.name()),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        require_filesystem(&interface, SYSFS_MAGIC)?;
        let interface_metadata = fs::fstat(&interface)?;
        let reported_ifindex = with_property(&interface, "ifindex", |text| {
            text.parse::<u32>().map_err(invalid_data)
        })?;
        // Resolve the name once after opening sysfs to confirm the directory still matches it
        let ifindex = interface_index(selector)?;
        if ifindex != reported_ifindex {
            return Err(io::Error::other("selected interface changed while pinning"));
        }
        let identity = l2_capture::LinuxInterfaceIdentity::new(
            namespace_metadata.st_dev,
            namespace_metadata.st_ino,
            interface_metadata.st_dev,
            interface_metadata.st_ino,
            ifindex,
        )
        .map_err(invalid_data)?;
        Ok(Self {
            namespace,
            interface,
            identity,
        })
    }

    pub fn revalidate(&self, selector: &InterfaceSelector) -> io::Result<()> {
        let current = Self::open(selector)?;
        let namespace = fs::fstat(&self.namespace)?;
        let interface = fs::fstat(&self.interface)?;
        if self.identity != current.identity
            || namespace.st_dev != self.identity.namespace_device()
            || namespace.st_ino != self.identity.namespace_inode()
            || interface.st_dev != self.identity.interface_device()
            || interface.st_ino != self.identity.interface_inode()
        {
            return Err(io::Error::other(InterfaceIdentityChanged));
        }
        Ok(())
    }
}

pub fn discover(selector: &InterfaceSelector) -> io::Result<InterfaceInfo> {
    let pinned = PinnedInterface::open(selector)?;
    let cancelled = AtomicBool::new(false);
    let deadline = Instant::now() + DISCOVERY_TIMEOUT;
    discover_with_pin(selector, &pinned, deadline, &cancelled).map(|(info, _)| info)
}

pub fn discover_with_pin(
    selector: &InterfaceSelector,
    pinned: &PinnedInterface,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<(InterfaceInfo, Option<vlan::VlanPin>)> {
    let vlan = vlan::pin(selector, pinned, deadline, cancelled)?;
    let info = snapshot_with_pin(selector, pinned, vlan.as_ref(), deadline, cancelled)?;
    Ok((info, vlan))
}

pub fn discover_with_pin_and_client(
    client: &mut netlink::RouteClient,
    selector: &InterfaceSelector,
    pinned: &PinnedInterface,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<(InterfaceInfo, Option<vlan::VlanPin>)> {
    let vlan = vlan::pin_with_client(client, selector, pinned, deadline, cancelled)?;
    let info =
        snapshot_with_pin_and_client(client, selector, pinned, vlan.as_ref(), deadline, cancelled)?;
    Ok((info, vlan))
}

pub fn snapshot_with_pin(
    selector: &InterfaceSelector,
    pinned: &PinnedInterface,
    vlan: Option<&vlan::VlanPin>,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<InterfaceInfo> {
    snapshot_with(selector, pinned, vlan, || {
        revalidate_scope(selector, pinned, vlan, deadline, cancelled)
    })
}

pub fn snapshot_with_pin_and_client(
    client: &mut netlink::RouteClient,
    selector: &InterfaceSelector,
    pinned: &PinnedInterface,
    vlan: Option<&vlan::VlanPin>,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<InterfaceInfo> {
    snapshot_with(selector, pinned, vlan, || {
        revalidate_scope_with_client(client, selector, pinned, vlan, deadline, cancelled)
    })
}

fn snapshot_with(
    selector: &InterfaceSelector,
    pinned: &PinnedInterface,
    vlan: Option<&vlan::VlanPin>,
    revalidate: impl FnOnce() -> io::Result<()>,
) -> io::Result<InterfaceInfo> {
    let mac = with_property(&pinned.interface, "address", parse_mac)?;
    let mtu = with_property(&pinned.interface, "mtu", |text| {
        text.parse().map_err(invalid_data)
    })?;
    let hardware_type = with_property(&pinned.interface, "type", |text| {
        text.parse().map_err(invalid_data)
    })?;
    let flags = read_flags(&pinned.interface)?;
    let (mut assignments, mut ipv6_assignments) = ip_assignments(selector)?;
    assignments.sort_by_key(|assignment| (assignment.address, assignment.netmask));
    assignments.dedup();
    ipv6_assignments.sort_unstable();
    ipv6_assignments.dedup();
    // Recheck the held identities and VLAN metadata after sampling properties
    revalidate()?;
    Ok(InterfaceInfo {
        name: selector.name().to_owned(),
        identity: pinned.identity,
        mac,
        mtu,
        flags,
        hardware_type,
        assignments,
        ipv6_assignments,
        vlan: vlan.map(vlan::VlanPin::info),
    })
}

pub fn revalidate_scope(
    selector: &InterfaceSelector,
    selected: &PinnedInterface,
    vlan: Option<&vlan::VlanPin>,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    vlan.map_or_else(
        || vlan::check_unscoped(selector, selected, deadline, cancelled),
        |vlan| vlan.revalidate(selector, selected, deadline, cancelled),
    )
}

pub fn revalidate_scope_with_client(
    client: &mut netlink::RouteClient,
    selector: &InterfaceSelector,
    selected: &PinnedInterface,
    vlan: Option<&vlan::VlanPin>,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    match vlan {
        None => vlan::check_unscoped_with_client(client, selector, selected, deadline, cancelled),
        Some(vlan) => vlan.revalidate_with_client(client, selector, selected, deadline, cancelled),
    }
}

fn read_flags(interface: &OwnedFd) -> io::Result<u32> {
    with_property(interface, "flags", |text| {
        u32::from_str_radix(text.trim_start_matches("0x"), 16).map_err(invalid_data)
    })
}

fn interface_index(selector: &InterfaceSelector) -> io::Result<u32> {
    if_nametoindex(selector.name()).map_err(|error| match error {
        Errno::ENODEV | Errno::ENXIO => io::Error::new(io::ErrorKind::NotFound, error),
        other => io::Error::from_raw_os_error(other as i32),
    })
}

fn require_filesystem(fd: &OwnedFd, expected: u64) -> io::Result<()> {
    if u64::try_from(fs::fstatfs(fd)?.f_type).ok() != Some(expected) {
        return Err(io::Error::other(
            "interface identity is on an unexpected filesystem",
        ));
    }
    Ok(())
}

fn with_property<T>(
    directory: &OwnedFd,
    name: &str,
    parse: impl FnOnce(&str) -> io::Result<T>,
) -> io::Result<T> {
    let fd = fs::openat(
        directory,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    // Read bounded sysfs properties onto the stack to avoid heap allocations on poll ticks
    let mut file = File::from(fd);
    let mut buffer = [0_u8; 128];
    let length = read_bounded(&mut file, &mut buffer)?;
    let slice = buffer.get(..length).unwrap_or(&[]);
    let text = std::str::from_utf8(slice).map_err(invalid_data)?;
    parse(text.trim())
}

fn read_bounded(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut length = 0_usize;
    while length < buffer.len() {
        let Some(slot) = buffer.get_mut(length..) else {
            break;
        };
        match reader.read(slot) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    if length == buffer.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized interface property",
        ));
    }
    Ok(length)
}

fn parse_mac(value: &str) -> io::Result<[u8; 6]> {
    let mut mac = [0_u8; 6];
    let mut count = 0_usize;
    for part in value.split(':') {
        let byte = u8::from_str_radix(part, 16).map_err(invalid_data)?;
        if let Some(slot) = mac.get_mut(count) {
            *slot = byte;
        }
        count += 1;
    }
    if count != 6 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "interface does not have a six-byte hardware address",
        ));
    }
    Ok(mac)
}

fn ip_assignments(
    selector: &InterfaceSelector,
) -> io::Result<(Vec<Ipv4Assignment>, Vec<Ipv6PrefixAssignment>)> {
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    for entry in getifaddrs().map_err(|error| io::Error::from_raw_os_error(error as i32))? {
        if entry.interface_name != selector.name() {
            continue;
        }
        let address = entry.address.as_ref().and_then(|address| {
            address
                .as_sockaddr_in()
                .map(nix::sys::socket::SockaddrIn::ip)
        });
        let netmask = entry.netmask.as_ref().and_then(|netmask| {
            netmask
                .as_sockaddr_in()
                .map(nix::sys::socket::SockaddrIn::ip)
        });
        if let (Some(address), Some(netmask)) = (address, netmask) {
            if ipv4.len() == MAX_IPV4_ASSIGNMENTS {
                return Err(io::Error::other(
                    "selected interface has too many IPv4 assignments",
                ));
            }
            ipv4.try_reserve(1).map_err(io::Error::other)?;
            ipv4.push(Ipv4Assignment { address, netmask });
        }
        let ipv6_address = entry.address.as_ref().and_then(|address| {
            address
                .as_sockaddr_in6()
                .map(nix::sys::socket::SockaddrIn6::ip)
        });
        let ipv6_netmask = entry.netmask.as_ref().and_then(|netmask| {
            netmask
                .as_sockaddr_in6()
                .map(nix::sys::socket::SockaddrIn6::ip)
        });
        if let (Some(address), Some(netmask)) = (ipv6_address, ipv6_netmask) {
            if ipv6.len() == MAX_IPV6_ASSIGNMENTS {
                return Err(io::Error::other(
                    "selected interface has too many IPv6 assignments",
                ));
            }
            ipv6.try_reserve(1).map_err(io::Error::other)?;
            ipv6.push(Ipv6PrefixAssignment {
                address,
                prefix_len: ipv6_prefix_len(netmask)?,
            });
        }
    }
    Ok((ipv4, ipv6))
}

fn ipv6_prefix_len(netmask: Ipv6Addr) -> io::Result<u8> {
    let bits = u128::from_be_bytes(netmask.octets());
    let prefix_len = u8::try_from(bits.leading_ones()).map_err(io::Error::other)?;
    let expected = if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix_len))
    };
    if bits != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "interface has a non-contiguous IPv6 netmask",
        ));
    }
    Ok(prefix_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct InterruptedReader<'a> {
        interrupts: usize,
        data: &'a [u8],
    }

    impl Read for InterruptedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.interrupts > 0 {
                self.interrupts -= 1;
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            let count = self.data.len().min(buf.len());
            if let (Some(dst), Some(src)) = (buf.get_mut(..count), self.data.get(..count)) {
                dst.copy_from_slice(src);
            }
            self.data = self.data.get(count..).unwrap_or(&[]);
            Ok(count)
        }
    }

    #[test]
    fn read_bounded_retries_eintr_and_rejects_oversized_property() -> io::Result<()> {
        let mut reader = InterruptedReader {
            interrupts: 2,
            data: b"0x1003\n",
        };
        let mut buffer = [0_u8; 32];
        let length = read_bounded(&mut reader, &mut buffer)?;
        assert_eq!(buffer.get(..length), Some(b"0x1003\n".as_slice()));

        let mut oversized = InterruptedReader {
            interrupts: 1,
            data: &[b'a'; 16],
        };
        let mut small = [0_u8; 16];
        assert_eq!(
            read_bounded(&mut oversized, &mut small)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidData)
        );
        Ok(())
    }
}
