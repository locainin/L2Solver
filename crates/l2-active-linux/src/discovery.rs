use crate::{InterfaceSelector, VlanInfo};
use l2_capture::LinuxInterfaceIdentity;
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    sync::atomic::AtomicBool,
    time::Instant,
};

/// One IPv4 address and its interface-reported network mask
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Ipv4Assignment {
    pub(crate) address: Ipv4Addr,
    pub(crate) netmask: Ipv4Addr,
}

/// One IPv6 address and its kernel-reported on-link prefix length
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Ipv6PrefixAssignment {
    pub(crate) address: Ipv6Addr,
    pub(crate) prefix_len: u8,
}

impl Ipv6PrefixAssignment {
    /// Return the address assigned to the selected interface
    #[must_use]
    pub const fn address(self) -> Ipv6Addr {
        self.address
    }

    /// Return the contiguous kernel-reported prefix length
    #[must_use]
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    /// Return whether a candidate address belongs to this assignment's prefix
    #[must_use]
    pub const fn contains(self, candidate: Ipv6Addr) -> bool {
        ipv6_prefix_contains(self.address, self.prefix_len, candidate)
    }
}

pub const fn ipv6_prefix_contains(network: Ipv6Addr, prefix_len: u8, candidate: Ipv6Addr) -> bool {
    if prefix_len == 0 || prefix_len > 128 {
        return false;
    }
    let shift = 128 - prefix_len as u32;
    u128::from_be_bytes(network.octets()) >> shift
        == u128::from_be_bytes(candidate.octets()) >> shift
}

impl Ipv4Assignment {
    /// Return the address assigned to the selected interface
    #[must_use]
    pub const fn address(self) -> Ipv4Addr {
        self.address
    }

    /// Return the kernel-reported mask for this address
    #[must_use]
    pub const fn netmask(self) -> Ipv4Addr {
        self.netmask
    }
}

/// A read-only snapshot of one explicitly selected interface
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterfaceInfo {
    pub(crate) name: String,
    pub(crate) identity: LinuxInterfaceIdentity,
    pub(crate) mac: [u8; 6],
    pub(crate) mtu: u32,
    pub(crate) flags: u32,
    pub(crate) hardware_type: u16,
    pub(crate) assignments: Vec<Ipv4Assignment>,
    pub(crate) ipv6_assignments: Vec<Ipv6PrefixAssignment>,
    pub(crate) vlan: Option<VlanInfo>,
}

impl InterfaceInfo {
    /// Return the selected kernel interface name
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Return the namespace and kernel object identity observed during discovery
    #[must_use]
    pub const fn identity(&self) -> LinuxInterfaceIdentity {
        self.identity
    }

    /// Return the interface's six-byte hardware address
    #[must_use]
    pub const fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Return the maximum transmission unit reported by the interface
    #[must_use]
    pub const fn mtu(&self) -> u32 {
        self.mtu
    }

    /// Return the Linux interface flags as observed during discovery
    #[must_use]
    pub const fn flags(&self) -> u32 {
        self.flags
    }

    /// Return the Linux hardware type reported by the interface
    #[must_use]
    pub const fn hardware_type(&self) -> u16 {
        self.hardware_type
    }

    /// Return whether the kernel marks this interface administratively up
    #[must_use]
    pub const fn is_up(&self) -> bool {
        self.flags & 1 != 0
    }

    /// Return whether the kernel reports an Ethernet-compatible link layout
    #[must_use]
    pub const fn is_ethernet(&self) -> bool {
        self.hardware_type == 1
    }

    /// Return address and mask pairs for scope validation
    #[must_use]
    pub fn ipv4_assignments(&self) -> &[Ipv4Assignment] {
        &self.assignments
    }

    /// Return the IPv6 addresses assigned to the selected interface
    #[must_use]
    pub fn ipv6_assignments(&self) -> &[Ipv6PrefixAssignment] {
        &self.ipv6_assignments
    }

    /// Return whether the exact IPv6 address is assigned to this interface
    #[must_use]
    pub fn has_ipv6_address(&self, address: Ipv6Addr) -> bool {
        self.ipv6_assignments
            .iter()
            .any(|assignment| assignment.address == address)
    }

    /// Return the sampled logical VLAN and its pinned immediate parent, if any
    #[must_use]
    pub const fn vlan(&self) -> Option<VlanInfo> {
        self.vlan
    }
}

/// Read the identity, addresses and link properties of the selected interface
///
/// Discovery does not create a packet socket or transmit traffic
///
/// # Errors
/// Returns an operating-system error when identity or properties cannot be
/// established, and `Unsupported` when the platform is not Linux
#[cfg(target_os = "linux")]
pub fn discover(selector: &InterfaceSelector) -> io::Result<InterfaceInfo> {
    crate::pin::discover(selector)
}

/// Read the selected interface while honoring a caller's deadline and cancellation
///
/// # Errors
/// Returns an operating-system error, `Interrupted` on cancellation, or
/// `TimedOut` when the deadline expires
#[cfg(target_os = "linux")]
pub fn discover_until(
    selector: &InterfaceSelector,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<InterfaceInfo> {
    crate::netlink::check_control(deadline, cancelled)?;
    let pinned = crate::pin::PinnedInterface::open(selector)?;
    crate::pin::discover_with_pin(selector, &pinned, deadline, cancelled).map(|(info, _)| info)
}

/// Read the identity and properties of an explicitly selected interface
///
/// # Errors
/// Returns `Unsupported` because this backend requires Linux
#[cfg(not(target_os = "linux"))]
pub fn discover(_selector: &InterfaceSelector) -> io::Result<InterfaceInfo> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Linux is required",
    ))
}

/// Read the selected interface until the caller's deadline
///
/// # Errors
/// Returns `Unsupported` because this backend requires Linux
#[cfg(not(target_os = "linux"))]
pub fn discover_until(
    _selector: &InterfaceSelector,
    _deadline: Instant,
    _cancelled: &AtomicBool,
) -> io::Result<InterfaceInfo> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Linux is required",
    ))
}
