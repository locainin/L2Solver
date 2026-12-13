#[cfg(test)]
#[path = "../tests/privileges/selection.rs"]
mod tests;

use l2_helper::process_security;
use rustix::thread::CapabilitySet;
#[cfg(test)]
use rustix::thread::CapabilitySets;
use std::io;

#[cfg(test)]
const fn narrow(existing: CapabilitySets) -> CapabilitySets {
    process_security::narrow_capabilities(existing, CapabilitySet::NET_RAW)
}

pub fn restrict_startup() -> io::Result<()> {
    process_security::restrict_capabilities(CapabilitySet::NET_RAW)
}

pub fn drop_all() -> io::Result<()> {
    process_security::drop_all_capabilities()
}

#[cfg(test)]
fn confirm(expected: CapabilitySets) -> io::Result<()> {
    process_security::confirm_capabilities(expected)
}
