//! Capability bounds for the private lab supervisor and inert role holders

use std::io;

use rustix::thread::{self, CapabilitiesSecureBits, CapabilitySet, CapabilitySets};

const FINAL: CapabilitySet = CapabilitySet::NET_ADMIN
    .union(CapabilitySet::NET_RAW)
    .union(CapabilitySet::SYS_ADMIN);
const SETUP: CapabilitySet = FINAL.union(CapabilitySet::SETPCAP);
const EXEC_SETUP: CapabilitySet = CapabilitySet::NET_ADMIN
    .union(CapabilitySet::SYS_ADMIN)
    .union(CapabilitySet::SETPCAP);
const EXEC_FINAL: CapabilitySet = CapabilitySet::NET_ADMIN.union(CapabilitySet::SYS_ADMIN);
const SECURE_BITS: CapabilitiesSecureBits = CapabilitiesSecureBits::NO_ROOT
    .union(CapabilitiesSecureBits::NO_ROOT_LOCKED)
    .union(CapabilitiesSecureBits::NO_SETUID_FIXUP)
    .union(CapabilitiesSecureBits::NO_SETUID_FIXUP_LOCKED);

pub(super) fn restrict_supervisor() -> io::Result<()> {
    let existing = thread::capabilities(None)?;
    if !existing.permitted.contains(SETUP) || !existing.effective.contains(SETUP) {
        return Err(denied("ARP lab namespace capabilities are unavailable"));
    }
    thread::set_no_new_privs(true)?;
    thread::set_capabilities_secure_bits(SECURE_BITS)?;
    restrict_bounding(SETUP)?;
    set_sets(SETUP, EXEC_SETUP)?;
    set_ambient(EXEC_SETUP)?;
    verify(SETUP, EXEC_SETUP, SETUP)
}

pub(super) fn finish_role_setup() -> io::Result<()> {
    thread::configure_capability_in_ambient_set(CapabilitySet::SETPCAP, false)?;
    thread::remove_capability_from_bounding_set(CapabilitySet::SETPCAP)?;
    set_sets(FINAL, EXEC_FINAL)?;
    verify(FINAL, EXEC_FINAL, FINAL)
}

pub(super) fn drop_role_privileges() -> io::Result<()> {
    if !thread::no_new_privs()? || thread::capabilities_secure_bits()? != SECURE_BITS {
        return Err(denied("ARP lab role privilege boundary is missing"));
    }
    thread::clear_ambient_capability_set()?;
    restrict_bounding(CapabilitySet::empty())?;
    set_sets(CapabilitySet::empty(), CapabilitySet::empty())?;
    verify(
        CapabilitySet::empty(),
        CapabilitySet::empty(),
        CapabilitySet::empty(),
    )
}

fn set_sets(permitted: CapabilitySet, inheritable: CapabilitySet) -> io::Result<()> {
    thread::set_capabilities(
        None,
        CapabilitySets {
            effective: permitted,
            permitted,
            inheritable,
        },
    )
    .map_err(Into::into)
}

fn set_ambient(capabilities: CapabilitySet) -> io::Result<()> {
    thread::clear_ambient_capability_set()?;
    for capability in capabilities_iter(capabilities) {
        thread::configure_capability_in_ambient_set(capability, true)?;
    }
    Ok(())
}

fn restrict_bounding(retained: CapabilitySet) -> io::Result<()> {
    for capability in supported_capabilities()? {
        if !retained.contains(capability) {
            thread::remove_capability_from_bounding_set(capability)?;
        }
    }
    Ok(())
}

fn supported_capabilities() -> io::Result<Vec<CapabilitySet>> {
    let mut supported = Vec::new();
    supported
        .try_reserve_exact(64)
        .map_err(|_| io::Error::other("could not reserve capability inventory"))?;
    for bit in 0..64 {
        let capability = CapabilitySet::from_bits_retain(1_u64 << bit);
        match thread::capability_is_in_bounding_set(capability) {
            Ok(_) => supported.push(capability),
            Err(rustix::io::Errno::INVAL) => break,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(supported)
}

fn capabilities_iter(capabilities: CapabilitySet) -> impl Iterator<Item = CapabilitySet> {
    let bits = capabilities.bits();
    (0..64)
        .filter(move |bit| bits & (1_u64 << bit) != 0)
        .map(|bit| CapabilitySet::from_bits_retain(1_u64 << bit))
}

fn verify(
    permitted: CapabilitySet,
    inheritable: CapabilitySet,
    bounding: CapabilitySet,
) -> io::Result<()> {
    let expected = CapabilitySets {
        effective: permitted,
        permitted,
        inheritable,
    };
    if thread::capabilities(None)? != expected
        || !thread::no_new_privs()?
        || thread::capabilities_secure_bits()? != SECURE_BITS
    {
        return Err(denied("ARP lab capability reduction failed"));
    }
    for capability in supported_capabilities()? {
        if thread::capability_is_in_bounding_set(capability)? != bounding.contains(capability) {
            return Err(denied("ARP lab capability bound changed"));
        }
        if thread::capability_is_in_ambient_set(capability)? != inheritable.contains(capability) {
            return Err(denied("ARP lab ambient capability changed"));
        }
    }
    Ok(())
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}
