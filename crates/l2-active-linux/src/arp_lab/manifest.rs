use std::io;

use crate::wire::{self, Reader, Writer};

#[cfg(test)]
#[path = "../../tests/arp_lab/manifest.rs"]
mod tests;

const VERSION: u8 = 1;

// Each MAC identifies one role in the fixed lab topology
pub(super) const ROLE_MACS: [[u8; 6]; 3] = [
    [0x02, 0, 0, 0, 0x10, 1],
    [0x02, 0, 0, 0, 0x10, 2],
    [0x02, 0, 0, 0, 0x10, 3],
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct NamespaceId {
    pub(super) device: u64,
    pub(super) inode: u64,
}

impl NamespaceId {
    fn read(reader: &mut Reader<'_>) -> io::Result<Self> {
        Ok(Self {
            device: reader.u64()?,
            inode: reader.u64()?,
        })
    }

    fn write(self, writer: &mut Writer) {
        writer.u64(self.device);
        writer.u64(self.inode);
    }

    const fn is_valid(self) -> bool {
        self.device != 0 && self.inode != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RoleIdentity {
    pub(super) pid: u32,
    pub(super) namespace: NamespaceId,
    pub(super) port_index: u32,
    pub(super) interface_index: u32,
    pub(super) port_peer: u32,
    pub(super) interface_peer: u32,
    pub(super) mac: [u8; 6],
}

impl RoleIdentity {
    fn read(reader: &mut Reader<'_>) -> io::Result<Self> {
        let pid = reader.u32()?;
        let namespace = NamespaceId::read(reader)?;
        let port_index = reader.u32()?;
        let interface_index = reader.u32()?;
        let port_peer = reader.u32()?;
        let interface_peer = reader.u32()?;
        let mut mac = [0; 6];
        mac.copy_from_slice(reader.take(6)?);
        Ok(Self {
            pid,
            namespace,
            port_index,
            interface_index,
            port_peer,
            interface_peer,
            mac,
        })
    }

    fn write(self, writer: &mut Writer) {
        writer.u32(self.pid);
        self.namespace.write(writer);
        writer.u32(self.port_index);
        writer.u32(self.interface_index);
        writer.u32(self.port_peer);
        writer.u32(self.interface_peer);
        writer.bytes(&self.mac);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Manifest {
    pub(super) namespace: NamespaceId,
    pub(super) bridge_index: u32,
    pub(super) roles: [RoleIdentity; 3],
}

impl Manifest {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut writer = Writer::new(VERSION);
        self.namespace.write(&mut writer);
        writer.u32(self.bridge_index);
        for role in self.roles {
            role.write(&mut writer);
        }
        writer.finish()
    }

    pub(super) fn decode(bytes: &[u8], parent_net: NamespaceId) -> io::Result<Self> {
        let mut reader = Reader::new(bytes);
        if reader.u8()? != VERSION {
            return Err(wire::invalid_record());
        }
        let manifest = Self {
            namespace: NamespaceId::read(&mut reader)?,
            bridge_index: reader.u32()?,
            roles: [
                RoleIdentity::read(&mut reader)?,
                RoleIdentity::read(&mut reader)?,
                RoleIdentity::read(&mut reader)?,
            ],
        };
        // No extensions are accepted without a new manifest version
        reader.finish()?;
        manifest.validate(parent_net)?;
        Ok(manifest)
    }

    fn validate(&self, parent_net: NamespaceId) -> io::Result<()> {
        if !parent_net.is_valid()
            || !self.namespace.is_valid()
            || self.namespace == parent_net
            || self.bridge_index == 0
        {
            return Err(wire::invalid_record());
        }

        for (index, (role, expected_mac)) in self.roles.iter().zip(ROLE_MACS).enumerate() {
            if role.pid == 0
                || !role.namespace.is_valid()
                || role.namespace == parent_net
                || role.namespace == self.namespace
                || role.port_index == 0
                || role.port_index == self.bridge_index
                || role.interface_index == 0
                || role.port_peer != role.interface_index
                || role.interface_peer != role.port_index
                || role.mac != expected_mac
            {
                return Err(wire::invalid_record());
            }

            // A bridge port, role process, and role namespace may appear only once
            if self.roles.iter().take(index).any(|previous| {
                previous.pid == role.pid
                    || previous.namespace == role.namespace
                    || previous.port_index == role.port_index
            }) {
                return Err(wire::invalid_record());
            }
        }
        Ok(())
    }
}
