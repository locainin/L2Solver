//! Read-only proof of the private user, mount, network, and PID scope

use std::{
    fs::File,
    io::{self, Read},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
};

use super::manifest::NamespaceId;

const NSFS_MAGIC: u64 = 0x6e73_6673;
const PROCFS_MAGIC: u64 = 0x9fa0;
const PROC_LIMIT: usize = 65_536;
const MAP_LIMIT: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ProcessStatus {
    pub(super) parent: u32,
    pub(super) namespace_pid: u32,
    pub(super) no_new_privs: bool,
    pub(super) inheritable: u64,
    pub(super) permitted: u64,
    pub(super) effective: u64,
    pub(super) bounding: u64,
    pub(super) ambient: u64,
}

pub(super) struct NamespaceSet {
    files: [File; 4],
    ids: [NamespaceId; 4],
}

impl NamespaceSet {
    pub(super) fn current() -> io::Result<Self> {
        Self::open("/proc/thread-self/ns")
    }

    pub(super) fn process(pid: u32) -> io::Result<Self> {
        if pid == 0 {
            return Err(denied("invalid helper process"));
        }
        Self::open(&format!("/proc/{pid}/ns"))
    }

    fn open(root: &str) -> io::Result<Self> {
        let files = [
            File::open(format!("{root}/user"))?,
            File::open(format!("{root}/mnt"))?,
            File::open(format!("{root}/net"))?,
            File::open(format!("{root}/pid"))?,
        ];
        let [user, mount, network, pid] = &files;
        let ids = [
            namespace_id(user, "user")?,
            namespace_id(mount, "mnt")?,
            namespace_id(network, "net")?,
            namespace_id(pid, "pid")?,
        ];
        Ok(Self { files, ids })
    }

    pub(super) const fn network(&self) -> NamespaceId {
        let [_, _, network, _] = self.ids;
        network
    }

    pub(super) fn all_differ(&self, other: &Self) -> bool {
        self.ids
            .iter()
            .zip(other.ids)
            .all(|(current, previous)| *current != previous)
    }

    pub(super) fn is_role_of(&self, supervisor: &Self) -> bool {
        let [user, mount, network, pid] = self.ids;
        let [
            supervisor_user,
            supervisor_mount,
            supervisor_network,
            supervisor_pid,
        ] = supervisor.ids;
        user == supervisor_user
            && mount == supervisor_mount
            && pid == supervisor_pid
            && network != supervisor_network
    }

    pub(super) const fn network_file(&self) -> &File {
        let [_, _, network, _] = &self.files;
        network
    }

    pub(super) fn revalidate(&self) -> io::Result<()> {
        for ((file, expected), kind) in self
            .files
            .iter()
            .zip(self.ids)
            .zip(["user", "mnt", "net", "pid"])
        {
            if namespace_id(file, kind)? != expected {
                return Err(denied("namespace identity changed"));
            }
        }
        Ok(())
    }

    pub(super) fn revalidate_current(&self) -> io::Result<()> {
        self.revalidate_live(&Self::current()?)
    }

    pub(super) fn revalidate_process(&self, pid: u32) -> io::Result<()> {
        self.revalidate_live(&Self::process(pid)?)
    }

    fn revalidate_live(&self, live: &Self) -> io::Result<()> {
        self.revalidate()?;
        if self.ids != live.ids {
            return Err(denied("process namespace identity changed"));
        }
        Ok(())
    }
}

pub(super) fn process_status(pid: u32) -> io::Result<ProcessStatus> {
    parse_status(&read_proc(&format!("/proc/{pid}/status"), PROC_LIMIT)?)
}

pub(super) fn current_status() -> io::Result<ProcessStatus> {
    parse_status(&read_proc("/proc/thread-self/status", PROC_LIMIT)?)
}

pub(super) fn process_uid(pid: u32) -> io::Result<u32> {
    parse_uid_map(&read_proc(&format!("/proc/{pid}/uid_map"), MAP_LIMIT)?)
}

pub(super) fn current_uid() -> io::Result<u32> {
    parse_uid_map(&read_proc("/proc/thread-self/uid_map", MAP_LIMIT)?)
}

pub(super) fn process_loopback_only(pid: u32) -> io::Result<()> {
    parse_net_devices(&read_proc(&format!("/proc/{pid}/net/dev"), PROC_LIMIT)?)
}

pub(super) fn current_loopback_only() -> io::Result<()> {
    parse_net_devices(&read_proc("/proc/thread-self/net/dev", PROC_LIMIT)?)
}

pub(super) fn parse_uid_map(input: &[u8]) -> io::Result<u32> {
    let text = std::str::from_utf8(input).map_err(|_| denied("invalid uid map"))?;
    let mut lines = text.lines();
    let mut fields = lines
        .next()
        .ok_or_else(|| denied("missing uid map"))?
        .split_ascii_whitespace();
    let inside = fields.next().and_then(decimal);
    let outside = fields.next().and_then(decimal);
    let length = fields.next().and_then(decimal);
    if inside != Some(0) || length != Some(1) || fields.next().is_some() || lines.next().is_some() {
        return Err(denied("unexpected uid map"));
    }
    outside
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| denied("invalid uid map"))
}

pub(super) fn parse_status(input: &[u8]) -> io::Result<ProcessStatus> {
    let text = std::str::from_utf8(input).map_err(|_| denied("invalid process status"))?;
    let mut values = [None; 8];
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let selected = match name {
            "PPid" => Some((0, Field::Decimal)),
            "NSpid" => Some((1, Field::LastDecimal)),
            "NoNewPrivs" => Some((2, Field::Decimal)),
            "CapInh" => Some((3, Field::Hex)),
            "CapPrm" => Some((4, Field::Hex)),
            "CapEff" => Some((5, Field::Hex)),
            "CapBnd" => Some((6, Field::Hex)),
            "CapAmb" => Some((7, Field::Hex)),
            _ => None,
        };
        if let Some((index, kind)) = selected {
            let slot = values
                .get_mut(index)
                .ok_or_else(|| denied("invalid process status"))?;
            if slot.is_some() {
                return Err(denied("duplicate process status field"));
            }
            *slot = Some(kind.parse(value)?);
        }
    }
    let [
        parent,
        namespace_pid,
        no_new_privs,
        inheritable,
        permitted,
        effective,
        bounding,
        ambient,
    ] = values.map(|value| value.ok_or_else(|| denied("missing process status field")));
    Ok(ProcessStatus {
        parent: u32::try_from(parent?).map_err(|_| denied("invalid parent pid"))?,
        namespace_pid: u32::try_from(namespace_pid?)
            .map_err(|_| denied("invalid namespace pid"))?,
        no_new_privs: match no_new_privs? {
            0 => false,
            1 => true,
            _ => return Err(denied("invalid no-new-privileges state")),
        },
        inheritable: inheritable?,
        permitted: permitted?,
        effective: effective?,
        bounding: bounding?,
        ambient: ambient?,
    })
}

enum Field {
    Decimal,
    LastDecimal,
    Hex,
}

impl Field {
    fn parse(&self, input: &str) -> io::Result<u64> {
        match self {
            Self::Decimal => one(input, 10),
            Self::LastDecimal => input
                .split_ascii_whitespace()
                .next_back()
                .ok_or_else(|| denied("invalid process status field"))
                .and_then(|value| parse(value, 10)),
            Self::Hex => one(input, 16),
        }
    }
}

fn one(input: &str, radix: u32) -> io::Result<u64> {
    let mut fields = input.split_ascii_whitespace();
    let value = fields
        .next()
        .ok_or_else(|| denied("invalid process status field"))?;
    if fields.next().is_some() {
        return Err(denied("invalid process status field"));
    }
    parse(value, radix)
}

fn parse(value: &str, radix: u32) -> io::Result<u64> {
    if value.is_empty()
        || !value.bytes().all(|byte| match radix {
            10 => byte.is_ascii_digit(),
            16 => byte.is_ascii_hexdigit(),
            _ => false,
        })
    {
        return Err(denied("invalid process status field"));
    }
    u64::from_str_radix(value, radix).map_err(|_| denied("invalid process status field"))
}

pub(super) fn parse_net_devices(input: &[u8]) -> io::Result<()> {
    let text = std::str::from_utf8(input).map_err(|_| denied("invalid network inventory"))?;
    let mut lines = text.lines();
    if lines.next().is_none() || lines.next().is_none() {
        return Err(denied("missing network inventory header"));
    }
    let mut devices = lines.map(|line| line.split_once(':').map(|item| item.0.trim()));
    if devices.next() != Some(Some("lo")) || devices.next().is_some() {
        return Err(denied("network namespace is not loopback-only"));
    }
    Ok(())
}

fn namespace_id(file: &File, kind: &str) -> io::Result<NamespaceId> {
    if u64::try_from(rustix::fs::fstatfs(file)?.f_type).ok() != Some(NSFS_MAGIC) {
        return Err(denied("namespace descriptor is not on nsfs"));
    }
    let metadata = file.metadata()?;
    let expected = format!("{kind}:[{}]", metadata.ino());
    let link = std::fs::read_link(format!("/proc/thread-self/fd/{}", file.as_raw_fd()))?;
    if link.as_os_str() != std::ffi::OsStr::new(&expected) {
        return Err(denied("namespace descriptor has the wrong type"));
    }
    Ok(NamespaceId {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

fn read_proc(path: &str, limit: usize) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    if u64::try_from(rustix::fs::fstatfs(&file)?.f_type).ok() != Some(PROCFS_MAGIC) {
        return Err(denied("process data is not on procfs"));
    }
    let mut bytes = Vec::new();
    file.take(u64::try_from(limit).map_err(io::Error::other)? + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(denied("process data is too large"));
    }
    Ok(bytes)
}

fn decimal(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

#[cfg(test)]
#[path = "../../tests/arp_lab/scope.rs"]
mod tests;
