//! Fixed bridge and role namespaces owned by the lab supervisor

use std::{
    fs::{self, File},
    io::{self, Read},
    os::unix::fs::MetadataExt,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use super::{
    command::{self, Program},
    inventory,
    manifest::{Manifest, ROLE_MACS, RoleIdentity},
    privileges,
    scope::{self, NamespaceSet},
};

const ROLE_START_LIMIT: Duration = Duration::from_secs(3);
const SYSCTL: &str = "/usr/sbin/sysctl";
const ROLE_HOLDER: &str = concat!(
    "for descriptor_path in /proc/self/fd/*; do ",
    "descriptor=${descriptor_path##*/}; ",
    "[[ $descriptor =~ ^[0-9]+$ ]] || exit 125; ",
    "if (( descriptor > 2 )); then exec {descriptor}>&-; fi; ",
    "done; ",
    "if IFS= read -r -n 1 -d \"\" unexpected || [[ -n $unexpected ]]; then exit 125; fi"
);

pub(super) struct Topology {
    scope: NamespaceSet,
    roles: [Role; 3],
    manifest: Manifest,
    closed: bool,
}

impl Topology {
    pub(super) fn start(
        scope: NamespaceSet,
        outer_uid: u32,
        deadline: Instant,
    ) -> io::Result<Self> {
        let mut roles = [
            Role::start(&scope, outer_uid, deadline)?,
            Role::start(&scope, outer_uid, deadline)?,
            Role::start(&scope, outer_uid, deadline)?,
        ];
        distinct_roles(&roles)?;
        // Role holders have already discarded every capability
        privileges::finish_role_setup()?;
        create_bridge(deadline)?;
        for (index, role) in roles.iter_mut().enumerate() {
            configure_role(&scope, role, index, deadline)?;
        }
        let manifest = sample(&scope, &mut roles, deadline)?;
        Ok(Self {
            scope,
            roles,
            manifest,
            closed: false,
        })
    }

    pub(super) const fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub(super) const fn namespaces(&self) -> [&File; 3] {
        let [observer, subject, conflict] = &self.roles;
        [
            observer.network_file(),
            subject.network_file(),
            conflict.network_file(),
        ]
    }

    pub(super) const fn roles(&self) -> [RoleIdentity; 3] {
        self.manifest.roles
    }

    pub(super) fn revalidate(&mut self, deadline: Instant) -> io::Result<()> {
        self.scope.revalidate_current()?;
        if self.closed || sample(&self.scope, &mut self.roles, deadline)? != self.manifest {
            return Err(io::Error::other("ARP lab topology changed"));
        }
        Ok(())
    }

    pub(super) fn close(mut self, deadline: Instant) -> io::Result<()> {
        self.revalidate(deadline)?;
        for (index, role) in self.roles.iter_mut().enumerate() {
            role.verify(&self.scope, deadline)?;
            let port = inventory::PORTS
                .get(index)
                .ok_or_else(|| io::Error::other("invalid ARP lab role"))?;
            ip(&["link", "del", "dev", port], deadline)?;
            let pid = role.pid_text();
            inventory::loopback_only(&role_ip(&pid, &["-j", "-d", "link", "show"], deadline)?)?;
        }
        ip(&["link", "del", "dev", inventory::BRIDGE], deadline)?;
        inventory::loopback_only(&ip(&["-j", "-d", "link", "show"], deadline)?)?;
        for role in &mut self.roles {
            role.stop(deadline)?;
        }
        self.scope.revalidate_current()?;
        self.closed = true;
        Ok(())
    }
}

fn distinct_roles(roles: &[Role; 3]) -> io::Result<()> {
    for (index, role) in roles.iter().enumerate() {
        if roles
            .iter()
            .take(index)
            .any(|previous| previous.network_id() == role.network_id())
        {
            return Err(io::Error::other("ARP lab role namespaces are not distinct"));
        }
    }
    Ok(())
}

fn create_bridge(deadline: Instant) -> io::Result<()> {
    ip(
        &["link", "add", inventory::BRIDGE, "type", "bridge"],
        deadline,
    )?;
    ip(&["link", "set", "dev", inventory::BRIDGE, "up"], deadline)?;
    Ok(())
}

fn configure_role(
    scope: &NamespaceSet,
    role: &mut Role,
    index: usize,
    deadline: Instant,
) -> io::Result<()> {
    role.verify(scope, deadline)?;
    let port = inventory::PORTS
        .get(index)
        .ok_or_else(|| io::Error::other("invalid ARP lab role"))?;
    let endpoint = inventory::INTERFACES
        .get(index)
        .ok_or_else(|| io::Error::other("invalid ARP lab role"))?;
    let address = inventory::ROLE_IPS
        .get(index)
        .ok_or_else(|| io::Error::other("invalid ARP lab role"))?;
    let mac = ROLE_MACS
        .get(index)
        .copied()
        .ok_or_else(|| io::Error::other("invalid ARP lab role"))?;
    let mac = format_mac(mac);

    let pid = role.pid_text();
    role_exec(
        &pid,
        SYSCTL,
        &["-q", "-w", "net.ipv4.ip_forward=0"],
        deadline,
    )?;
    if role_exec(&pid, SYSCTL, &["-n", "net.ipv4.ip_forward"], deadline)? != b"0\n" {
        return Err(io::Error::other("ARP lab role forwarding remained enabled"));
    }

    ip(
        &[
            "link", "add", port, "type", "veth", "peer", "name", endpoint,
        ],
        deadline,
    )?;
    ip(&["link", "set", "dev", endpoint, "address", &mac], deadline)?;
    ip(
        &["link", "set", "dev", port, "master", inventory::BRIDGE],
        deadline,
    )?;
    ip(&["link", "set", "dev", port, "up"], deadline)?;
    ip(
        &["link", "set", "dev", endpoint, "netns", &role.pid_text()],
        deadline,
    )?;
    role.verify(scope, deadline)?;

    role_ip(
        &pid,
        &["link", "set", "dev", endpoint, "addrgenmode", "none"],
        deadline,
    )?;
    role_ip(
        &pid,
        &["address", "add", address, "dev", endpoint],
        deadline,
    )?;
    role_ip(&pid, &["link", "set", "dev", endpoint, "up"], deadline)?;
    let endpoint = inventory::role(
        &role_ip(&pid, &["-j", "-d", "link", "show"], deadline)?,
        index,
    )?;
    role.interface_index = Some(endpoint.index);
    Ok(())
}

fn sample(scope: &NamespaceSet, roles: &mut [Role; 3], deadline: Instant) -> io::Result<Manifest> {
    scope.revalidate_current()?;
    let bridge = inventory::bridge(&ip(&["-j", "-d", "link", "show"], deadline)?)?;
    let mut identities = Vec::new();
    identities
        .try_reserve_exact(roles.len())
        .map_err(|_| io::Error::other("could not reserve ARP lab inventory"))?;
    for (index, role) in roles.iter_mut().enumerate() {
        role.verify(scope, deadline)?;
        let pid = role.pid_text();
        let endpoint = inventory::role(
            &role_ip(&pid, &["-j", "-d", "link", "show"], deadline)?,
            index,
        )?;
        let name = inventory::INTERFACES
            .get(index)
            .ok_or_else(|| io::Error::other("invalid ARP lab role"))?;
        inventory::ipv4(
            &role_ip(
                &pid,
                &["-j", "-4", "address", "show", "dev", name],
                deadline,
            )?,
            index,
        )?;
        let port = bridge
            .ports
            .get(index)
            .ok_or_else(|| io::Error::other("missing ARP lab bridge port"))?;
        if port.peer != endpoint.index || endpoint.peer != port.index {
            return Err(io::Error::other("ARP lab veth peer changed"));
        }
        let interface_index = role
            .interface_index
            .filter(|expected| *expected == endpoint.index)
            .ok_or_else(|| io::Error::other("ARP lab interface changed"))?;
        identities.push(RoleIdentity {
            pid: role.pid(),
            namespace: role.network_id(),
            port_index: port.index,
            interface_index,
            port_peer: port.peer,
            interface_peer: endpoint.peer,
            mac: *ROLE_MACS
                .get(index)
                .ok_or_else(|| io::Error::other("invalid ARP lab role"))?,
        });
    }
    scope.revalidate_current()?;
    Ok(Manifest {
        namespace: scope.network(),
        bridge_index: bridge.index,
        roles: identities
            .try_into()
            .map_err(|_| io::Error::other("incorrect ARP lab role count"))?,
    })
}

fn ip(args: &[&str], deadline: Instant) -> io::Result<Vec<u8>> {
    command::run(Program::Ip, args, deadline)
}

fn role_ip(pid: &str, args: &[&str], deadline: Instant) -> io::Result<Vec<u8>> {
    role_exec(pid, "/usr/bin/ip", args, deadline)
}

fn role_exec(pid: &str, executable: &str, args: &[&str], deadline: Instant) -> io::Result<Vec<u8>> {
    let mut command = Vec::new();
    command
        .try_reserve_exact(args.len() + 6)
        .map_err(|_| io::Error::other("could not reserve namespace command"))?;
    command.extend_from_slice(&["-t", pid, "-n", "--", executable]);
    command.extend_from_slice(args);
    command::run(Program::NamespaceEnter, &command, deadline)
}

pub(super) fn role_command() -> Command {
    let mut command = Command::new("/usr/bin/unshare");
    // Inert roles must not re-execute the installed file-capability helper
    command
        .args([
            "--net",
            "--",
            "/usr/bin/setpriv",
            "--no-new-privs",
            "--securebits",
            "+noroot,+noroot_locked,+no_setuid_fixup,+no_setuid_fixup_locked",
            "--inh-caps",
            "-all",
            "--ambient-caps",
            "-all",
            "--bounding-set",
            "-all",
            "--",
            "/usr/bin/bash",
            "--noprofile",
            "--norc",
            "-c",
            ROLE_HOLDER,
        ])
        // Prevent BASH_ENV and locale hooks from altering the fixed role holder
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

pub(super) fn format_mac(mac: [u8; 6]) -> String {
    let [first, second, third, fourth, fifth, sixth] = mac;
    format!("{first:02x}:{second:02x}:{third:02x}:{fourth:02x}:{fifth:02x}:{sixth:02x}")
}

struct Role {
    child: Option<Child>,
    scope: NamespaceSet,
    outer_uid: u32,
    interface_index: Option<u32>,
}

impl Role {
    fn start(supervisor: &NamespaceSet, outer_uid: u32, deadline: Instant) -> io::Result<Self> {
        let initial_scope = NamespaceSet::current()?;
        let child = role_command().spawn()?;
        let mut role = Self {
            child: Some(child),
            scope: initial_scope,
            outer_uid,
            interface_index: None,
        };
        let start_deadline = deadline.min(Instant::now() + ROLE_START_LIMIT);
        loop {
            crate::deadline::ensure_before(start_deadline)?;
            role.ensure_live()?;
            if let Ok(candidate) = NamespaceSet::process(role.pid())
                && candidate.is_role_of(supervisor)
                && role_process(role.child()?, outer_uid).is_ok()
            {
                role.scope = candidate;
                return Ok(role);
            }
            thread::sleep(
                Duration::from_millis(5)
                    .min(start_deadline.saturating_duration_since(Instant::now())),
            );
        }
    }

    fn child(&self) -> io::Result<&Child> {
        self.child
            .as_ref()
            .ok_or_else(|| io::Error::other("ARP lab role already stopped"))
    }

    fn child_mut(&mut self) -> io::Result<&mut Child> {
        self.child
            .as_mut()
            .ok_or_else(|| io::Error::other("ARP lab role already stopped"))
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().map_or(0, Child::id)
    }

    fn pid_text(&self) -> String {
        self.pid().to_string()
    }

    const fn network_id(&self) -> super::manifest::NamespaceId {
        self.scope.network()
    }

    const fn network_file(&self) -> &File {
        self.scope.network_file()
    }

    fn ensure_live(&mut self) -> io::Result<()> {
        if self.child_mut()?.try_wait()?.is_some() {
            let mut details = String::new();
            if let Some(stderr) = self.child_mut()?.stderr.take() {
                stderr.take(512).read_to_string(&mut details)?;
            }
            return Err(io::Error::other(format!(
                "ARP lab role exited unexpectedly: {}",
                details.escape_debug()
            )));
        }
        Ok(())
    }

    fn verify(&mut self, supervisor: &NamespaceSet, deadline: Instant) -> io::Result<()> {
        crate::deadline::ensure_before(deadline)?;
        self.ensure_live()?;
        self.scope.revalidate_process(self.pid())?;
        if !self.scope.is_role_of(supervisor) {
            return Err(io::Error::other("ARP lab role escaped its scope"));
        }
        role_process(self.child()?, self.outer_uid)?;
        self.ensure_live()
    }

    fn stop(&mut self, deadline: Instant) -> io::Result<()> {
        crate::deadline::ensure_before(deadline)?;
        let mut child = self
            .child
            .take()
            .ok_or_else(|| io::Error::other("ARP lab role already stopped"))?;
        child.stdin.take();
        loop {
            crate::deadline::ensure_before(deadline)?;
            if let Some(status) = child.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(io::Error::other("ARP lab role shutdown failed"))
                };
            }
            thread::sleep(
                Duration::from_millis(5).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
    }
}

impl Drop for Role {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            child.stdin.take();
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn role_process(child: &Child, outer_uid: u32) -> io::Result<()> {
    let pid = child.id();
    let status = scope::process_status(pid)?;
    if status.parent != 1
        || status.namespace_pid != pid
        || !status.no_new_privs
        || status.inheritable != 0
        || status.permitted != 0
        || status.effective != 0
        || status.bounding != 0
        || status.ambient != 0
        || scope::process_uid(pid)? != outer_uid
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ARP lab role retained privilege",
        ));
    }
    verify_descriptors(child)
}

fn verify_descriptors(child: &Child) -> io::Result<()> {
    let directory = format!("/proc/{}/fd", child.id());
    let mut names = fs::read_dir(&directory)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    names.sort();
    if names != ["0", "1", "2"] {
        return Err(io::Error::other("ARP lab role inherited descriptors"));
    }
    let input = child
        .stdin
        .as_ref()
        .ok_or_else(|| io::Error::other("missing ARP lab role input"))?;
    let expected = rustix::fs::fstat(input)?;
    let error = child
        .stderr
        .as_ref()
        .ok_or_else(|| io::Error::other("missing ARP lab role error pipe"))?;
    let expected_error = rustix::fs::fstat(error)?;
    let actual = fs::metadata(format!("{directory}/0"))?;
    let actual_error = fs::metadata(format!("{directory}/2"))?;
    if (actual.dev(), actual.ino()) != (expected.st_dev, expected.st_ino)
        || fs::read_link(format!("{directory}/1"))? != std::path::Path::new("/dev/null")
        || (actual_error.dev(), actual_error.ino())
            != (expected_error.st_dev, expected_error.st_ino)
    {
        return Err(io::Error::other("ARP lab role descriptors changed"));
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/arp_lab/topology.rs"]
mod tests;
