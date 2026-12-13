use std::{
    error::Error,
    fs::File,
    io,
    os::unix::fs::MetadataExt,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use super::super::{
    super::manifest::{NamespaceId, ROLE_MACS, RoleIdentity},
    run,
};
use crate::{ArpLabCompletion, ArpLabEvidence};

type TestResult = Result<(), Box<dyn Error>>;

// Each role stays alive only while its guard owns the private test topology
struct Roles(Vec<Child>);

impl Drop for Roles {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn command(program: &str, args: &[&str]) -> TestResult {
    let output = Command::new(program).args(args).output()?;
    if !output.status.success() {
        return Err(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(())
}

fn in_role(pid: &str, args: &[&str]) -> TestResult {
    let mut enter = vec!["-t", pid, "-n", "--"];
    enter.extend_from_slice(args);
    command("nsenter", &enter)
}

fn sysctl(pid: &str, setting: &str) -> TestResult {
    in_role(pid, &["sysctl", "-w", setting])
}

fn ns_id(pid: u32, kind: &str) -> Result<(u64, u64), io::Error> {
    let metadata = File::open(format!("/proc/{pid}/ns/{kind}"))?.metadata()?;
    Ok((metadata.dev(), metadata.ino()))
}

struct TestTopology {
    _processes: Roles,
    namespaces: [File; 3],
    identities: [RoleIdentity; 3],
}

fn verify_private() -> TestResult {
    // Refuse setup unless this process is inside new user and network namespaces
    let current = std::process::id();
    for kind in ["user", "net"] {
        let prior = std::env::var(format!("L2_ARP_PARENT_{}", kind.to_ascii_uppercase()))?;
        let (dev, ino) = ns_id(current, kind)?;
        if format!("{dev}:{ino}") == prior {
            return Err(format!("test {kind} namespace is not private").into());
        }
    }
    Ok(())
}

fn start_role(processes: &mut Roles) -> Result<u32, Box<dyn Error>> {
    let mut child = Command::new("unshare")
        .args(["--net", "--", "sh", "-c", "IFS= read -r line"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid = child.id();
    let end = Instant::now() + Duration::from_secs(3);
    while ns_id(pid, "net")? == ns_id(std::process::id(), "net")? {
        if child.try_wait()?.is_some() || Instant::now() >= end {
            let _ = (child.kill(), child.wait());
            return Err("role namespace did not start".into());
        }
        std::thread::yield_now();
    }
    processes.0.push(child);
    Ok(pid)
}

fn setup() -> Result<TestTopology, Box<dyn Error>> {
    verify_private()?;
    command("ip", &["link", "add", "l2br", "type", "bridge"])?;
    command("ip", &["link", "set", "dev", "l2br", "up"])?;
    let (mut processes, mut namespaces, mut identities) =
        (Roles(Vec::new()), Vec::new(), Vec::new());
    for (index, mac) in ROLE_MACS.into_iter().enumerate() {
        let pid = start_role(&mut processes)?;
        let pid_text = pid.to_string();
        sysctl(&pid_text, "net.ipv4.ip_forward=0")?;
        let (port, iface) = (format!("l2p{index}"), format!("l2r{index}"));
        let (addr, mac_text) = (
            format!("192.0.2.{}/24", index + 1),
            format!("02:00:00:00:10:{:02x}", index + 1),
        );
        for args in [
            ["link", "add", &port, "type", "veth", "peer", "name", &iface].as_slice(),
            &["link", "set", "dev", &iface, "address", &mac_text],
            &["link", "set", "dev", &port, "master", "l2br"],
            &["link", "set", "dev", &port, "up"],
            &["link", "set", "dev", &iface, "netns", &pid_text],
        ] {
            command("ip", args)?;
        }
        in_role(&pid_text, &["ip", "address", "add", &addr, "dev", &iface])?;
        in_role(&pid_text, &["ip", "link", "set", "dev", &iface, "up"])?;
        let output = Command::new("nsenter")
            .args([
                "-t", &pid_text, "-n", "--", "ip", "-j", "link", "show", "dev", &iface,
            ])
            .output()?;
        if !output.status.success() {
            return Err("role link query failed".into());
        }
        let links: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        let interface_index = u32::try_from(
            links
                .get(0)
                .and_then(|l| l.get("ifindex"))
                .and_then(serde_json::Value::as_u64)
                .ok_or("missing interface index")?,
        )?;
        let namespace = File::open(format!("/proc/{pid}/ns/net"))?;
        let meta = namespace.metadata()?;
        identities.push(RoleIdentity {
            pid,
            namespace: NamespaceId {
                device: meta.dev(),
                inode: meta.ino(),
            },
            port_index: 1,
            interface_index,
            port_peer: interface_index,
            interface_peer: 1,
            mac,
        });
        namespaces.push(namespace);
    }
    Ok(TestTopology {
        _processes: processes,
        namespaces: namespaces.try_into().map_err(|_| "wrong namespace count")?,
        identities: identities.try_into().map_err(|_| "wrong role count")?,
    })
}

fn launch_private() -> TestResult {
    let (user_id, net_id) = (
        ns_id(std::process::id(), "user")?,
        ns_id(std::process::id(), "net")?,
    );
    let output = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "--mount", "--"])
        .arg(std::env::current_exe()?)
        .args([
            "--exact",
            "arp_lab::trial::tests::namespace::isolated_trial",
            "--nocapture",
        ])
        .env("L2_ARP_TRIAL_PRIVATE_TEST", "1")
        .env("L2_ARP_PARENT_USER", format!("{}:{}", user_id.0, user_id.1))
        .env("L2_ARP_PARENT_NET", format!("{}:{}", net_id.0, net_id.1))
        .output()?;
    assert!(
        output.status.success(),
        "private trial failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("private trial verified"));
    Ok(())
}

fn check_trial(
    namespaces: &[File; 3],
    identities: [RoleIdentity; 3],
    expected: ArpLabEvidence,
) -> TestResult {
    let result = run(
        [&namespaces[0], &namespaces[1], &namespaces[2]],
        identities,
        Instant::now() + Duration::from_secs(20),
    )?;
    assert_eq!(result.evidence(), expected);
    assert_eq!(result.restoration(), ArpLabCompletion::Confirmed);
    assert!(result.namespace_intact());
    Ok(())
}

#[test]
fn isolated_trial() -> TestResult {
    if std::env::var_os("L2_ARP_TRIAL_PRIVATE_TEST").is_none() {
        return launch_private();
    }
    let TestTopology {
        _processes,
        namespaces,
        identities,
    } = setup()?;
    let before = ns_id(std::process::id(), "net")?;
    check_trial(&namespaces, identities, ArpLabEvidence::RedirectionObserved)?;
    assert_eq!(ns_id(std::process::id(), "net")?, before);
    let (observer, conflict) = (identities[0].pid.to_string(), identities[2].pid.to_string());
    sysctl(&observer, "net.ipv4.conf.l2r0.drop_gratuitous_arp=1")?;
    check_trial(
        &namespaces,
        identities,
        ArpLabEvidence::NoRedirectionObserved,
    )?;
    sysctl(&observer, "net.ipv4.conf.l2r0.drop_gratuitous_arp=0")?;
    sysctl(&conflict, "net.ipv4.ip_forward=1")?;
    check_trial(&namespaces, identities, ArpLabEvidence::Incomplete)?;
    println!("private trial verified");
    Ok(())
}
