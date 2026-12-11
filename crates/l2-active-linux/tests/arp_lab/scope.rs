use std::io;

use super::{NamespaceSet, ProcessStatus, parse_net_devices, parse_status, parse_uid_map};

const STATUS: &str = "Name:\tl2solver\nPPid:\t41\nNSpid:\t42\t1\nCapInh:\t0000000000202100\nCapPrm:\t0000000000203000\nCapEff:\t0000000000203000\nCapBnd:\t0000000000202100\nCapAmb:\t0000000000202100\nNoNewPrivs:\t1\n";

#[test]
fn uid_map() -> io::Result<()> {
    assert_eq!(parse_uid_map(b"         0       1000          1\n")?, 1000);
    assert_eq!(parse_uid_map(b"0 0 1\n")?, 0);
    Ok(())
}

#[test]
fn uid_map_rejects_ranges() {
    for value in [
        &b""[..],
        b"0 1000 2\n",
        b"1 1000 1\n",
        b"0 1000 1\n1 1001 1\n",
        b"0 nope 1\n",
    ] {
        assert!(parse_uid_map(value).is_err());
    }
}

#[test]
fn status() -> io::Result<()> {
    assert_eq!(
        parse_status(STATUS.as_bytes())?,
        ProcessStatus {
            parent: 41,
            namespace_pid: 1,
            no_new_privs: true,
            inheritable: 0x20_2100,
            permitted: 0x20_3000,
            effective: 0x20_3000,
            bounding: 0x20_2100,
            ambient: 0x20_2100,
        }
    );
    Ok(())
}

#[test]
fn status_rejects_missing_fields() {
    for value in [
        STATUS.replace("NoNewPrivs:\t1\n", ""),
        STATUS.replace("PPid:\t41", "PPid:\tbad"),
        STATUS.replace("CapEff:\t0000000000203000", "CapEff:\tzz"),
        format!("{STATUS}PPid:\t41\n"),
    ] {
        assert!(parse_status(value.as_bytes()).is_err());
    }
}

#[test]
fn loopback_only() -> io::Result<()> {
    let input = b"Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n    lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n";
    parse_net_devices(input)
}

#[test]
fn netdev_rejects_extra() {
    let input = b"Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n    lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n  eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n";
    assert!(parse_net_devices(input).is_err());
}

#[test]
fn live_identity() -> io::Result<()> {
    let current = NamespaceSet::current()?;
    current.revalidate_current()?;
    current.revalidate_process(std::process::id())
}
