use super::{format_mac, role_command};
use std::path::Path;

#[test]
fn role_process() {
    let command = role_command(Path::new("trusted-helper"));
    assert_eq!(command.get_program(), "/usr/bin/unshare");
    assert_eq!(
        command.get_args().collect::<Vec<_>>(),
        ["--net", "--", "trusted-helper", "--arp-lab-role"]
    );
    assert!(command.get_envs().next().is_none());
}

#[test]
fn mac_format() {
    assert_eq!(format_mac([2, 0, 0, 0, 0x10, 1]), "02:00:00:00:10:01");
}
