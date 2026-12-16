use crate::{InterfaceInfo, Ipv4Assignment, VlanInfo};
use std::{error::Error, net::Ipv4Addr};

pub fn ethernet(flags: u32) -> Result<InterfaceInfo, Box<dyn Error>> {
    Ok(InterfaceInfo {
        name: "veth0".into(),
        identity: l2_capture::LinuxInterfaceIdentity::new(1, 2, 3, 4, 5)?,
        mac: [2, 0, 0, 0, 0, 1],
        mtu: 1_500,
        flags,
        hardware_type: 1,
        assignments: Vec::new(),
        ipv6_assignments: Vec::new(),
        vlan: None,
    })
}

pub fn ipv4(flags: u32) -> Result<InterfaceInfo, Box<dyn Error>> {
    let mut info = ethernet(flags)?;
    info.assignments.push(Ipv4Assignment {
        address: Ipv4Addr::new(192, 0, 2, 10),
        netmask: Ipv4Addr::new(255, 255, 255, 0),
    });
    Ok(info)
}

pub fn with_vlan(vlan: Option<VlanInfo>) -> Result<InterfaceInfo, Box<dyn Error>> {
    let mut info = ethernet(0x1001)?;
    info.vlan = vlan;
    Ok(info)
}
